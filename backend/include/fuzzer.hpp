#pragma once

#include <iostream>
#include <fstream>
#include <string>
#include <string_view>
#include <vector>
#include <unordered_map>
#include <unordered_set>
#include <atomic>
#include <mutex>
#include <memory>
#include <stdexcept>
#include <algorithm>
#include <sstream>
#include <strings.h>
#include <openssl/evp.h>
#include <boost/asio.hpp>
#include <boost/bind/bind.hpp>

#include "trie.hpp"
#include "picohttpparser.h"

using boost::asio::ip::tcp;

struct WordlistInfo {
   std::string path;
   std::string keyword;
};

// Config struct moved here as requested
struct Config {
   std::string url;
   std::vector<WordlistInfo> wordlists;
   std::string mode = "clusterbomb"; 
   std::string method = "GET";
   std::vector<std::string> headers;
   std::string post_data;
   std::string mutator;
   std::string proxy_url;
   std::string match_codes = "200,204,301,302,307,401,403,405,500";
   std::string filter_codes;
   std::string match_sizes;   // <-- Added
   std::string filter_sizes;  // <-- Added
   int threads = 40;
   int timeout = 10;
   bool recursion = false;
   int recursion_depth = 0;
   bool follow_redirects = false;
   bool live_mode = false;
   bool auto_filter = true;
};

class Fuzzer {
public:
   struct JobItem {
      std::string raw_word;
      std::string mutated_word;
      std::string keyword;
   };

   using RequestPayload = std::vector<JobItem>;

   Fuzzer(const Config& conf, const std::string& host, const std::string& port, const std::string& path_tmpl) 
      : config_(conf), host_(host), port_(port), path_template_(path_tmpl), job_index(0) {
      if (!config_.proxy_url.empty()) {
         std::string u = config_.proxy_url;
         proxy_port_ = "8080";
         if (u.find("http://") == 0) u = u.substr(7);
         size_t colon = u.find(':');
         if (colon != std::string::npos) {
            proxy_host_ = u.substr(0, colon);
            proxy_port_ = u.substr(colon + 1);
         } else proxy_host_ = u;
      }
      // Pre-parse the match/filter rules into O(1) lookup sets
      m_codes = parse_ranges(config_.match_codes);
      f_codes = parse_ranges(config_.filter_codes);
      m_sizes = parse_ranges(config_.match_sizes);
      f_sizes = parse_ranges(config_.filter_sizes);
   }

   static std::string hash_payload(const std::string& input, const std::string& algo) {
      const EVP_MD* md = EVP_get_digestbyname(algo.c_str());
      if (!md) return input; 

      EVP_MD_CTX* mdctx = EVP_MD_CTX_new();
      unsigned char md_value[EVP_MAX_MD_SIZE];
      unsigned int md_len;

      EVP_DigestInit_ex(mdctx, md, nullptr);
      EVP_DigestUpdate(mdctx, input.c_str(), input.size());
      EVP_DigestFinal_ex(mdctx, md_value, &md_len);
      EVP_MD_CTX_free(mdctx);

      std::string out;
      out.reserve(md_len * 2);
      char buf[3];
      for (unsigned int i = 0; i < md_len; ++i) {
         snprintf(buf, sizeof(buf), "%02x", md_value[i]);
         out.append(buf);
      }
      return out;
   }

   void load_and_prepare() {
      std::unordered_map<std::string, std::vector<std::string>> raw_lists;
      std::unordered_map<std::string, std::vector<std::string>> mutated_lists;
      std::vector<std::string> keywords;

      for (const auto& info : config_.wordlists) {
         std::ifstream file(info.path);
         if (!file.is_open()) throw std::runtime_error("Failed to open wordlist: " + info.path);

         std::vector<std::string> words;
         std::string line;
         while (std::getline(file, line)) {
               if (!line.empty() && line.back() == '\r') line.pop_back(); 
               if (!line.empty()) words.push_back(line);
         }
         raw_lists[info.keyword] = words;
         keywords.push_back(info.keyword);

         std::vector<std::string> mutated;
         mutated.reserve(words.size());
         for (const auto& w : words) {
               mutated.push_back(hash_payload(w, config_.mutator));
         }
         mutated_lists[info.keyword] = mutated;
      }

      generate_job_matrix(config_.mode, keywords, raw_lists, mutated_lists);
      template_queue = master_queue;
   }

   void execute_fuzzing() {
      boost::asio::io_context temp_ioc;
      tcp::resolver temp_resolver(temp_ioc);
      resolved_endpoints_ = temp_resolver.resolve(
          proxy_host_.empty() ? host_ : proxy_host_, 
          proxy_port_.empty() ? port_ : proxy_port_
      );
      int wave = 1;
      while (true) {
         if (!config_.live_mode && wave > 1) {
               std::cout << "\n[*] Starting Wave " << wave << " with " << master_queue.size() << " jobs...\n";
         }

         unsigned int core_count = std::thread::hardware_concurrency();
         if (core_count == 0) core_count = 4;
         int os_threads = std::min((int)core_count, config_.threads);
         
         // CAP os_threads at 4! This is CRITICAL for epoll batching!
         // If we use 40 threads for 60 sockets, epoll wakes up 40 threads for 1 socket each.
         // By capping at 4, each thread handles 15 sockets, reducing context switches by 10x!
         if (os_threads > 4) os_threads = 4; 

         // SHARED-NOTHING ARCHITECTURE: One lock-free event loop per thread
         std::vector<std::shared_ptr<boost::asio::io_context>> io_contexts;
         for (int i = 0; i < os_threads; ++i) {
             io_contexts.push_back(std::make_shared<boost::asio::io_context>(1));
         }

         for (int i = 0; i < config_.threads; ++i) {
               std::make_shared<FuzzSession>(*io_contexts[i % os_threads], this)->start();
         }

         worker_threads.clear();
         for (int i = 0; i < os_threads; ++i) {
               worker_threads.emplace_back([ioc = io_contexts[i]]() { ioc->run(); });
         }

         for (auto& th : worker_threads) {
               if (th.joinable()) th.join();
         }

         if (!config_.recursion || discovered_dirs.empty()) break; 

         master_queue.clear();
         job_index = 0;
         
         std::vector<std::string> next_dirs;
         {
            std::lock_guard<std::mutex> lock(queue_mutex);
            next_dirs = discovered_dirs;
            discovered_dirs.clear();
         }

         for (std::string& base_dir : next_dirs) {
             if (!base_dir.empty() && base_dir[0] == '/') base_dir = base_dir.substr(1);
             if (!base_dir.empty() && base_dir.back() != '/') base_dir += "/";

             bool skip_directory = false;

             // Feroxbuster-style Directory Listing and Auto-Filtering Baseline Checks
             if (config_.auto_filter && !base_dir.empty()) {
                try {
                     boost::asio::io_context sync_ioc;
                     tcp::resolver resolver(sync_ioc);
                     tcp::socket sock(sync_ioc);
                     boost::asio::connect(sock, resolver.resolve(
                         proxy_host_.empty() ? host_ : proxy_host_, 
                         proxy_port_.empty() ? port_ : proxy_port_
                     ));
                     
                     // 1. Directory Listing Check
                     std::string dir_req = config_.method + " /" + base_dir + " HTTP/1.1\r\n" +
                                       "Host: " + host_ + "\r\n" +
                                       "Connection: keep-alive\r\n\r\n";
                     
                     boost::asio::write(sock, boost::asio::buffer(dir_req));
                     char buf[8192];
                     boost::system::error_code ec;
                     size_t len = sock.read_some(boost::asio::buffer(buf), ec);
                     
                     if (len > 0) {
                         std::string resp(buf, len);
                         if (resp.find("Index of /") != std::string::npos || resp.find("<title>Index of") != std::string::npos) {
                             if (!config_.live_mode) {
                                 std::cout << "=> Directory listing for /" << base_dir << " (extracting links and skipping fuzzing)\n";
                             }
                             skip_directory = true;
                             
                             // Link Extraction from Directory Listing
                             size_t pos = 0;
                             while ((pos = resp.find("<a href=\"", pos)) != std::string::npos) {
                                 pos += 9;
                                 size_t end_pos = resp.find("\"", pos);
                                 if (end_pos != std::string::npos) {
                                     std::string link = resp.substr(pos, end_pos - pos);
                                     
                                     // Filter out invalid or parent links
                                     if (link.find("?") == std::string::npos && 
                                         link.find("/") != 0 && 
                                         link.find("http") != 0 &&
                                         link != "../" && link != "./" && !link.empty()) {
                                         
                                         std::string full_path = "/" + base_dir + link;
                                         bool is_dir = false;
                                         if (full_path.back() == '/') {
                                             full_path.pop_back();
                                             is_dir = true;
                                         }

                                         // Fake a 301 hit to trigger recursion if it's a directory, or 200 if file
                                         register_hit(full_path, is_dir ? 301 : 200, 0); 
                                     }
                                 }
                             }
                         }
                     }

                     // 2. Baseline Check (only if not skipping)
                     if (!skip_directory) {
                         std::string random_path = "/" + base_dir + "RANDOM_JUNK_1337_XYZ_ASDF";
                         std::string req = config_.method + " " + random_path + " HTTP/1.1\r\n" +
                                           "Host: " + host_ + "\r\n" +
                                           "Connection: close\r\n\r\n";
                         
                         boost::asio::write(sock, boost::asio::buffer(req));
                         len = sock.read_some(boost::asio::buffer(buf), ec);
                         
                         if (len > 0) {
                             int minor_version = 0, status = 0;
                             const char* msg = nullptr; size_t msg_len = 0;
                             struct phr_header headers[32]; size_t num_headers = 32;
                             
                             int header_len = phr_parse_response(buf, len, &minor_version, &status, &msg, &msg_len, headers, &num_headers, 0);
                             if (header_len > 0) {
                                 size_t content_length = 0;
                                 bool has_cl = false;
                                 for (size_t i = 0; i < num_headers; ++i) {
                                     if (headers[i].name_len == 14 && strncasecmp(headers[i].name, "Content-Length", 14) == 0) {
                                         size_t cl = 0;
                                         for (size_t j = 0; j < headers[i].value_len; ++j) {
                                             if (headers[i].value[j] >= '0' && headers[i].value[j] <= '9') cl = cl * 10 + (headers[i].value[j] - '0');
                                         }
                                         content_length = cl;
                                         has_cl = true;
                                     }
                                 }
                                 size_t total_size = has_cl ? (header_len + content_length) : len;
                                 
                                 std::lock_guard<std::mutex> lock(queue_mutex);
                                 if (dynamic_f_sizes.find(total_size) == dynamic_f_sizes.end()) {
                                     dynamic_f_sizes.insert(total_size);
                                     if (!config_.live_mode) {
                                         std::cout << status << "      " << config_.method << "        -l       -w      " << total_size << "c Auto-filtering found " << status << "-like response and created new filter; toggle off with --dont-filter\n";
                                     }
                                 }
                             }
                         }
                     }
                } catch (...) {}
             }

             if (skip_directory) continue; // Skip queuing 100,000 jobs!

             for (const auto& tmpl : template_queue) {
               RequestPayload new_job = tmpl;
               for (auto& job : new_job) {
                  job.mutated_word = base_dir + job.mutated_word;
               }
               master_queue.push_back(new_job);
            }
         }
         wave++;
      }
   }

   const RequestPayload* get_next_job() {
      // Thread-local batching: Steal 64 jobs at once to bypass the L1 cache storm
      thread_local size_t local_idx = 0;
      thread_local size_t local_end = 0;

      if (local_idx >= local_end) {
         local_idx = job_index.fetch_add(64, std::memory_order_relaxed);
         local_end = local_idx + 64;
      }

      if (local_idx >= master_queue.size()) {
          local_end = 0; // Prevent overflow on next wave
          return nullptr;
      }
      return &master_queue[local_idx++];
   }
   // New Match/Filter Engine
   bool is_match(int status, size_t size) {
      if (!m_codes.empty() && m_codes.find(status) == m_codes.end()) return false;
      if (!f_codes.empty() && f_codes.find(status) != f_codes.end()) return false;
      if (!m_sizes.empty() && m_sizes.find(size) == m_sizes.end()) return false;
      if (!f_sizes.empty() && f_sizes.find(size) != f_sizes.end()) return false;
      
      if (config_.auto_filter) {
          std::lock_guard<std::mutex> lock(queue_mutex);
          if (dynamic_f_sizes.find(size) != dynamic_f_sizes.end()) return false;
      }
      
      return true;
   }

   void register_hit(const std::string& path, int status, size_t size) {
      if (!is_match(status, size)) return; // Drop it instantly if it fails filters

      results_trie.insert(path, status, size);

      if (config_.recursion && (status == 301 || status == 302 || status == 403)) {
         int current_depth = std::count(path.begin(), path.end(), '/');
         if (current_depth <= config_.recursion_depth) {
            std::lock_guard<std::mutex> lock(queue_mutex);
            discovered_dirs.push_back(path);
         }
      }

      if (config_.live_mode) {
         std::lock_guard<std::mutex> lock(print_mutex);
         std::cout << "{\"event\":\"hit\",\"path\":\"" << path << "\",\"status\":" << status << ",\"size\":" << size << "}\n";
      }
   }

   std::string get_final_json() {
      return results_trie.to_json();
   }

private:
   Config config_;
   std::string host_;
   std::string port_;
   std::string path_template_;
   std::string proxy_host_;
   std::string proxy_port_;
   
   // O(1) Lookup sets for Matchers and Filters
   std::unordered_set<int> m_codes;
   std::unordered_set<int> f_codes;
   std::unordered_set<int> m_sizes;
   std::unordered_set<int> f_sizes;
   std::unordered_set<size_t> dynamic_f_sizes;

   std::vector<std::thread> worker_threads;
   
   std::vector<RequestPayload> master_queue;
   std::vector<RequestPayload> template_queue;
   std::vector<std::string> discovered_dirs;
   
   std::atomic<size_t> job_index;
   std::mutex queue_mutex;
   std::mutex print_mutex;
   Trie results_trie;
   tcp::resolver::results_type resolved_endpoints_;

   // Fast range parser (e.g. "200,301,400-404")
   std::unordered_set<int> parse_ranges(const std::string& input) {
      std::unordered_set<int> res;
      if (input.empty()) return res;
      std::stringstream ss(input);
      std::string token;
      while (std::getline(ss, token, ',')) {
         size_t dash = token.find('-');
         if (dash != std::string::npos) {
            int start = std::stoi(token.substr(0, dash));
            int end = std::stoi(token.substr(dash + 1));
            for (int i = start; i <= end; ++i) res.insert(i);
         } else {
               res.insert(std::stoi(token));
         }
      }
      return res;
   }

   // Fast inline string replacer
   static void replace_all(std::string& str, const std::string& from, const std::string& to) {
      if (from.empty()) return;
      size_t start_pos = 0;
      while ((start_pos = str.find(from, start_pos)) != std::string::npos) {
         str.replace(start_pos, from.length(), to);
         start_pos += to.length();
      }
   }

   class FuzzSession : public std::enable_shared_from_this<FuzzSession> {
   public:
      FuzzSession(boost::asio::io_context& ioc, Fuzzer* parent)
         : socket_(ioc), timer_(ioc), parent_(parent), buffer_len_(0), has_job_(false), redirect_count_(0), error_retries_(0) {
         current_request_.reserve(2048); 
         current_path_.reserve(1024);      // Lock capacity
         current_body_.reserve(1024);      // Lock capacity
         scratch_header_.reserve(1024);    // Lock capacity
      }      
      void start_timeout_heartbeat() {
         timer_.expires_after(std::chrono::seconds(parent_->config_.timeout));
         timer_.async_wait([this, self = shared_from_this()](const boost::system::error_code& ec) {
            if (ec) return; // Timer was explicitly canceled
            
            auto now = std::chrono::steady_clock::now();
            if (now - last_activity_ >= std::chrono::seconds(parent_->config_.timeout)) {
               // Timeout reached! Kill the socket.
               boost::system::error_code ignored;
               (void)socket_.close(ignored); 
            } else {
               // Socket is still active. Loop the heartbeat.
               start_timeout_heartbeat();
            }
         });
      }

      void start() {
         last_activity_ = std::chrono::steady_clock::now();
         start_timeout_heartbeat();
         boost::asio::async_connect(socket_, parent_->resolved_endpoints_,
            boost::bind(&FuzzSession::on_connect, shared_from_this(), boost::asio::placeholders::error));
      }

   private:
      tcp::socket socket_;
      boost::asio::steady_timer timer_;
      Fuzzer* parent_;
      char buffer_[16384]; 
      std::string current_body_;
      size_t buffer_len_;
      bool has_job_;
      int redirect_count_;
      int error_retries_;
      std::string current_request_;
      std::string current_path_;
      std::string scratch_header_; // Reusable buffer for headers
      const RequestPayload* current_job_ = nullptr; // Pointer instead of vector copy!
      std::chrono::steady_clock::time_point last_activity_;
      void on_resolve(const boost::system::error_code& ec, tcp::resolver::results_type results) {
         if (ec) {
             handle_error(); // Properly drop the job if resolution hangs/fails
             return;
         }
         boost::asio::async_connect(socket_, results,
            boost::bind(&FuzzSession::on_connect, shared_from_this(), boost::asio::placeholders::error));
      }
      void handle_error() {
         boost::system::error_code ignored;
         socket_.close(ignored);
         timer_.cancel();
         
         if (has_job_) {
            error_retries_++;
            if (error_retries_ > 3) {
               has_job_ = false; 
               error_retries_ = 0;
            }
         }
         
         // Check if there are jobs left BEFORE wasting CPU on a reconnect!
         if (!has_job_) {
            current_job_ = parent_->get_next_job();
            if (!current_job_) return; // Queue empty, thread terminates cleanly
            has_job_ = true;
            error_retries_ = 0;
         }
         redirect_count_ = 0;
         start();
      }
      void on_connect(const boost::system::error_code& ec) {
         if (ec) {
            handle_error();
            return;
         }
         boost::system::error_code opt_ec;
         socket_.set_option(boost::asio::ip::tcp::no_delay(true), opt_ec);
         socket_.non_blocking(true, opt_ec);
         buffer_len_ = 0; 
         do_request(); 
      }

      void do_request() {
         if (!has_job_) {
            current_job_ = parent_->get_next_job();
            if (!current_job_) {
               boost::system::error_code ignored_ec;
               (void)socket_.shutdown(tcp::socket::shutdown_both, ignored_ec);
               (void)timer_.cancel();
               return; 
            }
            has_job_ = true;
            redirect_count_ = 0;
            error_retries_ = 0;
            
            // Zero-allocation string copy
            current_path_.clear();
            current_path_.append(parent_->path_template_);
            
            current_body_.clear();
            current_body_.append(parent_->config_.post_data);

            for (const auto& item : *current_job_) {
               replace_all(current_path_, item.keyword, item.mutated_word);
               replace_all(current_body_, item.keyword, item.mutated_word);
            }
         }

         current_request_.clear();
            
         if (!parent_->proxy_host_.empty()) {
               current_request_.append(parent_->config_.method).append(" http://").append(parent_->host_).append(":").append(parent_->port_).append(current_path_).append(" HTTP/1.1\r\n");
         } else {
               current_request_.append(parent_->config_.method).append(" ").append(current_path_).append(" HTTP/1.1\r\n");
         }
         
         current_request_.append("Host: ").append(parent_->host_).append("\r\n");
         current_request_.append("Connection: keep-alive\r\n");

         for (const auto& hdr : parent_->config_.headers) {
               scratch_header_.clear();
               scratch_header_.append(hdr); // Reuses capacity!
               for (const auto& item : *current_job_) replace_all(scratch_header_, item.keyword, item.mutated_word);
               current_request_.append(scratch_header_).append("\r\n");
         }

         if (!current_body_.empty()) {
               char clen[32]; // Stack-allocated, bypassing std::to_string heap malloc!
               int clen_len = snprintf(clen, sizeof(clen), "Content-Length: %zu\r\n\r\n", current_body_.size());
               current_request_.append(clen, clen_len);
               current_request_.append(current_body_);
         } else {
               current_request_.append("\r\n");
         }

         last_activity_ = std::chrono::steady_clock::now();
         boost::system::error_code write_ec;
         size_t sent = socket_.write_some(boost::asio::buffer(current_request_), write_ec);
         
         if (write_ec) {
            if (write_ec == boost::asio::error::would_block || write_ec == boost::asio::error::try_again) {
               boost::asio::async_write(socket_, boost::asio::buffer(current_request_.data() + sent, current_request_.size() - sent), 
                     boost::bind(&FuzzSession::on_write, shared_from_this(), boost::asio::placeholders::error));
            } else {
               handle_error();
            }
         } else if (sent == current_request_.size()) {
            // BOOM! Data sent instantly. Bypassed the Linux epoll reactor entirely.
            do_read();
         } else {
            // Kernel buffer full (extremely rare for small requests). Fallback to async epoll.
            boost::asio::async_write(socket_, boost::asio::buffer(current_request_.data() + sent, current_request_.size() - sent), 
                  boost::bind(&FuzzSession::on_write, shared_from_this(), boost::asio::placeholders::error));
         }
      }

      void on_write(const boost::system::error_code& ec) {
         if (ec) {
            handle_error();
            return;
         }
         do_read();
      }

      void do_read() {
         socket_.async_read_some(
            boost::asio::buffer(buffer_ + buffer_len_, sizeof(buffer_) - buffer_len_),
            boost::bind(&FuzzSession::on_read, shared_from_this(),
               boost::asio::placeholders::error,
               boost::asio::placeholders::bytes_transferred));
      }

      void on_read(const boost::system::error_code& ec, std::size_t bytes_transferred) {
         if (ec) {
            handle_error();
            return;
         }

         buffer_len_ += bytes_transferred;

         int minor_version, status;
         const char *msg;
         size_t msg_len;
         struct phr_header headers[50];
         size_t num_headers = sizeof(headers) / sizeof(headers[0]);

         int header_len = phr_parse_response(buffer_, buffer_len_, &minor_version, &status, &msg, &msg_len, headers, &num_headers, 0);

         if (header_len == -1) {
             handle_error();
             return;
         }

         if (header_len > 0) {
            last_activity_ = std::chrono::steady_clock::now(); // Server responded, stop the kill timer!
            
            size_t content_length = 0;
            bool is_chunked = false;
            bool connection_close = (minor_version == 0); // HTTP/1.0 closes by default unless keep-alive is specified
            std::string location_header = "";
            
            for (size_t i = 0; i < num_headers; ++i) {
               if (headers[i].name_len == 14 && strncasecmp(headers[i].name, "Content-Length", 14) == 0) {
                  size_t cl = 0;
                  for (size_t j = 0; j < headers[i].value_len; ++j) {
                      if (headers[i].value[j] >= '0' && headers[i].value[j] <= '9') {
                          cl = cl * 10 + (headers[i].value[j] - '0');
                      }
                  }
                  content_length = cl;
               }
               else if (headers[i].name_len == 17 && strncasecmp(headers[i].name, "Transfer-Encoding", 17) == 0) {
                  if (headers[i].value_len >= 7 && strncasecmp(headers[i].value, "chunked", 7) == 0) {
                      is_chunked = true;
                  }
               }
               else if (headers[i].name_len == 10 && strncasecmp(headers[i].name, "Connection", 10) == 0) {
                  if (headers[i].value_len >= 5 && strncasecmp(headers[i].value, "close", 5) == 0) {
                      connection_close = true;
                  } else if (headers[i].value_len >= 10 && strncasecmp(headers[i].value, "keep-alive", 10) == 0) {
                      connection_close = false;
                  }
               }
               else if (headers[i].name_len == 8 && strncasecmp(headers[i].name, "Location", 8) == 0) {
                  if (parent_->config_.follow_redirects && (status == 301 || status == 302 || status == 307 || status == 308)) {
                      location_header = std::string(headers[i].value, headers[i].value_len);
                  }
               }
            }

            size_t total_response_size = 0;
            if (is_chunked) {
                size_t pos = header_len;
                bool complete = false;
                while (pos < buffer_len_) {
                    std::string_view view(buffer_ + pos, buffer_len_ - pos);
                    size_t crlf = view.find("\r\n");
                    if (crlf == std::string_view::npos) break;
                    
                    size_t chunk_size = 0;
                    for (size_t k = 0; k < crlf; ++k) {
                        char c = buffer_[pos + k];
                        if (c >= '0' && c <= '9') chunk_size = chunk_size * 16 + (c - '0');
                        else if (c >= 'a' && c <= 'f') chunk_size = chunk_size * 16 + (c - 'a' + 10);
                        else if (c >= 'A' && c <= 'F') chunk_size = chunk_size * 16 + (c - 'A' + 10);
                        else break;
                    }
                    
                    pos += crlf + 2;
                    
                    if (chunk_size == 0) {
                        if (pos + 2 <= buffer_len_) {
                            if (buffer_[pos] == '\r' && buffer_[pos+1] == '\n') {
                                pos += 2;
                                complete = true;
                                total_response_size = pos;
                            }
                        }
                        break;
                    }
                    
                    pos += chunk_size;
                    if (pos + 2 <= buffer_len_) {
                        if (buffer_[pos] == '\r' && buffer_[pos+1] == '\n') {
                            pos += 2;
                        } else {
                            handle_error();
                            return;
                        }
                    } else {
                        break;
                    }
                }
                
                if (!complete) {
                    if (buffer_len_ == sizeof(buffer_)) {
                        handle_error();
                    } else {
                        do_read();
                    }
                    return;
                }
            } else {
                total_response_size = header_len + content_length;
                if (buffer_len_ < total_response_size) {
                    if (buffer_len_ == sizeof(buffer_)) {
                        handle_error();
                    } else {
                        do_read();
                    }
                    return;
                }
            }

            if (buffer_len_ >= total_response_size) {
               if (parent_->config_.follow_redirects && (status == 301 || status == 302 || status == 307 || status == 308)) {
                  if (redirect_count_ < 5 && !location_header.empty()) { // Hard cap at 5 hops to stop infinite loops
                     redirect_count_++;
                     
                     // Support for absolute vs relative redirects
                     if (location_header.find("http") == 0) {
                        size_t path_start = location_header.find('/', 8);
                        current_path_ = (path_start != std::string::npos) ? location_header.substr(path_start) : "/";
                     } else {
                        current_path_ = location_header;
                     }
                     
                     // Shift the memory and jump back into the request loop WITHOUT pulling a new job
                     size_t leftover = buffer_len_ - total_response_size;
                     if (leftover > 0) std::memmove(buffer_, buffer_ + total_response_size, leftover);
                     buffer_len_ = leftover;
                     
                     do_request(); 
                     return;
                  }
               }

               // Matcher engine handles filtering logic now
               parent_->register_hit(current_path_, status, total_response_size);
               
               has_job_ = false; 
               redirect_count_ = 0; // Reset redirect hop counter for the next job
               error_retries_ = 0;

               if (connection_close) {
                   boost::system::error_code ignored;
                   socket_.close(ignored);
                   start(); // Immediately reconnect to fetch the next job
                   return;
               }

               size_t leftover = buffer_len_ - total_response_size;
               if (leftover > 0) {
                  std::memmove(buffer_, buffer_ + total_response_size, leftover);
               }
               buffer_len_ = leftover;

               do_request();
               return;
            }
         }
         if (buffer_len_ == sizeof(buffer_)) {
             handle_error();
             return;
         }
         do_read();
      }
   };

   void generate_job_matrix(const std::string& mode, const std::vector<std::string>& keywords, std::unordered_map<std::string, std::vector<std::string>>& raws, std::unordered_map<std::string, std::vector<std::string>>& muts) {
      if (keywords.empty()) return;
      if (mode == "clusterbomb") {
         RequestPayload current;
         build_clusterbomb(0, current, keywords, raws, muts);
      } 
      else if (mode == "pitchfork") {
         size_t min_size = SIZE_MAX;
         for (const auto& kw : keywords) {
            min_size = std::min(min_size, raws[kw].size());
         }
         for (size_t i = 0; i < min_size; ++i) {
            RequestPayload req;
            for (const auto& kw : keywords) {
               req.push_back({raws[kw][i], muts[kw][i], kw});
            }
            master_queue.push_back(req);
         }
      }
      else if (mode == "sniper") {
         for (const auto& target_kw : keywords) {
            for (size_t i = 0; i < raws[target_kw].size(); ++i) {
               RequestPayload req;
               req.push_back({raws[target_kw][i], muts[target_kw][i], target_kw});
               master_queue.push_back(req);
            }
         }
      }
   }

   void build_clusterbomb(size_t index, RequestPayload& current, const std::vector<std::string>& keywords, std::unordered_map<std::string, std::vector<std::string>>& raws, std::unordered_map<std::string, std::vector<std::string>>& muts) {
      if (index == keywords.size()) {
         master_queue.push_back(current);
         return;
      }
      const std::string& kw = keywords[index];
      for (size_t i = 0; i < raws[kw].size(); ++i) {
         current.push_back({raws[kw][i], muts[kw][i], kw});
         build_clusterbomb(index + 1, current, keywords, raws, muts);
         current.pop_back();
      }
   }
};
