#include "fuzzer.hpp"
#include <type_traits>

template <typename Stream>
class Fuzzer::FuzzSessionImpl : public std::enable_shared_from_this<Fuzzer::FuzzSessionImpl<Stream>> {
public:
   // Generic stream constructor (for TCP)
   template <typename T = Stream>
   FuzzSessionImpl(boost::asio::io_context& ioc, Fuzzer* parent, typename std::enable_if<std::is_same<T, boost::asio::ip::tcp::socket>::value>::type* = 0)
      : stream_(ioc), timer_(ioc), parent_(parent), buffer_len_(0), has_job_(false), redirect_count_(0), error_retries_(0) {
      current_request_.reserve(2048); 
      current_path_.reserve(1024);
      current_body_.reserve(1024);
      scratch_header_.reserve(1024);
      
      // Prebuild base request line
      base_request_line_ = parent_->config_.method + " ";
      if (!parent_->proxy_host_.empty()) {
          base_request_line_ += (parent_->config_.is_https ? "https://" : "http://") + parent_->host_ + ":" + parent_->port_;
      }
   }

   // Constructor for SSL streams
   template <typename T = Stream>
   FuzzSessionImpl(boost::asio::io_context& ioc, boost::asio::ssl::context& ctx, Fuzzer* parent, typename std::enable_if<std::is_same<T, boost::asio::ssl::stream<boost::asio::ip::tcp::socket>>::value>::type* = 0)
      : stream_(ioc, ctx), timer_(ioc), parent_(parent), buffer_len_(0), has_job_(false), redirect_count_(0), error_retries_(0) {
      current_request_.reserve(2048); 
      current_path_.reserve(1024);
      current_body_.reserve(1024);
      scratch_header_.reserve(1024);
      
      // Prebuild base request line
      base_request_line_ = parent_->config_.method + " ";
      if (!parent_->proxy_host_.empty()) {
          base_request_line_ += (parent_->config_.is_https ? "https://" : "http://") + parent_->host_ + ":" + parent_->port_;
      }
   }

   void start_timeout_heartbeat() {
      timer_.expires_after(std::chrono::seconds(parent_->config_.timeout));
      timer_.async_wait([this, self = this->shared_from_this()](const boost::system::error_code& ec) {
         if (ec) return;
         
         auto now = std::chrono::steady_clock::now();
         if (now - last_activity_ >= std::chrono::seconds(parent_->config_.timeout)) {
            boost::system::error_code ignored;
            lowest_layer().close(ignored); 
         } else {
            start_timeout_heartbeat();
         }
      });
   }

   void start() {
      last_activity_ = std::chrono::steady_clock::now();
      start_timeout_heartbeat();
      boost::asio::async_connect(lowest_layer(), parent_->resolved_endpoints_,
         boost::bind(&FuzzSessionImpl::on_connect, this->shared_from_this(), boost::asio::placeholders::error));
   }

private:
   Stream stream_;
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
   std::string scratch_header_;
   std::string base_request_line_;
   const RequestPayload* current_job_ = nullptr;
   std::chrono::steady_clock::time_point last_activity_;

   auto& lowest_layer() {
      if constexpr (std::is_same_v<Stream, tcp::socket>) {
         return stream_;
      } else {
         return stream_.next_layer();
      }
   }

   void on_resolve(const boost::system::error_code& ec, tcp::resolver::results_type results) {
      if (ec) {
          handle_error();
          return;
      }
      boost::asio::async_connect(lowest_layer(), results,
         boost::bind(&FuzzSessionImpl::on_connect, this->shared_from_this(), boost::asio::placeholders::error));
   }

   void handle_error() {
      boost::system::error_code ignored;
      lowest_layer().close(ignored);
      timer_.cancel();
      
      if (has_job_) {
         error_retries_++;
         if (error_retries_ > 3) {
            has_job_ = false; 
            error_retries_ = 0;
         }
      }
      
      if (!has_job_) {
         current_job_ = parent_->get_next_job();
         if (!current_job_) return;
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
      lowest_layer().set_option(boost::asio::ip::tcp::no_delay(true), opt_ec);
      lowest_layer().non_blocking(true, opt_ec);
      buffer_len_ = 0; 

      if constexpr (std::is_same_v<Stream, boost::asio::ssl::stream<tcp::socket>>) {
         stream_.async_handshake(boost::asio::ssl::stream_base::client,
            boost::bind(&FuzzSessionImpl::on_handshake, this->shared_from_this(), boost::asio::placeholders::error));
      } else {
         do_request(); 
      }
   }

   void on_handshake(const boost::system::error_code& ec) {
      if (ec) {
         handle_error();
         return;
      }
      do_request();
   }

   void do_request() {
      if (!has_job_) {
         current_job_ = parent_->get_next_job();
         if (!current_job_) {
            boost::system::error_code ignored_ec;
            (void)lowest_layer().shutdown(tcp::socket::shutdown_both, ignored_ec);
            (void)timer_.cancel();
            return; 
         }
         has_job_ = true;
         redirect_count_ = 0;
         error_retries_ = 0;
         
         current_path_.clear();
         current_path_.append(parent_->path_template_);
         
         current_body_.clear();
         current_body_.append(parent_->config_.post_data);

         for (const auto& item : *current_job_) {
            if (current_path_.find(item.keyword) != std::string::npos) {
                replace_all(current_path_, item.keyword, item.mutated_word);
            }
            if (!current_body_.empty() && current_body_.find(item.keyword) != std::string::npos) {
                replace_all(current_body_, item.keyword, item.mutated_word);
            }
         }
      }

      current_request_.clear();
      current_request_.append(base_request_line_).append(current_path_).append(" HTTP/1.1\r\n");
      current_request_.append("Host: ").append(parent_->host_).append("\r\n");
      current_request_.append("Connection: keep-alive\r\n");

      for (const auto& hdr : parent_->config_.headers) {
            scratch_header_.clear();
            scratch_header_.append(hdr);
            for (const auto& item : *current_job_) {
                if (scratch_header_.find(item.keyword) != std::string::npos) {
                    replace_all(scratch_header_, item.keyword, item.mutated_word);
                }
            }
            current_request_.append(scratch_header_).append("\r\n");
      }

      if (!current_body_.empty()) {
            char clen[32];
            int clen_len = snprintf(clen, sizeof(clen), "Content-Length: %zu\r\n\r\n", current_body_.size());
            current_request_.append(clen, clen_len);
            current_request_.append(current_body_);
      } else {
            current_request_.append("\r\n");
      }

      last_activity_ = std::chrono::steady_clock::now();
      
      if constexpr (std::is_same_v<Stream, tcp::socket>) {
         boost::system::error_code write_ec;
         size_t sent = stream_.write_some(boost::asio::buffer(current_request_), write_ec);
         if (write_ec) {
            if (write_ec == boost::asio::error::would_block || write_ec == boost::asio::error::try_again) {
               boost::asio::async_write(stream_, boost::asio::buffer(current_request_.data() + sent, current_request_.size() - sent), 
                     boost::bind(&FuzzSessionImpl::on_write, this->shared_from_this(), boost::asio::placeholders::error));
            } else {
               handle_error();
            }
         } else if (sent == current_request_.size()) {
            do_read();
         } else {
            boost::asio::async_write(stream_, boost::asio::buffer(current_request_.data() + sent, current_request_.size() - sent), 
                  boost::bind(&FuzzSessionImpl::on_write, this->shared_from_this(), boost::asio::placeholders::error));
         }
      } else {
         boost::asio::async_write(stream_, boost::asio::buffer(current_request_),
               boost::bind(&FuzzSessionImpl::on_write, this->shared_from_this(), boost::asio::placeholders::error));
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
      stream_.async_read_some(
         boost::asio::buffer(buffer_ + buffer_len_, sizeof(buffer_) - buffer_len_),
         boost::bind(&FuzzSessionImpl::on_read, this->shared_from_this(),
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
         last_activity_ = std::chrono::steady_clock::now();
         
         size_t content_length = 0;
         bool is_chunked = false;
         bool connection_close = (minor_version == 0);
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
               if (redirect_count_ < 5 && !location_header.empty()) { 
                  redirect_count_++;
                  
                  if (location_header.find("http") == 0) {
                     size_t path_start = location_header.find('/', 8);
                     current_path_ = (path_start != std::string::npos) ? location_header.substr(path_start) : "/";
                  } else {
                     current_path_ = location_header;
                  }
                  
                  size_t leftover = buffer_len_ - total_response_size;
                  if (leftover > 0) std::memmove(buffer_, buffer_ + total_response_size, leftover);
                  buffer_len_ = leftover;
                  
                  do_request(); 
                  return;
               }
            }

            parent_->register_hit(current_path_, status, total_response_size);
            
            has_job_ = false; 
            redirect_count_ = 0; 
            error_retries_ = 0;

            if (connection_close) {
                boost::system::error_code ignored;
                lowest_layer().close(ignored);
                start(); 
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

Fuzzer::Fuzzer(const Config& conf, const std::string& host, const std::string& port, const std::string& path_tmpl) 
   : config_(conf), host_(host), port_(port), path_template_(path_tmpl), job_index(0) {
   if (config_.is_https) {
      ssl_ctx_ = std::make_shared<boost::asio::ssl::context>(boost::asio::ssl::context::sslv23_client);
      ssl_ctx_->set_verify_mode(boost::asio::ssl::verify_none);
   }

   if (!config_.proxy_url.empty()) {
      std::string u = config_.proxy_url;
      proxy_port_ = "8080";
      if (u.find("http://") == 0) u = u.substr(7);
      else if (u.find("https://") == 0) u = u.substr(8);
      size_t colon = u.find(':');
      if (colon != std::string::npos) {
         proxy_host_ = u.substr(0, colon);
         proxy_port_ = u.substr(colon + 1);
      } else proxy_host_ = u;
   }
   m_codes = parse_ranges(config_.match_codes);
   f_codes = parse_ranges(config_.filter_codes);
   m_sizes = parse_ranges(config_.match_sizes);
   f_sizes = parse_ranges(config_.filter_sizes);
}

std::string Fuzzer::hash_payload(const std::string& input, const std::string& algo) {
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

void Fuzzer::load_and_prepare() {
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

void Fuzzer::execute_fuzzing() {
   boost::asio::io_context temp_ioc;
   tcp::resolver temp_resolver(temp_ioc);
   resolved_endpoints_ = temp_resolver.resolve(
       proxy_host_.empty() ? host_ : proxy_host_, 
       proxy_port_.empty() ? port_ : proxy_port_
   );

   bool skip_root = false;
   run_auto_filter_sync("", skip_root);
   if (skip_root) {
       master_queue.clear();
       return;
   }

   int wave = 1;
   while (true) {
      if (!config_.live_mode && wave > 1) {
            std::cout << "\n[*] Starting Wave " << wave << " with " << master_queue.size() << " jobs...\n";
      }

      unsigned int core_count = std::thread::hardware_concurrency();
      if (core_count == 0) core_count = 4;
      int os_threads = std::min((int)core_count, config_.threads);

      std::vector<std::shared_ptr<boost::asio::io_context>> io_contexts;
      for (int i = 0; i < os_threads; ++i) {
          io_contexts.push_back(std::make_shared<boost::asio::io_context>(1));
      }

      for (int i = 0; i < config_.threads; ++i) {
          if (config_.is_https) {
              std::make_shared<FuzzSessionImpl<boost::asio::ssl::stream<tcp::socket>>>(*io_contexts[i % os_threads], *ssl_ctx_, this)->start();
          } else {
              std::make_shared<FuzzSessionImpl<tcp::socket>>(*io_contexts[i % os_threads], this)->start();
          }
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

          run_auto_filter_sync(base_dir, skip_directory);

          if (skip_directory) continue;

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

const Fuzzer::RequestPayload* Fuzzer::get_next_job() {
   thread_local size_t local_idx = 0;
   thread_local size_t local_end = 0;

   if (local_idx >= local_end) {
      local_idx = job_index.fetch_add(64, std::memory_order_relaxed);
      local_end = local_idx + 64;
   }

   if (local_idx >= master_queue.size()) {
       local_end = 0; 
       return nullptr;
   }
   return &master_queue[local_idx++];
}

bool Fuzzer::is_match(int status, size_t size) {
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

void Fuzzer::register_hit(const std::string& path, int status, size_t size) {
   if (!is_match(status, size)) return; 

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
      std::cout << get_final_json() << "\n";
   }
}

std::string Fuzzer::get_final_json() {
   return results_trie.to_json();
}

std::unordered_set<int> Fuzzer::parse_ranges(const std::string& input) {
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

void Fuzzer::replace_all(std::string& str, const std::string& from, const std::string& to) {
   if (from.empty()) return;
   size_t start_pos = 0;
   while ((start_pos = str.find(from, start_pos)) != std::string::npos) {
      str.replace(start_pos, from.length(), to);
      start_pos += to.length();
   }
}

void Fuzzer::run_auto_filter_sync(const std::string& base_dir, bool& skip_directory) {
    if (!config_.auto_filter) return;
    try {
        boost::asio::io_context sync_ioc;
        tcp::resolver resolver(sync_ioc);
        
        auto sync_connect_and_read = [&](const std::string& req, std::string& out_resp) -> bool {
            tcp::socket sock(sync_ioc);
            boost::asio::connect(sock, resolver.resolve(
                proxy_host_.empty() ? host_ : proxy_host_, 
                proxy_port_.empty() ? port_ : proxy_port_
            ));
            
            char buf[8192];
            size_t len = 0;
            boost::system::error_code ec;

            if (config_.is_https) {
                boost::asio::ssl::stream<tcp::socket> ssl_sock(std::move(sock), *ssl_ctx_);
                ssl_sock.handshake(boost::asio::ssl::stream_base::client, ec);
                if (ec) return false;
                boost::asio::write(ssl_sock, boost::asio::buffer(req), ec);
                len = ssl_sock.read_some(boost::asio::buffer(buf), ec);
            } else {
                boost::asio::write(sock, boost::asio::buffer(req), ec);
                len = sock.read_some(boost::asio::buffer(buf), ec);
            }
            
            if (len > 0) {
                out_resp.assign(buf, len);
                return true;
            }
            return false;
        };
        
        std::string dir_req = config_.method + " /" + base_dir + " HTTP/1.1\r\n" +
                          "Host: " + host_ + "\r\n" +
                          "Connection: keep-alive\r\n\r\n";
        
        std::string resp;
        if (sync_connect_and_read(dir_req, resp)) {
            if (resp.find("Index of /") != std::string::npos || resp.find("<title>Index of") != std::string::npos) {
                if (!config_.live_mode) {
                    std::cout << "=> Directory listing for /" << (base_dir.empty() ? "" : base_dir) << " (extracting links and skipping fuzzing)\n";
                }
                skip_directory = true;
                
                size_t pos = 0;
                while ((pos = resp.find("<a href=\"", pos)) != std::string::npos) {
                    pos += 9;
                    size_t end_pos = resp.find("\"", pos);
                    if (end_pos != std::string::npos) {
                        std::string link = resp.substr(pos, end_pos - pos);
                        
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

                            register_hit(full_path, is_dir ? 301 : 200, 0); 
                        }
                    }
                }
            }
        }

        if (!skip_directory) {
            std::string random_path = "/" + base_dir + "RANDOM_JUNK_1337_XYZ_ASDF";
            std::string req = config_.method + " " + random_path + " HTTP/1.1\r\n" +
                              "Host: " + host_ + "\r\n" +
                              "Connection: close\r\n\r\n";
            
            if (sync_connect_and_read(req, resp)) {
                int minor_version = 0, status = 0;
                const char* msg = nullptr; size_t msg_len = 0;
                struct phr_header headers[32]; size_t num_headers = 32;
                
                int header_len = phr_parse_response(resp.c_str(), resp.length(), &minor_version, &status, &msg, &msg_len, headers, &num_headers, 0);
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
                    size_t total_size = has_cl ? (header_len + content_length) : resp.length();
                    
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

void Fuzzer::generate_job_matrix(const std::string& mode, const std::vector<std::string>& keywords, std::unordered_map<std::string, std::vector<std::string>>& raws, std::unordered_map<std::string, std::vector<std::string>>& muts) {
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

void Fuzzer::build_clusterbomb(size_t index, RequestPayload& current, const std::vector<std::string>& keywords, std::unordered_map<std::string, std::vector<std::string>>& raws, std::unordered_map<std::string, std::vector<std::string>>& muts) {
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
