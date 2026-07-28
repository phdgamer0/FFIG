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
#include <boost/asio/ssl.hpp>

#include "trie.hpp"
#include "picohttpparser.h"

using boost::asio::ip::tcp;

struct WordlistInfo {
   public:
   std::string path;

   public:
   std::string keyword;

};

struct Config {
   public:
   std::string url;

   public:
   std::string mode = "clusterbomb";

   public:
   std::string method = "GET";

   public:
   std::string post_data;

   public:
   std::string mutator;

   public:
   std::string proxy_url;

   public:
   std::string match_codes = "200,204,301,302,307,401,403,405,500";

   public:
   std::string filter_codes;

   public:
   std::string match_sizes;

   public:
   std::string filter_sizes;

   public:
   std::vector<WordlistInfo> wordlists;

   public:
   std::vector<std::string> headers;

   public:
   int threads = 40;

   public:
   int timeout = 10;

   public:
   int recursion_depth = 0;

   public:
   bool recursion = false;

   public:
   bool follow_redirects = false;

   public:
   bool live_mode = false;

   public:
   bool auto_filter = true;

   public:
   bool is_https = false;

};

class Fuzzer {
   public:
   struct JobItem {
      public:
      std::string raw_word;

      public:
      std::string mutated_word;

      public:
      std::string keyword;
      
   };

   public:
   using RequestPayload = std::vector<JobItem>;

   private:
   template <typename Stream> class FuzzSessionImpl;

   private:
   Config config_;

   private:
   std::shared_ptr<boost::asio::ssl::context> ssl_ctx_;

   private:
   std::unordered_set<int> m_codes;

   private:
   std::unordered_set<int> f_codes;

   private:
   std::unordered_set<int> m_sizes;

   private:
   std::unordered_set<int> f_sizes;

   private:
   std::unordered_set<size_t> dynamic_f_sizes;

   private:
   std::mutex queue_mutex;

   private:
   std::mutex print_mutex;

   private:
   std::string host_;

   private:
   std::string port_;

   private:
   std::string path_template_;

   private:
   std::string proxy_host_;

   private:
   std::string proxy_port_;

   private:
   Trie results_trie;

   private:
   std::vector<std::thread> worker_threads;

   private:
   std::vector<RequestPayload> master_queue;

   private:
   std::vector<RequestPayload> template_queue;

   private:
   std::vector<std::string> discovered_dirs;

   private:
   tcp::resolver::results_type resolved_endpoints_;

   private:
   std::atomic<size_t> job_index;

   public:
   /*
   *@brief "Initializes the Fuzzer instance."
   *@params "conf (Config&), host (string), port (string), path_tmpl (string)"
   *@paragraph "Sets up the core components before fuzzing."
   *@returns "void"
   */
   Fuzzer(const Config& conf, const std::string& host, const std::string& port, const std::string& path_tmpl);

   public:
   /*
   *@brief "Creates a cryptographic hash of the given payload."
   *@params "input (string), algo (string) indicating hashing method"
   *@paragraph "Calculates payload hashing values using EVP."
   *@returns "std::string"
   */
   static std::string hash_payload(const std::string& input, const std::string& algo);

   public:
   /*
   *@brief "Prepares job structures in memory."
   *@params "None"
   *@paragraph "Reads the wordlists and loads into vector payload matrices."
   *@returns "void"
   */
   void load_and_prepare();

   public:
   /*
   *@brief "Executes the main fuzzing engine loops."
   *@params "None"
   *@paragraph "Manages sockets and concurrent thread execution paths."
   *@returns "void"
   */
   void execute_fuzzing();

   public:
   /*
   *@brief "Retrieves the next batched job payload from memory."
   *@params "None"
   *@paragraph "Utilizes thread-local fetch routines."
   *@returns "const RequestPayload*"
   */
   const RequestPayload* get_next_job();

   public:
   /*
   *@brief "Verifies if the response validates against matching filters."
   *@params "status (int) the status code, size (size_t) response size"
   *@paragraph "Evaluates code against preset config matching routines."
   *@returns "bool"
   */
   bool is_match(int status, size_t size);

   public:
   /*
   *@brief "Records a successful match outcome."
   *@params "path (string), status (int), size (size_t)"
   *@paragraph "Registers hits properly internally into tries."
   *@returns "void"
   */
   void register_hit(const std::string& path, int status, size_t size);

   public:
   /*
   *@brief "Obtains the final parsed JSON from Trie structures."
   *@params "None"
   *@paragraph "Invokes internal JSON string generation mechanics."
   *@returns "std::string"
   */
   std::string get_final_json();

   private:
   /*
   *@brief "Utility string replacing method."
   *@params "str (string&), from (string), to (string)"
   *@paragraph "Performative substring replacing without reallocation spikes."
   *@returns "void"
   */
   static void replace_all(std::string& str, const std::string& from, const std::string& to);

   private:
   /*
   *@brief "Parses integer ranges from arguments."
   *@params "input (string)"
   *@paragraph "Splits arguments containing dashes and commas."
   *@returns "std::unordered_set<int>"
   */
   std::unordered_set<int> parse_ranges(const std::string& input);

   private:
   /*
   *@brief "Prepares fuzz matrices inside memory."
   *@params "mode (string), keywords (vector), raws (unordered_map), muts (unordered_map)"
   *@paragraph "Allocates permutation combinations for multi-wordlist attacks."
   *@returns "void"
   */
   void generate_job_matrix(const std::string& mode, const std::vector<std::string>& keywords, std::unordered_map<std::string, std::vector<std::string>>& raws, std::unordered_map<std::string, std::vector<std::string>>& muts);

   private:
   /*
   *@brief "Constructs recursive clusterbomb combinatorials."
   *@params "index (size_t), current (RequestPayload&), keywords, raws, muts"
   *@paragraph "Recurses to permute elements."
   *@returns "void"
   */
   void build_clusterbomb(size_t index, RequestPayload& current, const std::vector<std::string>& keywords, std::unordered_map<std::string, std::vector<std::string>>& raws, std::unordered_map<std::string, std::vector<std::string>>& muts);

   private:
   /*
   *@brief "Synchronously filters junk responses and directory listings."
   *@params "base_dir (const string&), skip_directory (bool&)"
   *@paragraph "Issues a synchronous baseline request for a directory to establish auto-filtering variables before fuzzing begins."
   *@returns "void"
   */
   void run_auto_filter_sync(const std::string& base_dir, bool& skip_directory);

};
