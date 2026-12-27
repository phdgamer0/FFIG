#pragma once

#include <algorithm>
#include <ankerl/unordered_dense.h>
#include <atomic>
#include <boost/asio.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/bind/bind.hpp>
#include <fstream>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <openssl/evp.h>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <strings.h>
#include <thread>
#include <vector>

#include "picohttpparser.h"
#include "trie.hpp"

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
  // HTTP/1.1: requests pipelined per round trip (0/1 = off).
  // HTTP/2: concurrent streams per connection (0 = default of 100).
  int pipeline = 0;

public:
  bool http2 = false;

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
  // One loaded wordlist. The file is read once into `blob`; `words` are views
  // into it, so a 1M-line list costs one allocation instead of millions.
  struct Wordlist {
  public:
    std::string keyword;

  public:
    std::vector<char> blob;

  public:
    std::vector<std::string_view> words;

  public:
    std::vector<std::string> mutated; // only filled when a mutator is active

  public:
    size_t size() const { return words.size(); }

  public:
    std::string_view word(size_t i) const {
      return mutated.empty() ? words[i] : std::string_view(mutated[i]);
    }
  };

public:
  // A request fragment pre-split at keyword positions, so building a request
  // is a handful of appends instead of find/replace passes.
  struct Template {
    struct Seg {
      std::string lit; // literal text
      int kw;          // wordlist index that follows `lit`, or -1
    };
    std::vector<Seg> segs;
    bool uses(int kw) const {
      return std::any_of(segs.begin(), segs.end(),
                         [kw](const Seg &s) { return s.kw == kw; });
    }
  };

public:
  enum class Mode { None, Clusterbomb, Pitchfork, Sniper };

private:
  template <typename Stream> class FuzzSessionImpl;

private:
  template <typename Stream> class H2SessionImpl;

private:
  class ProbeConnection;

private:
  struct ProbeResult {
    int status = 0;
    size_t size = 0;  // counted like the scan counts it
    std::string body; // decoded, first megabyte
  };

private:
  static constexpr size_t kNoJob = SIZE_MAX;

private:
  Config config_;

private:
  std::shared_ptr<boost::asio::ssl::context> ssl_ctx_;

private:
  ankerl::unordered_dense::set<int> m_codes;

private:
  ankerl::unordered_dense::set<int> f_codes;

private:
  ankerl::unordered_dense::set<int> m_sizes;

private:
  ankerl::unordered_dense::set<int> f_sizes;

private:
  // Responses the auto-filter hides, as filter_key(status, size). Written only
  // between waves, while no worker thread is running.
  ankerl::unordered_dense::set<uint64_t> dynamic_filters_;

private:
  static uint64_t filter_key(int status, size_t size) {
    return static_cast<uint64_t>(size) * 1000 + status;
  }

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
  std::vector<Wordlist> wordlists_;

private:
  Mode mode_ = Mode::None;

private:
  size_t template_count_ = 0; // jobs per directory prefix

private:
  size_t total_jobs_ = 0; // template_count_ * wave_prefixes_.size()

private:
  std::vector<std::string> wave_prefixes_; // directories of this wave

private:
  std::string root_dir_; // directory the scan starts in, "/api/" for /api/FUZZ

private:
  ankerl::unordered_dense::set<std::string> seen_dirs_; // scanned or queued

private:
  Template path_tmpl_c_; // what follows the directory in the path

private:
  Template tail_tmpl_; // " HTTP/1.1\r\nHost: ...\r\n" + user headers

private:
  Template body_tmpl_;

private:
  std::string head_prefix_; // "GET " (+ absolute URI prefix when proxied)

private:
  std::string sni_host_; // empty when the target is an IP literal

private:
  bool is_head_ = false;

private:
  std::vector<Template> header_tmpls_; // user headers, for HTTP/2

private:
  Template h2_authority_; // host[:port] for the :authority header

private:
  bool path_has_keyword_ = false;

private:
  std::vector<size_t> label_keywords_; // keywords used outside the path only

private:
  int h2_streams_ = 100; // concurrent streams per HTTP/2 connection

private:
  std::vector<std::string> discovered_dirs;

private:
  tcp::resolver::results_type resolved_endpoints_;

private:
  std::atomic<size_t> job_index;

  // --- live mode (-l): newline-delimited JSON events on stdout ---
private:
  std::string live_buf_; // pending event lines, guarded by print_mutex

private:
  std::atomic<size_t> wave_total_{0}; // jobs in the running wave

private:
  std::atomic<size_t> done_before_{0}; // jobs finished in earlier waves

private:
  std::atomic<size_t> hit_count_{0};

private:
  std::atomic<size_t> dropped_{0}; // requests abandoned after repeated errors

public:
  /*
   *@brief "Counts a request that was given up on after repeated failures."
   */
  void note_dropped() { dropped_.fetch_add(1, std::memory_order_relaxed); }

public:
  size_t dropped() const { return dropped_.load(std::memory_order_relaxed); }

private:
  /*
   *@brief "Queues a log event for the live stream."
   */
  void live_log(std::string_view msg);

private:
  /*
   *@brief "Writes queued live events plus a progress line and flushes."
   */
  void live_flush(bool final_line);

public:
  /*
   *@brief "Initializes the Fuzzer instance."
   *@params "conf (Config&), host (string), port (string), path_tmpl (string)"
   *@paragraph "Sets up the core components before fuzzing."
   *@returns "void"
   */
  Fuzzer(const Config &conf, const std::string &host, const std::string &port,
         const std::string &path_tmpl);

public:
  /*
   *@brief "Creates a cryptographic hash of the given payload."
   *@params "input (string), algo (string) indicating hashing method"
   *@paragraph "Calculates payload hashing values using EVP."
   *@returns "std::string"
   */
  static std::string hash_payload(const std::string &input,
                                  const std::string &algo);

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
   *@brief "Claims the next job index."
   *@params "idx (size_t&) receives the job index"
   *@paragraph "Utilizes thread-local batches of 64 to avoid contention."
   *@returns "bool, false when the wave is exhausted"
   */
  bool get_next_job(size_t &idx);

public:
  /*
   *@brief "Decodes a job index into its words."
   *@params "idx, words (array of wordlists_.size() views), prefix"
   *@paragraph "Jobs are never materialised; the index is decoded on demand.
   * A view with a null data() means that keyword is left untouched (sniper)."
   *@returns "void"
   */
  void resolve_job(size_t idx, std::string_view *words,
                   std::string_view &prefix) const;

public:
  /*
   *@brief "Appends a template to out with the job's words substituted."
   *@params "t (Template), out (string&), words"
   *@returns "void"
   */
  void expand(const Template &t, std::string &out,
              const std::string_view *words) const;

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
   *@params "raw_path (string), status (int), size (size_t), job (size_t) the
   * job index, or kNoJob"
   *@paragraph "Registers hits properly internally into tries."
   *@returns "void"
   */
  void register_hit(const std::string &raw_path, int status, size_t size,
                    size_t job);

private:
  /*
   *@brief "Appends the words used in headers or the body to a path."
   *@returns "std::string, for example '/ [admin]'"
   */
  std::string label_hit(const std::string &path, size_t job) const;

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
   *@brief "Parses integer ranges from arguments."
   *@params "input (string)"
   *@paragraph "Splits arguments containing dashes and commas."
   *@returns "ankerl::unordered_dense::set<int>"
   */
  ankerl::unordered_dense::set<int> parse_ranges(const std::string &input);

private:
  /*
   *@brief "Splits text at keyword occurrences."
   *@params "text (string)"
   *@paragraph "On overlapping keywords the earliest, then longest, wins."
   *@returns "Template"
   */
  Template compile_template(const std::string &text) const;

private:
  /*
   *@brief "Checks that the TLS server negotiates HTTP/2 via ALPN."
   *@params "None"
   *@returns "bool"
   */
  bool probe_h2();

private:
  /*
   *@brief "Synchronously filters junk responses and directory listings."
   *@params "base_dir (const string&) with both slashes, skip_directory (bool&)"
   *@paragraph "Issues a synchronous baseline request for a directory to
   * establish auto-filtering variables before fuzzing begins."
   *@returns "void"
   */
  void run_auto_filter_sync(const std::string &base_dir, bool &skip_directory);

private:
  /*
   *@brief "Sends one request built like the scan's own."
   *@returns "The response, or nothing on an error or timeout"
   */
  std::optional<ProbeResult> probe(const std::string &path,
                                   const std::vector<std::string_view> &words,
                                   bool with_body);

private:
  /*
   *@brief "Records the links of a directory index as hits."
   */
  void take_listing_links(const std::string &base_dir, const std::string &html);

private:
  /*
   *@brief "Prints a message, or queues it as a log event in live mode."
   */
  void notice(const std::string &msg);
};
