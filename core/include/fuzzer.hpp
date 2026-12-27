// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Yazdan Samari
#pragma once

#include <algorithm>
#include <ankerl/unordered_dense.h>
#include <atomic>
#include <boost/asio.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/bind/bind.hpp>
#include <chrono>
#include <fstream>
#include <iostream>
#include <memory>
#include <mutex>
#include <functional>
#include <optional>
#include <openssl/evp.h>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <cstring>
#include <map>
#include <strings.h>
#include <thread>
#include <vector>

#include "picohttpparser.h"
#include "trie.hpp"

using boost::asio::ip::tcp;

/*
 *@brief "Splits host:port or [ipv6]:port. port keeps its value if absent."
 */
void split_host_port(std::string_view s, std::string &host, std::string &port);

// Ignores case.
inline bool has_prefix(std::string_view s, std::string_view prefix) {
  return s.size() >= prefix.size() &&
         strncasecmp(s.data(), prefix.data(), prefix.size()) == 0;
}

/*
 *@brief "Turns a Location header into a path on the target host."
 *@params "base (path that was requested), loc (header value)"
 */
std::string resolve_location(std::string_view base, std::string_view loc);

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
  int recursion_depth = 1; // only used with recursion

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

public:
  std::string login_url; // page with the login form

public:
  std::string user;

public:
  std::string password;

public:
  std::string steps_file; // requests to send before the scan

public:
  std::vector<std::string> copies; // host:port of identical targets

public:
  std::string reset_command; // brings a target back that stopped answering

public:
  std::string triage_dir; // where reproducers of crashes go

public:
  std::string report_file; // HTML report
};

class Fuzzer {
public:
  // One loaded wordlist: its words in one buffer, each followed by a newline.
  // Only every eighth word's position is stored, so the index costs one byte
  // per word and finding a word skips at most seven newlines.
  struct Wordlist {
  public:
    static constexpr size_t kStride = 8;

  public:
    std::string keyword;

  public:
    std::vector<char> blob;

  public:
    std::vector<size_t> marks; // offset of words 0, 8, 16, ...

  public:
    size_t count = 0;

  public:
    size_t size() const { return count; }

  public:
    std::string_view word(size_t i) const {
      const char *p = blob.data() + marks[i / kStride];
      const char *const end = blob.data() + blob.size();
      for (size_t skip = i % kStride;; --skip) {
        const char *nl =
            static_cast<const char *>(std::memchr(p, '\n', end - p));
        if (skip == 0)
          return {p, static_cast<size_t>(nl - p)};
        p = nl + 1;
      }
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
  struct H2Head; // header list of one HTTP/2 request, see h2_session.hpp

private:
  using Ranges = std::vector<std::pair<size_t, size_t>>; // inclusive

private:
  // Not-found pages that repeat the requested path grow with it. Such a page
  // has about base + per_byte * (length of the path and words) bytes.
  struct ReflectRule {
    int status;
    int64_t base;
    int64_t per_byte;
    bool operator==(const ReflectRule &) const = default;
  };

private:
  struct ProbeResult {
    int status = 0;
    size_t size = 0;  // counted like the scan counts it
    std::string body; // decoded, first megabyte
    std::string location;
    std::vector<std::string> cookies; // Set-Cookie headers
  };

private:
  // The parts of a request that change when the scan logs in.
  struct Auth {
    unsigned login = 0; // counts logins, 0 = not logged in
    Template tail;      // " HTTP/1.1\r\nHost: ...\r\n" + headers
    Template body;
    std::vector<Template> headers; // the headers alone
  };

private:
  // One copy of the target. All but `auth` and `dead` belong to whoever holds
  // the mutex once the scan is running.
  // An answer that a server also gives to somebody who is not logged in.
  struct Doubt {
    std::string path;
    int status;
    size_t size;
    size_t job;
    unsigned login; // the session it was sent with
  };

  struct Target {
    using Clock = std::chrono::steady_clock;
    std::string host;
    std::string port;
    tcp::resolver::results_type endpoints;
    std::atomic<const Auth *> auth{nullptr};
    std::vector<std::unique_ptr<Auth>> logins; // all of them: any may be in use
    std::atomic<bool> dead{false}; // stopped answering and did not come back
    std::mutex mutex;
    Clock::time_point answered_at; // start of the last health check it passed
    Clock::time_point revived_at;
    size_t crashes = 0;
    std::mutex doubt_mutex; // guards what follows
    std::vector<Doubt> doubts;
    bool checking = false; // a thread is finding out about the session
    Clock::time_point next_check;
    std::string name() const {
      return (host.find(':') == std::string::npos ? host : "[" + host + "]") +
             ":" + port;
    }
  };

private:
  // Waiting for a target blocks a worker thread and all its connections. One
  // that is open but silent then can hold up a server that serves one client
  // at a time, so they are closed first. The list holds a thread's connections.
  struct Pausable {
    virtual void pause() = 0;

  protected:
    ~Pausable() = default;
  };
  using Siblings = std::vector<Pausable *>;

private:
  enum class Health { Alive, Revived, Dead };

private:
  enum class CrashKind { Down, NoAnswer, ServerError };

private:
  struct RawRequest; // one request while it is being shrunk, see watch.cpp

private:
  // One finished crash investigation.
  struct Finding {
    std::string what;
    std::string path;
    std::string file; // reproducer, empty without --triage
    double seconds;   // since the start of the scan
  };

private:
  static constexpr size_t kNoJob = SIZE_MAX;

private:
  Config config_;

private:
  std::shared_ptr<boost::asio::ssl::context> ssl_ctx_;

private:
  Ranges m_codes;

private:
  Ranges f_codes;

private:
  Ranges m_sizes;

private:
  Ranges f_sizes;

private:
  // Responses the auto-filter hides, as filter_key(status, size). Written only
  // between waves, while no worker thread is running.
  ankerl::unordered_dense::set<uint64_t> dynamic_filters_;

private:
  std::vector<ReflectRule> reflect_rules_; // written like dynamic_filters_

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
  std::string url_host_; // host_, with brackets if it is an IPv6 address

private:
  std::string connect_request_; // opens a tunnel for HTTPS through a proxy

private:
  std::once_flag tunnel_refused_;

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
  std::string host_line_; // "Host: ...\r\n", empty if the user sends their own

private:
  std::string head_prefix_; // "GET " (+ absolute URI prefix when proxied)

private:
  std::string head_target_; // that URI prefix, or empty

private:
  std::string sni_host_; // empty when the target is an IP literal

private:
  bool is_head_ = false;

private:
  Template h2_authority_; // host[:port] for the :authority header

private:
  bool path_has_keyword_ = false;

private:
  bool words_outside_path_ = false; // some keyword is in a header or the body

private:
  bool encode_paths_ = false; // some word has bytes a URL can't contain

private:
  std::vector<size_t> label_keywords_; // keywords used outside the path only

private:
  int h2_streams_ = 100; // concurrent streams per HTTP/2 connection

private:
  std::vector<std::string> discovered_dirs;

private:
  std::vector<std::unique_ptr<Target>> targets_; // the first is the one in -u

  // --- logging in (--login, --steps), see login.cpp ---
private:
  // A page that looks different once the session is gone.
  struct SessionCheck {
    std::string path;
    int status = 0;
    bool password_field = false;
  };

private:
  bool logs_in_ = false;

private:
  bool keep_location_ = false; // somebody looks at Location headers

private:
  std::optional<SessionCheck> session_check_; // set by the first login

private:
  std::vector<std::string> login_paths_; // a redirect to one is suspicious

private:
  using Values = std::map<std::string, std::string, std::less<>>;

private:
  /*
   *@brief "Builds the request parts with a session's cookies and values."
   */
  std::unique_ptr<Auth> make_auth(const Values &cookies,
                                  const Values &values) const;

private:
  /*
   *@brief "Logs in to one copy and publishes the new session."
   *@paragraph "Throws std::runtime_error with the reason if it fails."
   */
  void log_in(Target &t);

private:
  /*
   *@brief "True if a response came from a session that has ended. By then a
   * new one is in place, and the request has to be sent again."
   */
  bool session_lost(Target &t, unsigned login);

private:
  /*
   *@brief "Keeps an answer until it is known whether the session was alive."
   *@paragraph "One check settles all answers that came before it, so a scan
   * full of 403s costs a few checks a second and not one each. before_check is
   * called if this thread is the one that has to wait for the check."
   */
  void hold(Target &t, Doubt doubt, const std::function<void()> &before_check);

private:
  /*
   *@brief "Checks the session and records the answers that were held, or
   * moves their jobs to again_ if they came from a session that had ended."
   */
  void settle_doubts(Target &t);

private:
  /*
   *@brief "Settles the end of a wave and sends the jobs in again_ again."
   */
  void repeat_lost();

private:
  /*
   *@brief "True if a response is what a server says to a stranger."
   */
  bool looks_logged_out(int status, std::string_view location) const;

private:
  bool session_alive(Target &t);

private:
  /*
   *@brief "Plain GET with the scan's headers and session, over HTTP/1.1."
   */
  std::optional<ProbeResult> get_page(const Target &t, const std::string &path);

  // --- copies, resets and crash triage, see watch.cpp ---
private:
  bool watching_ = false; // check the target's health when a request fails

private:
  std::string failure_; // why the scan had to end early, guarded by crash_mutex_

private:
  std::mutex crash_mutex_; // guards what follows

private:
  std::vector<Doubt> again_; // answers from sessions that had ended

private:
  std::vector<size_t> quarantine_; // jobs in flight when a target went down

private:
  std::vector<size_t> unanswered_; // jobs that failed on a healthy target

private:
  std::vector<std::pair<size_t, int>> server_errors_; // reported 5xx jobs

private:
  std::vector<Finding> findings_;

private:
  Values reproducers_; // shortest request that was found, to its file

private:
  size_t resets_ = 0;

private:
  /*
   *@brief "Finds out why requests failed, and brings the target back if it is
   * down. The jobs it was handling then are kept for settle_wave()."
   */
  Health check_target(Target &t, const std::vector<size_t> &jobs);

private:
  /*
   *@brief "Keeps jobs for settle_wave() that a dead target left behind."
   */
  void quarantine(const std::vector<size_t> &jobs);

private:
  bool answers(Target &t);

private:
  /*
   *@brief "Resets a target and waits until it answers. False if it doesn't."
   */
  bool revive(Target &t);

private:
  void run_reset(const Target &t);

private:
  Target *live_target();

private:
  /*
   *@brief "Ends the scan because of an error."
   */
  void fail_scan(const std::string &why);

private:
  /*
   *@brief "Repeats what went wrong in a wave, one request at a time."
   *@paragraph "Innocent jobs get their answer, crashes are investigated."
   */
  void settle_wave();

private:
  void investigate(Target &t, CrashKind kind, int status,
                   std::vector<RawRequest> requests);

private:
  RawRequest raw_request(size_t job) const;

private:
  std::string render(const Target &t, const RawRequest &r) const;

private:
  /*
   *@brief "Sends one job on its own and records the answer."
   */
  bool replay(Target &t, size_t job);

private:
  void add_finding(Finding f);

private:
  std::string write_reproducer(const Target &t, const std::string &what,
                               const std::vector<RawRequest> &requests,
                               bool reproduced);

  // --- audit report, see report.cpp ---
private:
  std::vector<std::atomic<size_t>> status_counts_; // only with a report

private:
  std::vector<std::string> notes_; // messages for the report, print_mutex

private:
  std::vector<std::string> scanned_dirs_;

private:
  std::chrono::system_clock::time_point started_at_;

private:
  std::chrono::steady_clock::time_point clock_start_;

private:
  double seconds() const {
    return std::chrono::duration<double>(std::chrono::steady_clock::now() -
                                         clock_start_)
        .count();
  }

public:
  void write_report();

private:
  std::atomic<size_t> job_index;

  // --- stopping on SIGINT and SIGTERM ---
private:
  std::atomic<bool> stopping_{false};

private:
  std::mutex ioc_mutex; // guards io_contexts_

private:
  std::vector<std::unique_ptr<boost::asio::io_context>> io_contexts_;

private:
  /*
   *@brief "Ends the scan early. Safe to call from another thread."
   */
  void request_stop();

private:
  /*
   *@brief "Sends every job of the current wave and waits for the answers."
   */
  void run_wave();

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
  void note_dropped(size_t job);

private:
  /*
   *@brief "Keeps a few jobs that were answered with a server error."
   */
  void note_server_error(size_t job, int status);

public:
  size_t dropped() const { return dropped_.load(std::memory_order_relaxed); }

public:
  /*
   *@brief "True if the scan was ended by a signal."
   */
  bool interrupted() const { return stopping_ && failure_.empty(); }

public:
  /*
   *@brief "Why the scan ended early, or an empty string."
   */
  const std::string &failure() const { return failure_; }

public:
  size_t crash_count() const { return findings_.size(); }

public:
  /*
   *@brief "True if there were requests and not one of them was answered."
   */
  bool nothing_answered() const {
    return !stopping_ && dropped() > 0 && dropped() == done_before_ + total_jobs_;
  }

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

private:
  /*
   *@brief "Hands back the jobs this thread claimed but has not started."
   */
  std::vector<size_t> unclaim_jobs();

private:
  // While this is not empty a wave works through these jobs only.
  std::vector<size_t> repeat_;

private:
  std::atomic<size_t> repeat_index_{0};

private:
  size_t jobs_in_wave() const {
    return repeat_.empty() ? total_jobs_ : repeat_.size();
  }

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
   *@brief "Writes the request path of a job to out, encoded for a URL."
   *@params "idx, words (receives the job's words), out (string&)"
   *@returns "void"
   */
  void render_path(size_t idx, std::string_view *words, std::string &out) const;

public:
  /*
   *@brief "Verifies if the response validates against matching filters."
   *@params "status (int) the status code, size (size_t) response size, path
   * and job as in register_hit"
   *@paragraph "Evaluates code against preset config matching routines."
   *@returns "bool"
   */
  bool is_match(int status, size_t size, const std::string &path, size_t job);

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
   *@returns "Ranges"
   */
  static Ranges parse_ranges(const std::string &input);

private:
  /*
   *@brief "Reports, once, that the proxy would not open a tunnel."
   */
  void note_tunnel_refused(std::string_view reply);

private:
  /*
   *@brief "Fills head with one HTTP/2 request. It points into path."
   */
  void build_h2_head(H2Head &head, const Auth &auth,
                     const std::string_view *words,
                     const std::string &path, size_t body_size) const;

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
  std::optional<ProbeResult> probe(const Target &t, const std::string &path,
                                   const std::vector<std::string_view> &words,
                                   bool with_body);

private:
  /*
   *@brief "Records the links of a directory index as hits."
   */
  void take_listing_links(const std::string &base_dir, const std::string &html);

private:
  size_t listed_ = 0; // links taken so far

private:
  /*
   *@brief "Prints a message, or queues it as a log event in live mode."
   */
  void notice(const std::string &msg);
};
