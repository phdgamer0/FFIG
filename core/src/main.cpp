// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Yazdan Samari
#include <algorithm>
#include <charconv>
#include <cstring>
#include <fuzzer.hpp>
#include <getopt.h>
#include <iostream>
#include <string>
#include <update.hpp>
#include <vector>
#ifdef __linux__
#include <sys/prctl.h>
#endif

// ============================================================================
// FFIG CORE ENGINE CONFIGURATION FLAGS REFERENCE
// ============================================================================

// --- TARGET & INPUT OPTIONS ---
// -u, --url            : Target URL containing the replacement keyword (e.g.,
// http://target.com/FUZZ) -w, --wordlist       : Wordlist path and optional
// custom keyword mapping separated by a colon (e.g., paths.txt:FUZZ) -m, --mode
// : Combinatorial execution strategy for multiple wordlists (clusterbomb,
// pitchfork, sniper)

// --- HTTP REQUEST OPTIONS ---
// -X, --method         : Raw HTTP request verb string to emit (e.g., GET, POST,
// PUT, DELETE, HEAD) -H, --header         : Custom HTTP request header
// appendable vector (can be declared multiple times for multiple headers) -d,
// --data           : Raw body payload string string for HTTP POST/PUT
// operations -timeout             : Maximum lifespan allowance in seconds
// before an unresponsive connection context is dropped

// --- NETWORK PERFORMANCE & PROXY OPTIONS ---
// -t, --threads        : Dimension size of the background Boost.Asio io_context
// worker pool execution threads -x, --proxy          : Upstream connection
// relay server address, HTTP proxies only (e.g.,
// http://127.0.0.1:8080) -r, --redirect       : Explicit directive instruction
// forcing the client engine to chase 3xx HTTP location redirection jumps

// -p, --pipeline       : HTTP/1.1 pipelining depth: requests sent per round
// trip on each connection (default 1 = off). Falls back to 1 per connection
// when the server closes instead of answering pipelined requests. Avoid with
// non-idempotent methods (POST etc.).

// -2, --http2          : Speak HTTP/2 and multiplex requests as concurrent
// streams (100 per connection by default, set with -p). Over https the
// protocol is negotiated with ALPN and falls back to HTTP/1.1; over http it
// assumes the server accepts HTTP/2 directly ("prior knowledge"). Reported
// sizes are body bytes only, since HTTP/2 headers are compressed.

// --- DATA MUTATION & RUNTIME CRYPTO ---
// -M, --mutator        : Native in-memory cryptographic pipeline transformation
// identifier string (e.g., sha256, md5, base64)

// --- MATCHERS & FILTERS (MATCH LOGIC) ---
// -mc, --match-code    : Explicit inclusion constraints for targeted HTTP
// status return values (default: 200-299,301,302,401,403) -fc, --filter-code :
// Explicit structural negation filter mapping to instantly discard matching
// HTTP status return values -ms, --match-size    : Network packet payload
// optimization pass that flags items possessing an identical byte array scale
// -fs, --filter-size   : Structural negation filtering rule designed to throw
// away items showing identical byte size readings -A, --dont-filter    :
// Disable smart auto-filtering of wildcard directories (which filters based on
// random requests)

// --- DYNAMIC RECURSION STATE MACHINE ---
// -R, --recursion      : Behavioral execution branch instructing found nodes to
// spawn child fuzzer queues under matching subpaths -D, --recursion-depth:
// Numeric constraint boundary mapping the maximum generation layers deep a
// directory path branch can crawl

// --- LOGGING IN ---
// -L, --login          : URL of a page with a login form. The form is read from
// the page, filled in with -U and submitted. If the session ends during the
// scan, the engine logs in again and repeats what was refused.
// -U, --user           : name:password for --login. Without the colon the
// password is taken from the environment variable FFIG_PASSWORD.
// -q, --steps          : File with requests to send before the scan, separated
// by lines that start with ###. {{name}} stands for a value found in an
// earlier response, here as well as in -H and -d.

// --- CRASHES ---
// -C, --copy           : host:port of another copy of the target; repeatable.
// The scan is divided between the copies.
// -K, --reset          : Shell command that brings a target back once it has
// stopped answering. FFIG_HOST and FFIG_PORT say which one.
// -G, --triage         : Directory for reproducers. Requests that take the
// target down, get no answer or cause a 5xx are repeated, shortened and
// written there as standalone Python scripts.
// -o, --report         : HTML report of what was tested and found.

// --- THE PROGRAM ITSELF ---
// --version            : Print the version.
// --update             : Install the latest release over this one.
// --uninstall          : Remove ffig and ffigui. --purge also removes the
// app's saved settings.

// --- ELECTRON INTERFACE INTERACTION ---
// -l, --live           : Newline-delimited JSON events on stdout instead of
// the text output. One object per line, "t" names the kind:
//   {"t":"hit","path":"/admin","status":301,"size":162}
//   {"t":"prog","done":1200,"total":20000,"hits":3,"dropped":0}  (10 per sec)
//   {"t":"log","msg":"..."}
//   {"t":"crash","msg":"..."}
//   {"t":"done","done":20000,"total":20000,"hits":3,"dropped":0}

void print_usage() {
  std::cerr << "Usage: ffig -u <url> -w <wordlist:KEYWORD> [options]\n";
  exit(1);
}

// Parses a whole number of at least `min`, or exits with a message.
int parse_int(const char *flag, const char *text, int min) {
  int value = 0;
  const char *end = text + std::strlen(text);
  auto [stop, ec] = std::from_chars(text, end, value);
  if (ec != std::errc() || stop != end || value < min) {
    std::cerr << "Error: " << flag << " needs a whole number of at least "
              << min << ", got \"" << text << "\"\n";
    exit(1);
  }
  return value;
}

// Helper to parse "-w dict.txt:KEYWORD"
WordlistInfo parse_wordlist_arg(const std::string &arg) {
  size_t colon_pos = arg.rfind(':'); // the path may contain colons itself
  if (colon_pos != std::string::npos) {
    return {arg.substr(0, colon_pos), arg.substr(colon_pos + 1)};
  }
  return {arg, "FUZZ"}; // Default keyword is FUZZ if none provided
}

// Updated URI parser to extract Host, Port, and Path Template
void extract_uri_parts(const std::string &url, std::string &host,
                       std::string &port, std::string &path, bool &is_https) {
  std::string u = url;
  port = "80";
  is_https = false;
  if (strncasecmp(u.c_str(), "http://", 7) == 0)
    u = u.substr(7);
  else if (strncasecmp(u.c_str(), "https://", 8) == 0) {
    u = u.substr(8);
    port = "443";
    is_https = true;
  }

  size_t slash = u.find_first_of("/?");
  if (slash != std::string::npos) {
    path = u.substr(slash); // Keep the path (e.g. /api/FUZZ/v1)
    if (path[0] == '?')
      path.insert(0, "/");
    u = u.substr(0, slash);
  } else {
    path = "/";
  }
  split_host_port(u, host, port);
}

int main(int argc, char *argv[]) {
#ifdef __linux__
  // With transparent huge pages every worker thread's small heap is rounded up
  // to 2 MB pages, which triples the memory of an HTTPS scan for no speed.
  prctl(PR_SET_THP_DISABLE, 1, 0, 0, 0);
#endif
  Config config;
  std::ios_base::sync_with_stdio(false);
  std::cin.tie(NULL);
  // Added 'S' for match-size, 'F' for filter-size
  const char *const short_opts = "u:w:X:H:d:t:M:c:f:S:F:lx:rRD:m:T:Ap:2L:U:q:C:K:G:o:";

  enum { kVersion = 256, kUpdate, kUninstall, kPurge };
  const option long_opts[] = {
      {"url", required_argument, nullptr, 'u'},
      {"wordlist", required_argument, nullptr, 'w'},
      {"mode", required_argument, nullptr, 'm'},
      {"method", required_argument, nullptr, 'X'},
      {"header", required_argument, nullptr, 'H'},
      {"data", required_argument, nullptr, 'd'},
      {"threads", required_argument, nullptr, 't'},
      {"mutator", required_argument, nullptr, 'M'},
      {"proxy", required_argument, nullptr, 'x'},
      {"match-code", required_argument, nullptr, 'c'},
      {"filter-code", required_argument, nullptr, 'f'},
      {"timeout", required_argument, nullptr, 'T'},
      {"match-size", required_argument, nullptr, 'S'},
      {"filter-size", required_argument, nullptr, 'F'},
      {"live", no_argument, nullptr, 'l'},
      {"redirect", no_argument, nullptr, 'r'},
      {"recursion", no_argument, nullptr, 'R'},
      {"recursion-depth", required_argument, nullptr, 'D'},
      {"dont-filter", no_argument, nullptr, 'A'},
      {"pipeline", required_argument, nullptr, 'p'},
      {"http2", no_argument, nullptr, '2'},
      {"login", required_argument, nullptr, 'L'},
      {"user", required_argument, nullptr, 'U'},
      {"steps", required_argument, nullptr, 'q'},
      {"copy", required_argument, nullptr, 'C'},
      {"reset", required_argument, nullptr, 'K'},
      {"triage", required_argument, nullptr, 'G'},
      {"report", required_argument, nullptr, 'o'},
      {"version", no_argument, nullptr, kVersion},
      {"update", no_argument, nullptr, kUpdate},
      {"uninstall", no_argument, nullptr, kUninstall},
      {"purge", no_argument, nullptr, kPurge},
      {nullptr, no_argument, nullptr, 0}};

  int opt;
  while ((opt = getopt_long(argc, argv, short_opts, long_opts, nullptr)) !=
         -1) {
    switch (opt) {
    case 'u':
      config.url = optarg;
      break;
    case 'w':
      config.wordlists.push_back(parse_wordlist_arg(optarg));
      break;
    case 'm':
      config.mode = optarg;
      break;
    case 'X':
      config.method = optarg;
      break;
    case 'H':
      config.headers.push_back(optarg);
      break;
    case 'd':
      config.post_data = optarg;
      break;
    case 't':
      config.threads = parse_int("--threads", optarg, 1);
      break;
    case 'T':
      config.timeout = parse_int("--timeout", optarg, 1);
      break;
    case 'M':
      config.mutator = optarg;
      break;
    case 'x':
      config.proxy_url = optarg;
      break;
    case 'c':
      config.match_codes = optarg;
      break;
    case 'f':
      config.filter_codes = optarg;
      break;
    case 'S':
      config.match_sizes = optarg;
      break;
    case 'F':
      config.filter_sizes = optarg;
      break;
    case 'l':
      config.live_mode = true;
      break;
    case 'r':
      config.follow_redirects = true;
      break;
    case 'R':
      config.recursion = true;
      break;
    case 'D':
      config.recursion_depth = parse_int("--recursion-depth", optarg, 0);
      break;
    case 'A':
      config.auto_filter = false;
      break;
    case 'p':
      config.pipeline = std::min(parse_int("--pipeline", optarg, 1), 256);
      break;
    case '2':
      config.http2 = true;
      break;
    case 'L':
      config.login_url = optarg;
      break;
    case 'U': {
      const std::string arg = optarg;
      const size_t colon = arg.find(':');
      config.user = arg.substr(0, colon);
      if (colon != std::string::npos)
        config.password = arg.substr(colon + 1);
      else if (const char *env = std::getenv("FFIG_PASSWORD"))
        config.password = env;
      break;
    }
    case 'q':
      config.steps_file = optarg;
      break;
    case 'C':
      config.copies.push_back(optarg);
      break;
    case 'K':
      config.reset_command = optarg;
      break;
    case 'G':
      config.triage_dir = optarg;
      break;
    case 'o':
      config.report_file = optarg;
      break;
    case kVersion:
      std::cout << "ffig " FFIG_VERSION "\n";
      return 0;
    case kUpdate:
      return self_update();
    case kUninstall:
      return self_uninstall(false);
    case kPurge:
      return self_uninstall(true);
    default:
      print_usage();
      break;
    }
  }

  if (config.url.empty() || config.wordlists.empty()) {
    std::cerr << "Error: Target URL and at least one Wordlist are required.\n";
    print_usage();
  }

  std::string host, port, path_template;
  try {
    extract_uri_parts(config.url, host, port, path_template, config.is_https);
    // Now passing the full config struct and the extracted path template
    Fuzzer fuzzer(config, host, port, path_template);

    if (!config.live_mode)
      std::cout << "[*] Loading wordlists and mapping payloads...\n";
    fuzzer.load_and_prepare();

    if (!config.live_mode)
      std::cout << "[*] Engaging Asynchronous Fuzzing Engine...\n";

    fuzzer.execute_fuzzing();
    fuzzer.write_report();

    if (!config.live_mode) {
      std::cout << (!fuzzer.failure().empty() ? "\n[!] Results so far:\n"
                    : fuzzer.interrupted()
                        ? "\n[!] Interrupted. Results so far:\n"
                        : "\n[+] Fuzzing Complete. Extracted Trie Data:\n");
      std::cout << fuzzer.get_final_json() << std::endl;
      if (fuzzer.dropped() > 0)
        std::cerr << "[!] " << fuzzer.dropped()
                  << " requests were abandoned after repeated errors; results "
                     "may be incomplete\n";
    }
    if (!fuzzer.failure().empty()) {
      std::cerr << "[-] " << fuzzer.failure() << "\n";
      return 1;
    }
    if (fuzzer.interrupted())
      return 130; // what a shell reports for Ctrl-C
    if (fuzzer.nothing_answered()) {
      std::cerr << "[-] The target did not answer a single request\n";
      return 1;
    }
  } catch (const std::exception &e) {
    std::cerr << "[-] Fatal Exception: " << e.what() << "\n";
    return 1;
  }

  return 0;
}
