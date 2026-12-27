#include <algorithm>
#include <charconv>
#include <cstring>
#include <fuzzer.hpp>
#include <getopt.h>
#include <iostream>
#include <string>
#include <vector>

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
// relay server address supporting HTTP and SOCKS5 schemes (e.g.,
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

// --- ELECTRON INTERFACE INTERACTION ---
// -l, --live           : Newline-delimited JSON events on stdout instead of
// the text output. One object per line, "t" names the kind:
//   {"t":"hit","path":"/admin","status":301,"size":162}
//   {"t":"prog","done":1200,"total":20000,"hits":3,"dropped":0}  (10 per sec)
//   {"t":"log","msg":"..."}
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
  size_t colon_pos = arg.find(':');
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
  if (u.find("http://") == 0)
    u = u.substr(7);
  else if (u.find("https://") == 0) {
    u = u.substr(8);
    port = "443";
    is_https = true;
  }

  size_t slash = u.find('/');
  if (slash != std::string::npos) {
    path = u.substr(slash); // Keep the path (e.g. /api/FUZZ/v1)
    u = u.substr(0, slash);
  } else {
    path = "/";
  }

  size_t colon = u.find(':');
  if (colon != std::string::npos) {
    host = u.substr(0, colon);
    port = u.substr(colon + 1);
  } else {
    host = u;
  }
}

int main(int argc, char *argv[]) {
  Config config;
  std::ios_base::sync_with_stdio(false);
  std::cin.tie(NULL);
  // Added 'S' for match-size, 'F' for filter-size
  const char *const short_opts = "u:w:X:H:d:t:M:c:f:S:F:lx:rRD:m:T:Ap:2";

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
  extract_uri_parts(config.url, host, port, path_template, config.is_https);

  try {
    // Now passing the full config struct and the extracted path template
    Fuzzer fuzzer(config, host, port, path_template);

    if (!config.live_mode)
      std::cout << "[*] Loading wordlists and mapping payloads...\n";
    fuzzer.load_and_prepare();

    if (!config.live_mode)
      std::cout << "[*] Engaging Asynchronous Fuzzing Engine...\n";

    fuzzer.execute_fuzzing();

    if (!config.live_mode) {
      std::cout << "\n[+] Fuzzing Complete. Extracted Trie Data:\n";
      std::cout << fuzzer.get_final_json() << "\n";
      if (fuzzer.dropped() > 0)
        std::cerr << "[!] " << fuzzer.dropped()
                  << " requests were abandoned after repeated errors; results "
                     "may be incomplete\n";
    }
  } catch (const std::exception &e) {
    std::cerr << "[-] Fatal Exception: " << e.what() << "\n";
    return 1;
  }

  return 0;
}
