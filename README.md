# FFIG (Fast Fuzzing Interface & Graph)

<div align="center">
    <img width="50%" height="50%" alt="FFIG logo" src="https://github.com/user-attachments/assets/75d0d8da-c894-4338-8d91-7c7104e5e331" />
</div>

FFIG is a web content fuzzer written in C++. It does the same job as ffuf and feroxbuster: take a wordlist, throw it at a URL, tell you what exists. It does that job with a lot less CPU, and against real nginx and Apache servers over the internet it was 10 to 20 times faster in our tests, because it sends many requests per round trip instead of one.

There are two parts, and a release contains both:

- `ffig`, the command-line engine. This README is mostly about this part.
- `ffigui`, a Tauri/React app in `frontend/` that drives the engine and draws the discovered site as a tree while the scan runs. `frontend/README.md` has more about it.

## Installing

Take the archive for your distribution from the [latest release](https://github.com/phdgamer0/FFIG/releases/latest), all for x86-64:

| Distribution | Archive |
|---|---|
| Kali | `ffig-kali-x86_64.tar.gz` |
| Debian 12, 13 | `ffig-debian-12-x86_64.tar.gz`, `ffig-debian-13-x86_64.tar.gz` |
| Ubuntu 22.04, 24.04, 26.04 (and Mint based on them) | `ffig-ubuntu-22.04-x86_64.tar.gz`, ... |
| Fedora 44, 45 | `ffig-fedora-44-x86_64.tar.gz`, `ffig-fedora-45-x86_64.tar.gz` |
| openSUSE Tumbleweed | `ffig-opensuse-tumbleweed-x86_64.tar.gz` |
| Arch | `ffig-arch-x86_64.tar.gz` |

```
tar -xzf ffig-kali-x86_64.tar.gz
./ffig/install.sh          # for you, in ~/.local
sudo ./ffig/install.sh     # or for everyone, in /usr/local
```

The installer names any package that is missing. After that:

```
ffig --update              # install the latest release over this one
ffig --uninstall           # remove ffig and ffigui, keep the app's settings
ffig --purge               # remove the settings as well
```

The desktop app looks for a new version each time it starts and installs it; "Update automatically" in its Help menu turns that off, and "Uninstall" is there too. Releases are signed, and nothing is installed unless the signature and checksum match. A system-wide copy is updated and removed with `sudo ffig --update` and so on. Updating needs `curl` and `tar`.

## Why another fuzzer

ffuf and feroxbuster are good tools and I use both. The itch was twofold. First, a fuzzer spends its whole life doing one tiny thing a few million times, which is exactly the kind of program where it pays to care about every allocation and every syscall. Second, a scan result is a tree, and a terminal shows you a list. The desktop app exists for the second reason. The engine exists for the first.

## Benchmarks

Everything below was measured on one laptop (i7-10750H, 6 cores / 12 threads, Linux 7.2) with 40 connections per tool, ffuf 2.3.0 and feroxbuster 2.13.1. Each number is the median of three runs. "CPU" is user plus kernel time, "RAM" is peak resident memory, and "Hits" is how many of the known-good paths in the wordlist the tool reported.

You can reproduce all of it with `python3 benchmarks/run_matrix.py --runs 3`. The full output, including context switches, is in [benchmarks/results.md](benchmarks/results.md).

### What it looks like against a remote server

Localhost benchmarks flatter everybody, so this one puts a proxy in the path that delays traffic by 20 ms each way. That is a 40 ms round trip, roughly a server one country over. 20,000 words, HTTPS.

| Tool | Wall (s) | Req/s | vs ffuf | CPU (s) | RAM (MB) | Hits |
|---|---|---|---|---|---|---|
| ffig | 21.63 | 925 | 1.0x | 0.67 | 69 | 2/2 |
| ffig `-p 16` | 1.56 | 12,822 | 13.4x | 0.13 | 71 | 2/2 |
| ffig `-p 64` | 0.57 | 35,091 | 36.8x | 0.11 | 77 | 2/2 |
| ffig `--http2` | 0.53 | 37,740 | 39.6x | 0.14 | 69 | 2/2 |
| ffuf | 20.97 | 954 | 1.0x | 2.19 | 25 | 2/2 |
| ffuf `-http2` | 20.95 | 955 | 1.0x | 2.54 | 24 | 2/2 |
| feroxbuster (HTTP/2) | 21.13 | 947 | 1.0x | 22.40 | 21 | 2/2 |

The first row is the honest one to start with. With default settings FFIG is exactly as fast as everything else here, about 940 requests per second. Once latency dominates, throughput is connections divided by round-trip time and no amount of clever C++ changes the arithmetic. What changes it is putting more than one request into each round trip, which is what `-p` (HTTP/1.1 pipelining) and `--http2` (multiplexing) do. ffuf and feroxbuster both speak HTTP/2 here, but each worker still waits for its answer before asking the next question, so they stay at 950.

Over plain HTTP with the same delay, `--http2` finishes the list in 0.35 s (59.9x ffuf) and `-p 64` in 0.43 s.

### Against real nginx and Apache

The simulation above uses a test server that never gets tired. This one uses stock nginx and Apache from the Ubuntu 24.04 packages, with their default limits, on the smallest free Oracle Cloud instance (a fraction of one core, 1 GB of RAM) in Milan. The client was a laptop on a home connection. 20,000 words, 40 connections, one run per cell, so treat differences of a few seconds as noise.

| Target | ffig | ffig `-p 16` | ffig `-p 64` | ffig `--http2` | ffuf | feroxbuster |
|---|---|---|---|---|---|---|
| nginx, HTTPS | 37.0 s | 3.5 s | 2.7 s | 2.3 s | 35.3 s | 38.6 s |
| nginx, HTTP | 51.1 s | 3.5 s | 2.0 s | n/a | 43.1 s | 59.5 s |
| Apache, HTTPS | 37.6 s | 5.2 s | 3.9 s | 7.4 s | 37.3 s | 37.9 s |
| Apache, HTTP | 49.8 s | 4.4 s | 3.0 s | 6.2 s | 50.5 s | 51.3 s |

Every cell found both known paths, including a 100 KB page. Full numbers are in [benchmarks/results-remote.md](benchmarks/results-remote.md).

The best FFIG mode beat ffuf by 15x on nginx over HTTPS, 21x on nginx over HTTP, 10x on Apache over HTTPS and 17x on Apache over HTTP. That is well short of the 40x in the simulation. I have not pinned down why; a server with a sliver of one core is the obvious suspect, and Apache hangs up after 100 requests per connection by default, which means a lot of reconnecting. Two other things are worth noticing. With default flags FFIG is no faster than anything else, and on nginx over HTTP it was slower than ffuf in this run. And on Apache, pipelining beat HTTP/2 by about a factor of two, which I did not expect and have not explained.

### Raw engine speed

One million words against a server on the same machine. This measures the client and nothing else, and no real target will ever let you go this fast.

HTTPS, Go `net/http` server:

| Tool | Wall (s) | Req/s | vs ffuf | CPU (s) | RAM (MB) | Hits |
|---|---|---|---|---|---|---|
| ffig | 4.24 | 235,849 | 2.1x | 13.60 | 93 | 6/6 |
| ffig `-p 16` | 2.85 | 350,877 | 3.1x | 5.91 | 93 | 6/6 |
| ffig `-p 64` | 2.33 | 429,185 | 3.7x | 5.00 | 97 | 6/6 |
| ffig `--http2` | 4.59 | 217,865 | 1.9x | 9.04 | 93 | 6/6 |
| ffuf | 8.72 | 114,679 | 1.0x | 60.32 | 113 | 6/6 |
| ffuf `-http2` | 24.49 | 40,833 | 0.4x | 69.67 | 122 | 6/6 |
| feroxbuster (HTTP/2) | 22.61 | 44,228 | 0.4x | 74.40 | 129 | 6/6 |

HTTP, Go `net/http` server:

| Tool | Wall (s) | Req/s | vs ffuf | CPU (s) | RAM (MB) | Hits |
|---|---|---|---|---|---|---|
| ffig | 3.14 | 318,471 | 2.7x | 6.31 | 65 | 6/6 |
| ffig `-p 64` | 2.40 | 416,667 | 3.5x | 3.14 | 65 | 6/6 |
| ffig `--http2` | 4.05 | 246,914 | 2.1x | 5.38 | 77 | 6/6 |
| ffuf | 8.36 | 119,617 | 1.0x | 57.19 | 106 | 6/6 |
| feroxbuster | 7.58 | 131,926 | 1.1x | 42.59 | 132 | 6/6 |

In these two tables the Go server is the bottleneck for FFIG, not the other way round, and HTTP/2 comes out slower than HTTP/1.1 because Go's HTTP/2 server costs more per request. To see what the client can do when the server gets out of the way, there is a tiny epoll server in `benchmarks/raw_server` that answers with a canned response:

| Tool | Wall (s) | Req/s | vs ffuf | CPU (s) | RAM (MB) | Hits |
|---|---|---|---|---|---|---|
| ffig | 1.09 | 917,431 | 5.8x | 4.99 | 61 | 6/6 |
| ffig `-p 16` | 0.13 | 7,692,308 | 48.8x | 0.61 | 65 | 6/6 |
| ffig `-p 64` | 0.08 | 12,500,000 | 79.2x | 0.42 | 61 | 6/6 |
| ffuf | 6.34 | 157,729 | 1.0x | 57.13 | 117 | 6/6 |
| feroxbuster | 5.33 | 187,617 | 1.2x | 39.87 | 130 | 6/6 |

Twelve million requests per second is a number about a toy server and a loopback interface. The useful thing it shows is where the costs are: the same million requests take 57 CPU-seconds in ffuf and 0.42 in FFIG.

### Does it lose results

Speed is easy if you are allowed to drop things. The harness has a second wordlist aimed at responses that tend to trip up hand-written HTTP clients: a 100 KB page, a chunked response, a server that closes the connection after answering, a response with no length that just ends, and (HTTPS only) a page that is served only when the client sends the right SNI name.

| Tool | HTTP | HTTPS by hostname |
|---|---|---|
| ffig | 5/5 | 6/6 |
| ffig `-p 16` | 5/5 | 6/6 |
| ffig `-p 64` | 5/5 | 6/6 |
| ffig `--http2` | 5/5 | 6/6 |
| ffuf | 5/5 | 6/6 |
| ffuf `-http2` | n/a | 6/6 |
| feroxbuster | 5/5 | 6/6 |

Separately, a run that matches every status code on the 1M list accounts for all 1,000,000 responses with `-p 64` and with `--http2`.

### What these numbers do not tell you

Apart from the nginx and Apache section, all of this ran on localhost against test servers written for the purpose. The real-server test is one small machine, one network path and one run per cell, and nothing here was measured against a CDN or anything with a WAF or rate limiter in front of it. Pipelining in particular depends on the server: some cap how many requests they will take per connection, some ignore pipelined requests entirely. FFIG notices a server that closes instead of answering and falls back to one request at a time on that connection, but try `-p 8` on a machine you own before trusting `-p 64` anywhere. HTTP/2 is the safer way to get the same effect, since it is something servers support on purpose.

## How it gets the speed

None of this is exotic. It is mostly a list of things the engine does not do.

**It never builds the job list.** The obvious design reads the wordlist into a vector of strings and then builds a second vector of jobs. With a million words that is a few million small allocations before the first packet leaves. FFIG reads each wordlist file into one buffer and remembers where every eighth word starts, which costs one byte per word. A job is just a number. When a connection wants job 734,112, the engine works out which word from which list that is on the spot (for clusterbomb mode this is the same arithmetic as reading the digits of a number in a mixed base). Recursion into a discovered directory adds one prefix string to a list instead of copying the whole job set. Loading a 1M-word list went from about a second to about 35 ms, and memory from over 300 MB to about 60.

**Requests are assembled, not searched.** The URL, headers and body are split at the `FUZZ` positions once, at startup. Building a request is then a short run of appends into a buffer that is reused for the life of the connection. There is no find-and-replace in the hot path.

**Response bodies are counted, not stored.** The engine needs a status code and a size. It parses the headers with picohttpparser, works out how long the body is, and then reads and discards until it has seen that many bytes. A 2 GB download costs the same 16 KB buffer as a 404.

**One thread per core, many connections per thread.** Each worker thread runs its own event loop and owns its connections outright, so nothing on the request path takes a lock. Job numbers are handed out from a shared atomic counter in blocks of 64, which means a thread touches shared memory about once every 64 requests.

**One write, one read.** At this point about 80% of the remaining CPU time is the kernel's TCP stack. A request/response costs one `sendto` and one `recvfrom`, and that is the floor for one-at-a-time HTTP. I tried the usual suspects for going lower: asio's lock-free mode, a pile of compiler flags, an io_uring backend. None of them moved the wall-clock number, and io_uring was 10% slower. They are not in the build.

**Pipelining (`-p N`).** HTTP/1.1 allows a client to send several requests without waiting for the answers, as long as the answers come back in order. FFIG writes N requests in a single `sendto`, then reads the N responses back. That divides the syscall count by N on localhost, and on a real network it divides the number of round trips by N, which is the part that matters. If the server closes the connection partway through a batch, the unanswered requests are sent again on a new connection. If it closes after the very first response, FFIG concludes the server does not do pipelining and stops trying on that connection.

**HTTP/2 (`--http2`).** Same idea with the server's blessing. One connection carries up to 100 requests at a time as independent streams (`-p N` changes the number), and a slow response does not hold up the ones behind it. Framing and header compression are handled by nghttp2. Over HTTPS the protocol is negotiated during the TLS handshake, and FFIG falls back to HTTP/1.1 if the server says no.

**The allocator is mimalloc**, which is a small win for the bits that still allocate.

## Building

You need CMake, a C++20 compiler, Boost (headers only, for asio), OpenSSL and libnghttp2. mimalloc and unordered_dense are fetched by CMake.

```
# Arch
sudo pacman -S cmake boost openssl libnghttp2
# Debian / Ubuntu
sudo apt install cmake g++ libboost-dev libssl-dev libnghttp2-dev pkg-config

make
```

The binary ends up at `build/ffig`. It is tuned for the CPU it was built on; `make NATIVE=OFF` gives one that runs on others too.

`make package` packs the engine and the desktop app into an archive with the installer, for the distribution it runs on. CI builds and tests one on every distribution in the table above, and pushing a tag such as `V1.0.0` publishes them as a release.

For a distribution package, `cmake -DFFIG_SYSTEM_DEPS=ON` uses the installed mimalloc and unordered_dense and downloads nothing, and `cmake --install` puts the engine in place.

## Usage

```
ffig -u https://target.example/FUZZ -w words.txt
```

A few more realistic ones:

```
# recursive, two levels deep, 60 connections
ffig -u https://target.example/FUZZ -w words.txt -t 60 -R -D 2

# HTTP/2, 100 streams on each of 20 connections
ffig -u https://target.example/FUZZ -w words.txt -t 20 --http2

# HTTP/1.1 pipelining, 16 requests per round trip
ffig -u http://target.example/FUZZ -w words.txt -p 16

# two wordlists, every combination, with a header
ffig -u https://target.example/USER/FILE -w users.txt:USER -w files.txt:FILE \
          -H "X-Forwarded-For: 127.0.0.1"

# virtual hosts
ffig -u https://target.example/ -w names.txt -H "Host: FUZZ.target.example"

# behind a login form, with a report at the end
FFIG_PASSWORD=secret ffig -u https://target.example/app/FUZZ -w words.txt \
          -L https://target.example/login -U alice -o report.html

# three copies of a test server, restarted when they crash, with reproducers
ffig -u http://127.0.0.1:8001/FUZZ -w words.txt -C 127.0.0.1:8002 -C 127.0.0.1:8003 \
          -K './restart.sh "$FFIG_PORT"' -G crashes/
```

| Flag | Meaning |
|---|---|
| `-u, --url` | Target URL containing the keyword |
| `-w, --wordlist` | `path` or `path:KEYWORD` (default keyword `FUZZ`); repeatable |
| `-m, --mode` | `clusterbomb` (default), `pitchfork` or `sniper` |
| `-t, --threads` | Number of connections (default 40) |
| `-p, --pipeline` | Requests per round trip on HTTP/1.1, or streams per connection with `--http2` |
| `-2, --http2` | Use HTTP/2 |
| `-X, --method` | HTTP method (default GET) |
| `-H, --header` | Extra header; repeatable; may contain keywords; `Host` replaces the default one |
| `-d, --data` | Request body; may contain keywords |
| `-c, --match-code` | Status codes to report (default `200,204,301,302,307,401,403,405,500`) |
| `-f, --filter-code` | Status codes to hide |
| `-S, --match-size` / `-F, --filter-size` | Report or hide by response size |
| `-A, --dont-filter` | Turn off the automatic "this is what a 404 looks like here" filter |
| `-R, --recursion` / `-D, --recursion-depth` | Fuzz inside discovered directories; the depth counts from the directory in the URL, and the default is 1 |
| `-r, --redirect` | Follow redirects (same host only) |
| `-M, --mutator` | Transform each word before sending (`base64`, or a hash: `md5`, `sha256`, ...) |
| `-x, --proxy` | HTTP proxy; HTTPS targets are reached through a `CONNECT` tunnel |
| `-T, --timeout` | Seconds allowed for connecting, for waiting on a response, and for reading one body (default 10) |
| `-L, --login` / `-U, --user` | Log in through the form on this page first, as `name:password`; without the colon the password comes from `FFIG_PASSWORD` |
| `-q, --steps` | File with requests to send before the scan |
| `-C, --copy` | `host:port` of another copy of the target, to share the work; repeatable |
| `-K, --reset` | Shell command that restarts a target that has stopped answering |
| `-G, --triage` | Directory for scripts that reproduce crashes and server errors |
| `-o, --report` | Write an HTML report |
| `--version`, `--update`, `--uninstall`, `--purge` | See [Installing](#installing) |
| `-l, --live` | Print one JSON event per line (hits, progress, log) instead of text, for the desktop app |

A few things worth knowing. Ctrl-C ends a scan early and still prints what was found. The exit code is 1 if the target never answered and 130 after Ctrl-C. Spaces, `#`, control characters and non-ASCII bytes are percent-encoded in the path; everything else in a word is sent as written, and headers and bodies are never touched. When a keyword is only in a header or the body, hits show the word after the path, as in `/ [admin]`. If a body is still arriving when the timeout is up, the hit is reported with the size the server announced, or with what had arrived if it announced none. Sizes are header plus body bytes on HTTP/1.1 and body bytes only on HTTP/2, because HTTP/2 headers are compressed and have no meaningful size. And when a directory turns out to have an index listing, FFIG reads the links out of it and skips brute-forcing that directory.

### Logging in

`-L` reads the first form with a password field off the page, keeps its hidden fields (CSRF tokens and the like), fills in the user and password and submits it. The cookies that come back go out with every request of the scan. FFIG also notes a page that looks different without the session. When an answer during the scan is a 401, a 403 or a redirect to the login page, it checks that page, and if the session is gone it logs in again. Requests that got no real answer because of that are sent again at the end.

Anything else, such as an API that hands out tokens or a few pages to click through first, goes into a file for `-q`:

```
POST /api/login
Content-Type: application/json

{"name": "{{user}}", "password": "{{password}}"}
###
GET /api/me
Authorization: Bearer {{access_token}}
```

`{{name}}` is the last value FFIG saw under that name: a cookie, a form field, a `<meta>` tag or a JSON string. It works in `-H` and `-d` as well, so the scan itself can send `-H "Authorization: Bearer {{access_token}}"`. In a JSON or form body, going by its `Content-Type`, values are escaped as needed. If the last step is a GET, it is also the page used to check the session. Forms that need JavaScript are out of reach, and logging in always uses HTTP/1.1.

### Crashes

With `-C`, `-K` or `-G`, a failed request makes FFIG check whether the target still answers. If it does not, FFIG runs the reset command, waits up to three times `--timeout` for the target to come back, and goes on. The requests that were under way are sent again one at a time after the wave, so the innocent ones still get their answer and the guilty one is named.

The reset command has to restart the target even if it is still running, and return. `FFIG_HOST` and `FFIG_PORT` say which copy is meant. Without a reset command FFIG just waits for the target to come back by itself.

`-G` goes further. It repeats what happened, removes every request, header and byte that is not needed for it, and writes what is left as a Python script that needs nothing but Python. If no single request brings the target down, it searches the 256 requests before the crash for the sequence that does. Requests that never get an answer and up to ten that got a 5xx are treated the same way. The scripts contain the scan's cookies, so look at them before you pass them on.

These options need HTTP/1.1 and no proxy. Copies are taken to be identical: the automatic filter learns from the first one only.

### The report

`-o` writes one HTML file with the settings, the time it took, how many requests were answered with which status, the crashes and all results. It says at the top if the scan did not finish or lost requests. Headers and bodies are shown only if they contain a keyword, because the others can be credentials.

Please read [SECURITY.md](SECURITY.md) before pointing this at anything. The short version: only scan what you are allowed to scan, TLS certificates are not verified, and do not combine `-p` with POST.

## Tests

```
python3 tests/test_engine.py
python3 tests/test_install.py dist/ffig-arch-x86_64.tar.gz --app
```

These run the built `ffig` against small servers on localhost and need only Python. The HTTP/2 tests also need `nginx` and are skipped without it. CI runs them on every pull request, once more with AddressSanitizer and UndefinedBehaviorSanitizer (`cmake -DFFIG_SANITIZE=ON`).

## About Go

Go is a good language and ffuf is a good tool. But a fuzzer allocates a little bit for every request, a garbage collector has to come round and tidy that up, and in the tables above the tidying shows up as about 57 CPU-seconds per million requests. FFIG keeps the request path free of allocations so there is nothing to collect.

(If Go's garbage collector were truly perfect, it would have collected the language by now.)

## About Rust

Rust is fast and feroxbuster is the proof. Every benchmark like this one eventually attracts someone who says "rewrite it in Rust", so to save time: no. Not because Rust is slow or bad. C++ gave the control over memory layout and I/O that this project wanted, and the networking libraries were already there.

(Sometimes you really can allocate memory without a borrow checker holding your hand. Sometimes you then spend an evening with AddressSanitizer. Both things are true.)

## Roadmap

- Desktop app: saved workspaces, request and response preview
- TLS session reuse on reconnect
- HTTP/2 through proxies
- Repeat the nginx and Apache benchmarks on a bigger server, and find out why HTTP/2 is slow on Apache
- Rate limiting

## License

Copyright (C) 2026 Yazdan Samari. FFIG is free software under the GNU Affero General Public License, version 3 or later, see [LICENSE](LICENSE). In short: use it, change it and pass it on, but keep the copyright notice, and give your version to others only under this same license and with its source code. That includes people who use a changed version over a network.

The bundled picohttpparser is under the MIT license, which stays in its two files.
