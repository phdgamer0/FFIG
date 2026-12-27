# Security policy

FFIG is a tool that sends a lot of HTTP requests at things. That makes two kinds of security question relevant: bugs in FFIG itself, and what people do with it.

## Reporting a bug in FFIG

Please report vulnerabilities privately through GitHub's advisory form:
<https://github.com/phdgamer0/FFIG/security/advisories/new>

Do not open a public issue for something exploitable. A report is most useful when it includes the command line you ran, what the server sent back (a packet capture or a small script that reproduces the response is ideal), and the commit you built from.

This is a small project without a security team or an SLA. Expect a reply within about a week. If a fix is needed, it lands on `main` and the advisory is published once it is in.

Only `main` is supported. There are no maintained release branches yet.

## What counts

FFIG parses whatever a remote server decides to send, so the server is the attacker in most scenarios worth worrying about. Things I want to hear about:

- Memory corruption, out-of-bounds reads or crashes in `ffig` caused by a hostile or broken HTTP/1.1 or HTTP/2 response.
- A response that makes the engine hang forever, spin a core, or grow memory without bound.
- A server being able to make FFIG send requests to a host other than the one given with `-u` (for example through redirect handling).
- Anything in the desktop app that lets scan results run code or reach the file system. Paths and response data from a target are untrusted input, and the UI renders them.
- Wordlist or command-line input that results in memory corruption.

Things that are not vulnerabilities:

- FFIG being used against a system without permission. See below.
- A target noticing, rate limiting or blocking the scan.
- Missed results on a server that mishandles pipelining. Use `-p 1` there, and open a normal issue if you think the fallback should have caught it.

## Behaviour you should know about

Some of what FFIG does is deliberate but would be a bug in a browser.

**TLS certificates are not verified.** `ffig` connects with `verify_none`. Fuzzers get pointed at staging boxes, IP addresses and self-signed certificates all day, so this matches what ffuf and `feroxbuster -k` do. It also means FFIG will happily talk to a machine-in-the-middle. Do not put secrets in headers or bodies on a network you do not trust.

**Pipelining can repeat requests.** With `-p N`, requests the server did not answer before closing the connection are sent again on a new one. For GET and HEAD that is harmless. For POST, PUT or DELETE the server may already have acted on a request it never answered, and it will then see it twice. Leave pipelining off for anything that changes state. HTTP/2 mode (`--http2`) re-sends streams the server refused or reset, and everything that was in flight if the connection drops, so the same caution applies.

**Redirects stay on the target host.** With `-r`, a `Location` pointing at another host is followed as a path on the original host. FFIG does not carry your headers to third parties.

**Failed requests are dropped, and counted.** A request that fails four times is abandoned. The command line prints how many were lost when the scan ends, and the desktop app shows the count in its status bar. If that number is not zero, the result set is incomplete.

**Secrets can end up in files.** Reproducers (`-G`) contain the requests as they were sent, session cookies included, and are readable by you alone. The report (`-o`) leaves out passwords and shows headers and bodies only if they contain a keyword, but paths and URLs are written as they are. A password given as `-U name:password` is visible to other users of the machine in the process list; put it in `FFIG_PASSWORD` instead, as the desktop app does.

**Updates come from GitHub and are signed.** `ffig --update`, which the desktop app runs when it starts unless that is turned off, downloads the latest release over HTTPS. It installs nothing unless the release information carries a valid Ed25519 signature for the key built into `ffig`, the archive matches the signed SHA-256, and the version is newer than the installed one. The request tells GitHub your address and nothing about your scans.

**The reset command (`-K`) runs in a shell as you.** Nothing from the target ends up in it.

**The key in `benchmarks/benchmark_functions/` is public.** `cert.pem` and `key.pem` exist so the local benchmark servers can speak HTTPS. The private key is in a public repository. Never use that pair for anything else.

**The benchmark servers bind to localhost.** `fast_server` has an `-addr` flag for running it on another machine. It has no authentication and one route that returns 100 KB to anyone who asks, so do not leave it running on a public address.

## How the engine is tested

The networking code is checked by building `ffig` with AddressSanitizer and UndefinedBehaviorSanitizer and running it against the local test server's awkward routes: a 100 KB body, chunked encoding, a response with no length that ends at connection close, a server that closes after every response, a server that stalls past the timeout, and servers that trickle headers or a body without end. `tests/test_engine.py` holds these checks and CI runs them. That is done for HTTP/1.1, pipelined HTTP/1.1 and HTTP/2, over both plain TCP and TLS.

This is not a fuzzing campaign against the parser, and it has not been tested against deliberately malformed HTTP/2 frames beyond what nghttp2 rejects on its own. Reports in that area are especially welcome.

## Using FFIG responsibly

Only scan systems you own or have written permission to test. A million requests looks like an attack to the people on the other end, because functionally it is one, and "I was benchmarking" is not a defence anyone recognises.

Pipelining and HTTP/2 make this sharper. `-p 64` or `--http2` can put tens of thousands of requests per second onto a server over a normal internet connection. That is enough to take down small sites. Start low, watch the error rate, and agree a rate with whoever owns the target.
