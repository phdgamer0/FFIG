# Benchmarks

The numbers in the top-level README come from `run_matrix.py`. The latest full output is in [results.md](results.md).

```
make                                        # from the repo root; builds build/ffig_core
python3 benchmarks/run_matrix.py --runs 3   # slow: 1M-word runs, three times each
python3 benchmarks/run_matrix.py --only lat,lattls --out /tmp/remote.md
```

You need `go`, `g++`, `ffuf` and `feroxbuster` on your PATH. Nothing needs root. The script builds the helpers into `benchmarks/bin/`, generates the wordlists there, starts the servers on localhost ports 18080-18082, 18443 and 18444, runs every tool on every benchmark, and shuts the servers down again.

## What is in here

| Path | What it is |
|---|---|
| `run_matrix.py` | The harness. Reports wall time, requests per second, CPU time, peak memory, context switches and how many known-good paths each tool found. |
| `fast_server/` | Go HTTP/HTTPS target (HTTP/1.1 and HTTP/2). Has routes that return awkward responses: `/big`, `/chunked`, `/close`, `/nolen`, `/sni`. Flags: `-delay`, `-no-keepalive`, `-no-h2`, `-addr`. |
| `raw_server/` | A minimal epoll server that answers with canned responses. Use it to find the client's ceiling; the Go server becomes the bottleneck long before ffig does. |
| `latency_proxy/` | TCP proxy that delays bytes in each direction. This is how the "simulated remote" benchmarks get a 40 ms round trip without `tc netem` and sudo. |
| `benchmark_functions/` | The older aiohttp-based benchmark. Kept for the TLS test certificate. The Python server tops out near 15k requests per second, which hides any difference between clients, so its numbers are not used any more. |

## Reading the results

The 1M-word localhost runs measure the client. The 40 ms runs are closer to real use. In both, 40 connections per tool.

feroxbuster negotiates HTTP/2 on HTTPS by itself, so its HTTPS rows are HTTP/2 rows. ffuf uses HTTP/1.1 unless given `-http2`.

To benchmark against a second machine, copy `fast_server` there, start it with `-addr 0.0.0.0`, and point the tools at it by hand. Only do that on a network and a machine that are yours.
