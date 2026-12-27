#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Yazdan Samari
"""Benchmark matrix: ffig vs ffuf vs feroxbuster.

Builds the helper servers, generates the wordlists, starts everything on
localhost, runs every tool on every benchmark and prints Markdown tables.

    make                       # build/ffig must exist
    python3 benchmarks/run_matrix.py [--runs 3] [--only raw,go,...] [--out results.md]

Needs: go, g++, ffuf and feroxbuster on PATH. Nothing here needs root.

Benchmarks
  raw      1M words, HTTP, minimal epoll server (client ceiling)
  go       1M words, HTTP, Go net/http server
  gotls    1M words, HTTPS, Go net/http server
  lat      20k words, HTTP through a proxy adding a 40 ms round trip
  lattls   20k words, HTTPS through the same kind of proxy
  edge     awkward responses over HTTP (data-loss check)
  edgetls  awkward responses + SNI over HTTPS (data-loss check)
"""
import argparse, json, os, random, re, shutil, socket, statistics, string, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BIN = os.path.join(HERE, "bin")  # ignored by git
FFIG = os.path.join(ROOT, "build", "ffig")
CERT = os.path.join(HERE, "benchmark_functions", "cert.pem")
KEY = os.path.join(HERE, "benchmark_functions", "key.pem")
W1M, W20K, EDGE = (os.path.join(BIN, n) for n in ("words1m.txt", "words20k.txt", "edge.txt"))
THREADS = "40"

HITS_1M = {"api", "users", "health", "dashboard", "main.css", "secret_keys"}
HITS_20K = {"api", "big"}
HITS_EDGE = {"api", "big", "chunked", "close", "nolen"}


def build():
    os.makedirs(BIN, exist_ok=True)
    for name in ("fast_server", "latency_proxy"):
        subprocess.run(["go", "build", "-o", os.path.join(BIN, name), "."],
                       cwd=os.path.join(HERE, name), check=True)
    subprocess.run(["g++", "-O2", "-std=c++20", os.path.join(HERE, "raw_server", "raw_server.cpp"),
                    "-o", os.path.join(BIN, "raw_server"), "-lpthread"], check=True)
    if not os.path.exists(W1M):
        rng = random.Random(1)
        words, seen = sorted(HITS_1M), set(HITS_1M)
        while len(words) < 1_000_000:
            w = "".join(rng.choices(string.ascii_lowercase, k=rng.randint(4, 10)))
            if w not in seen:
                seen.add(w)
                words.append(w)
        rng.shuffle(words)
        open(W1M, "w").write("\n".join(words) + "\n")
    lines = open(W1M).read().split("\n")
    misses = [w for w in lines if w and w not in HITS_1M]
    open(W20K, "w").write("\n".join(misses[:20000] + ["big", "api"]) + "\n")
    open(EDGE, "w").write("\n".join(misses[:3000] + ["big", "chunked", "close", "nolen", "sni", "api"]
                                    + misses[3000:3500]) + "\n")


def wait_port(port):
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            return
        except OSError:
            time.sleep(0.05)
    sys.exit(f"port {port} never came up")


def start_servers():
    procs = [
        subprocess.Popen([os.path.join(BIN, "raw_server"), "18081", "6"]),
        subprocess.Popen([os.path.join(BIN, "fast_server"), "-cert", CERT, "-key", KEY],
                         stderr=subprocess.DEVNULL),
        subprocess.Popen([os.path.join(BIN, "latency_proxy"), "-listen", "127.0.0.1:18082",
                          "-target", "127.0.0.1:18080", "-delay", "20ms"]),
        subprocess.Popen([os.path.join(BIN, "latency_proxy"), "-listen", "127.0.0.1:18444",
                          "-target", "127.0.0.1:18443", "-delay", "20ms"]),
    ]
    for port in (18080, 18081, 18082, 18443, 18444):
        wait_port(port)
    return procs


def ffig_hits(out):
    line = out.strip().splitlines()[-1] if out.strip() else ""
    try:
        root = json.loads(line)
    except ValueError:
        return set()
    found = set()

    def walk(node):
        if node["is_hit"]:
            found.add(node["name"])
        for child in node["children"]:
            walk(child)

    walk(root)
    return found


def ffuf_hits(out):
    return {l.strip() for l in out.splitlines() if l.strip()}


def ferox_hits(out):
    return {m.group(1) for m in re.finditer(r"https?://[^/\s]+/(\S+)", out)}


def tools(url, wl, tls, h2):
    ffig = [FFIG, "-u", url + "/FUZZ", "-w", wl + ":FUZZ", "-t", THREADS]
    ffuf = ["ffuf", "-u", url + "/FUZZ", "-w", wl, "-t", THREADS, "-s"]
    t = [("ffig", ffig, ffig_hits),
         ("ffig `-p 16`", ffig + ["-p", "16"], ffig_hits),
         ("ffig `-p 64`", ffig + ["-p", "64"], ffig_hits)]
    if h2:
        t.append(("ffig `--http2`", ffig + ["--http2"], ffig_hits))
    t.append(("ffuf", ffuf, ffuf_hits))
    if tls:
        t.append(("ffuf `-http2`", ffuf + ["-http2"], ffuf_hits))
    # feroxbuster negotiates HTTP/2 by itself on HTTPS.
    t.append(("feroxbuster" + (" (HTTP/2)" if tls else ""),
              ["feroxbuster", "-u", url, "-w", wl, "-t", THREADS, "-q", "-n"] + (["-k"] if tls else []),
              ferox_hits))
    return t


def run_once(cmd):
    tf = os.path.join(BIN, "time.out")
    p = subprocess.run(["/usr/bin/time", "-f", "%e %U %S %M %w %c", "-o", tf] + cmd,
                       stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=1800)
    e, u, s, m, vw, iw = open(tf).read().split()[-6:]
    return p.stdout, float(e), float(u) + float(s), int(m) / 1024, int(vw) + int(iw)


def bench(out, title, url, wl, nwords, expected, runs, tls=False, h2=False, hits_only=False):
    rows = []
    for name, cmd, parse in tools(url, wl, tls, h2):
        samples, worst_found = [], expected
        for _ in range(runs):
            stdout, wall, cpu, ram, cs = run_once(cmd)
            samples.append((wall, cpu, ram, cs))
            worst_found = worst_found & parse(stdout)
        med = [statistics.median(col) for col in zip(*samples)]
        rows.append((name, med, len(worst_found), sorted(expected - worst_found)))
        print(f"  done: {title} / {name}", file=sys.stderr)
    ffuf_wall = next(r[1][0] for r in rows if r[0] == "ffuf")
    print(f"\n### {title}\n", file=out)
    if hits_only:
        print("| Tool | Hits found |\n|---|---|", file=out)
    else:
        print("| Tool | Wall (s) | Req/s | vs ffuf | CPU (s) | RAM (MB) | Ctx switches | Hits |", file=out)
        print("|---|---|---|---|---|---|---|---|", file=out)
    for name, (wall, cpu, ram, cs), nfound, missing in rows:
        hits = f"{nfound}/{len(expected)}" + (f" (missed {', '.join(missing)})" if missing else "")
        if hits_only:
            print(f"| {name} | {hits} |", file=out)
        else:
            print(f"| {name} | {wall:.2f} | {nwords / wall:,.0f} | {ffuf_wall / wall:.1f}x | {cpu:.2f} | "
                  f"{ram:.0f} | {cs:,.0f} | {hits} |", file=out)
    out.flush()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=1, help="runs per cell; the median is reported")
    ap.add_argument("--only", default="raw,go,gotls,lat,lattls,edge,edgetls")
    ap.add_argument("--out", help="write the tables to this file instead of stdout")
    args = ap.parse_args()
    for exe in (FFIG, "ffuf", "feroxbuster", "go", "g++"):
        if not shutil.which(exe):
            sys.exit(f"missing: {exe}" + (" (run `make` first)" if exe == FFIG else ""))
    which = set(args.only.split(","))
    out = open(args.out, "w") if args.out else sys.stdout
    build()
    procs = start_servers()
    try:
        r = args.runs
        if "raw" in which:
            bench(out, "Raw speed: HTTP, minimal epoll server, 1M words",
                  "http://127.0.0.1:18081", W1M, 1_000_000, HITS_1M, r)
        if "go" in which:
            bench(out, "Raw speed: HTTP, Go server, 1M words",
                  "http://127.0.0.1:18080", W1M, 1_000_000, HITS_1M, r, h2=True)
        if "gotls" in which:
            bench(out, "Raw speed: HTTPS, Go server, 1M words",
                  "https://127.0.0.1:18443", W1M, 1_000_000, HITS_1M, r, tls=True, h2=True)
        if "lat" in which:
            bench(out, "Simulated remote: HTTP, 40 ms round trip, 20k words",
                  "http://127.0.0.1:18082", W20K, 20_002, HITS_20K, r, h2=True)
        if "lattls" in which:
            bench(out, "Simulated remote: HTTPS, 40 ms round trip, 20k words",
                  "https://127.0.0.1:18444", W20K, 20_002, HITS_20K, r, tls=True, h2=True)
        if "edge" in which:
            bench(out, "Data loss: awkward responses, HTTP",
                  "http://127.0.0.1:18080", EDGE, 3506, HITS_EDGE, r, h2=True, hits_only=True)
        if "edgetls" in which:
            bench(out, "Data loss: awkward responses + SNI, HTTPS by hostname",
                  "https://localhost:18443", EDGE, 3506, HITS_EDGE | {"sni"}, r, tls=True, h2=True,
                  hits_only=True)
    finally:
        for p in procs:
            p.terminate()


if __name__ == "__main__":
    main()
