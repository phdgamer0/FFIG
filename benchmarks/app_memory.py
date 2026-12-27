#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Yazdan Samari
"""Memory of the desktop app while it shows a scan with many results.

Starts the local test server, launches the app with FFIG_AUTORUN set (see
autorun_config in frontend/src-tauri/src/lib.rs) so that it runs one scan by
itself, and samples the proportional memory (PSS) of the app and every process
under it, which includes the webview.

Every wordlist line is a nested path and every response is accepted, so N
words give N results in a three-level tree.

    python3 benchmarks/app_memory.py                # 2k, 20k and 200k results
    python3 benchmarks/app_memory.py --sizes 2000   # just one
    python3 benchmarks/app_memory.py --limit-mb 800

The app is killed the moment it passes --limit-mb. An earlier version of the
app reached 8 GB in this test, so the limit is not optional.
"""
import argparse, collections, json, os, shutil, subprocess, sys, tempfile, threading, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "benchmarks", "bin")
APP = os.path.join(ROOT, "frontend", "src-tauri", "target", "release", "ffigui")


def descendants(root):
    kids = collections.defaultdict(list)
    for d in os.listdir("/proc"):
        if d.isdigit():
            try:
                s = open(f"/proc/{d}/stat").read()
                kids[int(s[s.rindex(")") + 2:].split()[1])].append(int(d))
            except OSError:
                pass
    out, stack = [], [root]
    while stack:
        pid = stack.pop()
        out.append(pid)
        stack += kids[pid]
    return out


def pss_mb(root):
    """PSS per process name, in MB, for root and everything below it. The
    engine itself is left out: this measures the window, not the scanner."""
    by = collections.Counter()
    for pid in descendants(root):
        try:
            comm = open(f"/proc/{pid}/comm").read().strip()
            if comm == "ffig":
                continue
            for line in open(f"/proc/{pid}/smaps_rollup"):
                if line.startswith("Pss:"):
                    by[comm] += int(line.split()[1]) / 1024
        except OSError:
            pass
    return by


def kill_tree(proc):
    pids = descendants(proc.pid)
    proc.terminate()
    try:
        proc.wait(5)
    except subprocess.TimeoutExpired:
        proc.kill()
    for pid in pids:
        try:
            os.kill(pid, 9)
        except OSError:
            pass


def measure(label, autorun, limit_mb, timeout):
    # Its own profile, so the run neither uses nor overwrites saved settings.
    profile = tempfile.TemporaryDirectory()
    env = dict(os.environ, **{f"XDG_{d}_HOME": profile.name for d in ("DATA", "CACHE", "CONFIG")})
    if autorun:
        env["FFIG_AUTORUN"] = json.dumps(autorun)
    t0 = time.time()
    app = subprocess.Popen([APP], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    done = {}

    def watch():
        for line in app.stderr:
            if line.startswith("AUTORUN"):
                done["at"] = time.time() - t0

    threading.Thread(target=watch, daemon=True).start()
    peak, note = 0, ""
    try:
        while True:
            time.sleep(0.2)
            total = sum(pss_mb(app.pid).values())
            peak = max(peak, total)
            now = time.time() - t0
            if total > limit_mb:
                note = f"KILLED at {total:.0f} MB (limit {limit_mb})"
                break
            if autorun is None and now > 6:
                break
            if "at" in done and now - done["at"] > 3:
                break
            if now > timeout:
                note = f"not finished after {timeout:.0f} s"
                break
        final = sum(pss_mb(app.pid).values())
    finally:
        kill_tree(app)
        shutil.rmtree(profile.name, ignore_errors=True)
    shown = f"{done['at']:.1f}" if "at" in done else "-"
    print(f"| {label} | {peak:,.0f} | {final:,.0f} | {shown} | {note} |", flush=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sizes", default="2000,20000,200000", help="result counts to test")
    ap.add_argument("--limit-mb", type=float, default=1500, help="kill the app above this much memory")
    ap.add_argument("--timeout", type=float, default=120)
    args = ap.parse_args()

    if not os.path.exists(APP):
        sys.exit(f"{APP} not found. Build it with: cd frontend && npm run tauri build -- --no-bundle")
    server = os.path.join(BIN, "fast_server")
    if not os.path.exists(server):
        sys.exit(f"{server} not found. Run benchmarks/run_matrix.py once to build the test servers.")

    certs = os.path.join(ROOT, "benchmarks", "benchmark_functions")
    srv = subprocess.Popen([server, "-cert", f"{certs}/cert.pem", "-key", f"{certs}/key.pem"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.5)
    print("| Scenario | Peak (MB) | Settled (MB) | Results on screen after (s) | Note |")
    print("|---|---|---|---|---|")
    try:
        measure("Idle, no scan", None, args.limit_mb, args.timeout)
        with tempfile.TemporaryDirectory() as tmp:
            for n in [int(x) for x in args.sizes.split(",")]:
                wl = os.path.join(tmp, f"w{n}.txt")
                with open(wl, "w") as f:
                    for i in range(n):
                        f.write(f"dir{i % 25:02d}/sub{(i // 25) % 40:02d}/file{i:06d}\n")
                measure(f"{n:,} results", {"url": "http://127.0.0.1:18080/FUZZ", "wordlist": wl, "codes": "200-404"},
                        args.limit_mb, args.timeout)
    finally:
        srv.terminate()


if __name__ == "__main__":
    main()
