
# FFIG (Fast Fuzzing Interface & Graph)

<div align="center">
    <img width="50%" height="50%" alt="cute-cartoon-fig-kawaii-fruits-vector-illustrations_1185634-4608" src="https://github.com/user-attachments/assets/75d0d8da-c894-4338-8d91-7c7104e5e331" />
</div>

> **A high-performance web fuzzing engine with a modern graphical interface.**
>
> Built from the ground up in modern C++ to minimize runtime overhead, maximize throughput, and provide real-time telemetry that traditional terminal fuzzers simply cannot.

---

# Overview

FFIG is a next-generation web fuzzing suite consisting of two independent components:

* **ffig_core** — a standalone, high-performance C++ fuzzing engine.
* **FFIG Desktop** *(coming soon)* — a React/TypeScript desktop application that visualizes and controls the core engine in real time.

The objective is simple:

* Match or exceed the performance of existing fuzzers.
* Provide richer telemetry.
* Make large-scale fuzzing easier to understand through visualization rather than endless scrolling terminal output.

---

# Why Another Fuzzer?

Existing fuzzers are excellent.
FFUF, Feroxbuster, Gobuster, and others have become industry standards for good reason.
FFIG isn't trying to replace them simply because it has a GUI.
It's an attempt to rethink both the **performance architecture** and the **user experience**.
Instead of treating the terminal as the primary interface, FFIG treats the scan itself as data that can be explored, filtered, replayed, and visualized.

---

# Two Components

## ffig_core

The command-line engine.

Responsibilities include:

* asynchronous networking
* recursive enumeration
* request scheduling
* payload mutation
* filtering
* response parsing
* JSON telemetry streaming

Designed to operate independently without any GUI.

---

## FFIG Desktop

The upcoming desktop application built with React and TypeScript.
Instead of watching text scroll by, you'll see the target infrastructure evolve live.

Features include:

* Live directory tree expansion
* Real-time statistics
* Searchable results
* Interactive filtering
* One-click browser launch
* Workspace saving
* Scan history
* Configuration profiles
* JSON export

Terminal output is linear but infrastructure isn't.

---

# Architecture

FFIG was designed around one principle:

> **Don't waste CPU cycles doing work that doesn't contribute to finding new content.**

Some of the techniques used include:

## Zero-Allocation Hot Paths

Critical networking paths avoid repeated heap allocations wherever practical.
Buffers are preallocated and reused to minimize allocator overhead and reduce lock contention.

---

## Cache-Friendly Processing

Request generation, payload mutation, and parsing are designed to maximize locality and minimize unnecessary copies.

---

## Dedicated Worker Architecture

Instead of having every worker compete over shared state, workers operate as independently as possible while minimizing synchronization overhead.

---

## Smart Heuristic Filtering

One of FFIG's largest advantages isn't raw throughput.
It's avoiding unnecessary work.
When targets expose directory listings or other discoverable resources, FFIG can automatically extract valid paths and expand the search tree without blindly brute-forcing every possible candidate.
The result is dramatically fewer unnecessary HTTP requests while discovering the same infrastructure.

---

# Benchmarks

**Benchmark Environment**

* Local Apache server
* Recursive redirects (301)
* 404 responses
* Approximately 1,000,000 conceptual paths
* 60 concurrent workers

These benchmarks are intended to isolate client-side overhead under ideal networking conditions. Real-world performance will vary depending on latency, bandwidth, server behavior, and target configuration.

| Tool                       | Language |                                    Throughput | Wall Time |  Peak RAM |
| -------------------------- | -------- | --------------------------------------------: | --------: | --------: |
| **FFIG (Smart Filter)**    | **C++**  | **~1,492,000 effective path evaluations/sec** | **0.67s** | **40 MB** |
| **FFIG (Raw Brute Force)** | **C++**  |                **~189,390 HTTP requests/sec** | **5.28s** | **75 MB** |
| Feroxbuster                | Rust     |                    ~171,230 HTTP requests/sec |     5.84s |     32 MB |
| FFUF                       | Go       |                     ~54,580 HTTP requests/sec |    18.32s |     39 MB |
| Wfuzz                      | Python   |                     ~24,670 HTTP requests/sec |    40.52s |    335 MB |
| Gobuster                   | Go       | N/A (recursion unsupported in this benchmark) |     5.00s |     23 MB |

**Effective throughput** represents the number of path evaluations completed after heuristic pruning eliminated large numbers of unnecessary network requests. It should not be interpreted as raw HTTP requests per second.

---

# Feature Highlights

* Recursive directory discovery
* Sniper
* Pitchfork
* Clusterbomb
* Smart response filtering
* Proxy support
* Custom headers
* POST body fuzzing
* Automatic Content-Length calculation
* OpenSSL-powered hashing utilities
* JSON telemetry output
* Workspace support *(planned)*
* Visual directory mapping *(planned)*

---

# Why Not Just Use FFUF or any other Fuzzer?

Because sometimes performance matters.
Sometimes visualization matters.
Sometimes you simply want to know **what the scanner is doing** instead of watching 30,000 terminal lines scroll past.
FFIG is designed to make both possible.

---

# About Go

Go is an excellent language.
FFUF is an excellent tool.
But allocation-heavy workloads inevitably involve garbage collection, and even highly optimized garbage collectors still introduce runtime overhead.
FFIG keeps the hottest execution paths under explicit memory management so the CPU can spend more time pushing packets and less time cleaning up allocations.

*(Besides... if Go's garbage collector was truly perfect, it would've collected the language by now.)*

---

# About Rust

Rust is fast.
Feroxbuster proves that.
But every benchmark eventually summons someone who confidently declares:

> "Rewrite it in Rust."

We decided to stay with C++ instead.
Not because Rust is slow or Bad.
Simply because modern C++ gives us the level of control we wanted over networking, memory layout, and low-level optimization.

*(Sometimes you really can allocate memory without a borrow checker holding your hand.)*

---

# Roadmap

* Desktop GUI
* Interactive scan visualization
* Session replay
* Distributed fuzzing
* HTTP/2 support
* Additional protocol support
* Plugin system
* Workspace synchronization
* Performance profiling dashboard

---

# Philosophy

Performance is only useful when people can actually understand what the scanner is discovering.
FFIG aims to combine the speed expected from a modern native C++ application with the usability expected from modern desktop software.
Fast enough for power users.
Simple enough that you don't need a 300-character command every time you want to fuzz a target.

---

## Status

Development is active.
Documentation, installation instructions, and public releases are coming soon.
