# FFIG Benchmarks

This document contains performance benchmarks for FFIG, comparing it against established industry-standard fuzzing tools: `ffuf` and `feroxbuster`.

## Benchmark Setup
- **Target servers:** Local mocked HTTP and HTTPS servers.
- **Wordlist:** 1,000,000 generated entries (`large_wordlist.txt`).
- **Threads:** 40 threads for all tools.
- **Metrics Collected:** Total Execution Time (seconds) and Maximum Resident Set Size (RAM).
- **Tooling:** `/usr/bin/time -v`

We test two primary scenarios:
1. **Flat Fuzzing:** Simple enumeration of a single directory.
2. **Recursive Fuzzing:** Enumeration of subdirectories up to a depth of 2.

## Benchmark Results

Our most recent 1-million wordlist test shows the following performance metrics:

### Execution Time (Flat vs Recursive)

![Time Benchmark Chart](chart_time_flat.png)

| Protocol | Test Mode         | Tool                 | Time (s) | RAM (MB) |
|----------|-------------------|----------------------|----------|----------|
| **HTTP** | Flat              | `ffuf`               | 62.41    | 105.51   |
|          |                   | `ffig_core`          | 65.69    | 329.07   |
|          |                   | `feroxbuster`        | 68.17    | 128.14   |
|          | Recursive         | `ffig_core`          | 53.71    | 330.07   |
|          |                   | `feroxbuster`        | 54.63    | 129.07   |
|          |                   | `ffuf`               | 56.75    | 135.48   |
| **HTTPS**| Flat              | `ffig_core`          | 73.06    | 330.12   |
|          |                   | `ffig_core` (Auto)   | 77.16    | 330.02   |
|          |                   | `feroxbuster`        | 88.20    | 131.70   |
|          |                   | `ffuf`               | 89.71    | 111.34   |
|          | Recursive         | `ffig_core`          | 84.59    | 330.04   |
|          |                   | `ffuf`               | 88.42    | 106.36   |
|          |                   | `feroxbuster`        | 92.68    | 133.54   |


### Memory Usage (Maximum Resident Set Size)

![RAM Usage Chart](chart_ram_flat.png)

FFIG requires more memory due to its smart, synchronized auto-filtering mechanism which caches Trie structures inside RAM to evaluate extensions safely across threads without duplicate calculations. At 1 million wordlist records, memory stabilizes safely at around 330 MB with **no memory leaks**.

## Analysis & Reasons for Performance Differences

1. **The TLS Bottleneck Handshake (HTTPS)**: 
   During our HTTPS testing, FFIG achieved significantly faster speeds (**up to 20% faster than feroxbuster**) due to our new asynchronous `run_auto_filter_sync` module. FFIG runs the Auto Filter *before* unleashing the thread pool. Other tools get bogged down performing individual filtering checks per worker inside the recursive HTTPS loop, bottlenecking on slow CPU TLS handshake initializations.
   
2. **Auto-Filter Optimization**:
   FFIG processes its Smart Filters locally via memory-based caches instead of locking up recursive worker queues. By processing the filter requirements directly through the main thread before starting thread worker pools, workers exclusively process actual endpoints.
   
3. **Recursive Directory Traversal**:
   FFIG handles recursive discovery natively without slowing down to recalculate standard baseline filtering patterns for every newly discovered sub-directory. In our tests, FFIG beats Feroxbuster by over **8 seconds** on large recursive HTTPS workloads.
