# Real servers

nginx and Apache (Ubuntu 24.04 packages, default limits) on an Oracle Cloud `VM.Standard.E2.1.Micro` in Milan, fuzzed from a home connection. 20,002 words, 40 connections per tool, one run per cell.

### nginx, HTTPS (port 443), 20k words

| Tool | Wall (s) | Req/s | vs ffuf | CPU (s) | RAM (MB) | Ctx switches | Hits |
|---|---|---|---|---|---|---|---|
| ffig | 37.00 | 541 | 1.0x | 1.32 | 69 | 19,942 | 2/2 |
| ffig `-p 16` | 3.52 | 5,682 | 10.0x | 0.18 | 71 | 2,235 | 2/2 |
| ffig `-p 64` | 2.69 | 7,436 | 13.1x | 0.17 | 77 | 2,392 | 2/2 |
| ffig `--http2` | 2.34 | 8,548 | 15.1x | 0.20 | 69 | 1,018 | 2/2 |
| ffuf | 35.25 | 567 | 1.0x | 3.94 | 26 | 134,119 | 2/2 |
| ffuf `-http2` | 41.70 | 480 | 0.8x | 4.17 | 27 | 84,593 | 2/2 |
| feroxbuster (HTTP/2) | 38.63 | 518 | 0.9x | 41.04 | 25 | 54,778 | 2/2 |

### nginx, HTTP (port 80), 20k words

| Tool | Wall (s) | Req/s | vs ffuf | CPU (s) | RAM (MB) | Ctx switches | Hits |
|---|---|---|---|---|---|---|---|
| ffig | 51.12 | 391 | 0.8x | 0.91 | 17 | 19,685 | 2/2 |
| ffig `-p 16` | 3.45 | 5,798 | 12.5x | 0.09 | 19 | 2,836 | 2/2 |
| ffig `-p 64` | 2.01 | 9,951 | 21.5x | 0.07 | 23 | 1,856 | 2/2 |
| ffuf | 43.12 | 464 | 1.0x | 4.01 | 25 | 134,944 | 2/2 |
| feroxbuster | 59.54 | 336 | 0.7x | 61.19 | 23 | 50,923 | 2/2 |

### Apache, HTTPS (port 8443), 20k words

| Tool | Wall (s) | Req/s | vs ffuf | CPU (s) | RAM (MB) | Ctx switches | Hits |
|---|---|---|---|---|---|---|---|
| ffig | 37.57 | 532 | 1.0x | 1.45 | 69 | 20,336 | 2/2 |
| ffig `-p 16` | 5.23 | 3,824 | 7.1x | 0.34 | 71 | 3,595 | 2/2 |
| ffig `-p 64` | 3.86 | 5,182 | 9.7x | 0.28 | 77 | 2,353 | 2/2 |
| ffig `--http2` | 7.43 | 2,692 | 5.0x | 0.30 | 69 | 2,748 | 2/2 |
| ffuf | 37.31 | 536 | 1.0x | 3.71 | 31 | 116,351 | 2/2 |
| ffuf `-http2` | 35.83 | 558 | 1.0x | 3.32 | 24 | 85,604 | 2/2 |
| feroxbuster (HTTP/2) | 37.89 | 528 | 1.0x | 39.62 | 22 | 54,865 | 2/2 |

### Apache, HTTP (port 8080), 20k words

| Tool | Wall (s) | Req/s | vs ffuf | CPU (s) | RAM (MB) | Ctx switches | Hits |
|---|---|---|---|---|---|---|---|
| ffig | 49.81 | 402 | 1.0x | 1.01 | 39 | 19,936 | 2/2 |
| ffig `-p 16` | 4.42 | 4,525 | 11.4x | 0.14 | 41 | 3,667 | 2/2 |
| ffig `-p 64` | 2.95 | 6,780 | 17.1x | 0.08 | 45 | 2,139 | 2/2 |
| ffig `--http2` | 6.22 | 3,216 | 8.1x | 0.09 | 39 | 1,284 | 2/2 |
| ffuf | 50.49 | 396 | 1.0x | 3.52 | 27 | 111,814 | 2/2 |
| feroxbuster | 51.33 | 390 | 1.0x | 53.03 | 25 | 52,628 | 2/2 |
