
### Raw speed: HTTP, minimal epoll server, 1M words

| Tool | Wall (s) | Req/s | vs ffuf | CPU (s) | RAM (MB) | Ctx switches | Hits |
|---|---|---|---|---|---|---|---|
| ffig | 1.09 | 917,431 | 5.8x | 4.99 | 61 | 324,894 | 6/6 |
| ffig `-p 16` | 0.13 | 7,692,308 | 48.8x | 0.61 | 65 | 16,536 | 6/6 |
| ffig `-p 64` | 0.08 | 12,500,000 | 79.2x | 0.42 | 61 | 3,474 | 6/6 |
| ffuf | 6.34 | 157,729 | 1.0x | 57.13 | 117 | 387,788 | 6/6 |
| feroxbuster | 5.33 | 187,617 | 1.2x | 39.87 | 130 | 255,287 | 6/6 |

### Raw speed: HTTP, Go server, 1M words

| Tool | Wall (s) | Req/s | vs ffuf | CPU (s) | RAM (MB) | Ctx switches | Hits |
|---|---|---|---|---|---|---|---|
| ffig | 3.14 | 318,471 | 2.7x | 6.31 | 65 | 511,410 | 6/6 |
| ffig `-p 16` | 2.49 | 401,606 | 3.4x | 3.44 | 65 | 423,867 | 6/6 |
| ffig `-p 64` | 2.40 | 416,667 | 3.5x | 3.14 | 65 | 434,138 | 6/6 |
| ffig `--http2` | 4.05 | 246,914 | 2.1x | 5.38 | 77 | 354,380 | 6/6 |
| ffuf | 8.36 | 119,617 | 1.0x | 57.19 | 106 | 230,837 | 6/6 |
| feroxbuster | 7.58 | 131,926 | 1.1x | 42.59 | 132 | 229,526 | 6/6 |

### Raw speed: HTTPS, Go server, 1M words

| Tool | Wall (s) | Req/s | vs ffuf | CPU (s) | RAM (MB) | Ctx switches | Hits |
|---|---|---|---|---|---|---|---|
| ffig | 4.24 | 235,849 | 2.1x | 13.60 | 93 | 380,262 | 6/6 |
| ffig `-p 16` | 2.85 | 350,877 | 3.1x | 5.91 | 93 | 290,579 | 6/6 |
| ffig `-p 64` | 2.33 | 429,185 | 3.7x | 5.00 | 97 | 261,316 | 6/6 |
| ffig `--http2` | 4.59 | 217,865 | 1.9x | 9.04 | 93 | 174,272 | 6/6 |
| ffuf | 8.72 | 114,679 | 1.0x | 60.32 | 113 | 206,884 | 6/6 |
| ffuf `-http2` | 24.49 | 40,833 | 0.4x | 69.67 | 122 | 2,096,897 | 6/6 |
| feroxbuster (HTTP/2) | 22.61 | 44,228 | 0.4x | 74.40 | 129 | 2,840,843 | 6/6 |

### Simulated remote: HTTP, 40 ms round trip, 20k words

| Tool | Wall (s) | Req/s | vs ffuf | CPU (s) | RAM (MB) | Ctx switches | Hits |
|---|---|---|---|---|---|---|---|
| ffig | 21.26 | 941 | 1.0x | 0.28 | 17 | 12,990 | 2/2 |
| ffig `-p 16` | 1.42 | 14,086 | 14.8x | 0.03 | 19 | 1,937 | 2/2 |
| ffig `-p 64` | 0.43 | 46,516 | 48.7x | 0.02 | 23 | 1,562 | 2/2 |
| ffig `--http2` | 0.35 | 57,149 | 59.9x | 0.05 | 39 | 1,162 | 2/2 |
| ffuf | 20.96 | 954 | 1.0x | 2.17 | 24 | 37,605 | 2/2 |
| feroxbuster | 21.84 | 916 | 1.0x | 22.91 | 22 | 17,819 | 2/2 |

### Simulated remote: HTTPS, 40 ms round trip, 20k words

| Tool | Wall (s) | Req/s | vs ffuf | CPU (s) | RAM (MB) | Ctx switches | Hits |
|---|---|---|---|---|---|---|---|
| ffig | 21.63 | 925 | 1.0x | 0.67 | 69 | 11,663 | 2/2 |
| ffig `-p 16` | 1.56 | 12,822 | 13.4x | 0.13 | 71 | 1,348 | 2/2 |
| ffig `-p 64` | 0.57 | 35,091 | 36.8x | 0.11 | 77 | 910 | 2/2 |
| ffig `--http2` | 0.53 | 37,740 | 39.6x | 0.14 | 69 | 935 | 2/2 |
| ffuf | 20.97 | 954 | 1.0x | 2.19 | 25 | 36,137 | 2/2 |
| ffuf `-http2` | 20.95 | 955 | 1.0x | 2.54 | 24 | 64,048 | 2/2 |
| feroxbuster (HTTP/2) | 21.13 | 947 | 1.0x | 22.40 | 21 | 44,307 | 2/2 |

### Data loss: awkward responses, HTTP

| Tool | Hits found |
|---|---|
| ffig | 5/5 |
| ffig `-p 16` | 5/5 |
| ffig `-p 64` | 5/5 |
| ffig `--http2` | 5/5 |
| ffuf | 5/5 |
| feroxbuster | 5/5 |

### Data loss: awkward responses + SNI, HTTPS by hostname

| Tool | Hits found |
|---|---|
| ffig | 6/6 |
| ffig `-p 16` | 6/6 |
| ffig `-p 64` | 6/6 |
| ffig `--http2` | 6/6 |
| ffuf | 6/6 |
| ffuf `-http2` | 6/6 |
| feroxbuster (HTTP/2) | 6/6 |
