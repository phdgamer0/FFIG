#! /usr/bin/bash

arg=(
  "../../build/ffig -u http://127.0.0.1:8080/FUZZ -w large_wordlist.txt:FUZZ -t 40 -A"
  "../../build/ffig -u http://127.0.0.1:8080/FUZZ -w large_wordlist.txt:FUZZ -t 40"
  "/usr/bin/ffuf -u http://127.0.0.1:8080/FUZZ -w large_wordlist.txt -t 40 -s"
  "/usr/bin/feroxbuster -u http://127.0.0.1:8080 -w large_wordlist.txt -t 40 -q -n"
  "../../build/ffig -u http://127.0.0.1:8080/FUZZ -w large_wordlist.txt:FUZZ -t 40 -R -D 2"
  "/usr/bin/ffuf -u http://127.0.0.1:8080/FUZZ -w large_wordlist.txt -t 40 -s -recursion -recursion-depth 2"
  "/usr/bin/feroxbuster -u http://127.0.0.1:8080 -w large_wordlist.txt -t 40 -q -d 2"
  "../../build/ffig -u https://127.0.0.1:8443/FUZZ -w large_wordlist.txt:FUZZ -t 40 -A"
  "../../build/ffig -u https://127.0.0.1:8443/FUZZ -w large_wordlist.txt:FUZZ -t 40"
  "/usr/bin/ffuf -u https://127.0.0.1:8443/FUZZ -w large_wordlist.txt -t 40 -s"
  "/usr/bin/feroxbuster -u https://127.0.0.1:8443 -w large_wordlist.txt -t 40 -q -n -k"
  "../../build/ffig -u https://127.0.0.1:8443/FUZZ -w large_wordlist.txt:FUZZ -t 40 -R -D 2"
  "/usr/bin/ffuf -u https://127.0.0.1:8443/FUZZ -w large_wordlist.txt -t 40 -s -recursion -recursion-depth 2"
  "/usr/bin/feroxbuster -u https://127.0.0.1:8443 -w large_wordlist.txt -t 40 -q -d 2 -k"
)

msg=(
  "--- Test 1: ffig (No Filter) over HTTP ---"
  "--- Test 2: ffig (Auto Filter) over HTTP ---"
  "--- Test 3: ffuf over HTTP ---"
  "--- Test 4: feroxbuster over HTTP ---"
  "--- Test 5: ffig (Recursive) over HTTP ---"
  "--- Test 6: ffuf (Recursive) over HTTP ---"
  "--- Test 7: feroxbuster (Recursive) over HTTP ---"
  "--- Test 8: ffig (No Filter) over HTTPS ---"
  "--- Test 9: ffig (Auto Filter) over HTTPS ---"
  "--- Test 10: ffuf over HTTPS ---"
  "--- Test 11: feroxbuster over HTTPS ---"
  "--- Test 12: ffig (Recursive) over HTTPS ---"
  "--- Test 13: ffuf (Recursive) over HTTPS ---"
  "--- Test 14: feroxbuster (Recursive) over HTTPS ---"
)

for i in "${!arg[@]}"; do
  echo "${msg[$i]}"
  perf record -g -- bash -c "${arg[$i]}"
  name=$(sed -E \
    's/^-+[[:space:]]*//;
         s/[[:space:]]*-+$//;
         s/^Test [0-9]+:[[:space:]]*//;
         s/[() ]+/_/g;
         s/_+/_/g;
         s/^_|_$//g' <<<"${msg[$i]}")

  mv perf.data "$name.perf.data"
  echo "record saved in $name.perf.data"
done

unset $name
