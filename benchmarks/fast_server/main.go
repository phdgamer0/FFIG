// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Yazdan Samari
// Minimal fast HTTP/HTTPS target for fuzzer benchmarks. Unlike the aiohttp
// mock server (~15k req/s, which makes every fuzzer look identical), this one
// serves several hundred thousand req/s so the client is the bottleneck.
//
//	go build -o fast_server . && ./fast_server -cert ../benchmark_functions/cert.pem -key ../benchmark_functions/key.pem
//	remote box: ./fast_server -addr 0.0.0.0 ...
package main

import (
	"bytes"
	cryptotls "crypto/tls"
	"flag"
	"fmt"
	"log"
	"net/http"
	"sync/atomic"
	"time"
)

var h1reqs, h2reqs atomic.Int64

var body404 = []byte("404 Not Found - The requested resource was not found on this server.")

func main() {
	addr := flag.String("addr", "127.0.0.1", "listen address")
	cert := flag.String("cert", "cert.pem", "TLS cert")
	key := flag.String("key", "key.pem", "TLS key")
	delay := flag.Duration("delay", 0, "artificial per-request latency, e.g. 40ms (simulates a remote target)")
	noKeepAlive := flag.Bool("no-keepalive", false, "close the connection after every response")
	noH2 := flag.Bool("no-h2", false, "HTTPS port speaks HTTP/1.1 only")
	flag.Parse()
	big := bytes.Repeat([]byte("x"), 100000)
	hits := map[string][]byte{
		"/": []byte("Root OK"), "/api": []byte("api"), "/users": []byte("Users list"),
		"/health": []byte("OK"), "/dashboard": []byte("Admin Dashboard"), "/main.css": []byte("body { color: red; }"),
	}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if *delay > 0 {
			time.Sleep(*delay)
		}
		w.Header()["Content-Type"] = []string{"text/plain"}
		if b, ok := hits[r.URL.Path]; ok {
			w.Write(b)
			return
		}
		if r.URL.Path == "/big" { // 100 KB page, like a real index.html
			w.Write(big)
			return
		}
		if r.ProtoMajor == 2 {
			h2reqs.Add(1)
		} else {
			h1reqs.Add(1)
		}
		switch r.URL.Path {
		case "/__stats": // requests seen so far, per protocol
			fmt.Fprintf(w, "http1=%d http2=%d\n", h1reqs.Load(), h2reqs.Load())
			return
		case "/chunked": // 60 KB sent with Transfer-Encoding: chunked
			for i := 0; i < 3; i++ {
				w.Write(big[:20000])
				w.(http.Flusher).Flush()
			}
			return
		case "/close": // server closes the connection after responding
			w.Header().Set("Connection", "close")
			w.Write([]byte("bye"))
			return
		case "/nolen": // no Content-Length, no chunking: body ends at EOF
			hj, ok := w.(http.Hijacker)
			if !ok { // HTTP/2: streams always end explicitly
				w.Write(big[:30000])
				return
			}
			conn, buf, _ := hj.Hijack()
			buf.WriteString("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n")
			buf.Write(big[:30000])
			buf.Flush()
			conn.Close()
			return
		case "/sni": // 200 only if the client sent SNI "localhost"
			if r.TLS != nil && r.TLS.ServerName == "localhost" {
				w.Write([]byte("sni ok"))
				return
			}
		}
		if r.URL.Path == "/secret_keys" {
			w.WriteHeader(403)
			w.Write([]byte("Forbidden"))
			return
		}
		w.WriteHeader(404)
		w.Write(body404)
	})
	plain := &http.Server{Addr: *addr + ":18080", Handler: h}
	tls := &http.Server{Addr: *addr + ":18443", Handler: h}
	// Cleartext port also accepts HTTP/2 with prior knowledge (h2c).
	protos := new(http.Protocols)
	protos.SetHTTP1(true)
	protos.SetUnencryptedHTTP2(true)
	plain.Protocols = protos
	if *noH2 {
		tls.TLSNextProto = map[string]func(*http.Server, *cryptotls.Conn, http.Handler){}
	}
	if *noKeepAlive {
		plain.SetKeepAlivesEnabled(false)
		tls.SetKeepAlivesEnabled(false)
	}
	go func() { log.Fatal(plain.ListenAndServe()) }()
	log.Fatal(tls.ListenAndServeTLS(*cert, *key))
}
