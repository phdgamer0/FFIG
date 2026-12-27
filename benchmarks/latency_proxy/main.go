// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Yazdan Samari
// TCP proxy that adds a fixed one-way delay in each direction, to simulate a
// remote target on localhost without root (tc netem needs sudo). Unlike the
// server's -delay flag, this delays bytes, not requests, so it behaves like
// real network latency: everything sent together arrives together.
//
//	go build -o latency_proxy . && ./latency_proxy -listen 127.0.0.1:18082 -target 127.0.0.1:18080 -delay 20ms
//
// -delay 20ms gives a 40 ms round trip.
package main

import (
	"flag"
	"log"
	"net"
	"time"
)

type chunk struct {
	at   time.Time
	data []byte
}

// pipe copies src to dst, releasing each chunk `delay` after it was read.
func pipe(dst, src net.Conn, delay time.Duration) {
	q := make(chan chunk, 4096)
	go func() {
		for c := range q {
			time.Sleep(time.Until(c.at))
			if _, err := dst.Write(c.data); err != nil {
				break
			}
		}
		time.Sleep(delay)
		dst.Close()
		src.Close()
	}()
	for {
		buf := make([]byte, 32768)
		n, err := src.Read(buf)
		if n > 0 {
			q <- chunk{time.Now().Add(delay), buf[:n]}
		}
		if err != nil {
			close(q)
			return
		}
	}
}

func main() {
	listen := flag.String("listen", "127.0.0.1:18082", "address to listen on")
	target := flag.String("target", "127.0.0.1:18080", "address to forward to")
	delay := flag.Duration("delay", 20*time.Millisecond, "one-way delay")
	flag.Parse()
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go func() {
			up, err := net.Dial("tcp", *target)
			if err != nil {
				c.Close()
				return
			}
			c.(*net.TCPConn).SetNoDelay(true)
			up.(*net.TCPConn).SetNoDelay(true)
			go pipe(up, c, *delay)
			pipe(c, up, *delay)
		}()
	}
}
