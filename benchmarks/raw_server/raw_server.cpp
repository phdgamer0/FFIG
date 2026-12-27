// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Yazdan Samari
// Tiny epoll HTTP/1.1 server (keep-alive + pipelining) for client ceiling tests.
#include <arpa/inet.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <string>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>
#include <fcntl.h>
struct Conn { int fd; size_t len = 0; char buf[16384]; };
static std::string resp(int code, const char *reason, const std::string &body) {
  return "HTTP/1.1 " + std::to_string(code) + " " + reason +
         "\r\nContent-Type: text/plain\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
}
static std::string R404 = resp(404, "Not Found", "404 Not Found - The requested resource was not found on this server.");
static std::string R200 = resp(200, "OK", "hit");
static std::string RBIG = resp(200, "OK", std::string(100000, 'x'));
static const char *hits[] = {"/api ", "/users ", "/health ", "/dashboard ", "/main.css ", "/secret_keys ", "/ "};
static void worker(int port) {
  int ls = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0), one = 1;
  setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
  setsockopt(ls, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one);
  sockaddr_in a{}; a.sin_family = AF_INET; a.sin_port = htons(port); a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (bind(ls, (sockaddr *)&a, sizeof a) || listen(ls, 1024)) { perror("bind"); exit(1); }
  int ep = epoll_create1(0);
  epoll_event ev{}; ev.events = EPOLLIN; ev.data.ptr = nullptr; epoll_ctl(ep, EPOLL_CTL_ADD, ls, &ev);
  epoll_event evs[256]; std::string out;
  for (;;) {
    int n = epoll_wait(ep, evs, 256, -1);
    for (int i = 0; i < n; i++) {
      if (!evs[i].data.ptr) {
        for (;;) {
          int fd = accept4(ls, nullptr, nullptr, SOCK_NONBLOCK);
          if (fd < 0) break;
          setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
          Conn *c = new Conn; c->fd = fd;
          epoll_event e{}; e.events = EPOLLIN; e.data.ptr = c; epoll_ctl(ep, EPOLL_CTL_ADD, fd, &e);
        }
        continue;
      }
      Conn *c = (Conn *)evs[i].data.ptr;
      ssize_t r = read(c->fd, c->buf + c->len, sizeof c->buf - c->len);
      if (r <= 0) { close(c->fd); delete c; continue; }
      c->len += r; out.clear();
      size_t pos = 0;
      for (;;) {
        void *e = memmem(c->buf + pos, c->len - pos, "\r\n\r\n", 4);
        if (!e) break;
        const char *p = (const char *)memchr(c->buf + pos, ' ', c->len - pos);
        const std::string *rs = &R404;
        if (p) { p++;
          if (!strncmp(p, "/big ", 5)) rs = &RBIG;
          else for (auto h : hits) if (!strncmp(p, h, strlen(h))) { rs = &R200; break; }
        }
        out += *rs; pos = (char *)e + 4 - c->buf;
      }
      memmove(c->buf, c->buf + pos, c->len - pos); c->len -= pos;
      size_t off = 0;
      while (off < out.size()) {
        ssize_t w = write(c->fd, out.data() + off, out.size() - off);
        if (w < 0) { if (errno == EAGAIN) { usleep(50); continue; } break; }
        off += w;
      }
    }
  }
}
int main(int argc, char **argv) {
  int port = argc > 1 ? atoi(argv[1]) : 18081, nt = argc > 2 ? atoi(argv[2]) : 6;
  std::vector<std::thread> t;
  for (int i = 0; i < nt; i++) t.emplace_back(worker, port);
  for (auto &x : t) x.join();
}
