#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Yazdan Samari
"""End-to-end tests for ffig. Everything runs on localhost.

    make && python3 tests/test_engine.py

Needs only the Python standard library. The HTTP/2 tests also need nginx on
PATH and are skipped without it, unless FFIG_REQUIRE_NGINX is set. FFIG_BIN
picks another engine binary.
"""

import base64
import hashlib
import json
import os
import shutil
import signal
import socket
import socketserver
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
import unittest.mock
import urllib.parse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FFIG = os.environ.get("FFIG_BIN", os.path.join(ROOT, "build", "ffig"))
CERTS = os.path.join(ROOT, "benchmarks", "benchmark_functions")
SOFT_404 = b"sorry, nothing here"
BIG = b"x" * 100_000
WORDS = ["alpha", "beta", "admin", "gamma", "delta"]


class Handler(socketserver.StreamRequestHandler):
    """A small HTTP/1.1 server that, like nginx, echoes the kind of connection
    the client asked for. The first path segment picks the behaviour."""

    def handle(self):
        try:
            while self.one_request():
                pass
        except OSError:
            pass

    def one_request(self):
        line = self.rfile.readline()
        if not line:
            return False
        method, path, _ = line.decode("latin-1").split(" ", 2)
        headers = []
        while (h := self.rfile.readline()) not in (b"\r\n", b""):
            name, _, value = h.decode("latin-1").partition(":")
            headers.append((name.lower(), value.strip()))
        h = dict(headers)
        body = self.rfile.read(int(h.get("content-length", 0)))
        self.server.log.append((method, path, headers, body))
        if method == "CONNECT":
            return self.tunnel(path)
        self.close = h.get("connection", "").lower() == "close"
        hosts = [v for n, v in headers if n == "host"]
        area, _, word = path.lstrip("/").partition("/")
        return getattr(self, "do_" + area, self.do_default)(word, h, hosts, body)

    def tunnel(self, target):
        if self.server.refuse_tunnels:
            self.close = True
            return self.reply(407, b"who are you")
        host, _, port = target.rpartition(":")
        with socket.create_connection((host, int(port))) as up:
            self.wfile.write(b"HTTP/1.1 200 Connection established\r\n\r\n")

            def pump(src, dst):
                try:
                    while data := src.recv(65536):
                        dst.sendall(data)
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

            back = threading.Thread(target=pump, args=(up, self.connection), daemon=True)
            back.start()
            pump(self.connection, up)
            back.join(5)
        return False

    def reply(self, status, body, reason="X", extra=b""):
        conn = b"close" if self.close else b"keep-alive"
        self.wfile.write(
            b"HTTP/1.1 %d %s\r\nContent-Length: %d\r\nConnection: %s\r\n%s\r\n"
            % (status, reason.encode(), len(body), conn, extra) + body)
        return not self.close

    def do_default(self, word, h, hosts, body):
        return self.reply(404, b"not found")

    def do_soft(self, word, h, hosts, body):
        return self.reply(200, b"the admin page" if word == "admin" else SOFT_404)

    def do_softchunked(self, word, h, hosts, body):
        data = b"the admin page" if word == "admin" else SOFT_404
        self.wfile.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
        for part in (data[:5], data[5:]):
            self.wfile.write(b"%x\r\n%s\r\n" % (len(part), part))
            self.wfile.flush()
            time.sleep(0.01)
        self.wfile.write(b"0\r\n\r\n")
        return True

    def do_login(self, word, h, hosts, body):
        if h.get("cookie") != "s=1":
            return self.reply(302, b"", extra=b"Location: /login\r\n")
        return self.do_soft(word, h, hosts, body)

    def do_reflect(self, word, h, hosts, body):
        if word == "admin":
            return self.reply(200, b"the admin page")
        return self.reply(200, f"<p>No page /reflect/{word}, sorry</p>".encode())

    def do_reflectform(self, word, h, hosts, body):
        return self.reply(200, b"welcome" if body == b"pw=admin" else b"bad: " + body)

    def do_redirect(self, word, h, hosts, body):
        to = {"relative": "found", "up": "../redirect/./found", "host": "//other.test/redirect/found",
              "absolute": "http://other.test/redirect/found"}.get(word)
        if to:
            return self.reply(302, b"", extra=f"Location: {to}\r\n".encode())
        return self.reply(200 if word == "found" else 404, b"page")

    def do_longhead(self, word, h, hosts, body):
        extra = b"".join(b"X-%d: %s\r\n" % (i, b"a" * 400) for i in range(100))
        return self.reply(200, b"ok", extra=extra)

    def do_slow(self, word, h, hosts, body):
        time.sleep(0.05)
        return self.reply(200 if word == "w1" else 404, b"slow")

    def do_samesize(self, word, h, hosts, body):
        return self.reply(200 if word == "admin" else 403, b"twelve bytes")

    def do_vhost(self, word, h, hosts, body):
        if len(hosts) != 1:
            return self.reply(400, b"bad request")
        return self.reply(200, b"the admin site" if hosts[0] == "admin.test" else SOFT_404)

    def do_form(self, word, h, hosts, body):
        return self.reply(200, b"welcome" if body == b"pw=admin" else b"wrong password")

    def do_awkward(self, word, h, hosts, body):
        if word == "big":
            return self.reply(200, BIG)
        if word == "chunked":
            self.wfile.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                             b"5\r\nhello\r\n0\r\n\r\n")
            return True
        if word == "close":
            self.close = True
            return self.reply(200, b"bye")
        if word == "nolength":
            self.wfile.write(b"HTTP/1.1 200 OK\r\n\r\nuntil the end")
            return False
        return self.reply(404, b"not found")

    def do_silent(self, word, h, hosts, body):
        self.server.stop.wait(60)
        return False

    def drip(self, data=b"x"):
        while not self.server.stop.wait(0.2):
            self.wfile.write(data)
        return False

    def do_drip(self, word, h, hosts, body):
        if word == "endless":
            self.wfile.write(b"HTTP/1.1 200 OK\r\n\r\n")
            return self.drip()
        if word == "slow":
            self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n")
            return self.drip()
        if word == "headers":
            self.wfile.write(b"HTTP/1.1 200 OK\r\n")
            return self.drip(b"X-Pad: x\r\n")
        return self.reply(404, b"not found")

    TREE = {
        "": 200, "api": 301, "api/": 200, "api/v1": 301, "api/v1/": 200,
        "api/v1/users": 200, "api/v1/deep": 301, "api/v1/deep/users": 200,
        "pre-api": 301, "pre-api/pre-users": 200,
    }

    def do_tree(self, word, h, hosts, body):
        return self.reply(self.TREE.get(word, 404), b"tree page")

    def do_loop(self, word, h, hosts, body):
        if word == "private":
            return self.reply(403, b"no")
        return self.reply(302, b"", extra=b"Location: /loop/private\r\n")

    def do_listing(self, word, h, hosts, body):
        if word == "":
            return self.reply(200, b'<title>Index of /listing/</title><a href="../">'
                                   b'</a><a href="notes.txt">n</a><a href="sub/">s</a>')
        if word == "sub/deep":
            return self.reply(200, b"deep page")
        return self.reply(404, b"not found")

    # A hundred directories with two thousand files each.
    def do_listings(self, word, h, hosts, body):
        names = [f"f{i}" for i in range(2000)] if word else [f"d{i}/" for i in range(100)]
        return self.reply(200, "Index of /{}".format("".join(f'<a href="{n}">' for n in names)).encode())

    # Lengths that are not a plain number.
    def do_length(self, word, h, hosts, body):
        self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Length: %s\r\n\r\nabc" % urllib.parse.unquote_to_bytes(word))
        return True

    def do_manyheaders(self, word, h, hosts, body):
        return self.reply(200, b"ok", extra=b"".join(b"X-%d: y\r\n" % i for i in range(200)))

    # Values that are awkward to put into another request.
    def do_tokens(self, word, h, hosts, body):
        if word == "json":
            return self.reply(200, b'{"tok": "a\\"b+c&\\u00e9\\ud83d\\ude00\\n"}')
        if word == "meta":
            return self.reply(200, b"<meta name=tok content='abc\r\nX-Injected: yes\r\n\r\nGET /smuggled HTTP/1.1'>")
        return self.reply(200, b"ok")

    # A site behind a login: a form with a CSRF token, a session cookie that is
    # only good for a number of requests, and a page that logs out.
    def do_app(self, word, h, hosts, body):
        cookies = dict(c.split("=", 1) for c in h.get("cookie", "").split("; ") if "=" in c)
        sessions = self.server.sessions
        if word == "login" and body:
            form = urllib.parse.parse_qs(body.decode())
            good = {"csrf": ["t&k<1>"], "user": ["ann"], "pass": ["p w&d"], "go": ["1"]}
            if cookies.get("pre") != "1" or form != good:
                return self.reply(200, b'<form><input type=password name=pass></form>')
            sid = f"s{len(sessions)}"
            sessions[sid] = self.server.session_length
            return self.reply(302, b"", extra=f"Set-Cookie: sid={sid}; HttpOnly\r\n"
                                              "Location: home\r\n".encode())
        left = sessions.get(cookies.get("sid"), 0)
        if word == "login" and left <= 0:
            return self.reply(200, b"""<!-- <form> --><form action="/search"><input name=q></form>
                <form method="POST"><input type=hidden name="csrf" value='t&amp;k&lt;1&gt;'>
                <input name=user><input type="password" name="pass">
                <input type=checkbox name=stay><button name=go value=1>In</button></form>""",
                extra=b"Set-Cookie: pre=1; Path=/\r\n")
        if left <= 0:
            return self.reply(302, b"", extra=b"Location: /app/login?next=x\r\n")
        sessions[cookies["sid"]] = 0 if word == "logout" else left - 1
        if word == "token":
            return self.reply(200, b'{"data": {"access_token": "abc\\/1", "n": 5}}')
        if word.startswith("no"):
            return self.reply(403, b"not for you")
        if word == "api":
            good = h.get("authorization") == "Bearer abc/1"
            return self.reply(200 if good else 403, b"api")
        return self.reply(200 if word in ("home", "login", "secret") else 404, b"app page")


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 256

    def __init__(self, tls=False, address="127.0.0.1"):
        if ":" in address:
            self.address_family = socket.AF_INET6
        self.refuse_tunnels = False
        self.log = []
        self.sessions = {}
        self.session_length = 10**9
        self.stop = threading.Event()
        self.tls = None
        if tls:
            self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self.tls.load_cert_chain(os.path.join(CERTS, "cert.pem"),
                                     os.path.join(CERTS, "key.pem"))
        super().__init__((address, 0), Handler)
        self.port = self.server_address[1]
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def finish_request(self, request, client_address):
        if not self.tls:
            super().finish_request(request, client_address)
            return
        with self.tls.wrap_socket(request, server_side=True) as wrapped:
            super().finish_request(wrapped, client_address)

    def handle_error(self, request, client_address):
        pass  # clients hang up on purpose in several tests

    def end(self):
        self.stop.set()
        self.shutdown()
        self.server_close()


class Result:
    def __init__(self, proc):
        self.code = proc.returncode
        self.stderr = proc.stderr
        self.events = [json.loads(l) for l in proc.stdout.splitlines() if l.startswith("{")]
        self.hits = {e["path"]: (e["status"], e["size"]) for e in self.events if e["t"] == "hit"}
        self.dropped = max([e.get("dropped", 0) for e in self.events], default=0)


class EngineTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory()
        cls.http = Server()
        cls.https = Server(tls=True)
        cls.base = f"http://127.0.0.1:{cls.http.port}"
        cls.tls_base = f"https://127.0.0.1:{cls.https.port}"

    @classmethod
    def tearDownClass(cls):
        cls.http.end()
        cls.https.end()
        cls.dir.cleanup()

    def setUp(self):
        self.http.log.clear()

    def wordlist(self, words):
        fd, path = tempfile.mkstemp(dir=self.dir.name)
        with os.fdopen(fd, "w") as f:
            f.write("".join(w + "\n" for w in words))
        return path

    def raw(self, *args, limit=30):
        try:
            return subprocess.run([FFIG, *args], capture_output=True, text=True, timeout=limit)
        except subprocess.TimeoutExpired:
            self.fail(f"ffig did not finish within {limit} s: {args}")

    def scan(self, url, words, *args, limit=30, code=0):
        res = Result(self.raw("-u", url, "-w", self.wordlist(words), "-l", *args, limit=limit))
        self.assertEqual(res.code, code, res.stderr)
        return res


class AutoFilter(EngineTest):
    def test_soft_404_is_hidden(self):
        for base in (self.base, self.tls_base):
            for extra in ([], ["-p", "16"]):
                with self.subTest(base=base, extra=extra):
                    res = self.scan(f"{base}/soft/FUZZ", WORDS, *extra)
                    self.assertEqual(list(res.hits), ["/soft/admin"])

    def test_chunked_soft_404_is_hidden(self):
        res = self.scan(f"{self.base}/softchunked/FUZZ", WORDS)
        self.assertEqual(list(res.hits), ["/softchunked/admin"])

    def test_probe_sends_user_headers(self):
        res = self.scan(f"{self.base}/login/FUZZ", WORDS, "-H", "Cookie: s=1")
        self.assertEqual(list(res.hits), ["/login/admin"])

    def test_page_that_repeats_the_path(self):
        words = [w * n for w in ("a", "bc") for n in (1, 7, 30, 60)] + ["admin", "with space"]
        for extra in ([], ["-R", "-D", "1"]):
            with self.subTest(extra=extra):
                res = self.scan(f"{self.base}/reflect/FUZZ", words, *extra)
                self.assertEqual(list(res.hits), ["/reflect/admin"])

    def test_page_that_repeats_the_body(self):
        res = self.scan(f"{self.base}/reflectform", ["a", "admin", "b" * 40],
                        "-X", "POST", "-d", "pw=FUZZ")
        self.assertEqual(list(res.hits), ["/reflectform [admin]"])

    def test_same_size_with_another_status_is_kept(self):
        res = self.scan(f"{self.base}/samesize/FUZZ", WORDS)
        self.assertEqual(list(res.hits), ["/samesize/admin"])

    def test_can_be_turned_off(self):
        res = self.scan(f"{self.base}/soft/FUZZ", WORDS, "-A")
        self.assertEqual(len(res.hits), len(WORDS))


class Requests(EngineTest):
    def test_odd_lengths_do_not_stall(self):
        words = ["-5", "3, 3", "99999999999999999999999", "3x", "3"]
        started = time.monotonic()
        res = self.scan(f"{self.base}/length/FUZZ", words, "-A", "-t", "1")
        self.assertEqual(len(res.hits), 5)
        self.assertLess(time.monotonic() - started, 5)

    def test_many_headers(self):
        self.assertEqual(list(self.scan(f"{self.base}/manyheaders/FUZZ", ["a"], "-A").hits), ["/manyheaders/a"])

    def test_virtual_hosts(self):
        res = self.scan(f"{self.base}/vhost", WORDS, "-H", "Host: FUZZ.test")
        self.assertEqual(list(res.hits), ["/vhost [admin]"])

    def test_host_header_has_the_port(self):
        self.scan(f"{self.base}/x/FUZZ", ["a"])
        for _, _, headers, _ in self.http.log:
            self.assertEqual([v for n, v in headers if n == "host"],
                             [f"127.0.0.1:{self.http.port}"])

    def test_body_fuzzing_names_the_word(self):
        res = self.scan(f"{self.base}/form", WORDS, "-X", "POST", "-d", "pw=FUZZ")
        self.assertEqual(list(res.hits), ["/form [admin]"])

    def test_mutators(self):
        for name, want in (("md5", hashlib.md5(b"hello").hexdigest()),
                           ("base64", base64.b64encode(b"hello").decode())):
            with self.subTest(name):
                self.http.log.clear()
                self.scan(f"{self.base}/x/FUZZ", ["hello"], "-M", name)
                self.assertIn(f"/x/{want}", [path for _, path, _, _ in self.http.log])

    def sent(self):
        return [path for _, path, _, _ in self.http.log]

    def test_words_are_encoded_in_the_path_only(self):
        self.scan(f"{self.base}/x/FUZZ", ["foo bar", "#c", "a%2Fb?q='1'", "caf\u00e9"], "-A",
                  "-H", "X-Word: FUZZ")
        self.assertEqual(sorted(self.sent()),
                         ["/x/%23c", "/x/a%2Fb?q='1'", "/x/caf%C3%A9", "/x/foo%20bar"])
        self.assertIn("foo bar", [v for _, _, h, _ in self.http.log for n, v in h if n == "x-word"])

    def test_redirects_are_resolved(self):
        for word in ("relative", "up", "host", "absolute"):
            with self.subTest(word):
                res = self.scan(f"{self.base}/redirect/FUZZ", [word], "-r", "-A")
                self.assertEqual(list(res.hits), ["/redirect/found"])

    def test_long_response_head(self):
        for extra in ([], ["-p", "4"]):
            with self.subTest(extra=extra):
                res = self.scan(f"{self.base}/longhead/FUZZ", ["a", "b", "c"], "-A", *extra)
                self.assertEqual(len(res.hits), 3)

    def test_ipv6(self):
        try:
            server = Server(address="::1")
        except OSError:
            self.skipTest("no IPv6 on this machine")
        try:
            res = self.scan(f"http://[::1]:{server.port}/soft/FUZZ", WORDS)
            self.assertEqual(list(res.hits), ["/soft/admin"])
            self.assertIn(("host", f"[::1]:{server.port}"), server.log[0][2])
        finally:
            server.end()

    def test_wordlist_lines(self):
        # Every position modulo the index stride, blank lines, CRLF, no final newline.
        path = self.wordlist([])
        with open(path, "wb") as f:
            f.write(b"\r\n".join(b"w%d%s" % (i, b"\r\n" * (i % 3)) for i in range(50)))
        renamed = path + ":with:colons"
        os.rename(path, renamed)
        self.raw("-u", f"{self.base}/x/FUZZ", "-w", renamed + ":FUZZ", "-A")
        self.assertEqual(sorted(self.sent()), sorted(f"/x/w{i}" for i in range(50)))

    def test_wordlist_from_a_pipe(self):
        subprocess.run([FFIG, "-u", f"{self.base}/x/FUZZ", "-w", "/dev/stdin", "-A"],
                       input=b"one\ntwo", capture_output=True, timeout=30)
        self.assertEqual(sorted(self.sent()), ["/x/one", "/x/two"])

    def test_size_ranges(self):
        for sizes, hits in (("0-9999999999", 1), ("1-2,5", 0)):
            with self.subTest(sizes):
                res = self.scan(f"{self.base}/soft/FUZZ", ["admin"], "-A", "-S", sizes)
                self.assertEqual(len(res.hits), hits)

    def test_awkward_responses(self):
        words = ["a", "big", "b", "chunked", "c", "close", "d", "nolength", "e"]
        want = {f"/awkward/{w}" for w in ("big", "chunked", "close", "nolength")}
        for base in (self.base, self.tls_base):
            for extra in ([], ["-p", "4"]):
                with self.subTest(base=base, extra=extra):
                    res = self.scan(f"{base}/awkward/FUZZ", words, "-t", "2", *extra)
                    self.assertEqual(set(res.hits), want)
                    self.assertEqual(res.dropped, 0)

    def test_every_word_is_accounted_for(self):
        words = [f"w{i}" for i in range(3000)]
        for depth in ("1", "16"):
            with self.subTest(depth=depth):
                res = self.scan(f"{self.base}/none/FUZZ", words, "-A", "-c", "404", "-p", depth)
                self.assertEqual(len(res.hits), len(words))


class Proxy(EngineTest):
    def setUp(self):
        super().setUp()
        self.https.log.clear()
        self.proxy = Server()
        self.addCleanup(self.proxy.end)

    def test_plain_http(self):
        res = self.scan(f"{self.base}/soft/FUZZ", ["a"], "-x", f"http://127.0.0.1:{self.proxy.port}/",
                        "-A", "-c", "404")
        self.assertEqual(list(res.hits), ["/soft/a"])
        self.assertEqual(self.proxy.log[0][1], f"{self.base}/soft/a")

    def test_https_uses_a_tunnel(self):
        for extra in ([], ["-p", "4"]):
            with self.subTest(extra=extra):
                res = self.scan(f"{self.tls_base}/soft/FUZZ", WORDS, *extra,
                                "-x", f"127.0.0.1:{self.proxy.port}")
                self.assertEqual(list(res.hits), ["/soft/admin"])
        self.assertEqual({(m, p) for m, p, _, _ in self.proxy.log},
                         {("CONNECT", f"127.0.0.1:{self.https.port}")})
        self.assertTrue(all(p.startswith("/soft/") for _, p, _, _ in self.https.log))

    def test_refused_tunnel_is_reported(self):
        self.proxy.refuse_tunnels = True
        res = self.scan(f"{self.tls_base}/soft/FUZZ", ["a"], "-x", f"127.0.0.1:{self.proxy.port}",
                        code=1)
        self.assertIn("407", " ".join(e["msg"] for e in res.events if e["t"] == "log"))


class Endings(EngineTest):
    def test_unreachable_target_is_an_error(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))  # bound but not listening
            res = self.scan(f"http://127.0.0.1:{s.getsockname()[1]}/FUZZ", ["a", "b"], code=1)
        self.assertEqual(res.dropped, 2)

    def test_interrupt_keeps_the_results(self):
        words = self.wordlist([f"w{i}" for i in range(5000)])
        for url in (self.base, self.tls_base):
            for live in ([], ["-l"]):
                with self.subTest(url=url, live=live):
                    proc = subprocess.Popen(
                        [FFIG, "-u", f"{url}/slow/FUZZ", "-w", words, "-t", "4", *live],
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                        preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL))
                    time.sleep(1.5)
                    proc.send_signal(signal.SIGINT)
                    out, _ = proc.communicate(timeout=5)
                    self.assertEqual(proc.returncode, 130)
                    if live:
                        last = json.loads(out.splitlines()[-1])
                        self.assertEqual(last["t"], "done")
                        self.assertLess(last["done"], 5000)
                    else:
                        self.assertIn('"name":"w1","is_hit":true', out)


class Recursion(EngineTest):
    WORDS = ["api", "v1", "deep", "users"]

    def paths(self):
        return {path for _, path, _, _ in self.http.log}

    def test_url_with_a_subdirectory(self):
        res = self.scan(f"{self.base}/tree/api/FUZZ", self.WORDS, "-R", "-D", "3")
        self.assertEqual(set(res.hits), {
            "/tree/api/v1", "/tree/api/v1/users", "/tree/api/v1/deep",
            "/tree/api/v1/deep/users"})
        self.assertFalse([p for p in self.paths() if p.startswith("/tree/api/tree")])

    def test_depth_counts_from_the_start_directory(self):
        res = self.scan(f"{self.base}/tree/api/FUZZ", self.WORDS, "-R", "-D", "1")
        self.assertEqual(set(res.hits), {
            "/tree/api/v1", "/tree/api/v1/users", "/tree/api/v1/deep"})

    def test_text_before_the_keyword(self):
        res = self.scan(f"{self.base}/tree/pre-FUZZ", self.WORDS, "-R", "-D", "1")
        self.assertEqual(set(res.hits), {"/tree/pre-api", "/tree/pre-api/pre-users"})

    def test_words_in_headers_stay_as_they_are(self):
        self.scan(f"{self.base}/tree/api/FUZZ", self.WORDS, "-R", "-D", "1", "-A",
                  "-H", "X-Word: FUZZ")
        sent = {v for _, _, headers, _ in self.http.log for n, v in headers if n == "x-word"}
        self.assertEqual(sent, set(self.WORDS))

    def test_redirects_to_one_place_do_not_loop(self):
        res = self.scan(f"{self.base}/loop/FUZZ", self.WORDS, "-R", "-D", "2", "-r", "-A")
        self.assertIn("/loop/private", res.hits)

    def test_listing_is_read_from_the_scanned_directory(self):
        res = self.scan(f"{self.base}/listing/FUZZ", self.WORDS)
        self.assertEqual(set(res.hits), {"/listing/notes.txt", "/listing/sub"})

    def test_links_from_listings_are_limited(self):
        res = self.scan(f"{self.base}/listings/FUZZ", ["x"], "-R")
        self.assertEqual(len(res.hits), 100_000)

    def test_listing_directories_are_scanned(self):
        res = self.scan(f"{self.base}/listing/FUZZ", ["deep"], "-R")
        self.assertEqual(set(res.hits), {"/listing/notes.txt", "/listing/sub", "/listing/sub/deep"})


class Login(EngineTest):
    def setUp(self):
        super().setUp()
        self.http.sessions.clear()
        self.http.session_length = 10**9
        self.form = ["-L", f"{self.base}/app/login", "-U", "ann:p w&d"]

    def test_form(self):
        for extra in ([], ["-p", "8"], ["-H", "Cookie: own=1"]):
            with self.subTest(extra=extra):
                res = self.scan(f"{self.base}/app/FUZZ", ["a", "secret", "b"], *self.form, *extra)
                self.assertEqual(list(res.hits), ["/app/secret"])

    def test_password_from_the_environment(self):
        with unittest.mock.patch.dict(os.environ, FFIG_PASSWORD="p w&d"):
            res = self.scan(f"{self.base}/app/FUZZ", ["secret"], *self.form[:2], "-U", "ann")
        self.assertEqual(list(res.hits), ["/app/secret"])

    def test_session_that_ends_is_renewed(self):
        words = [f"w{i}" for i in range(500)] + ["secret", "logout"]
        words[100:100] = ["logout"]
        self.http.session_length = 60
        for depth in ("1", "8"):
            with self.subTest(depth=depth):
                self.http.sessions.clear()
                res = self.scan(f"{self.base}/app/FUZZ", words, *self.form, "-A", "-p", depth,
                                "-t", "4", "-c", "200,302,404")
                self.assertEqual(len(res.hits), len(set(words)))
                self.assertEqual({s for s, _ in res.hits.values()}, {200, 404})
                self.assertGreater(len(self.http.sessions), 5)

    def test_pages_that_are_forbidden_anyway(self):
        words = [f"no{i}" for i in range(3000)] + ["secret"]
        for depth in ("1", "8"):
            with self.subTest(depth=depth):
                self.http.log.clear()
                res = self.scan(f"{self.base}/app/FUZZ", words, *self.form, "-A", "-p", depth, "-c", "200,403")
                self.assertEqual(len(res.hits), len(words))
                checks = sum(path == "/app/login" for _, path, _, _ in self.http.log)
                self.assertLess(checks, 200)

    def test_session_that_ends_between_forbidden_pages(self):
        words = [f"no{i}" for i in range(400)] + [f"w{i}" for i in range(400)] + ["secret"]
        self.http.session_length = 150
        res = self.scan(f"{self.base}/app/FUZZ", words, *self.form, "-A", "-c", "100-599")
        self.assertEqual({s for s, _ in res.hits.values()}, {200, 403, 404})
        self.assertEqual(len(res.hits), len(words))

    def test_values_are_encoded_for_the_body(self):
        value = 'a"b+c&\u00e9\U0001f600\n'
        steps = self.wordlist(["GET /tokens/json", "###",
                               "POST /tokens/a", "Content-Type: application/json", "", '{"t": "{{tok}}"}', "###",
                               "POST /tokens/b", "Content-Type: application/x-www-form-urlencoded", "",
                               "t={{tok}}&u=1"])
        self.scan(f"{self.base}/tokens/FUZZ", ["x"], "-q", steps, "-d", '{"s": "{{tok}}"}',
                  "-H", "Content-Type: application/json")
        sent = {path: body.decode() for _, path, _, body in self.http.log}
        self.assertEqual(json.loads(sent["/tokens/a"]), {"t": value})
        self.assertEqual(urllib.parse.parse_qs(sent["/tokens/b"]), {"t": [value], "u": ["1"]})
        self.assertEqual(json.loads(sent["/tokens/x"]), {"s": value})

    def test_value_cannot_add_headers_or_requests(self):
        steps = self.wordlist(["GET /tokens/meta"])
        self.scan(f"{self.base}/tokens/FUZZ", ["x", "y"], "-q", steps, "-H", "X-Tok: {{tok}}")
        self.assertNotIn("/smuggled", [path for _, path, _, _ in self.http.log])
        self.assertNotIn("x-injected", [n for _, _, headers, _ in self.http.log for n, _ in headers])
        self.assertTrue(any(v.startswith("abcX-Injected") for _, _, headers, _ in self.http.log for _, v in headers))

    def test_wrong_password_ends_the_scan(self):
        res = self.scan(f"{self.base}/app/FUZZ", ["a"], *self.form[:2], "-U", "ann:no", code=1)
        self.assertIn("Login failed", res.stderr)

    def test_steps(self):
        steps = self.wordlist(["GET /app/login", "", "###", "POST /app/login HTTP/1.1",
                               "Content-Type: application/x-www-form-urlencoded", "",
                               "csrf=t%26k%3C1%3E&user={{user}}&pass=p+w%26d&go=1",
                               "### now with the session", "GET /app/token"])
        res = self.scan(f"{self.base}/app/FUZZ", ["a", "api"], "-q", steps, "-U", "ann:x",
                        "-H", "Authorization: Bearer {{access_token}}")
        self.assertEqual(list(res.hits), ["/app/api"])

    def test_unknown_value_is_an_error(self):
        res = self.scan(f"{self.base}/app/FUZZ", ["a"], *self.form, "-d", "{{nope}}", code=1)
        self.assertIn("{{nope}}", res.stderr)


# Goes down for good at /boom<anything>, and at /fire once it has seen /load.
# /mute hangs up without a word, a quote in the path is a server error.
FRAGILE = """
import os, socket, sys, time
while True:
    try:
        s = socket.create_server(("127.0.0.1", int(sys.argv[1])))
        break
    except OSError:  # the one that is being replaced has not quite gone
        time.sleep(0.02)
loaded = False
while True:
    c, _ = s.accept()
    c.settimeout(5)
    f = c.makefile("rwb")
    try:
        while line := f.readline():
            path = line.split()[1].decode()
            while f.readline() not in (b"\\r\\n", b""):
                pass
            if "boom" in path or (loaded and "fire" in path):
                os._exit(1)
            loaded |= "load" in path
            if "mute" in path:
                break
            code = 500 if "'" in path else 200 if "good" in path else 404
            f.write(b"HTTP/1.1 %d X\\r\\nContent-Length: 2\\r\\nConnection: close\\r\\n\\r\\nhi" % code)
            f.flush()
            break
    except OSError:
        pass
    try:
        f.close()
    except OSError:
        pass
    c.close()
"""


class Crashes(EngineTest):
    def setUp(self):
        super().setUp()
        self.work = tempfile.mkdtemp(dir=self.dir.name)
        self.script = os.path.join(self.work, "fragile.py")
        with open(self.script, "w") as f:
            f.write(FRAGILE)
        pid = f"{self.work}/$FFIG_PORT.pid"
        self.reset = (f"test -e {pid} && kill -9 $(cat {pid}); "
                      f"python3 {self.script} $FFIG_PORT & echo $! > {pid}")
        self.triage = os.path.join(self.work, "triage")
        self.addCleanup(self.stop_all)

    def stop_all(self):
        for name in os.listdir(self.work):
            if name.endswith(".pid"):
                with open(os.path.join(self.work, name)) as f:
                    try:
                        os.kill(int(f.read()), signal.SIGKILL)
                    except ProcessLookupError:
                        pass

    def fragile(self):
        port = free_port()
        subprocess.run(["sh", "-c", self.reset], env={**os.environ, "FFIG_PORT": str(port)})
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", port), 1).close()
                return port
            except OSError:
                time.sleep(0.05)
        self.fail("the test server did not start")

    def crashes(self, res):
        return [e["msg"] for e in res.events if e["t"] == "crash"]

    def requests(self, name):
        """Request lines in a reproducer."""
        with open(os.path.join(self.triage, name)) as f:
            source = f.read()
        found = {}
        exec(source[:source.index("import socket")], found)
        return [r.split(b"\r\n")[0].decode() for r in found["REQUESTS"]]

    def test_scan_goes_on_after_a_crash(self):
        port = self.fragile()
        words = [f"w{i}" for i in range(300)] + ["good1", "good2"]
        words[150:150] = ["boom1", "good3"]
        words[250:250] = ["boom2"]
        # The server takes one client at a time, so 40 also checks that no
        # connection keeps it waiting.
        for connections, depth in (("8", "1"), ("8", "4"), ("40", "1")):
            with self.subTest(connections=connections, depth=depth):
                res = self.scan(f"http://127.0.0.1:{port}/FUZZ", words, "-K", self.reset, "-A",
                                "-c", "200,404", "-t", connections, "-p", depth)
                self.assertEqual(len(res.hits), len(words) - 2)
                self.assertEqual(res.dropped, 2)
                self.assertEqual(sorted(self.crashes(res)),
                                 ["The target went down: /boom1", "The target went down: /boom2"])

    def test_reproducer_is_shortened_and_works(self):
        port = self.fragile()
        res = self.scan(f"http://127.0.0.1:{port}/FUZZ", ["a", "xx-boom-yy", "b"], "-A",
                        "-K", self.reset, "-G", self.triage, "-H", "X-Useless: 1")
        self.assertEqual(self.requests("crash-001.py"), ["GET /boom HTTP/1.1"])
        path = os.path.join(self.triage, "crash-001.py")
        with open(path) as f:
            self.assertNotIn("X-Useless", f.read())
        self.assertIn("crash-001.py", self.crashes(res)[0])
        run = subprocess.run(["python3", path], capture_output=True, text=True, timeout=30)
        self.assertIn("NO, it is down", run.stdout, run.stderr)

    def test_crash_that_takes_two_requests(self):
        port = self.fragile()
        words = [f"w{i}" for i in range(100)]
        words[20:20] = ["load"]
        words[60:60] = ["fire"]
        self.scan(f"http://127.0.0.1:{port}/FUZZ", words, "-A", "-K", self.reset,
                  "-G", self.triage, "-t", "2", limit=60)
        self.assertEqual(self.requests("crash-001.py"),
                         ["GET /load HTTP/1.1", "GET /fire HTTP/1.1"])

    def test_silence_and_server_errors(self):
        port = self.fragile()
        res = self.scan(f"http://127.0.0.1:{port}/FUZZ", ["a", "mute", "it's", "that's"],
                        "-A", "-G", self.triage)
        self.assertEqual(self.requests("crash-001.py"), ["GET /mute HTTP/1.1"])
        self.assertEqual(self.requests("crash-002.py"), ["GET /' HTTP/1.1"])
        self.assertEqual(len(self.crashes(res)), 2)  # both quotes are one bug

    def test_copies_share_the_work(self):
        ports = [self.fragile() for _ in range(3)]
        words = [f"w{i}" for i in range(900)] + ["good"]
        words[450:450] = ["boom"]
        report = os.path.join(self.work, "report.html")
        copies = [a for p in ports[1:] for a in ("-C", f"127.0.0.1:{p}")]
        res = self.scan(f"http://127.0.0.1:{ports[0]}/FUZZ", words, *copies, "-A", "-t", "9",
                        "-K", self.reset, "-c", "200,404", "-o", report)
        self.assertEqual(len(res.hits), len(words) - 1)
        with open(report) as f:
            text = f.read()
        self.assertIn("The target went down", text)
        self.assertEqual(text.count("<th>Copy</th>"), 2)

    def test_copy_that_stays_down(self):
        ports = [self.fragile() for _ in range(2)]
        words = [f"w{i}" for i in range(400)]
        words[200:200] = ["boom"]
        reset = f"test $FFIG_PORT = {ports[0]} || exit 0; {self.reset}"
        res = self.scan(f"http://127.0.0.1:{ports[0]}/FUZZ", words, "-C", f"127.0.0.1:{ports[1]}",
                        "-A", "-K", reset, "-c", "200,404", "-t", "4", "-T", "2", limit=60)
        self.assertEqual(len(res.hits), len(words) - 1)

    def test_target_that_stays_down_ends_the_scan(self):
        port = self.fragile()
        res = self.scan(f"http://127.0.0.1:{port}/FUZZ", ["boom"] + ["a"] * 200, "-A", "-t", "2",
                        "-K", "false", "-T", "1", code=1)
        self.assertIn("did not come back", res.stderr)


class Report(EngineTest):
    def test_failed_scan_leaves_the_last_report_alone(self):
        path = os.path.join(self.dir.name, "old.html")
        with open(path, "w") as f:
            f.write("the last report")
        self.scan(f"{self.base}/app/FUZZ", ["a"], "-L", f"{self.base}/soft/x", "-U", "a:b", "-o", path, code=1)
        with open(path) as f:
            self.assertEqual(f.read(), "the last report")

    def test_report(self):
        path = os.path.join(self.dir.name, "report.html")
        words = WORDS + ["<b>"]
        for live in ([], ["-l"]):
            with self.subTest(live=live):
                run = self.raw("-u", f"{self.base}/soft/FUZZ", "-w", self.wordlist(words), *live,
                               "-o", path, "-H", "Authorization: Bearer hunter2", "-H", "X-W: FUZZ")
                self.assertEqual(run.returncode, 0, run.stderr)
                with open(path) as f:
                    text = f.read()
                self.assertIn("every request was answered", text)
                self.assertIn("<th>Requests answered</th><td>6</td>", text)
                self.assertIn("<code>/soft/admin</code>", text)
                self.assertIn("X-W: FUZZ", text)
                self.assertNotIn("hunter2", text)
                self.assertNotIn("<b>", text)

    def test_unwritable_report_is_refused_at_once(self):
        res = self.scan(f"{self.base}/soft/FUZZ", ["a"], "-o", "/does/not/exist.html", code=1)
        self.assertIn("Cannot write", res.stderr)
        self.assertEqual(self.http.log, [])


class Timeouts(EngineTest):
    def test_silent_server(self):
        res = self.scan(f"{self.base}/silent/FUZZ", ["a"], "-T", "1", limit=20, code=1)
        self.assertEqual(res.dropped, 1)
        self.assertEqual(res.hits, {})

    def test_silent_tls_handshake(self):
        with socket.create_server(("127.0.0.1", 0)) as s:
            for extra in ([], ["--http2"]):
                self.scan(f"https://127.0.0.1:{s.getsockname()[1]}/FUZZ", ["a"], "-T", "1",
                          *extra, limit=20, code=1)

    def test_trickling_bodies_are_still_reported(self):
        for extra in ([], ["-p", "4"]):
            with self.subTest(extra=extra):
                res = self.scan(f"{self.base}/drip/FUZZ", ["a", "endless", "slow", "b"],
                                "-T", "1", *extra, limit=20)
                self.assertEqual(set(res.hits), {"/drip/endless", "/drip/slow"})
                self.assertGreater(res.hits["/drip/slow"][1], 5000)  # the announced size
                self.assertEqual(res.dropped, 0)

    def test_trickling_headers(self):
        res = self.scan(f"{self.base}/drip/FUZZ", ["headers"], "-T", "1", limit=20, code=1)
        self.assertEqual(res.dropped, 1)


class Arguments(EngineTest):
    def test_broken_address(self):
        run = self.raw("-u", "http://[::1/FUZZ", "-w", self.wordlist(["a"]))
        self.assertEqual(run.returncode, 1)
        self.assertIn("Missing ]", run.stderr)

    def test_bad_values_are_refused(self):
        url = f"{self.base}/FUZZ"
        words = self.wordlist(["a"])
        cases = {
            "threads text": ["-t", "abc"], "threads zero": ["-t", "0"],
            "threads trailing": ["-t", "4x"], "timeout zero": ["-T", "0"],
            "pipeline": ["-p", "no"], "depth": ["-D", "-1"],
            "mode": ["-m", "clusterbom"], "mutator": ["-M", "md55"],
            "codes": ["-c", "200,abc"], "range": ["-S", "9-1"],
            "socks proxy": ["-x", "socks5://127.0.0.1:1"],
            "missing wordlist": ["-w", "/does/not/exist"],
            "empty wordlist": ["-w", self.wordlist([])],
            "unused keyword": ["-w", words + ":OTHER"],
            "login on another host": ["-L", "http://other.test/login", "-U", "a:b"],
            "missing steps": ["-q", "/does/not/exist"],
            "copies over http2": ["-C", "127.0.0.1:1", "-2"],
        }
        for name, extra in cases.items():
            with self.subTest(name):
                proc = self.raw("-u", url, "-w", words, *extra)
                self.assertEqual(proc.returncode, 1, proc.stderr)
                self.assertTrue(proc.stderr.strip())
                self.assertNotIn("Complete", proc.stdout)


NGINX = """
daemon off; pid {dir}/nginx.pid; error_log {dir}/error.log; worker_processes 1;
events {{ worker_connections 512; }}
http {{
  access_log off;
  client_body_temp_path {dir}/b; proxy_temp_path {dir}/p; fastcgi_temp_path {dir}/f;
  uwsgi_temp_path {dir}/u; scgi_temp_path {dir}/s;
  server {{
    listen 127.0.0.1:{h2c} http2;
    listen 127.0.0.1:{h2} ssl http2;
    ssl_certificate {certs}/cert.pem; ssl_certificate_key {certs}/key.pem;
    location / {{
      proxy_pass http://127.0.0.1:{backend}; proxy_http_version 1.1;
      proxy_buffering off; proxy_set_header Host $http_host; proxy_read_timeout 60s;
    }}
  }}
  server {{ listen 127.0.0.1:{h2c}; server_name admin.test; return 200 "the admin site"; }}
}}
"""


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Http2Resets(EngineTest):
    def test_stream_without_an_answer_is_not_a_hit(self):
        def frame(kind, flags, stream, payload=b""):
            return len(payload).to_bytes(3, "big") + bytes([kind, flags]) + stream.to_bytes(4, "big") + payload

        def serve(conn):
            with conn, conn.makefile("rb") as f:
                f.read(24)
                conn.sendall(frame(4, 0, 0))
                while head := f.read(9):
                    f.read(int.from_bytes(head[:3], "big"))
                    if head[3] == 4 and not head[4]:
                        conn.sendall(frame(4, 1, 0))
                    elif head[3] == 1:  # RST_STREAM without an error
                        conn.sendall(frame(3, 0, int.from_bytes(head[5:], "big"), bytes(4)))

        listener = socket.create_server(("127.0.0.1", 0), backlog=64)
        self.addCleanup(listener.close)

        def accept():
            while True:
                try:
                    conn, _ = listener.accept()
                except OSError:
                    return
                threading.Thread(target=serve, args=(conn,), daemon=True).start()
        threading.Thread(target=accept, daemon=True).start()
        res = self.raw("-u", f"http://127.0.0.1:{listener.getsockname()[1]}/FUZZ", "-w",
                       self.wordlist([f"w{i}" for i in range(50)]), "-l", "-2", "-A", "-c", "0-999")
        last = json.loads(res.stdout.splitlines()[-1])
        self.assertEqual((last["hits"], last["dropped"]), (0, 50))


@unittest.skipUnless(shutil.which("nginx") or os.environ.get("FFIG_REQUIRE_NGINX"),
                     "nginx is not installed")
class Http2(EngineTest):
    """nginx speaks HTTP/2 to ffig and passes requests on to Handler."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        h2c, h2 = free_port(), free_port()
        conf = os.path.join(cls.dir.name, "nginx.conf")
        with open(conf, "w") as f:
            f.write(NGINX.format(dir=cls.dir.name, certs=CERTS, h2c=h2c, h2=h2,
                                 backend=cls.http.port))
        cls.nginx = subprocess.Popen(["nginx", "-c", conf], stderr=subprocess.DEVNULL)
        cls.bases = (f"http://127.0.0.1:{h2c}", f"https://127.0.0.1:{h2}")
        for port in (h2c, h2):
            for _ in range(100):
                try:
                    socket.create_connection(("127.0.0.1", port), 1).close()
                    break
                except OSError:
                    time.sleep(0.05)
            else:
                raise RuntimeError("nginx did not start")

    @classmethod
    def tearDownClass(cls):
        cls.nginx.terminate()
        cls.nginx.wait()
        super().tearDownClass()

    def scan_h2(self, base, *args, **kw):
        res = self.scan(*args, "--http2", **kw)
        self.assertNotIn("using HTTP/1.1", res.stderr)
        return res

    def test_soft_404_is_hidden(self):
        for base in self.bases:
            with self.subTest(base=base):
                res = self.scan_h2(base, f"{base}/soft/FUZZ", WORDS)
                self.assertEqual(res.hits, {"/soft/admin": (200, len(b"the admin page"))})

    def test_session_that_ends_is_renewed(self):
        words = [f"no{i}" for i in range(200)] + [f"w{i}" for i in range(200)] + ["logout", "secret"]
        for base in self.bases:
            with self.subTest(base=base):
                self.http.sessions.clear()
                self.http.session_length = 60
                self.addCleanup(setattr, self.http, "session_length", 10**9)
                res = self.scan_h2(base, f"{base}/app/FUZZ", words, "-A", "-c", "100-599",
                                   "-L", f"{base}/app/login", "-U", "ann:p w&d")
                self.assertEqual({s for s, _ in res.hits.values()}, {200, 403, 404})
                self.assertEqual(len(res.hits), len(words))

    def test_probe_sends_headers_and_body(self):
        for base in self.bases:
            with self.subTest(base=base):
                res = self.scan_h2(base, f"{base}/form", WORDS, "-X", "POST", "-d", "pw=FUZZ")
                self.assertEqual(list(res.hits), ["/form [admin]"])
                res = self.scan_h2(base, f"{base}/login/FUZZ", WORDS, "-H", "Cookie: s=1")
                self.assertEqual(list(res.hits), ["/login/admin"])

    def test_relative_redirect(self):
        base = self.bases[1]
        res = self.scan_h2(base, f"{base}/redirect/FUZZ", ["relative"], "-r", "-A")
        self.assertEqual(list(res.hits), ["/redirect/found"])

    def test_awkward_responses(self):
        for base in self.bases:
            with self.subTest(base=base):
                res = self.scan_h2(base, f"{base}/awkward/FUZZ",
                                   ["a", "big", "chunked", "close", "nolength"])
                self.assertEqual(res.hits, {
                    "/awkward/big": (200, len(BIG)), "/awkward/chunked": (200, 5),
                    "/awkward/close": (200, 3), "/awkward/nolength": (200, 13)})

    def test_virtual_hosts(self):
        base = self.bases[0]
        res = self.scan_h2(base, f"{base}/none", WORDS, "-H", "Host: FUZZ.test", "-t", "1")
        self.assertEqual(res.hits, {"/none [admin]": (200, len(b"the admin site"))})

    def test_session_that_ends_is_renewed(self):
        words = [f"w{i}" for i in range(300)] + ["secret"]
        base = self.bases[1]  # logging in takes HTTP/1.1, the h2c port has none
        self.http.session_length = 60
        res = self.scan_h2(base, f"{base}/app/FUZZ", words, "-A", "-L", "/app/login",
                           "-U", "ann:p w&d", "-t", "2", "-p", "10", "-c", "200,302,404")
        self.assertEqual(len(res.hits), len(words))
        self.assertEqual({s for s, _ in res.hits.values()}, {200, 404})

    def test_trickling_bodies_are_still_reported(self):
        for base in self.bases:
            with self.subTest(base=base):
                res = self.scan_h2(base, f"{base}/drip/FUZZ", ["a", "endless", "slow", "b"],
                                   "-T", "1", "-A", "-t", "2", limit=20)
                self.assertEqual(set(res.hits), {"/drip/endless", "/drip/slow"})
                self.assertEqual(res.hits["/drip/slow"], (200, 5000))
                self.assertEqual(res.dropped, 0)

    def test_silent_backend(self):
        base = self.bases[1]
        res = self.scan_h2(base, f"{base}/silent/FUZZ", ["a", "b"], "-T", "1", limit=20, code=1)
        self.assertEqual(res.dropped, 2)

    def test_every_word_is_accounted_for(self):
        # More requests than nginx allows on one connection (1000), so this
        # covers GOAWAY and reconnecting as well.
        words = [f"w{i}" for i in range(3000)]
        base = self.bases[1]
        res = self.scan_h2(base, f"{base}/none/FUZZ", words, "-A", "-c", "404", "-t", "2")
        self.assertEqual(len(res.hits), len(words))


if __name__ == "__main__":
    unittest.main()
