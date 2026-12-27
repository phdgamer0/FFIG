#!/usr/bin/env python3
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
import socket
import socketserver
import ssl
import subprocess
import tempfile
import threading
import time
import unittest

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
        self.close = h.get("connection", "").lower() == "close"
        hosts = [v for n, v in headers if n == "host"]
        area, _, word = path.lstrip("/").partition("/")
        return getattr(self, "do_" + area, self.do_default)(word, h, hosts, body)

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
                                   b'</a><a href="notes.txt">n</a>')
        return self.reply(404, b"not found")


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 256

    def __init__(self, tls=False):
        self.log = []
        self.stop = threading.Event()
        self.tls = None
        if tls:
            self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self.tls.load_cert_chain(os.path.join(CERTS, "cert.pem"),
                                     os.path.join(CERTS, "key.pem"))
        super().__init__(("127.0.0.1", 0), Handler)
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

    def scan(self, url, words, *args, limit=30):
        res = Result(self.raw("-u", url, "-w", self.wordlist(words), "-l", *args, limit=limit))
        self.assertEqual(res.code, 0, res.stderr)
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

    def test_same_size_with_another_status_is_kept(self):
        res = self.scan(f"{self.base}/samesize/FUZZ", WORDS)
        self.assertEqual(list(res.hits), ["/samesize/admin"])

    def test_can_be_turned_off(self):
        res = self.scan(f"{self.base}/soft/FUZZ", WORDS, "-A")
        self.assertEqual(len(res.hits), len(WORDS))


class Requests(EngineTest):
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
        self.assertEqual(set(res.hits), {"/listing/notes.txt"})


class Timeouts(EngineTest):
    def test_silent_server(self):
        res = self.scan(f"{self.base}/silent/FUZZ", ["a"], "-T", "1", limit=20)
        self.assertEqual(res.dropped, 1)
        self.assertEqual(res.hits, {})

    def test_silent_tls_handshake(self):
        with socket.create_server(("127.0.0.1", 0)) as s:
            for extra in ([], ["--http2"]):
                self.scan(f"https://127.0.0.1:{s.getsockname()[1]}/FUZZ", ["a"], "-T", "1",
                          *extra, limit=20)

    def test_trickling_bodies_are_still_reported(self):
        for extra in ([], ["-p", "4"]):
            with self.subTest(extra=extra):
                res = self.scan(f"{self.base}/drip/FUZZ", ["a", "endless", "slow", "b"],
                                "-T", "1", *extra, limit=20)
                self.assertEqual(set(res.hits), {"/drip/endless", "/drip/slow"})
                self.assertGreater(res.hits["/drip/slow"][1], 5000)  # the announced size
                self.assertEqual(res.dropped, 0)

    def test_trickling_headers(self):
        res = self.scan(f"{self.base}/drip/FUZZ", ["headers"], "-T", "1", limit=20)
        self.assertEqual(res.dropped, 1)


class Arguments(EngineTest):
    def test_bad_values_are_refused(self):
        url = f"{self.base}/FUZZ"
        words = self.wordlist(["a"])
        cases = {
            "threads text": ["-t", "abc"], "threads zero": ["-t", "0"],
            "threads trailing": ["-t", "4x"], "timeout zero": ["-T", "0"],
            "pipeline": ["-p", "no"], "depth": ["-D", "-1"],
            "mode": ["-m", "clusterbom"], "mutator": ["-M", "md55"],
            "codes": ["-c", "200,abc"], "range": ["-S", "9-1"],
            "missing wordlist": ["-w", "/does/not/exist"],
            "empty wordlist": ["-w", self.wordlist([])],
            "unused keyword": ["-w", words + ":OTHER"],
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
        # Over cleartext the probe speaks HTTP/1.1, which an h2-only port
        # refuses, so the filter is only expected to work over TLS.
        base = self.bases[1]
        res = self.scan_h2(base, f"{base}/soft/FUZZ", WORDS)
        self.assertEqual(res.hits, {"/soft/admin": (200, len(b"the admin page"))})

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
        res = self.scan_h2(base, f"{base}/silent/FUZZ", ["a", "b"], "-T", "1", limit=20)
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
