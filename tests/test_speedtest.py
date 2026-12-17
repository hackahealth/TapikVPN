"""Phase 3: speed test (1 vs N streams, adaptive upload, through SOCKS5) against loopback servers."""
import os
import socket
import struct
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from tapik_bridge.diagnose import run, speedtest, verdict  # noqa: E402


class ShapedHTTP:
    """HTTP server: GET sends `rate` bytes/s per connection (per-flow shaping); POST reads the body."""

    def __init__(self, rate=400_000, body=2_000_000):
        self.rate, self.body = rate, body
        self.uploaded = 0
        self.posts = []
        self.lock = threading.Lock()
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(32)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn):
        try:
            buf = b""
            while b"\r\n\r\n" not in buf:
                part = conn.recv(4096)
                if not part:
                    return
                buf += part
            head, _, rest = buf.partition(b"\r\n\r\n")
            line = head.split(b"\r\n")[0]
            if line.startswith(b"POST"):
                size = int([h for h in head.split(b"\r\n") if h.lower().startswith(b"content-length")][0].split(b":")[1])
                got = len(rest)
                while got < size:
                    part = conn.recv(65536)
                    if not part:
                        return
                    got += len(part)
                with self.lock:
                    self.uploaded += got
                    self.posts.append(size)
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                return
            if b"/missing" in line:
                conn.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                return
            conn.sendall(f"HTTP/1.1 200 OK\r\nContent-Length: {self.body}\r\nConnection: close\r\n\r\n".encode())
            sent, block, tick = 0, 8192, time.monotonic()
            while sent < self.body:
                conn.sendall(b"x" * block)
                sent += block
                ahead = sent / self.rate - (time.monotonic() - tick)
                if ahead > 0:
                    time.sleep(ahead)
        except OSError:
            pass
        finally:
            conn.close()

    def url(self, path="/file"):
        return f"http://127.0.0.1:{self.port}{path}"

    def close(self):
        self.sock.close()


class Socks5Server:
    """Minimal SOCKS5 CONNECT server with optional username/password."""

    def __init__(self, user=None, password=None):
        self.user, self.password = user, password
        self.connects = []
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(32)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    @staticmethod
    def _exact(conn, n):
        data = b""
        while len(data) < n:
            part = conn.recv(n - len(data))
            if not part:
                raise ConnectionError
            data += part
        return data

    def _serve(self, conn):
        try:
            _, n = self._exact(conn, 2)
            methods = self._exact(conn, n)
            if self.user is not None:
                if 2 not in methods:
                    conn.sendall(b"\x05\xff")
                    return
                conn.sendall(b"\x05\x02")
                self._exact(conn, 1)
                user = self._exact(conn, self._exact(conn, 1)[0]).decode()
                pw = self._exact(conn, self._exact(conn, 1)[0]).decode()
                ok = user == self.user and pw == self.password
                conn.sendall(b"\x01" + (b"\x00" if ok else b"\x01"))
                if not ok:
                    return
            else:
                conn.sendall(b"\x05\x00")
            _, cmd, _, atyp = self._exact(conn, 4)
            if atyp == 3:
                host = self._exact(conn, self._exact(conn, 1)[0]).decode()
            elif atyp == 1:
                host = socket.inet_ntoa(self._exact(conn, 4))
            else:
                return
            port = struct.unpack("!H", self._exact(conn, 2))[0]
            self.connects.append((host, port))
            up = socket.create_connection((host, port), 3)
            conn.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
            threading.Thread(target=self._pipe, args=(up, conn), daemon=True).start()
            self._pipe(conn, up)
        except OSError:
            conn.close()

    @staticmethod
    def _pipe(a, b):
        try:
            while True:
                data = a.recv(65536)
                if not data:
                    break
                b.sendall(data)
        except OSError:
            pass
        finally:
            for s in (a, b):
                try:
                    s.close()
                except OSError:
                    pass

    def close(self):
        self.sock.close()


class SpeedTest(unittest.TestCase):
    def setUp(self):
        self.http = ShapedHTTP(rate=400_000)
        self.addCleanup(self.http.close)

    def test_single_vs_multi_detects_per_flow_shaping(self):
        raw = speedtest.Direct()
        one = speedtest.download(raw, self.http.url(), streams=1, seconds=1.2)
        four = speedtest.download(raw, self.http.url(), streams=4, seconds=1.2)
        self.assertTrue(one["ok"] and four["ok"], (one, four))
        self.assertAlmostEqual(one["mbps"], 3.2, delta=1.2)       # 400 kB/s = 3.2 Mbit/s
        self.assertGreater(four["mbps"], one["mbps"] * 2.5)
        self.assertTrue(speedtest.per_flow_throttled(one, four))

    def test_unshaped_link_is_not_flagged(self):
        self.assertFalse(speedtest.per_flow_throttled({"ok": True, "mbps": 50.0}, {"ok": True, "mbps": 60.0}))
        self.assertFalse(speedtest.per_flow_throttled({"ok": False, "mbps": 0}, {"ok": True, "mbps": 60.0}))

    def test_download_restarts_when_body_ends_and_reports_http_errors(self):
        small = ShapedHTTP(rate=50_000_000, body=20_000)
        self.addCleanup(small.close)
        r = speedtest.download(speedtest.Direct(), small.url(), streams=1, seconds=0.5)
        self.assertGreater(r["bytes"], 20_000 * 3)                  # fetched again after each body
        bad = speedtest.download(speedtest.Direct(), self.http.url("/missing"), seconds=0.5)
        self.assertFalse(bad["ok"])
        self.assertEqual(bad["error"], "HTTP 404")

    def test_unreachable_target(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        r = speedtest.download(speedtest.Direct(), f"http://127.0.0.1:{port}/x", seconds=0.3, timeout=1)
        self.assertFalse(r["ok"])
        self.assertIn("ConnectionRefused", r["error"])

    def test_adaptive_upload_grows_the_request(self):
        r = speedtest.upload(speedtest.Direct(), self.http.url("/up"), seconds=1.0, start_size=16 * 1024)
        self.assertTrue(r["ok"], r)
        self.assertGreater(r["requests"], 2)
        self.assertGreater(self.http.posts[-1], self.http.posts[0])  # doubled while requests were fast
        self.assertGreater(r["mbps"], 0)

    def test_through_socks5_with_login(self):
        proxy = Socks5Server("u1", "p@ss")
        self.addCleanup(proxy.close)
        conn = speedtest.Socks5.from_url(f"socks5://u1:p%40ss@127.0.0.1:{proxy.port}")
        r = speedtest.download(conn, self.http.url(), seconds=0.6)
        self.assertTrue(r["ok"], r)
        self.assertEqual(proxy.connects[0], ("127.0.0.1", self.http.port))
        wrong = speedtest.Socks5("127.0.0.1", proxy.port, "u1", "bad")
        self.assertIn("login failed", speedtest.download(wrong, self.http.url(), seconds=0.3)["error"])
        with self.assertRaises(ValueError):
            speedtest.Socks5.from_url("http://127.0.0.1:1")

    def test_doctor_speed_group_and_verdict(self):
        proxy = Socks5Server()
        self.addCleanup(proxy.close)
        targets = {"speed": {"seconds": 0.6, "warmup": 0.1, "streams": 3, "min_ok_mbps": 1.0,
                             "domestic": {"label": "Domestic", "url": self.http.url()},
                             "foreign": {"label": "Foreign", "url": self.http.url()},
                             "upload": {"url": self.http.url("/up")}}}
        report = run(groups=["speed"], targets=targets, proxy=speedtest.Socks5("127.0.0.1", proxy.port))
        ids = {c["id"]: c for c in report["checks"]}
        self.assertEqual(set(ids), {"speed_domestic", "speed_foreign", "speed_bridge"})
        self.assertTrue(ids["speed_foreign"]["data"]["throttled"])
        self.assertEqual(ids["speed_foreign"]["status"], "warn")
        self.assertIn("upload", ids["speed_foreign"]["summary"])
        self.assertIn("via Tapik", ids["speed_bridge"]["summary"])
        self.assertTrue(report["verdict"]["advice"]["parallel_connections"])
        self.assertTrue(report["verdict"]["speed"]["per_flow_throttled"])


class BottleneckTest(unittest.TestCase):
    @staticmethod
    def report(dom, ext, via=None):
        def row(cid, mbps):
            return {"id": cid, "group": "speed", "status": "ok", "summary": "", "hint_en": "", "hint_fa": "",
                    "data": {"single": {"ok": mbps is not None, "mbps": mbps or 0}, "multi": {"ok": False},
                             "throttled": False}}
        checks = [row("speed_domestic", dom), row("speed_foreign", ext)]
        if via is not None:
            checks.append(row("speed_bridge", via))
        return {"groups": ["speed"], "checks": checks}

    def test_bridge_is_the_bottleneck(self):
        s = verdict.speed_summary(self.report(40, 20, 3))
        self.assertEqual(s["bottleneck"], "bridge")
        self.assertIn("بریج", " ".join(verdict.build(self.report(40, 20, 3))["findings_fa"]))

    def test_international_is_the_bottleneck(self):
        self.assertEqual(verdict.speed_summary(self.report(40, 5))["bottleneck"], "international")

    def test_balanced(self):
        self.assertIsNone(verdict.speed_summary(self.report(40, 30, 25))["bottleneck"])
        self.assertEqual(verdict.speed_summary({"groups": [], "checks": []}), {})


if __name__ == "__main__":
    unittest.main()
