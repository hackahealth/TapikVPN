"""Update downloads that survive filtering (roadmap phase 9): stalls, resets, resume, last-good mirror, pins.

Local HTTP servers play the mirrors; nothing leaves the machine.
"""
import hashlib
import http.server
import json
import os
import socket
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from tapik_bridge import github_update as gu

BODY = os.urandom(300 * 1024)
SHA = hashlib.sha256(BODY).hexdigest()
MANIFEST = {"version": "9.9.9", "files": {"server": {"name": "tapik.zip", "sha256": SHA, "size": len(BODY)}}}


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def do_GET(self):
        srv = self.server
        srv.hits.append((self.path, self.headers.get("Range")))
        mode = srv.mode
        if mode == "hang":
            time.sleep(3)
            return
        if self.path.startswith("/d/latest.json"):
            body = json.dumps(MANIFEST).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if mode == "close-body-hang":
                time.sleep(3)
                return
            self.wfile.write(body)
            return
        if mode == "redirect":
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{srv.target}/d/tapik.zip")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        start = 0
        rng = self.headers.get("Range")
        if rng and mode != "norange":
            start = int(rng.split("=")[1].split("-")[0])
            self.send_response(206)
            self.send_header("Content-Range", f"bytes {start}-{len(BODY) - 1}/{len(BODY)}")
        else:
            self.send_response(200)
        data = BODY[start:]
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if mode == "reset":
            self.wfile.write(data[:100 * 1024])
            self.wfile.flush()
            self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\x01\x00\x00\x00\x00\x00\x00\x00")
            self.connection.close()
            return
        if mode == "slow":
            self.wfile.write(data[:64 * 1024])
            self.wfile.flush()
            for i in range(64 * 1024, len(data), 512):
                if srv.stop.is_set():
                    return
                try:
                    self.wfile.write(data[i:i + 512])
                    self.wfile.flush()
                except OSError:
                    return
                time.sleep(0.05)
            return
        if mode == "corrupt":
            data = bytes(len(data))
        self.wfile.write(data)


class CloseHandler(Handler):
    protocol_version = "HTTP/1.0"


def serve(mode):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), CloseHandler if mode.startswith("close") else Handler)
    srv.mode, srv.hits, srv.stop, srv.daemon_threads = mode, [], threading.Event(), True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}/d/"


class UpdateTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state = os.path.join(self.tmp.name, "state.json")
        self.servers = []
        p = patch.multiple(gu, CONNECT_TIMEOUT=1.0, FIRST_BYTE_TIMEOUT=1.0, READ_TIMEOUT=1.0)
        p.start()
        self.addCleanup(p.stop)

    def tearDown(self):
        for srv in self.servers:
            srv.stop.set()
            srv.shutdown()
            srv.server_close()
        self.tmp.cleanup()

    def mirror(self, mode):
        srv, url = serve(mode)
        self.servers.append(srv)
        return srv, url

    def download(self, mirrors, **kw):
        manifest = dict(MANIFEST, _base=mirrors[0])
        return gu.download(manifest, MANIFEST["files"]["server"], os.path.join(self.tmp.name, "out"),
                           mirrors=mirrors, state_path=self.state, **kw)

    def test_reset_mirror_resumed_on_next(self):
        bad, bad_url = self.mirror("reset")
        good, good_url = self.mirror("ok")
        path = self.download([bad_url, good_url])
        with open(path, "rb") as f:
            self.assertEqual(f.read(), BODY)
        rng = [r for p, r in good.hits if p.endswith("tapik.zip")]
        self.assertTrue(rng[0] and rng[0].startswith("bytes=") and rng[0] != "bytes=0-", rng)
        state = gu.load_state(self.state)
        self.assertEqual(state["mirror"], good_url)
        self.assertEqual(state["pins"], {"127.0.0.1": "127.0.0.1"})

    def test_stalled_mirror_left(self):
        slow, slow_url = self.mirror("slow")
        good, good_url = self.mirror("ok")
        started = time.monotonic()
        path = self.download([slow_url, good_url], stall_window=0.5, stall_rate=50 * 1024)
        self.assertLess(time.monotonic() - started, 5)
        with open(path, "rb") as f:
            self.assertEqual(hashlib.sha256(f.read()).hexdigest(), SHA)
        self.assertTrue(any(r for p, r in good.hits))           # continued, not restarted

    def test_hanging_mirror_times_out_fast(self):
        hang, hang_url = self.mirror("hang")
        good, good_url = self.mirror("ok")
        started = time.monotonic()
        self.download([hang_url, good_url])
        self.assertLess(time.monotonic() - started, 3)

    def test_no_range_support_restarts_and_bad_hash_rejected(self):
        bad, bad_url = self.mirror("reset")
        norange, norange_url = self.mirror("norange")
        path = self.download([bad_url, norange_url])
        with open(path, "rb") as f:
            self.assertEqual(f.read(), BODY)
        corrupt, corrupt_url = self.mirror("corrupt")
        with self.assertRaises(gu.UpdateError) as ctx:
            self.download([corrupt_url])
        self.assertIn("SHA-256", str(ctx.exception))
        self.assertFalse(os.path.exists(os.path.join(self.tmp.name, "out", "tapik.zip.part")))

    def test_redirect_followed(self):
        good, good_url = self.mirror("ok")
        redir, redir_url = self.mirror("redirect")
        redir.target = good.server_address[1]
        self.download([redir_url])
        self.assertTrue(good.hits)

    def test_through_proxy_no_pin(self):
        proxy, _ = self.mirror("ok")
        with patch.object(gu, "_proxy_for", lambda scheme, host: ("127.0.0.1", proxy.server_address[1])):
            self.download(["http://mirror.invalid/d/"])
        self.assertEqual(proxy.hits[0][0], "http://mirror.invalid/d/tapik.zip")
        self.assertFalse(gu.load_state(self.state).get("pins"))

    def test_http10_close_after_response_headers(self):
        server, url = self.mirror("close-ok")
        manifest = gu.fetch_latest(timeout=1, mirrors=[url], state_path=self.state)
        self.assertEqual(manifest["version"], MANIFEST["version"])
        with open(self.download([url]), "rb") as stream:
            self.assertEqual(stream.read(), BODY)
        self.assertTrue(any(path.startswith("/d/latest.json") for path, _ in server.hits))

    def test_http10_body_timeout_still_bounded(self):
        broken, broken_url = self.mirror("close-body-hang")
        good, good_url = self.mirror("ok")
        start = time.monotonic()
        manifest = gu.fetch_latest(timeout=1, mirrors=[broken_url, good_url], state_path=self.state)
        self.assertEqual(manifest["_base"], good_url)
        self.assertTrue(broken.hits)
        self.assertLess(time.monotonic() - start, 2.5)

    def test_last_good_mirror_first(self):
        hang, hang_url = self.mirror("hang")
        good, good_url = self.mirror("ok")
        data = gu.fetch_latest(timeout=1, mirrors=[hang_url, good_url], state_path=self.state)
        self.assertEqual(data["_base"], good_url)
        hang.hits.clear()
        data = gu.fetch_latest(timeout=1, mirrors=[hang_url, good_url], state_path=self.state)
        self.assertEqual(data["_base"], good_url)
        self.assertEqual(hang.hits, [])                          # not tried again first
        self.assertEqual(gu.ordered_mirrors(["a", "b", "c"], {"mirror": "c"}), ["c", "a", "b"])
        self.assertEqual(gu.ordered_mirrors(["a", "b"], {"mirror": "gone"}), ["a", "b"])


class PinTest(unittest.TestCase):
    def test_pinned_address_first_ipv4_only(self):
        calls = []

        def resolver(host, port, family, kind):
            calls.append(family)
            return [(socket.AF_INET, kind, 6, "", ("104.16.1.1", port)),
                    (socket.AF_INET, kind, 6, "", ("104.16.1.2", port)),
                    (socket.AF_INET, kind, 6, "", ("104.16.1.3", port)),
                    (socket.AF_INET, kind, 6, "", ("104.16.1.4", port))]
        ips = gu.host_addresses("cdn.example", 443, "104.16.1.3", True, resolver)
        self.assertEqual(ips, ["104.16.1.3", "104.16.1.1", "104.16.1.2", "104.16.1.4"])
        self.assertEqual(calls, [socket.AF_INET])
        gu.host_addresses("cdn.example", 443, None, False, resolver)
        self.assertEqual(calls[-1], socket.AF_UNSPEC)
        self.assertEqual(gu.host_addresses("1.2.3.4", 443, None, True, resolver), ["1.2.3.4"])

    def test_dead_pin_forgotten_dns_failure_uses_pin(self):
        def broken(*a):
            raise socket.gaierror("poisoned")
        self.assertEqual(gu.host_addresses("x.example", 443, "9.9.9.9", True, broken), ["9.9.9.9"])
        with self.assertRaises(OSError):
            gu.host_addresses("x.example", 443, None, True, broken)
        state = gu.pin({}, "127.0.0.1", "127.0.0.1")
        gu.unpin(state, "127.0.0.1")
        self.assertEqual(state, {"pins": {}})

    def test_hosts_block(self):
        base = "127.0.0.1 localhost\n::1 localhost\n"
        once = gu.hosts_with_pins(base, {"raw.githubusercontent.com": "185.199.108.133", "cdn.jsdelivr.net": "1.2.3.4"})
        self.assertTrue(once.startswith(base))
        self.assertIn(gu.HOSTS_BEGIN + "\n1.2.3.4 cdn.jsdelivr.net\n185.199.108.133 raw.githubusercontent.com\n"
                      + gu.HOSTS_END, once)
        twice = gu.hosts_with_pins(once, {"cdn.jsdelivr.net": "5.6.7.8"})
        self.assertEqual(twice.count(gu.HOSTS_BEGIN), 1)
        self.assertNotIn("185.199", twice)
        self.assertEqual(gu.hosts_with_pins(twice, {}), base)

    def test_admin_hosts_pin(self):
        from tapik_bridge import admin
        with tempfile.TemporaryDirectory() as d:
            hosts = os.path.join(d, "hosts")
            with open(hosts, "w") as f:
                f.write("127.0.0.1 localhost\n")
            with patch.object(gu, "load_state", lambda *a: {"pins": {"cdn.jsdelivr.net": "1.2.3.4"}}), \
                    patch("builtins.print"):
                admin.hosts_pin(hosts, verify=False)
                with open(hosts) as f:
                    self.assertIn("1.2.3.4 cdn.jsdelivr.net", f.read())
                admin.hosts_pin(hosts, remove=True)
            with open(hosts) as f:
                self.assertEqual(f.read(), "127.0.0.1 localhost\n")


class PublishSummary(unittest.TestCase):
    MANIFEST = {"version": "1.0.1", "files": {"windows": {"version": "1.0.1"}, "server": {"version": "1.0.0"}}}

    def test_client_only_release_is_not_a_newer_server(self):
        self.assertEqual(gu.publish_summary(self.MANIFEST, ["windows 1.0.1"], "1.0.0"), "Published windows 1.0.1.")
        self.assertEqual(gu.publish_summary(self.MANIFEST, [], "1.0.0"), "Clients already up to date.")

    def test_newer_server_is_named_with_its_own_version(self):
        self.assertIn("bridge server (1.0.0)", gu.publish_summary(self.MANIFEST, [], "0.9.7"))


if __name__ == "__main__":
    unittest.main()
