"""tapik_bridge.diagnose: wire formats against RFC vectors, and every probe against loopback servers.
No test touches the internet: targets are rewritten to 127.0.0.1."""
import json
import os
import socket
import ssl
import struct
import tempfile
import threading
import time
import unittest

from tapik_bridge import server as bridge_server
from tapik_bridge.diagnose import exit_code, load_targets, probes, run, wire
from tapik_bridge.diagnose.__main__ import parse_bridge
from tapik_bridge.diagnose.text import format_report

LO = "127.0.0.1"


def counter_rand():
    state = {"n": 0}

    def rand(k):
        out = bytes((state["n"] + i) & 0xFF for i in range(k))
        state["n"] += k
        return out
    return rand


def parse_hello(hello):
    """(sni, ext types) of a ClientHello handshake message."""
    assert hello[0] == 1 and int.from_bytes(hello[1:4], "big") == len(hello) - 4
    off = 4 + 2 + 32
    off += 1 + hello[off]
    off += 2 + struct.unpack("!H", hello[off:off + 2])[0]
    off += 1 + hello[off]
    end = off + 2 + struct.unpack("!H", hello[off:off + 2])[0]
    assert end == len(hello)
    off += 2
    types, sni = [], None
    while off < end:
        etype, elen = struct.unpack("!HH", hello[off:off + 4])
        body = hello[off + 4:off + 4 + elen]
        types.append(etype)
        if etype == 0:
            sni = body[5:5 + struct.unpack("!H", body[3:5])[0]].decode()
        off += 4 + elen
    assert off == end
    return sni, types


# --------------------------------------------------------------------------- wire

class WireTest(unittest.TestCase):
    def test_rfc9001_initial_keys_and_header_mask(self):
        keys = wire.quic_client_initial_keys(bytes.fromhex("8394c8f03e515708"))
        self.assertEqual(keys["initial_secret"].hex(), "7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44")
        self.assertEqual(keys["client_secret"].hex(), "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea")
        self.assertEqual(keys["key"].hex(), "1f369613dd76d5467730efcbe3b1a22d")
        self.assertEqual(keys["iv"].hex(), "fa044b2f42a3fd3b46fb255c")
        self.assertEqual(keys["hp"].hex(), "9f50449e04a0e810283a1e9933adedd2")
        mask = wire.quic_header_mask(keys["hp"], bytes.fromhex("d1b1c98dd7689fb8ec11d242b123dc9b"))
        self.assertEqual(mask[:5].hex(), "437b9aec36")             # RFC 9001 A.2

    def test_quic_initial_decrypts_to_client_hello(self):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        packet = wire.build_quic_initial("www.google.com", b"h3", rand=counter_rand())
        self.assertGreaterEqual(len(packet), 1200)
        self.assertEqual(struct.unpack("!I", packet[1:5])[0], 1)
        dcid = packet[6:6 + packet[5]]
        keys = wire.quic_client_initial_keys(dcid)
        pn_offset = 6 + len(dcid) + 1 + packet[6 + len(dcid)] + 1 + 2
        mask = wire.quic_header_mask(keys["hp"], packet[pn_offset + 4:pn_offset + 20])
        header = bytearray(packet[:pn_offset + 4])
        header[0] ^= mask[0] & 0x0F
        for i in range(4):
            header[pn_offset + i] ^= mask[1 + i]
        self.assertEqual(header[0], 0xC3)
        self.assertEqual(bytes(header[pn_offset:]), b"\x00" * 4)
        payload = AESGCM(keys["key"]).decrypt(keys["iv"], packet[pn_offset + 4:], bytes(header))
        self.assertEqual(payload[:2], b"\x06\x00")                 # CRYPTO frame at offset 0
        size = struct.unpack("!H", payload[2:4])[0] & 0x3FFF
        sni, types = parse_hello(payload[4:4 + size])
        self.assertEqual(sni, "www.google.com")
        self.assertIn(0x0039, types)                               # QUIC transport parameters

    def test_dns_query_bytes(self):
        q = wire.build_dns_query("x.com", wire.QTYPE_A, txid=0x1234)
        self.assertEqual(q.hex(), "123401000001000000000000" "0178" "03636f6d" "00" "00010001")

    def test_dns_reply_parsing(self):
        q = wire.build_dns_query("x.com", 1, txid=7)
        answers = (b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton("10.10.34.35")
                   + b"\xc0\x0c" + struct.pack("!HHIH", 28, 1, 60, 16) + socket.inet_pton(socket.AF_INET6, "2001:db8::1")
                   + b"\xc0\x0c" + struct.pack("!HHIH", 65, 1, 60, 3) + b"\x00\x01\x00")
        reply = struct.pack("!HHHHHH", 7, 0x8180, 1, 3, 0, 0) + q[12:] + answers
        r = wire.parse_dns_reply(reply, 7)
        self.assertTrue(r["ok"])
        self.assertEqual(r["ips"], ["10.10.34.35", "2001:db8::1"])
        self.assertEqual((r["https_rr"], r["ttl"], r["rcode"]), (1, 60, 0))
        self.assertFalse(wire.parse_dns_reply(reply, 8)["ok"])     # another transaction
        self.assertFalse(wire.parse_dns_reply(reply[:5])["ok"])

    def test_dns_classification(self):
        c = lambda ips: wire.classify_dns(ips, ["10.10.34."], ["216.239.38.120"])
        self.assertEqual(c(["10.10.34.36"]), "SINKHOLE")
        self.assertEqual(c(["216.239.38.120"]), "FORCED_SAFESEARCH")
        self.assertEqual(c(["172.20.1.1"]), "PRIVATE_HIJACK")
        self.assertEqual(c(["192.168.1.1"]), "PRIVATE_HIJACK")
        self.assertEqual(c([]), "EMPTY")
        self.assertEqual(c(["104.244.42.1"]), "OK")

    def test_client_hello_variants(self):
        for mode in ("normal", "tls12", "pad1800", "ech_grease"):
            hello = wire.hello_for_mode("x.com", mode, rand=counter_rand())
            sni, types = parse_hello(hello)
            self.assertEqual(sni, "x.com")
            self.assertEqual(0x002B in types, mode != "tls12")
            self.assertEqual(0xFE0D in types, mode == "ech_grease")
            if mode == "pad1800":
                self.assertEqual(len(hello), 1800)
        self.assertEqual(wire.build_client_hello("a.b", rand=counter_rand()),
                         wire.build_client_hello("a.b", rand=counter_rand()))

    def test_segments_reassemble(self):
        hello = wire.build_client_hello("example.com", rand=counter_rand())
        record = wire.tls_record(hello)
        for mode in ("normal", "split_5b", "split_midsni", "split_2b"):
            segs = wire.segments_for_mode(hello, "example.com", mode)
            self.assertEqual(b"".join(s for s, _ in segs), record, mode)
        self.assertTrue(all(len(s) == 2 for s, _ in wire.segments_for_mode(hello, "example.com", "split_2b")[:40]))
        for mode, count in (("rec_split_2", 2), ("rec_split_5", 5)):
            data = b"".join(s for s, _ in wire.segments_for_mode(hello, "example.com", mode))
            parts, off = [], 0
            while off < len(data):
                self.assertEqual(data[off], 0x16)
                size = struct.unpack("!H", data[off + 3:off + 5])[0]
                parts.append(data[off + 5:off + 5 + size])
                off += 5 + size
            self.assertEqual(b"".join(parts), hello)
            self.assertGreaterEqual(len(parts), count)
            self.assertNotIn(b"example.com", parts[0])                # the name is cut across records
        with self.assertRaises(ValueError):
            wire.segments_for_mode(hello, "x", "nope")

    def test_tls_reply_classification(self):
        self.assertEqual(wire.classify_tls_reply(b""), "EOF_CLOSE")
        self.assertEqual(wire.classify_tls_reply(b"\x16\x03\x03\x00\x10\x02"), "TLS_SERVER_HELLO")
        self.assertEqual(wire.classify_tls_reply(b"\x15\x03\x03\x00\x02\x02\x28"), "TLS_ALERT_2_40")
        self.assertEqual(wire.classify_tls_reply(b"HTTP/1.1 302 Found\r\nLocation: x"), "RAW_HTTP_HTTP/1.1 302 Found")


# --------------------------------------------------------------------------- loopback servers

class Servers:
    """Small threaded servers that imitate a filtered network on 127.0.0.1."""

    def __init__(self):
        self.closers = []
        self.tmp = tempfile.TemporaryDirectory()
        cert, key = os.path.join(self.tmp.name, "c.pem"), os.path.join(self.tmp.name, "k.pem")
        bridge_server.generate_cert(cert, key, "bridge.test")
        self.tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.tls_ctx.load_cert_chain(cert, key)

    def close(self):
        for c in self.closers:
            try:
                c()
            except OSError:
                pass
        self.tmp.cleanup()

    def _tcp(self, handler):
        srv = socket.socket()
        srv.bind((LO, 0))
        srv.listen(16)
        self.closers.append(srv.close)

        def loop():
            while True:
                try:
                    conn, _ = srv.accept()
                except OSError:
                    return
                threading.Thread(target=self._safe, args=(handler, conn), daemon=True).start()
        threading.Thread(target=loop, daemon=True).start()
        return srv.getsockname()[1]

    @staticmethod
    def _safe(handler, conn):
        try:
            handler(conn)
        except (OSError, ssl.SSLError):
            pass
        finally:
            conn.close()

    def dns_udp(self, ip):
        srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        srv.bind((LO, 0))
        self.closers.append(srv.close)

        def loop():
            while True:
                try:
                    data, addr = srv.recvfrom(512)
                except OSError:
                    return
                srv.sendto(self.dns_answer(data, ip), addr)
        threading.Thread(target=loop, daemon=True).start()
        return srv.getsockname()[1]

    def dns_tcp(self, ip):
        def handle(conn):
            size = struct.unpack("!H", conn.recv(2))[0]
            reply = self.dns_answer(conn.recv(size), ip)
            conn.sendall(struct.pack("!H", len(reply)) + reply)
        return self._tcp(handle)

    @staticmethod
    def dns_answer(query, ip):
        end = wire.skip_dns_name(query, 12) + 4
        answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 30, 4) + socket.inet_aton(ip)
        return query[:2] + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0) + query[12:end] + answer

    def tls(self, http_body=None):
        def handle(conn):
            tls = self.tls_ctx.wrap_socket(conn, server_side=True)
            if http_body is not None:
                tls.recv(4096)
                tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-json\r\nContent-Length: %d\r\n"
                            b"Connection: close\r\n\r\n" % len(http_body) + http_body)
            else:
                tls.recv(1)
            tls.close()
        return self._tcp(handle)

    def reset_after_hello(self, sni_word=None):
        """Reads the ClientHello and answers with a TCP RST when it carries `sni_word` (or always)."""
        def handle(conn):
            data = b""
            conn.settimeout(2)
            while len(data) < 60:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                data += chunk
            time.sleep(0.1)
            try:
                data += conn.recv(4096)
            except socket.timeout:
                pass
            if sni_word is None or sni_word.encode() in data:
                conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        return self._tcp(handle)

    def http(self, response, then_sleep=0.0):
        def handle(conn):
            conn.recv(4096)
            conn.sendall(response)
            time.sleep(then_sleep)
        return self._tcp(handle)

    def closed_port(self):
        s = socket.socket()
        s.bind((LO, 0))
        port = s.getsockname()[1]
        s.close()
        return port


class ProbeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.s = Servers()
        cls.net = probes.Net()

    @classmethod
    def tearDownClass(cls):
        cls.s.close()

    def test_dns_udp_and_tcp(self):
        r = probes.dns_query(self.net, LO, "x.com", port=self.s.dns_udp("10.10.34.35"))
        self.assertTrue(r["ok"])
        self.assertEqual(r["ips"], ["10.10.34.35"])
        r = probes.dns_query(self.net, LO, "x.com", port=self.s.dns_tcp("1.2.3.4"), proto="tcp")
        self.assertEqual(r["ips"], ["1.2.3.4"])
        r = probes.dns_query(self.net, LO, "x.com", port=self.s.closed_port(), timeout=0.5)
        self.assertFalse(r["ok"])
        self.assertTrue(r["error"])

    def test_tls_probe_every_mode_against_real_tls(self):
        port = self.s.tls()
        for mode in wire.SEND_MODES:
            r = probes.tls_probe(self.net, LO, "bridge.test", mode=mode, port=port)
            self.assertTrue(r["ok"], (mode, r))

    def test_tls_probe_detects_injected_reset(self):
        r = probes.tls_probe(self.net, LO, "blocked.test", port=self.s.reset_after_hello(), timeout=3)
        self.assertFalse(r["ok"])
        self.assertEqual(r["outcome"], "TCP_RST_INJECTED")
        r = probes.tls_probe(self.net, LO, "x", port=self.s.closed_port())
        self.assertFalse(r["ok"])

    def test_tls_handshake_and_doh(self):
        body = json.dumps({"Answer": [{"type": 1, "data": "9.9.9.9"}]}).encode()
        r = probes.doh_query(self.net, LO, "bridge.test", "x.com", verify=False, port=self.s.tls(body))
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["ips"], ["9.9.9.9"])
        r = probes.doh_query(self.net, LO, "bridge.test", "x.com", verify=True, port=self.s.tls(body))
        self.assertFalse(r["ok"])                                  # self-signed: verification must fail
        h = probes.tls_handshake(self.net, LO, "bridge.test", port=self.s.tls())
        self.assertTrue(h["tls_ok"], h)

    def test_http_block_page(self):
        page = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 30\r\n\r\n<iframe src=http://10.10.34.34?NSV2>"
        r = probes.http_block_probe(self.net, LO, "blocked.test", ["nsv1", "nsv2"], port=self.s.http(page))
        self.assertEqual((r["status"], r["block"]), (403, "BLOCKPAGE_NSV2"))

    def test_cdn_stall_stage(self):
        stall = b"HTTP/1.1 206 Partial\r\nContent-Length: 327680\r\n\r\n" + b"a" * 5552
        r = probes.cdn_stall_probe(self.net, LO, "deb.test", "/f", 327680,
                                   [[1, "zero_bytes"], [12000, "early_5kb"], [120000, "mid_41kb"]],
                                   timeout=1.0, port=self.s.http(stall, then_sleep=3))
        self.assertFalse(r["ok"])
        self.assertEqual((r["bytes"], r["stage"]), (5552, "early_5kb"))
        full = b"HTTP/1.1 206 Partial\r\nContent-Length: 1000\r\n\r\n" + b"a" * 1000
        r = probes.cdn_stall_probe(self.net, LO, "deb.test", "/f", 1000, [[1, "zero_bytes"]],
                                   timeout=2.0, port=self.s.http(full))
        self.assertTrue(r["ok"], r)

    def test_pmtu_picks_largest_passing(self):
        calls = []

        class P:
            def __init__(self, ok):
                self.returncode, self.stdout = (0, "64 bytes: ttl=57") if ok else (1, "Frag needed")

        def runner(cmd, **kw):
            calls.append(cmd)
            flag = "-l" if "-l" in cmd else "-s"
            return P(int(cmd[cmd.index(flag) + 1]) <= 1372)
        r = probes.pmtu_probe("1.1.1.1", [1252, 1472, 1372], runner=runner)
        self.assertEqual((r["payload"], r["mtu"]), (1372, 1400))
        self.assertEqual([t["payload"] for t in r["tried"]], [1472, 1372])
        self.assertIn("-M", probes.ping_df_command("1.1.1.1", 1472, system="linux"))
        self.assertIn("-f", probes.ping_df_command("1.1.1.1", 1472, system="windows"))

    def test_quic_and_ntp_without_answer(self):
        port = self.s.closed_port()
        self.assertFalse(probes.quic_probe(self.net, LO, "x.com", port=port, timeout=0.3)["ok"])
        self.assertFalse(probes.ntp_probe(self.net, LO, timeout=0.3, port=port)["ok"])


class RunTest(unittest.TestCase):
    """The whole doctor against a simulated filtered network."""

    @classmethod
    def setUpClass(cls):
        cls.s = Servers()

    @classmethod
    def tearDownClass(cls):
        cls.s.close()

    def targets(self):
        s = self.s
        t = load_targets()
        t["dns"] = [
            {"id": "poisoned", "server": LO, "port": s.dns_udp("10.10.34.36"), "proto": "udp", "name": "x.com", "qtype": 1},
            {"id": "clean_tcp", "server": LO, "port": s.dns_tcp("104.244.42.1"), "proto": "tcp", "name": "x.com", "qtype": 1},
        ]
        body = json.dumps({"Answer": [{"type": 1, "data": "104.244.42.1"}]}).encode()
        t["doh"] = [{"id": "doh_bare_ip", "ip": LO, "host": "bridge.test", "bare_ip": True, "verify": False,
                     "port": s.tls(body)},
                    {"id": "doh_domain", "ip": LO, "host": "dns.test", "bare_ip": False, "port": s.reset_after_hello()}]
        open_port, closed = s.tls(), s.closed_port()
        t["ports"] = {"host": "", "fallback_ip": LO, "control": open_port, "list": [open_port, closed]}
        t["dpi"] = {"sni_trap": {"ip": LO, "sni": "trap.test", "port": s.reset_after_hello("trap")},
                    "sni_control": {"ip": LO, "sni": "ok.test", "port": s.tls()},
                    "blocked_name": {"ip": LO, "sni": "x.com", "port": s.reset_after_hello()},
                    "modes": ["normal", "split_2b"],
                    "http": {"ip": LO, "host": "blocked.test", "port": s.http(b"HTTP/1.1 403 F\r\n\r\npeyvandha")}}
        return t

    def test_simulated_filtered_network(self):
        bridge_port = self.s.tls()
        report = run(bridge=(LO, bridge_port, "bridge.test"), groups=["bridge", "dns", "doh", "ports", "dpi", "pmtu"],
                     targets=self.targets(), pmtu_runner=lambda *a, **k: (_ for _ in ()).throw(OSError("no ping")))
        by_id = {c["id"]: c for c in report["checks"]}
        self.assertEqual(by_id["poisoned"]["status"], "fail")
        self.assertEqual(by_id["poisoned"]["data"]["verdict"], "SINKHOLE")
        self.assertEqual(by_id["clean_tcp"]["status"], "ok")
        self.assertEqual(by_id["doh_bare_ip"]["status"], "ok")
        self.assertEqual(by_id["doh_domain"]["status"], "warn")
        self.assertEqual([c["status"] for c in report["checks"] if c["group"] == "ports"], ["ok", "fail"])
        self.assertEqual(by_id["sni_trap"]["status"], "fail")
        self.assertEqual(by_id["sni_modes"]["status"], "fail")
        self.assertEqual(by_id["http_blockpage"]["data"]["block"], "BLOCKPAGE_PEYVANDHA")
        self.assertEqual(by_id["bridge_tls"]["status"], "ok")
        self.assertEqual(by_id["pmtu"]["status"], "skip")
        self.assertEqual(exit_code(report), 1)
        text = format_report(report, "fa")
        self.assertIn("DNS عادی مسموم است", text)
        json.dumps(report)                                         # serialisable for --json and the panel

    def test_unreachable_bridge_and_reset_bridge(self):
        t = self.targets()
        report = run(bridge=(LO, self.s.closed_port(), None), groups=["bridge"], targets=t)
        self.assertEqual(report["checks"][0]["status"], "fail")
        report = run(bridge=(LO, self.s.reset_after_hello(), "bridge.test"), groups=["bridge"], targets=t)
        by_id = {c["id"]: c for c in report["checks"]}
        self.assertEqual(by_id["bridge_tls"]["status"], "fail")
        self.assertIn("bridge_modes", by_id)

    def test_no_bridge_and_broken_group(self):
        t = self.targets()
        t["dpi"] = {}                                              # broken target file must not crash the run
        report = run(groups=["bridge", "dpi"], targets=t)
        self.assertEqual([c["status"] for c in report["checks"]], ["skip", "skip"])

    def test_parse_bridge(self):
        self.assertEqual(parse_bridge("1.2.3.4:8443"), ("1.2.3.4", 8443, None))
        self.assertEqual(parse_bridge("example.com", "sni"), ("example.com", 443, "sni"))
        self.assertEqual(parse_bridge("[2001:db8::1]:444"), ("2001:db8::1", 444, None))
        self.assertIsNone(parse_bridge(""))


if __name__ == "__main__":
    unittest.main()


class CommandTest(unittest.TestCase):
    """`admin doctor` and `tapik-linux doctor` reach the same engine (loopback only)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = load_targets()
        t["pmtu"] = {"target": LO, "payloads": [1200]}
        self.path = os.path.join(self.tmp.name, "targets.json")
        with open(self.path, "w", encoding="utf-8") as f:
            json.dump(t, f)

    def tearDown(self):
        self.tmp.cleanup()

    def test_admin_and_linux_doctor(self):
        import contextlib
        import io
        from tapik_bridge import admin, linux_client
        for main, argv in ((admin.main, ["doctor"]),
                           (linux_client.main, ["--profile", os.path.join(self.tmp.name, "none.json"), "doctor"])):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = main(argv + ["--groups", "pmtu", "--json", "--targets", self.path])
            report = json.loads(out.getvalue())
            self.assertEqual(report["groups"], ["pmtu"])
            self.assertEqual(code, 0)


# --------------------------------------------------------------------------- phase 2: verdict, redaction, report

from tapik_bridge.diagnose import report_html, verdict  # noqa: E402
from tapik_bridge.diagnose.bundle import collect, write_bundle  # noqa: E402
from tapik_bridge.diagnose.redact import mask_ip, redact_report  # noqa: E402
from tapik_bridge.diagnose.text import format_verdict  # noqa: E402


def chk(cid, group, status, **data):
    return {"id": cid, "group": group, "status": status, "summary": cid, "hint_en": "", "hint_fa": "", "data": data}


def report_of(checks, groups):
    r = {"groups": groups, "checks": checks, "started": 0, "system": "Linux", "path": "default route",
         "counts": {s: sum(c["status"] == s for c in checks) for s in ("ok", "warn", "fail", "skip")}, "seconds": 1}
    r["verdict"] = verdict.build(r)
    return r


def tiers(gw, dom, ext):
    return [chk("tier_gateway", "tiers", "ok", loss_pct=gw, p50_ms=1.0, target="192.168.1.1"),
            chk("tier_domestic", "tiers", "ok", loss_pct=dom, p50_ms=20.0),
            chk("tier_foreign", "tiers", "ok", loss_pct=ext, p50_ms=90.0)]


class VerdictTest(unittest.TestCase):
    def test_root_causes(self):
        filtered = [chk("poisoned", "dns", "fail", verdict="SINKHOLE"),
                    chk("sni_trap", "dpi", "fail"), chk("sni_modes", "dpi", "warn", working=["split_2b"], modes={})]
        v = report_of(tiers(0, 0, 0) + filtered, ["tiers", "dns", "dpi"])["verdict"]
        self.assertEqual(v["root_cause"], "ISP_FILTERING_CONFIRMED")
        self.assertEqual(v["health_score"], 100 - 18 - 20)
        self.assertEqual(v["severity"], "MODERATE")
        self.assertEqual(v["advice"]["dns"], "bridge")
        self.assertEqual(v["advice"]["split_modes"], ["split_2b"])
        self.assertEqual(report_of(tiers(40, 50, 60) + filtered, ["tiers", "dns", "dpi"])["verdict"]["root_cause"],
                         "LOCAL_LINK_OR_SIGNAL_WEAK")
        self.assertEqual(report_of(tiers(0, 60, 60) + filtered, ["tiers", "dns", "dpi"])["verdict"]["root_cause"],
                         "DOMESTIC_NETWORK_DEGRADED")
        self.assertEqual(report_of(tiers(0, 0, 40), ["tiers"])["verdict"]["root_cause"], "INTERNATIONAL_PATH_DEGRADED")
        self.assertEqual(report_of(tiers(0, 0, 0), ["tiers"])["verdict"]["root_cause"], "CLEAN_CONNECTION")
        self.assertEqual(report_of([], ["pmtu"])["verdict"]["root_cause"], "NOT_ENOUGH_DATA")

    def test_flags_and_advice(self):
        checks = [chk("tcp_443", "ports", "ok"), chk("tcp_51820", "ports", "fail"),
                  chk("quic_cloudflare", "quic", "warn"), chk("doq_adguard", "quic", "warn"),
                  chk("doh_bare_ip", "doh", "ok"), chk("doh_domain", "doh", "warn"),
                  chk("pmtu", "pmtu", "warn", mtu=1400),
                  chk("sni_modes", "dpi", "ok", working=["split_2b"], modes={"x": {"outcome": "RAW_HTTP_HTTP/1.1 302"}})]
        v = report_of(checks, ["ports", "quic", "doh", "pmtu", "dpi"])["verdict"]
        f, a = v["flags"], v["advice"]
        self.assertTrue(f["alt_ports_blocked"] and f["quic_blocked"] and f["domain_doh_blocked"])
        self.assertTrue(f["inline_http_injected"])
        self.assertIsNone(f["dot_blocked"])                        # DoT did not run: unknown, not "fine"
        self.assertEqual((a["avoid_udp"], a["use_port_443"], a["wireguard_mtu"]), (True, True, 1280))
        self.assertEqual(a["doh_url"], "https://1.1.1.1/dns-query")
        self.assertEqual(a["split_modes"], [])                     # plain hello passes: no split advice
        self.assertEqual(report_of([chk("pmtu", "pmtu", "warn", mtu=1300)], ["pmtu"])["verdict"]["advice"]["wireguard_mtu"], 1220)

    def test_bridge_status(self):
        b = report_of([chk("bridge_tls", "bridge", "fail", tcp_ok=True, ip="203.0.113.9"),
                       chk("bridge_modes", "bridge", "warn", working=["rec_split_2"], modes={})], ["bridge"])["verdict"]
        self.assertEqual(b["bridge"]["status"], "blocked_tls")
        self.assertEqual(b["advice"]["split_modes"], ["rec_split_2"])
        b = report_of([chk("bridge_tls", "bridge", "fail", tcp_ok=False)], ["bridge"])["verdict"]
        self.assertEqual(b["bridge"]["status"], "unreachable")
        self.assertIn("بریج در دسترس نیست", " ".join(b["findings_fa"]))


class RedactionAndReportTest(unittest.TestCase):
    def sample(self):
        t = load_targets()
        checks = tiers(0, 0, 0) + [
            chk("bridge_dns", "bridge", "ok", system=["203.0.113.9"], doh=["203.0.113.9"]),
            chk("bridge_tls", "bridge", "ok", ip="203.0.113.9", tcp_ok=True),
            chk("poisoned", "dns", "fail", verdict="SINKHOLE", ips=["10.10.34.36"]),
            chk("tcp_443", "ports", "ok", ip="13.216.200.40")]
        checks[3]["summary"] = "my.bridge.example: system 203.0.113.9 / DoH 203.0.113.9"
        checks[5]["summary"] = "UDP/53 8.8.4.4 x.com: SINKHOLE 10.10.34.36 </script><b>"
        r = report_of(checks, ["tiers", "bridge", "dns", "ports"])
        r["bridge_names"] = ["my.bridge.example"]
        return r, t

    def test_redaction(self):
        r, t = self.sample()
        clean = json.dumps(redact_report(r, t))
        for secret in ("203.0.113.9", "my.bridge.example", "192.168.1.1"):
            self.assertNotIn(secret, clean)
        for evidence in ("10.10.34.36", "8.8.4.4", "13.216.200.40"):
            self.assertIn(evidence, clean)                         # targets and sinkholes are the evidence
        self.assertIn('"ip": "<bridge>"', clean)
        self.assertEqual(mask_ip("2001:db8:1:2::5"), "2001:0db8:xxxx::xxxx")
        self.assertEqual(mask_ip("127.0.0.1"), "127.0.0.1")
        self.assertIn("bridge_dns", json.dumps(r))                 # the original is untouched

    def test_html_is_self_contained_and_escaped(self):
        r, t = self.sample()
        page = report_html.render(redact_report(r, t))
        self.assertTrue(page.startswith("<!DOCTYPE html>"))
        self.assertNotIn("<b>", page)                              # summary text is escaped
        self.assertNotIn("</script><b>", page)
        for ref in ("http://", "https://cdn", "src=", "<link"):
            self.assertNotIn(ref, page.split('<script type="application/json"')[0])
        self.assertIn("فیلترینگ فعال اپراتور تأیید شد", page)
        embedded = page.split('id="report">', 1)[1].rsplit("</script>", 1)[0]
        self.assertNotIn("<", embedded)
        self.assertEqual(report_html.digest(json.loads(embedded)), page.split("SHA-256: <code>")[1][:64])

    def test_bundle(self):
        r, t = self.sample()
        out = io_lines = []

        class P:
            def __init__(self, text):
                self.stdout, self.stderr = text, ""

        def runner(cmd, **kw):
            io_lines.append(cmd)
            return P("default via 192.168.1.1 dev wlan0\nHost Name . . . : MY-LAPTOP\n"
                     "link/ether 3c:22:fb:01:02:03\n203.0.113.9 dev tun0\n")
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "b.zip")
            names = write_bundle(path, r, t, runner=runner, system="Linux")
            import zipfile
            with zipfile.ZipFile(path) as z:
                self.assertEqual(sorted(z.namelist()), sorted(names))
                everything = "".join(z.read(n).decode("utf-8") for n in z.namelist())
        for secret in ("203.0.113.9", "my.bridge.example", "MY-LAPTOP", "3c:22:fb:01:02:03", "192.168.1.1"):
            self.assertNotIn(secret, everything)
        self.assertIn(["ip", "-4", "rule"], out)
        self.assertIn("route print", collect([["route", "print"]], runner=lambda *a, **k: P("ok")).splitlines()[0])

    def test_verdict_text(self):
        r, _ = self.sample()
        self.assertIn("امتیاز سلامت", format_verdict(r, "fa"))
        self.assertIn("Health score", format_verdict(r, "en"))


class TierProbeTest(unittest.TestCase):
    def test_tcp_burst_and_gateway(self):
        s = Servers()
        try:
            r = probes.tcp_burst(probes.Net(), LO, s.tls(), count=3, pause=0)
            self.assertEqual((r["received"], r["loss_pct"]), (3, 0.0))
            self.assertIsNotNone(r["p50_ms"])
            closed = s.closed_port()
            self.assertEqual(probes.tcp_burst(probes.Net(), LO, closed, count=2, pause=0)["loss_pct"], 100.0)
            self.assertEqual(probes.tcp_burst(probes.Net(), LO, closed, count=2, pause=0, accept_refused=True)["loss_pct"], 0.0)
        finally:
            s.close()
        with tempfile.NamedTemporaryFile("w", delete=False) as f:
            f.write("Iface\tDestination\tGateway\tFlags\nwlan0\t00000000\t0101A8C0\t0003\n")
        try:
            self.assertEqual(probes.default_gateway("linux", route_file=f.name), "192.168.1.1")
        finally:
            os.unlink(f.name)

        class P:
            stdout = "Network Destination  Netmask  Gateway  Interface\n  0.0.0.0  0.0.0.0  10.0.0.1  10.0.0.5  25\n"
        self.assertEqual(probes.default_gateway("windows", runner=lambda *a, **k: P()), "10.0.0.1")

    def test_tiers_group_with_loopback(self):
        s = Servers()
        try:
            t = load_targets()
            t["tiers"] = {"gateway_port": s.closed_port(), "count": 2,
                          "domestic": {"label": "Domestic", "host": "", "fallback": LO, "port": s.tls()},
                          "foreign": {"label": "Foreign", "ip": LO, "port": s.closed_port()}}
            report = run(groups=["tiers"], targets=t, gateway=lambda: LO)
            by_id = {c["id"]: c for c in report["checks"]}
            self.assertEqual(by_id["tier_gateway"]["status"], "ok")     # refusal = the router answered
            self.assertEqual(by_id["tier_domestic"]["status"], "ok")
            self.assertEqual(by_id["tier_foreign"]["status"], "fail")
            self.assertEqual(report["verdict"]["root_cause"], "INTERNATIONAL_PATH_DEGRADED")
        finally:
            s.close()
