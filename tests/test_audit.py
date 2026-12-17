"""Bridge server audit (roadmap phase 11): risk table, BBR on/off with restore, ports, SNI probe."""
import json
import os
import socket
import ssl
import tempfile
import threading
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from tapik_bridge import audit as au

TCP = """  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:20FB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1 0000000000000000 100 0 0 10 0
   1: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2 1 0000000000000000 100 0 0 10 0
   2: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 3 1 0000000000000000 100 0 0 10 0
   3: 00000000:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 4 1 0000000000000000 100 0 0 10 0
   4: 0500A8C0:01BB 0600A8C0:D431 01 00000000:00000000 00:00000000 00000000     0        0 5 1 0000000000000000 100 0 0 10 0
"""
TCP6 = """  sl  local_address                         remote_address                        st
   0: 00000000000000000000000001000000:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000
   1: 00000000000000000000000000000000:20FB 00000000000000000000000000000000:0000 0A 00000000:00000000
"""


def make_proc(d, cc="cubic", avail="reno cubic", qdisc="fq_codel"):
    for rel, val in (("net/ipv4/tcp_congestion_control", cc), ("net/ipv4/tcp_available_congestion_control", avail),
                     ("net/core/default_qdisc", qdisc)):
        path = os.path.join(d, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(val + "\n")


class RiskTest(unittest.TestCase):
    def test_table(self):
        table = au.load_risk()
        self.assertIn("14061", table)
        self.assertTrue(all(v["risk"] in ("low", "medium", "high") for v in table.values()))
        self.assertEqual(au.hosting_risk("AS14061", table=table)["level"], "high")
        self.assertEqual(au.hosting_risk(14061, table=table)["name"], "DigitalOcean")
        unknown = au.hosting_risk(64512, "Tiny Host", table)
        self.assertEqual((unknown["level"], unknown["name"]), ("unknown", "Tiny Host"))


class BbrTest(unittest.TestCase):
    def test_status_on_off_restores(self):
        with tempfile.TemporaryDirectory() as d:
            proc = os.path.join(d, "proc")
            make_proc(proc)
            self.assertEqual(au.bbr_status(proc)["congestion"], "cubic")
            self.assertFalse(au.bbr_status(proc)["bbr"])
            calls = []

            def run(cmd):
                calls.append(cmd)
                if cmd[0] == "modprobe":
                    make_proc(proc, avail="reno cubic bbr")
                if cmd[:2] == ["sysctl", "-p"]:
                    make_proc(proc, cc="bbr", avail="reno cubic bbr", qdisc="fq")
                return SimpleNamespace(returncode=0, stdout="", stderr="")
            sysctl, state = os.path.join(d, "90-tapik-bbr.conf"), os.path.join(d, "bbr.json")
            self.assertTrue(au.enable_bbr(run, state, sysctl, proc))
            self.assertEqual(calls[0], ["modprobe", "tcp_bbr"])
            with open(sysctl) as f:
                self.assertIn("net.ipv4.tcp_congestion_control=bbr", f.read())
            self.assertTrue(au.bbr_status(proc)["bbr"])
            self.assertFalse(au.enable_bbr(run, state, sysctl, proc))      # already on: nothing rewritten
            calls.clear()
            self.assertTrue(au.disable_bbr(run, state, sysctl))
            self.assertEqual(calls, [["sysctl", "-w", "net.core.default_qdisc=fq_codel"],
                                     ["sysctl", "-w", "net.ipv4.tcp_congestion_control=cubic"]])
            self.assertFalse(os.path.exists(sysctl) or os.path.exists(state))

    def test_no_bbr_kernel_refused(self):
        with tempfile.TemporaryDirectory() as d:
            make_proc(d)
            with self.assertRaises(RuntimeError):
                au.enable_bbr(lambda c: SimpleNamespace(returncode=0), os.path.join(d, "s.json"),
                              os.path.join(d, "x.conf"), d)
            self.assertFalse(os.path.exists(os.path.join(d, "x.conf")))
            with self.assertRaises(RuntimeError):
                au.enable_bbr(lambda c: None, os.path.join(d, "s.json"), os.path.join(d, "x.conf"),
                              os.path.join(d, "missing"))


class PortsTest(unittest.TestCase):
    def test_parse_and_exposed(self):
        listening = au.parse_proc_net(TCP) + au.parse_proc_net(TCP6, v6=True)
        self.assertIn(("0.0.0.0", 8443), listening)
        self.assertIn(("127.0.0.1", 3306), listening)
        self.assertIn(("::1", 8080), listening)
        self.assertNotIn(("192.168.0.5", 443), listening)          # established, not listening
        self.assertEqual(au.exposed_ports(listening, [8443]), [("0.0.0.0", 3306)])

    def test_audit_report(self):
        findings = au.audit({"port": 8443}, identity=("203.0.113.7", 14061, "DO"),
                            bbr={"supported": True, "bbr": False, "congestion": "cubic", "qdisc": "fq_codel"},
                            listening=[("0.0.0.0", 8443), ("0.0.0.0", 6379)])
        by = {f["id"]: f for f in findings}
        self.assertEqual(by["hosting"]["level"], "warn")
        self.assertIn("bbr on --yes", by["bbr"]["en"])
        self.assertIn("6379", by["ports"]["fa"])
        lines = au.report_lines(findings, "fa")
        self.assertTrue(all(line[:2] in ("! ", "✓ ", "· ") for line in lines))
        ok = au.audit({"port": 8443}, identity=(None, None, None),
                      bbr={"supported": True, "bbr": True, "congestion": "bbr", "qdisc": "fq"},
                      listening=[("0.0.0.0", 8443)])
        self.assertEqual([f["level"] for f in ok], ["info", "ok", "ok"])


class SniTest(unittest.TestCase):
    def test_probe_local_tls(self):
        from tests.test_bridge_doh import make_cert
        with tempfile.TemporaryDirectory() as d:
            cert, key = make_cert(d, ["127.0.0.1"])
            results = {}
            for name, (tls_max, alpn) in {"h2": (ssl.TLSVersion.TLSv1_3, ["h2", "http/1.1"]),
                                          "h1": (ssl.TLSVersion.TLSv1_3, ["http/1.1"]),
                                          "tls12": (ssl.TLSVersion.TLSv1_2, ["h2"])}.items():
                srv = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                srv.load_cert_chain(cert, key)
                srv.maximum_version = tls_max
                srv.set_alpn_protocols(alpn)
                sock = socket.socket()
                sock.bind(("127.0.0.1", 0))
                sock.listen(4)
                port = sock.getsockname()[1]

                def serve(sock=sock, srv=srv):
                    conn, _ = sock.accept()
                    try:
                        with srv.wrap_socket(conn, server_side=True) as t:
                            t.recv(1)
                    except (OSError, ssl.SSLError):
                        pass
                    sock.close()
                threading.Thread(target=serve, daemon=True).start()
                client = ssl.create_default_context(cafile=cert)
                client.check_hostname = False
                results[name] = au.probe_sni("127.0.0.1", port=port, context=client, timeout=3)
            self.assertTrue(results["h2"]["ok"])
            self.assertEqual((results["h1"]["ok"], results["h1"]["h2"], results["h1"]["tls13"]), (False, False, True))
            self.assertEqual((results["tls12"]["ok"], results["tls12"]["tls13"]), (False, False))
            bad = au.probe_sni("127.0.0.1", port=1, timeout=1)
            self.assertFalse(bad["ok"])
            self.assertTrue(bad["error"])

    def test_scan_orders_good_first(self):
        fake = {"a": (False, 10), "b": (True, 50), "c": (True, 20), "d": (False, None)}
        res = au.sni_scan(list(fake), probe=lambda n: {"name": n, "ok": fake[n][0], "ms": fake[n][1]})
        self.assertEqual([r["name"] for r in res], ["c", "b", "a", "d"])


class AdminTest(unittest.TestCase):
    def test_bbr_on_needs_yes(self):
        from tapik_bridge import admin
        with tempfile.TemporaryDirectory() as d:
            cfg = os.path.join(d, "bridge_server.json")
            with self.assertRaises(SystemExit) as ctx:
                admin.main(["--config", cfg, "bbr", "on"])
            self.assertIn("--yes", str(ctx.exception))
            with patch.object(au, "audit", lambda cfg: [{"id": "x", "level": "ok", "en": "fine", "fa": "خوب"}]), \
                    patch("builtins.print") as out:
                admin.main(["--config", cfg, "audit", "--json"])
            self.assertEqual(json.loads(out.call_args[0][0])[0]["en"], "fine")


if __name__ == "__main__":
    unittest.main()
