"""Linux client: sing-box config, nftables ruleset, DNS guard and recovery. No network change is made.

With SINGBOX_TEST_BINARY the generated config is also checked by sing-box and its DNS policy is run for real
(TUN swapped for a loopback DNS inbound); `nft -c` runs when nft is installed and the user is root.
"""
import json
import os
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

from tapik_bridge import linux_client as lc
from tapik_bridge import linux_network as ln

CORE = os.environ.get("SINGBOX_TEST_BINARY", "")
BRIDGE = ["203.0.113.10", "2001:db8::10"]


def profile(**kw):
    return dict(lc.PROFILE_TEMPLATE, server="203.0.113.10", username="u", password="p", **kw)


def rule_with(config, **needles):
    return [r for r in config["route"]["rules"] if all(r.get(k) == v for k, v in needles.items())]


class SingboxConfig(unittest.TestCase):
    def build(self, **kw):
        with patch.object(ln, "physical_has_ipv6", return_value=kw.pop("host_v6", False)):
            return ln.build_singbox_config(10808, BRIDGE, direct_dns=["192.168.1.1"], **kw)

    def test_bridge_is_excluded_from_tun_and_no_direct_fallback_for_proxied(self):
        for mode in ln.MODES:
            cfg = self.build(mode=mode, services=["ai"])
            tun = cfg["inbounds"][0]
            self.assertTrue(tun["strict_route"] and tun["auto_route"])
            self.assertCountEqual(tun["route_exclude_address"], ["203.0.113.10/32", "2001:db8::10/128"])
            self.assertEqual(cfg["outbounds"][0]["server"], "127.0.0.1")
            self.assertTrue(rule_with(cfg, action="sniff") and rule_with(cfg, protocol="dns", action="hijack-dns"))
            self.assertTrue(rule_with(cfg, port=53, action="hijack-dns"))
            self.assertTrue(rule_with(cfg, port=853, action="reject"))      # DNS-over-TLS cannot bypass the hijack

    def test_full_mode_everything_to_bridge_ipv4_only_without_bridge_ipv6(self):
        cfg = self.build(mode="full")
        self.assertEqual(cfg["route"]["final"], "proxy")
        self.assertTrue(rule_with(cfg, ip_version=6, action="reject"))
        self.assertTrue(rule_with(cfg, network="udp", port=443, action="reject"))
        self.assertEqual(cfg["dns"]["rules"][0]["server"], "fakeip")
        self.assertEqual(cfg["dns"]["rules"][0]["query_type"], ["A"])
        cfg6 = self.build(mode="full", ipv6_ok=True)
        self.assertEqual(cfg6["dns"]["rules"][0]["query_type"], ["A", "AAAA"])
        self.assertFalse(rule_with(cfg6, ip_version=6, action="reject"))

    def test_services_mode_ai_is_fakeip_and_proxy_only(self):
        cfg = self.build(mode="services", services=["ai"], custom=["example.org"])
        self.assertEqual(cfg["route"]["final"], "direct")
        suffix = cfg["dns"]["rules"][0]["domain_suffix"]
        self.assertIn("claude.ai", suffix)
        self.assertIn("example.org", suffix)
        self.assertEqual(cfg["dns"]["rules"][0]["server"], "fakeip")
        self.assertNotIn("telegram.org", suffix)                              # only the chosen groups
        proxied = rule_with(cfg, outbound="proxy")
        self.assertEqual(len(proxied), 1)
        self.assertIn(ln.FAKEIP_V4, proxied[0]["ip_cidr"])
        self.assertIn("claude.ai", proxied[0]["domain_suffix"])               # also matched by sniffed SNI
        # the same match is refused over IPv6 and QUIC before it can go anywhere else
        self.assertEqual(len(rule_with(cfg, ip_version=6, action="reject")), 2)
        self.assertTrue([r for r in cfg["route"]["rules"] if r.get("network") == "udp" and "domain_suffix" in r])
        direct_dns = [s for s in cfg["dns"]["servers"] if s["tag"] == "direct-dns"][0]
        self.assertEqual((direct_dns["server"], direct_dns["routing_mark"]), ("192.168.1.1", ln.DIRECT_MARK))
        self.assertEqual(cfg["dns"]["strategy"], "ipv4_only")

    def test_direct_doh_replaces_isp_dns(self):
        cfg = self.build(mode="services", services=["ai"], direct_doh="1.1.1.1")
        direct = [s for s in cfg["dns"]["servers"] if s["tag"] == "direct-dns"][0]
        self.assertEqual((direct["type"], direct["server"], direct["server_port"]), ("https", "1.1.1.1", 443))
        self.assertEqual(direct["routing_mark"], ln.DIRECT_MARK)
        prof = profile(direct_dns="doh")
        config, _, _ = lc.plan(prof, 10808, ["203.0.113.10"], False, ["192.168.1.1"])
        self.assertEqual([s for s in config["dns"]["servers"] if s["tag"] == "direct-dns"][0]["type"], "https")

    def test_unknown_mode_rejected(self):
        with self.assertRaises(ValueError):
            ln.build_singbox_config(1, BRIDGE, mode="nope")


class BridgeResolution(unittest.TestCase):
    def fake_getaddrinfo(self, *ips):
        return lambda *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0)) for ip in ips]

    def test_poisoned_system_answer_is_replaced_by_doh(self):
        with patch.object(socket, "getaddrinfo", self.fake_getaddrinfo("10.10.34.36")):
            self.assertEqual(lc.resolve_bridge_ips("bridge.example", doh=lambda n: ["93.184.216.34"]), ["93.184.216.34"])

    def test_clean_answer_does_not_use_doh(self):
        with patch.object(socket, "getaddrinfo", self.fake_getaddrinfo("93.184.216.34")):
            self.assertEqual(lc.resolve_bridge_ips("bridge.example", doh=lambda n: self.fail("DoH used")),
                             ["93.184.216.34"])

    def test_only_poison_everywhere_stops(self):
        with patch.object(socket, "getaddrinfo", self.fake_getaddrinfo("10.10.34.36")):
            with self.assertRaises(SystemExit):
                lc.resolve_bridge_ips("bridge.example", doh=lambda n: ["10.10.34.35"])


class NftRuleset(unittest.TestCase):
    def test_full_mode_default_drop_and_dns_never_outside_tunnel(self):
        text = ln.build_nft_ruleset(BRIDGE, 8443, "full")
        lines = [l.strip() for l in text.splitlines()]
        self.assertEqual(lines[-3], "drop")
        self.assertLess(lines.index("ip daddr { 203.0.113.10 } tcp dport 8443 accept"),
                        lines.index("meta l4proto { tcp, udp } th dport { 53, 853 } drop"))
        self.assertLess(lines.index("meta l4proto { tcp, udp } th dport { 53, 853 } drop"), lines.index("drop"))
        self.assertNotIn("192.168.0.0/16", text)
        self.assertIn("192.168.0.0/16", ln.build_nft_ruleset(BRIDGE, 8443, "full", allow_lan=True))
        # LAN is allowed only after the DNS drop, so a LAN resolver can still not be asked directly
        lan = [l.strip() for l in ln.build_nft_ruleset(BRIDGE, 8443, "full", allow_lan=True).splitlines()]
        self.assertLess(lan.index("meta l4proto { tcp, udp } th dport { 53, 853 } drop"),
                        [i for i, l in enumerate(lan) if "192.168.0.0/16" in l][0])

    def test_services_mode_accepts_by_default_but_lock_blocks_everything(self):
        svc = ln.build_nft_ruleset(BRIDGE, 8443, "services")
        self.assertIn("policy accept", svc)
        self.assertNotIn("\n    drop\n", svc)
        self.assertIn(f"meta mark {ln.DIRECT_MARK:#x} accept", svc)          # sing-box's own DNS for other sites
        lock = ln.build_nft_ruleset(BRIDGE, 8443, "services", lock=True)
        self.assertIn("\n    drop\n", lock)
        self.assertNotIn("meta mark", lock)                                   # nothing is "direct" while locked

    def test_iran_direct_full_mode(self):
        dom = {"domains": ["ir", "digikala.com"], "cidrs": ["2.144.0.0/14", "2a01:5ec0::/29"]}
        with patch.object(ln, "physical_has_ipv6", return_value=False):
            off = ln.build_singbox_config(10808, BRIDGE, "full", direct_dns=["192.168.1.1"])
            cfg = ln.build_singbox_config(10808, BRIDGE, "full", direct_dns=["192.168.1.1"], domestic=dom)
        self.assertNotIn("direct-dns", json.dumps(off))                 # off: exactly as before
        self.assertNotIn('"direct"}', json.dumps(off["route"]["rules"]))
        rules = cfg["dns"]["rules"]
        self.assertEqual(rules[0], {"domain_suffix": ["ir", "digikala.com"], "server": "direct-dns"})
        self.assertEqual(rules[1]["server"], "fakeip")                  # every other name: FakeIP, never local
        self.assertEqual(cfg["dns"]["final"], "blackhole")
        server = next(s for s in cfg["dns"]["servers"] if s["tag"] == "direct-dns")
        self.assertEqual((server["server"], server["routing_mark"]), ("192.168.1.1", ln.DIRECT_MARK))
        direct = [r for r in cfg["route"]["rules"] if r.get("outbound") == "direct"]
        self.assertEqual(direct, [{"domain_suffix": ["ir", "digikala.com"],
                                   "ip_cidr": ["2.144.0.0/14", "2a01:5ec0::/29"], "outbound": "direct"}])
        self.assertEqual(cfg["route"]["final"], "proxy")
        # services mode ignores it (non-selected traffic is direct there anyway)
        with patch.object(ln, "physical_has_ipv6", return_value=False):
            svc = ln.build_singbox_config(10808, BRIDGE, "services", ["ai"], direct_dns=["1.1.1.1"], domestic=dom)
        self.assertNotIn("digikala.com", json.dumps(svc))
        nft = ln.build_nft_ruleset(BRIDGE, 8443, "full", domestic=True)
        lines = [l.strip() for l in nft.splitlines()]
        self.assertLess(lines.index(f"meta mark {ln.DIRECT_MARK:#x} accept"),
                        lines.index("meta l4proto { tcp, udp } th dport { 53, 853 } drop"))
        self.assertEqual(lines[-3], "drop")
        self.assertNotIn("meta mark", ln.build_nft_ruleset(BRIDGE, 8443, "full", lock=True, domestic=True))
        self.assertNotIn("meta mark", ln.build_nft_ruleset(BRIDGE, 8443, "full"))

    def test_iran_direct_profile_switch(self):
        prof = dict(lc.PROFILE_TEMPLATE, server="b.example", username="u", password="p", mode="full")
        self.assertIsNone(lc.domestic_list(prof))
        prof["iran_direct"] = True
        with patch.object(lc, "log"):
            data = lc.domestic_list(prof, refresh=False)
        self.assertIn("ir", data["domains"])
        self.assertIsNone(lc.domestic_list(dict(prof, mode="services")))
        with patch.object(ln, "physical_has_ipv6", return_value=False):
            config, final, lock = lc.plan(prof, 10808, BRIDGE, False, ["192.168.1.1"], data)
        self.assertIn("direct-dns", json.dumps(config))
        self.assertIn("meta mark", final)
        self.assertNotIn("meta mark", lock)

    def test_services_mode_blocks_selected_ranges_outside_tunnel(self):
        text = ln.build_nft_ruleset(BRIDGE, 8443, "services", services=["telegram"])
        self.assertIn("149.154.160.0/20", text)
        self.assertIn("ip6 daddr", text)

    @unittest.skipUnless(shutil.which("nft") and hasattr(os, "geteuid") and os.geteuid() == 0, "needs nft and root")
    def test_rulesets_pass_nft_check(self):
        for mode in ln.MODES:
            for lock in (False, True):
                try:
                    ln.nft_check(ln.build_nft_ruleset(BRIDGE, 8443, mode, lock=lock, allow_lan=True))
                except ln.NetworkError as error:
                    if "Operation not permitted" in str(error):
                        self.skipTest("no CAP_NET_ADMIN")
                    raise


class Helpers(unittest.TestCase):
    def test_resolv_conf_parsing_skips_loopback_stub_and_tunnel(self):
        text = "nameserver 127.0.0.53\nnameserver 192.168.1.1\nnameserver 172.19.0.2\nnameserver ::1\nnameserver 192.168.1.1\n"
        self.assertEqual(ln.parse_resolv_conf(text, (ln.TUN_DNS,)), ["192.168.1.1"])

    def test_dns_guard_resolv_conf_roundtrip_and_symlink_restore(self):
        with tempfile.TemporaryDirectory() as d, patch.object(ln.shutil, "which", return_value=None):
            resolv = os.path.join(d, "resolv.conf")
            Path(resolv).write_text("nameserver 192.168.1.1\n")
            guard = ln.DnsGuard(os.path.join(d, "state"), resolv_path=resolv)
            self.assertEqual(guard.apply(), "resolv.conf")
            self.assertTrue(ln.DnsGuard.points_to_tunnel(resolv))
            guard.restore()
            self.assertEqual(Path(resolv).read_text(), "nameserver 192.168.1.1\n")
            target = os.path.join(d, "stub")
            Path(target).write_text("nameserver 127.0.0.53\n")
            os.unlink(resolv)
            os.symlink(target, resolv)
            guard.apply()
            self.assertFalse(os.path.islink(resolv))
            guard.restore()
            self.assertTrue(os.path.islink(resolv) and os.readlink(resolv) == target)

    def test_state_roundtrip_and_bad_file(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "x", "state.json")
            ln.save_state(path, {"a": 1})
            self.assertEqual(ln.load_state(path), {"a": 1})
            Path(path).write_text("[1")
            self.assertEqual(ln.load_state(path), {})

    def test_profile_validation(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "p.json")
            Path(path).write_text(json.dumps({"server": "b.example", "username": "u", "password": "p"}))
            prof = lc.load_profile(path)
            self.assertEqual((prof["mode"], prof["services"]), ("services", ["ai"]))
            Path(path).write_text(json.dumps({"server": "b", "username": "u", "password": "p", "services": ["zzz"]}))
            with self.assertRaises(SystemExit):
                lc.load_profile(path)
            Path(path).write_text(json.dumps({"server": "b", "username": "u"}))
            with self.assertRaises(SystemExit):
                lc.load_profile(path)

    def test_zombie_is_not_alive(self):
        p = subprocess.Popen(["true"])
        time.sleep(0.3)
        if os.path.exists(f"/proc/{p.pid}/stat"):
            self.assertFalse(lc.pid_alive(p.pid))
        p.wait()

    def stopped(self, result, present=True):
        calls = []
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "state.json")
            ln.save_state(path, {"server": "b.example", "bridge_ips": ["203.0.113.10"], "bridge_port": 443})
            with patch.object(lc, "STATE_PATH", path), patch.object(ln, "nft_present", return_value=present), \
                    patch.object(ln, "nft_apply", side_effect=calls.append), \
                    patch.object(lc, "cleanup", side_effect=lambda: calls.append("open")):
                lc.service_stopped(result)
                held = lc.held_session("b.example"), lc.held_session("other.example")
        return calls, held

    def test_service_end_opens_the_lock_only_when_asked(self):
        for result in ("success", "timeout"):
            self.assertEqual(self.stopped(result)[0], ["open"])
        for result in ("exit-code", "signal", "core-dump"):
            calls, held = self.stopped(result)
            self.assertEqual(len(calls), 1)
            self.assertRegex(calls[0], r"203\.0\.113\.10.* tcp dport 443 accept")
            self.assertRegex(calls[0], r"\n    drop\n  }")
            self.assertEqual(held[0]["bridge_ips"], ["203.0.113.10"])
            self.assertEqual(held[1], {})
        self.assertEqual(self.stopped("exit-code", present=False), ([], ({}, {})))    # never locked: nothing to keep

    def test_plan_matches_profile(self):
        with patch.object(ln, "physical_has_ipv6", return_value=False):
            config, final, lock = lc.plan(profile(mode="full"), 10808, BRIDGE, False)
        self.assertEqual(config["route"]["final"], "proxy")
        self.assertIn("drop", final)
        self.assertIn("drop", lock)


@unittest.skipUnless(CORE and os.path.isfile(CORE), "SINGBOX_TEST_BINARY is not available")
class RealSingbox(unittest.TestCase):
    def test_generated_configs_pass_sing_box_check(self):
        with tempfile.TemporaryDirectory() as d:
            for mode in ln.MODES:
                for v6 in (False, True):
                    with patch.object(ln, "physical_has_ipv6", return_value=v6):
                        cfg = ln.build_singbox_config(10808, BRIDGE, mode, ["ai", "telegram"], ["example.org"],
                                                      ipv6_ok=v6, direct_dns=["192.168.1.1"])
                    path = os.path.join(d, f"{mode}{v6}.json")
                    Path(path).write_text(json.dumps(cfg))
                    done = subprocess.run([CORE, "check", "-c", path], capture_output=True, text=True)
                    self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
            with patch.object(ln, "physical_has_ipv6", return_value=False):
                cfg = ln.build_singbox_config(10808, BRIDGE, "services", ["ai"], direct_doh="1.1.1.1")
            path = os.path.join(d, "doh.json")
            Path(path).write_text(json.dumps(cfg))
            done = subprocess.run([CORE, "check", "-c", path], capture_output=True, text=True)
            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
            dom = {"domains": ["ir", "digikala.com"], "cidrs": ["2.144.0.0/14", "2a01:5ec0::/29"]}
            for v6 in (False, True):
                with patch.object(ln, "physical_has_ipv6", return_value=v6):
                    cfg = ln.build_singbox_config(10808, BRIDGE, "full", ipv6_ok=v6, direct_dns=["192.168.1.1"],
                                                  domestic=dom)
                path = os.path.join(d, f"iran{v6}.json")
                Path(path).write_text(json.dumps(cfg))
                done = subprocess.run([CORE, "check", "-c", path], capture_output=True, text=True)
                self.assertEqual(done.returncode, 0, done.stdout + done.stderr)

    def query(self, port, name, kind):
        qname = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
        request = struct.pack("!HHHHHH", 7, 0x100, 1, 0, 0, 0) + qname + struct.pack("!HH", kind, 1)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(3)
            s.sendto(request, ("127.0.0.1", port))
            return s.recv(4096)

    def test_dns_policy_ai_names_never_resolved_locally(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        with patch.object(ln, "physical_has_ipv6", return_value=False):
            cfg = ln.build_singbox_config(10808, BRIDGE, "services", ["ai"], direct_dns=["127.0.0.1"])
        # only the TUN is replaced; DNS rules, sniffing and routing stay as generated
        cfg["inbounds"] = [{"type": "direct", "listen": "127.0.0.1", "listen_port": port,
                            "override_address": "1.1.1.1", "override_port": 53}]
        cfg["outbounds"][1].pop("routing_mark")
        for server in cfg["dns"]["servers"]:
            server.pop("routing_mark", None)
        cfg["route"].pop("auto_detect_interface")
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "c.json"
            path.write_text(json.dumps(cfg))
            log = open(Path(d) / "log", "w+")
            proc = subprocess.Popen([CORE, "run", "-c", str(path)], stdout=log, stderr=log)
            try:
                for _ in range(60):
                    time.sleep(0.1)
                    log.flush()
                    log.seek(0)
                    text = log.read()
                    if "sing-box started" in text or proc.poll() is not None:
                        break
                self.assertIsNone(proc.poll(), text)
                import ipaddress
                answer = self.query(port, "claude.ai", 1)
                self.assertEqual(struct.unpack("!H", answer[6:8])[0], 1)
                self.assertIn(ipaddress.ip_address(answer[-4:]), ipaddress.ip_network(ln.FAKEIP_V4))
                for kind in (28, 65):                                           # AAAA and HTTPS: empty, no hints
                    answer = self.query(port, "claude.ai", kind)
                    self.assertEqual((answer[3] & 15, struct.unpack("!H", answer[6:8])[0]), (0, 0))
            finally:
                proc.terminate()
                proc.wait(5)
                log.close()


if __name__ == "__main__":
    unittest.main()
