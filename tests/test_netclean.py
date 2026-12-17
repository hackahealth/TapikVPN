"""Leftover cleanup before connecting (roadmap phase 8): parsers, scanners, apply/undo. No system change."""
import json
import os
import tempfile
import unittest
from types import SimpleNamespace

from tapik_bridge import netclean as nc

RULES = [
    {"priority": 0, "src": "all", "table": "local"},
    {"priority": 9000, "src": "all", "table": "2022"},
    {"priority": 9001, "not": None, "src": "all", "table": "2022"},
    {"priority": 32764, "src": "all", "table": "main", "suppress_prefixlen": 0},
    {"priority": 32765, "not": None, "src": "all", "fwmark": "0xca6c", "table": "51820"},
    {"priority": 32766, "src": "all", "table": "main"},
    {"priority": 32767, "src": "all", "table": "default"},
]
ROUTES = [
    {"dst": "default", "gateway": "192.168.1.1", "dev": "eth0", "protocol": "dhcp", "metric": 100, "flags": []},
    {"dst": "192.168.1.0/24", "dev": "eth0", "protocol": "kernel", "scope": "link", "prefsrc": "192.168.1.5"},
    {"type": "blackhole", "dst": "0.0.0.0/1", "flags": []},
    {"dst": "default", "dev": "tapik0", "table": "2022", "flags": []},
    {"dst": "10.8.0.0/24", "dev": "tun0", "flags": []},
]
ADDRS = [
    {"ifname": "lo", "addr_info": [{"family": "inet", "local": "127.0.0.1", "prefixlen": 8}]},
    {"ifname": "eth0", "addr_info": [{"family": "inet", "local": "192.168.1.5", "prefixlen": 24}]},
    {"ifname": "tapik0", "addr_info": [{"family": "inet", "local": "172.19.0.1", "prefixlen": 30}]},
    {"ifname": "br-1a2b", "addr_info": [{"family": "inet", "local": "172.19.0.1", "prefixlen": 16}]},
    {"ifname": "docker0", "addr_info": [{"family": "inet", "local": "172.17.0.1", "prefixlen": 16}]},
]

ROUTE_PRINT = """===========================================================================
Interface List
 12...00 15 5d 01 02 03 ......Intel(R) Ethernet
  1...........................Software Loopback Interface 1
===========================================================================

IPv4 Route Table
===========================================================================
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0      192.168.1.1    192.168.1.5     25
          0.0.0.0        128.0.0.0         10.8.0.5       10.8.0.6     26
        127.0.0.0        255.0.0.0         On-link         127.0.0.1    331
      192.168.1.0    255.255.255.0         On-link       192.168.1.5    281
        128.0.0.0        128.0.0.0         10.8.0.5       10.8.0.6     26
===========================================================================
Persistent Routes:
  Network Address          Netmask  Gateway Address  Metric
          0.0.0.0        128.0.0.0         10.8.0.5       1
         10.0.0.0      255.0.0.0       192.168.1.254       1
         172.16.0.0    255.240.0.0       10.99.0.1       1
===========================================================================

IPv6 Route Table
===========================================================================
Active Routes:
 If Metric Network Destination      Gateway
  1    331 ::1/128                  On-link
===========================================================================
"""

DISPLAYDNS = """
Windows IP Configuration

    www.instagram.com
    ----------------------------------------
    Record Name . . . . . : www.instagram.com
    Record Type . . . . . : 1
    Time To Live  . . . . : 120
    Data Length . . . . . : 4
    Section . . . . . . . : Answer
    A (Host) Record . . . : 10.10.34.35

    example.com
    ----------------------------------------
    Record Name . . . . . : example.com
    Record Type . . . . . : 1
    A (Host) Record . . . : 93.184.216.34
"""


def ids(findings):
    return [f["id"] for f in findings]


class LinuxScanTest(unittest.TestCase):
    def test_leftovers_found_and_labelled(self):
        found = nc.linux_scan(RULES, ROUTES, ADDRS, ["tapik_ks", "filter"], connected=False,
                              singbox_ours=True, nm_present=True, nm_unmanaged=False)
        by = {}
        for f in found:
            by.setdefault(f["id"], []).append(f)
        self.assertTrue(by["tapik_link"][0]["ours"])
        self.assertTrue(by["tapik_nft"][0]["ours"])
        self.assertEqual(len(by["singbox_rule"]), 2)
        self.assertTrue(all(f["ours"] for f in by["singbox_rule"]))
        self.assertEqual(by["singbox_rule"][1]["fix"][0],
                         ["ip", "-4", "rule", "del", "priority", "9001", "not", "from", "all", "table", "2022"])
        self.assertEqual(by["singbox_route"][0]["fix"][0],
                         ["ip", "-4", "route", "del", "0.0.0.0/0", "dev", "tapik0", "table", "2022"])
        wg = by["wg_quick_rule"]
        self.assertEqual(len(wg), 2)                       # fwmark rule and the suppress_prefixlength rule
        self.assertFalse(any(f["ours"] for f in wg))
        self.assertIn("suppress_prefixlength", wg[0]["fix"][0])
        self.assertEqual(wg[0]["undo"][0][3], "add")
        self.assertEqual(by["blackhole_default"][0]["fix"][0], ["ip", "-4", "route", "del", "blackhole", "0.0.0.0/1"])
        self.assertFalse(by["blackhole_default"][0]["ours"])
        self.assertEqual([f["detail"].split()[0] for f in by["subnet_overlap"]], ["br-1a2b"])
        self.assertTrue(by["nm_unmanaged"][0]["ours"])

    def test_unrelated_routes_never_listed(self):
        found = nc.linux_scan(RULES, ROUTES, ADDRS, [], connected=False)
        text = json.dumps(found)
        self.assertNotIn("192.168.1.0/24", text)
        self.assertNotIn("10.8.0.0/24", text)
        self.assertNotIn("docker0", text)
        self.assertNotIn('"local"', text)
        # sing-box rules of an unknown sing-box are reported, not cleaned automatically
        self.assertFalse(any(f["ours"] for f in found if f["id"].startswith("singbox")))

    def test_running_session_untouched(self):
        found = nc.linux_scan(RULES, ROUTES, ADDRS, ["tapik_ks"], connected=True, singbox_ours=True,
                              nm_present=True, nm_unmanaged=True)
        self.assertFalse({"tapik_link", "tapik_nft", "singbox_rule", "singbox_route"} & set(ids(found)))

    def test_wg_rules_kept_while_wireguard_is_up(self):
        addrs = ADDRS + [{"ifname": "wg0", "addr_info": []}]
        self.assertNotIn("wg_quick_rule", ids(nc.linux_scan(RULES, ROUTES, addrs)))

    def test_collect_linux_with_fake_commands(self):
        out = {("ip", "-j", "-4", "rule"): json.dumps(RULES), ("ip", "-j", "addr"): json.dumps(ADDRS),
               ("ip", "-j", "-4", "route", "show", "table", "all"): json.dumps(ROUTES),
               ("nft", "list", "tables"): "table inet tapik_ks\ntable ip nat\n"}

        def run(cmd):
            return SimpleNamespace(returncode=0, stdout=out.get(tuple(cmd), "[]"), stderr="")
        found = nc.collect_linux(run, state={"pid": 1, "singbox_pid": 2}, pid_alive=lambda pid: False)
        self.assertIn("tapik_nft", ids(found))
        self.assertTrue(next(f for f in found if f["id"] == "singbox_rule")["ours"])


class WindowsScanTest(unittest.TestCase):
    def test_parse_route_print(self):
        routes = nc.parse_route_print(ROUTE_PRINT)
        active = [r for r in routes if not r["persistent"]]
        persistent = [r for r in routes if r["persistent"]]
        self.assertEqual(len(active), 5)
        self.assertEqual(active[0], {"dest": "0.0.0.0", "mask": "0.0.0.0", "gateway": "192.168.1.1",
                                     "iface": "192.168.1.5", "metric": 25, "persistent": False})
        self.assertEqual(len(persistent), 3)
        self.assertEqual(persistent[0]["metric"], 1)
        self.assertNotIn("::1/128", json.dumps(routes))

    def test_stale_split_default_and_persistent(self):
        routes = nc.parse_route_print(ROUTE_PRINT)
        found = nc.windows_scan(routes, ["192.168.1.5/24", "127.0.0.1/8"],
                                ["MyVPN_KS_AllowLAN", "MyVPN_KS_AllowTUN", "Other"])
        stale = [f for f in found if f["id"] == "stale_default_route"]
        self.assertEqual(len(stale), 2)       # 0/1 and 128/1 (the persistent copy of 0/1 is the same route)
        self.assertEqual(stale[0]["fix"][0], ["route", "delete", "0.0.0.0", "mask", "128.0.0.0", "10.8.0.5"])
        self.assertEqual(stale[0]["undo"][0], ["route", "add", "0.0.0.0", "mask", "128.0.0.0", "10.8.0.5",
                                               "metric", "26"])
        pers = [f for f in found if f["id"] == "stale_persistent_route"]
        self.assertEqual([f["fix"][0][2] for f in pers], ["172.16.0.0"])       # 10/8 via a LAN gateway is kept
        self.assertEqual(pers[0]["undo"][0][:2], ["route", "-p"])
        fw = [f for f in found if f["id"] == "tapik_fw_rules"]
        self.assertTrue(fw[0]["ours"])
        self.assertIn("2 Kill Switch", fw[0]["detail"])
        self.assertFalse(any(f["ours"] for f in found if "route" in f["id"]))

    def test_live_vpn_and_kill_switch_untouched(self):
        routes = nc.parse_route_print(ROUTE_PRINT)
        found = nc.windows_scan(routes, ["192.168.1.5/24", "10.8.0.6/24"], ["MyVPN_KS_AllowLAN"])
        self.assertNotIn("stale_default_route", ids(found))
        found = nc.windows_scan(routes, ["192.168.1.5/24"], ["MyVPN_KS_AllowLAN"], ks_recovery=True)
        self.assertNotIn("tapik_fw_rules", ids(found))
        found = nc.windows_scan(routes, ["192.168.1.5/24"], ["MyVPN_KS_AllowLAN"], connected=True)
        self.assertEqual(ids(found), ["stale_persistent_route"])


class DnsCacheTest(unittest.TestCase):
    def test_sinkhole_records(self):
        entries = nc.parse_displaydns(DISPLAYDNS)
        self.assertEqual(entries, [("www.instagram.com", "10.10.34.35"), ("example.com", "93.184.216.34")])
        names = nc.sinkhole_records(entries)
        self.assertEqual(names, ["www.instagram.com"])
        f = nc.dns_cache_finding(names)[0]
        self.assertTrue(f["ours"])
        self.assertEqual(f["fix"], [["ipconfig", "/flushdns"]])
        self.assertEqual(nc.dns_cache_finding([]), [])
        self.assertEqual(nc.dns_cache_finding(names, "linux")[0]["fix"], [["resolvectl", "flush-caches"]])


class ApplyTest(unittest.TestCase):
    def test_apply_ours_only_then_undo(self):
        found = nc.linux_scan(RULES, ROUTES, ADDRS, ["tapik_ks"], singbox_ours=True)
        calls = []

        def run(cmd):
            calls.append(cmd)
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        with tempfile.TemporaryDirectory() as d:
            backup = os.path.join(d, "clean.json")
            done, skipped = nc.apply(found, run, dry_run=True, backup_path=backup)
            self.assertEqual(calls, [])
            self.assertFalse(os.path.exists(backup))
            done, skipped = nc.apply(found, run, backup_path=backup)
            self.assertTrue(all(f["ours"] for f in done))
            self.assertIn(["nft", "delete", "table", "inet", "tapik_ks"], calls)
            self.assertFalse(any("51820" in c or "blackhole" in c for c in calls))
            calls.clear()
            n = nc.undo_last(run, backup)
            self.assertEqual(n, 3)                  # two sing-box rules and the sing-box route
            self.assertTrue(all(c[3] == "add" for c in calls))
            self.assertEqual(nc.undo_last(run, backup), 0)

    def test_apply_all_and_nm_file(self):
        found = nc.linux_scan([], [], ADDRS[:2], nm_present=True)
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "conf.d", nc.NM_UNMANAGED_FILE)
            for f in found:
                f["fix"] = [[c[0], path, c[2]] if c[0] == "tapik-write" else c for c in f["fix"]]
                f["undo"] = [["rm", "-f", path]]
            calls = []
            nc.apply(found, lambda c: calls.append(c) or SimpleNamespace(returncode=0), backup_path=os.path.join(d, "b.json"))
            with open(path, encoding="utf-8") as fh:
                self.assertIn("interface-name:tapik0", fh.read())
            self.assertEqual(calls, [["nmcli", "general", "reload"]])
            nc.undo_last(lambda c: SimpleNamespace(returncode=0), os.path.join(d, "b.json"))
            self.assertFalse(os.path.exists(path))

    def test_report_lines(self):
        found = nc.linux_scan(RULES, ROUTES, ADDRS, [])
        done, _ = nc.apply(found, None, dry_run=True)
        lines = nc.report(found, done, dry_run=True)
        self.assertTrue(any(line.startswith("[Clean] would clean: interface tapik0") for line in lines))
        self.assertTrue(any("found (not changed)" in line for line in lines))
        self.assertIn("--all", lines[-1])


class LinuxClientCleanTest(unittest.TestCase):
    def test_before_connect_keeps_fail_closed_lock(self):
        from unittest.mock import patch
        from tapik_bridge import linux_client as lc
        found = nc.linux_scan(RULES, ROUTES, ADDRS, ["tapik_ks"], singbox_ours=True)
        calls, logs = [], []
        with tempfile.TemporaryDirectory() as d, \
                patch.object(lc.netclean, "collect_linux", lambda *a: [dict(f) for f in found]), \
                patch.object(lc, "_safe_run", lambda c: calls.append(c) or SimpleNamespace(returncode=0)), \
                patch.object(lc, "CLEAN_BACKUP", os.path.join(d, "b.json")), \
                patch.object(lc, "log", logs.append):
            lc.clean(before_connect=True)
            self.assertNotIn(["nft", "delete", "table", "inet", "tapik_ks"], calls)
            self.assertIn(["ip", "link", "delete", "tapik0"], calls)
            self.assertFalse(any("51820" in c for c in calls))
            self.assertTrue(any("clean --all" in line for line in logs))
            calls.clear()
            lc.clean(include_foreign=True)
            self.assertIn(["nft", "delete", "table", "inet", "tapik_ks"], calls)
            self.assertTrue(any("51820" in c for c in calls))


if __name__ == "__main__":
    unittest.main()
