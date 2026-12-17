"""Optional Iran-direct list (roadmap phase 10): validation, generator, cache/refresh, matching."""
import json
import os
import sys
import tempfile
import unittest

from tapik_bridge import regions as rg

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import gen_ir_routes as gen  # noqa: E402

DELEGATED = """2|ripencc|1700000000|5|19830705|20251217|+0100
ripencc|*|ipv4|*|3|summary
ripencc|IR|ipv4|2.144.0.0|262144|20100101|allocated|x
ripencc|IR|ipv4|5.22.0.0|65536|20110101|allocated|x
ripencc|IR|ipv4|5.23.0.0|65536|20110101|allocated|x
ripencc|IR|ipv4|185.1.2.0|768|20140101|assigned|x
ripencc|DE|ipv4|5.1.0.0|65536|20110101|allocated|x
ripencc|IR|ipv4|5.200.0.0|1024|20110101|available|x
ripencc|IR|ipv6|2a01:5ec0::|29|20120101|allocated|x
ripencc|IR|asn|12880|1|20000101|allocated|x
"""


def sample(**kw):
    data = {"version": 20261217, "updated": "2026-12-17", "domains": ["ir", "digikala.com"],
            "cidrs": ["2.144.0.0/14", "5.22.0.0/15", "2a01:5ec0::/29"]}
    data.update(kw)
    return data


class ValidateTest(unittest.TestCase):
    def test_good(self):
        out = rg.validate(sample())
        self.assertEqual(out["domains"], ["digikala.com", "ir"])
        self.assertEqual(len(out["cidrs"]), 3)

    def test_rejects_unsafe(self):
        for bad in (sample(cidrs=["10.0.0.0/8"]), sample(cidrs=["127.0.0.0/8"]), sample(cidrs=["0.0.0.0/0"]),
                    sample(cidrs=["1.0.0.0/4"]), sample(cidrs=["5.22.0.1/15"]), sample(cidrs=["fd00::/8"]),
                    sample(cidrs=["nope"]), sample(domains=["bad domain"]), sample(domains="ir"),
                    sample(cidrs=["2.144.0.0/14"] * (rg.MAX_CIDRS + 1)), sample(version="x"), []):
            with self.assertRaises(rg.RegionError, msg=str(bad)[:80]):
                rg.validate(bad)
        with self.assertRaises(rg.RegionError):
            rg.parse(b"{not json")
        with self.assertRaises(rg.RegionError):
            rg.parse(b" " * (rg.MAX_BYTES + 1))

    def test_seed_and_published_files_valid(self):
        seed = rg.load_file(rg.SEED)
        self.assertIn("ir", seed["domains"])
        self.assertEqual(seed["cidrs"], [])
        self.assertEqual(seed["domains"], gen.read_domains(os.path.join(ROOT, "regions", "ir-domains.txt")))
        published = os.path.join(ROOT, "downloads", rg.NAME)
        if os.path.exists(published):
            data = rg.load_file(published)
            self.assertGreater(len(data["cidrs"]), 100)
            self.assertEqual(data["domains"], seed["domains"])

    def test_matching(self):
        d = rg.validate(sample())
        for host, want in (("www.digikala.com", True), ("digikala.com", True), ("shaparak.ir", True),
                           ("x.ir.example.com", False), ("notdigikala.com", False), ("google.com", False)):
            self.assertEqual(rg.matches_domain(host, d["domains"]), want, host)
        self.assertTrue(rg.matches_ip("2.145.1.1", d["cidrs"]))
        self.assertTrue(rg.matches_ip("2a01:5ec0::1", d["cidrs"]))
        self.assertFalse(rg.matches_ip("8.8.8.8", d["cidrs"]))
        self.assertFalse(rg.matches_ip("not-ip", d["cidrs"]))


class GeneratorTest(unittest.TestCase):
    def test_parse_delegated(self):
        nets = gen.parse_delegated(DELEGATED)
        self.assertEqual(nets, ["2.144.0.0/14", "5.22.0.0/15", "185.1.2.0/23", "185.1.4.0/24", "2a01:5ec0::/29"])
        rg.validate(sample(cidrs=nets))

    def test_refuses_tiny_source(self):
        with tempfile.TemporaryDirectory() as d:
            src = os.path.join(d, "s.txt")
            with open(src, "w") as f:
                f.write(DELEGATED)
            with self.assertRaises(SystemExit):
                gen.main(["--source", src, "--out", os.path.join(d, "o.json")])
            self.assertFalse(os.path.exists(os.path.join(d, "o.json")))


class CacheTest(unittest.TestCase):
    def test_download_cache_and_fallbacks(self):
        logs = []
        with tempfile.TemporaryDirectory() as d:
            raw = json.dumps(sample()).encode()
            calls = []

            def fetch():
                calls.append(1)
                return raw
            data = rg.load(d, fetch=fetch, log=logs.append)
            self.assertEqual(data["version"], 20261217)
            rg.load(d, fetch=fetch)                       # fresh cache: no second download
            self.assertEqual(len(calls), 1)
            later = lambda: os.path.getmtime(os.path.join(d, rg.NAME)) + rg.MAX_AGE + 10   # noqa: E731

            def broken():
                raise OSError("filtered")
            data = rg.load(d, fetch=broken, now=later, log=logs.append)
            self.assertEqual(data["version"], 20261217)   # stale cache beats nothing
            self.assertIn("not updated", logs[-1])
            older = json.dumps(sample(version=1)).encode()
            data = rg.load(d, fetch=lambda: older, now=later)
            self.assertEqual(data["version"], 20261217)   # never goes back to an older list
            data = rg.load(d, fetch=lambda: b"{bad", now=later)
            self.assertEqual(data["version"], 20261217)
        with tempfile.TemporaryDirectory() as d:
            data = rg.load(d, fetch=broken)
            self.assertEqual(data["cidrs"], [])           # bundled seed
            self.assertIn("ir", data["domains"])


if __name__ == "__main__":
    unittest.main()
