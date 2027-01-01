"""No remote DNS, system changes or actual provider credentials."""
import tempfile
from pathlib import Path
import unittest
import json

from tapik_bridge import smartdns_setup as s


class SetupTests(unittest.TestCase):
    def draft(self, before=None, **kw):
        return s.draft("Example.ORG, example.org\n# comments\nhello.example.net",
                       "8.8.8.8", provider="generic", transport="tcp",
                       mode="preserve", before=before, **kw)

    def test_preview_validation_and_legacy(self):
        policy = self.draft()
        self.assertEqual(policy["domains"], ["example.org", "hello.example.net"])
        self.assertEqual(policy["default_mode"], "off")
        self.assertNotIn("provider", policy)
        self.assertIn("NOT tested", s.preview(policy))
        old = {"domains": ["example.org"], "servers": ["8.8.8.8"]}
        self.assertNotIn("default_mode", self.draft(old))
        with self.assertRaises(ValueError):
            s.draft("https://example.org", "8.8.8.8", provider="shecan",
                    transport="tcp", mode="off", before=None)
        with self.assertRaises(ValueError):
            s.draft("example.org", "127.0.0.1", provider="shecan",
                    transport="tcp", mode="off", before=None)

    def test_bounded_local_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "domains.txt"
            p.write_bytes(b"\xef\xbb\xbfexample.org\n")
            self.assertEqual(s.parse_list(s.read_list(p)), ["example.org"])
            p.write_bytes(b"x" * (s.MAX_LIST_BYTES + 1))
            with self.assertRaises(ValueError):
                s.read_list(p)

    def test_review_save_stale_undo_preserves_unrelated_settings(self):
        # Actual config read/write functions; synthetic data only.
        with tempfile.TemporaryDirectory() as tmp:
            p = str(Path(tmp) / "bridge.json")
            base = {"users": [], "other_setting": {"value": 13}}
            Path(p).write_text(json.dumps(base))
            before = s.read_settings(p)
            policy = self.draft()
            with self.assertRaises(ValueError):
                s.apply(p, before, policy)
            self.assertEqual(json.loads(Path(p).read_text()), base)
            s.apply(p, before, policy, approved=True)
            with self.assertRaises(ValueError):
                s.apply(p, before, None)
            s.apply(p, policy, before, approved=True)
            self.assertEqual(json.loads(Path(p).read_text())["other_setting"], base["other_setting"])
            self.assertIsNone(s.read_settings(p))
