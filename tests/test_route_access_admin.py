"""Exercise the actual operator CLI without contacting a provider."""
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from tapik_bridge import admin, route_access


class AccessCLI(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "bridge.json"
        self.path.write_text(json.dumps({"users":[{"name":"alice","password":"fixture-only"},{"name":"bob","password":"other"}]}))

    def load(self):
        return json.loads(self.path.read_text())

    def cli(self, *args):
        with contextlib.redirect_stdout(io.StringIO()) as output:
            admin.main(["--config", str(self.path), *args])
        return output.getvalue()

    def test_register_grant_revoke_and_disable(self):
        self.cli("routes","register","work","openvpn-sidecar","1099","--isolated")
        self.cli("routes","register","local-tor","tor","9050")
        self.assertNotIn("egress_policy",self.load())
        self.assertNotIn("1099",self.cli("routes","list"))
        flags = ("--bridge-default","off","--smart-dns-choice","off")
        self.cli("routes","grant","alice","--allow","work","--allow","local-tor",*flags)
        self.assertEqual(self.load()["egress_policy"]["users"]["alice"]["allowed"],["work","local-tor"])
        self.cli("routes","grant","alice","--allow","local-tor",*flags)
        self.assertEqual(self.load()["egress_policy"]["users"]["alice"]["allowed"],["local-tor"])
        self.cli("disable","alice")
        self.assertNotIn("alice",self.load()["egress_policy"]["users"])
        self.assertTrue(self.load()["users"][0]["require_named_egress"])

    def test_rejections_leave_file_unchanged(self):
        snap = self.path.read_bytes()
        for args in (("routes","register","work","openvpn-sidecar","1099"),
                     ("routes","grant","alice","--allow","missing","--bridge-default","off","--smart-dns-choice","off"),
                     ("routes","grant","alice","--bridge-default","off","--smart-dns-choice","on")):
            with self.assertRaises(SystemExit):
                self.cli(*args)
            self.assertEqual(self.path.read_bytes(),snap)

    def test_kernel_only_ingress_cannot_offer_named_only_enforcement(self):
        cfg = self.load()
        cfg["vpn_servers"] = {"openvpn":{"enabled":True}}
        with self.assertRaisesRegex(ValueError,"kernel"):
            route_access.set_access(cfg,"alice",["direct"],allow_default=False,allow_dns=False)
        self.assertNotIn("egress_policy",cfg)


class AccountDraftReview(unittest.TestCase):
    def test_gui_lockout_requires_explicit_disable(self):
        from tapik_bridge.gui_route_access import validate_account_draft
        with self.assertRaisesRegex(ValueError,"Disable user"):
            validate_account_draft([],False,False)
        with self.assertRaisesRegex(ValueError,"Smart DNS"):
            validate_account_draft(["direct"],False,True)
        self.assertIsNone(validate_account_draft(["direct"],False,False))
        self.assertIsNone(validate_account_draft([],True,False))
