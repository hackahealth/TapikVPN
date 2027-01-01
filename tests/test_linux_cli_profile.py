"""Linux CLI profile compatibility (Behno-VPN 8697f6d, MIT).

Tests enter the public CLI without starting a VPN, resolving DNS or changing routes.
"""
import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tapik_bridge import linux_client as client

class ProfileCLI(unittest.TestCase):
    def test_rejects_non_object_and_invalid_port_before_account_login(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "profile.json"
            base = {"server":"bridge.example.org","username":"fixture","password":"private-fixture"}
            with patch.object(client,"discover_account",side_effect=AssertionError("network must not be started")) as login:
                for bad in ([], None, "secret", 7, True):
                    with self.subTest(bad=type(bad).__name__):
                        path.write_text(json.dumps(bad))
                        with self.assertRaisesRegex(SystemExit,"profile must be a JSON object"):
                            client.main(["--profile",str(path),"account"])
                for bad in (0,-1,65536,True,False,"443",1.5,None,[],{}):
                    with self.subTest(port=bad):
                        path.write_text(json.dumps(dict(base,port=bad)))
                        with self.assertRaisesRegex(SystemExit,"port must be an integer between 1 and 65535"):
                            client.main(["--profile",str(path),"account"])
                login.assert_not_called()

    def test_valid_integer_port_reaches_existing_profile_loader(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"profile.json"
            for value in (1,443,65535):
                path.write_text(json.dumps({"server":"bridge.example.org","port":value,"username":"fixture","password":"private-fixture"}))
                self.assertEqual(client.load_profile(path)["port"],value)

    def test_relative_init_secure_non_overwriting(self):
        with tempfile.TemporaryDirectory() as d:
            cwd=Path.cwd()
            try:
                os.chdir(d)
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(client.main(["--profile","local.json","init"]),0)
                    f=Path("local.json")
                    self.assertEqual(json.loads(f.read_text()),client.PROFILE_TEMPLATE)
                    if os.name=="posix":
                        self.assertEqual(f.stat().st_mode & 0o777,0o600)
                    f.write_text("user data")
                    with self.assertRaisesRegex(SystemExit,"exists; not overwritten"):
                        client.main(["--profile","local.json","init"])
                    self.assertEqual(f.read_text(),"user data")
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(client.main(["--profile","nested/path.json","init"]),0)
                    self.assertTrue(Path("nested/path.json").is_file())
            finally:
                os.chdir(cwd)
