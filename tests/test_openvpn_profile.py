"""Offline synthetic profile intake. No VPN binaries or provider sockets."""
import contextlib
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tapik_bridge import openvpn_profile as p

PROFILE = b"""client
dev tun
proto udp
remote test.example 1194
remote-cert-tls server
<ca>
-----BEGIN CERTIFICATE-----
RklYVFVSRQ==
-----END CERTIFICATE-----
</ca>
<auth-user-pass>
fixture-user
fixture-password
</auth-user-pass>
"""


class PreviewTest(unittest.TestCase):
    def test_private_material_never_in_summary_or_repr(self):
        result = p.parse_profile(PROFILE)
        self.assertEqual(result.summary()["status"], "prepared-not-connected")
        self.assertEqual(result.summary()["remote_count"], 1)
        for secret in ("fixture-user", "fixture-password", "test.example", "RklYVFVSRQ"):
            self.assertNotIn(secret, repr(result))
            self.assertNotIn(secret, repr(result.summary()))
        self.assertIn(b"tls-version-min 1.2\n", result._canonical)
        self.assertIn(b"auth-nocache\n", result._canonical)

    def test_strict_rejection_and_no_sensitive_error(self):
        for extra in (
                b"up /private/fixture-password\n", b"down 'fixture-password'\n", b"script-security 2\n",
                b"plugin /tmp/x.so fixture-password\n", b"auth-user-pass /tmp/secret\n",
                b"ca /tmp/secret\n", b"config another.ovpn\n", b"route 10.0.0.0 255.0.0.0\n",
                b"redirect-gateway def1\n", b"dhcp-option DNS 1.1.1.1\n",
                b"management 127.0.0.1 7505\n", b"log /tmp/exposed\n", b"setenv x y\n",
                b"compress lzo\n", b"remote localhost 1194\n", b"remote 127.0.0.1 1194\n",
                b"remote test.example 99999\n", b"verb 9\n", b"tls-version-min 1.0\n",
                b"data-ciphers BF-CBC\n", b"<connection>\nremote test.example 1194\n</connection>\n",
                b"<key>\n</key>\n", b"\x00", b"\xff",
        ):
            with self.subTest(option=extra.split(b" ")[0]), self.assertRaises(p.ProfileError) as error:
                p.parse_profile(PROFILE + extra)
            self.assertNotIn("fixture-password", str(error.exception))

    def test_required_server_tls_and_bounds(self):
        for value in (PROFILE.replace(b"remote-cert-tls server\n", b""),
                      PROFILE.replace(b"<ca>", b"<unknown>"),
                      PROFILE.replace(b"dev tun", b"dev tap"), b"x" * (p.MAX_BYTES + 1),
                      PROFILE.replace(b"fixture-password", b"\nfixture-password")):
            with self.assertRaises(p.ProfileError):
                p.parse_profile(value)


@unittest.skipUnless(os.name == "posix" and hasattr(os, "O_NOFOLLOW"), "POSIX private directory guarantees required")
class PendingTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / "fixture.ovpn"
        self.source.write_bytes(PROFILE)

    def test_cli_preview_and_private_stage(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), patch("subprocess.Popen", side_effect=AssertionError("no processes")), patch("socket.socket", side_effect=AssertionError("no connections")):
            p.main(["preview", str(self.source)])
            p.main(["stage", str(self.source), "--directory", str(self.root / "pending"),
                    "--id", "office", "--approved"])
        output = buf.getvalue()
        self.assertIn("prepared-not-connected", output)
        self.assertIn("staged-not-connected", output)
        self.assertNotIn("fixture-password", output)
        dest = self.root / "pending" / "office.ovpn.pending"
        self.assertEqual(dest.stat().st_mode & 0o777, 0o600)
        self.assertEqual(dest.parent.stat().st_mode & 0o777, 0o700)
        self.assertEqual(dest.read_bytes(), p.parse_profile(PROFILE)._canonical)
        # A different valid input with same ID may never overwrite the original.
        self.source.write_bytes(PROFILE.replace(b"fixture-password", b"new-secret"))
        with self.assertRaises(p.ProfileError):
            p.stage_profile(self.source, dest.parent, "office", approved=True)
        self.assertIn(b"fixture-password", dest.read_bytes())
        self.assertNotIn(b"new-secret", dest.read_bytes())

    def test_permission_and_symlink_refusal(self):
        public = self.root / "public"
        public.mkdir(mode=0o755)
        public.chmod(0o755)
        with self.assertRaises(p.ProfileError):
            p.stage_profile(self.source, public, "office", approved=True)
        self.assertEqual(list(public.iterdir()), [])
        link = self.root / "linked"
        link.symlink_to(public, target_is_directory=True)
        with self.assertRaises(p.ProfileError):
            p.stage_profile(self.source, link, "office", approved=True)
        with self.assertRaises(p.ProfileError):
            p.stage_profile(self.source, self.root / "absent", "office", approved=False)
        self.assertFalse((self.root / "absent").exists())
        symlink = self.root / "linked-profile"
        symlink.symlink_to(self.source)
        with self.assertRaises(p.ProfileError):
            p.read_profile(symlink)

    def test_binding_preview_attestation_and_private_material(self):
        directory = self.root / "pending"
        p.stage_profile(self.source, directory, "office", approved=True)
        with self.assertRaises(p.ProfileError):
            p.preview_prepared_binding(directory, "office", 15432)
        with patch("socket.socket", side_effect=AssertionError("no connections")), patch("subprocess.Popen", side_effect=AssertionError("no process")):
            result = p.preview_prepared_binding(directory, "office", 15432, activated_and_verified=True)
        self.assertEqual(result["status"], "binding-preview-not-probed")
        self.assertEqual(result["route"], {"name": "office", "type": "socks5",
                         "provider": "openvpn-sidecar", "server": "127.0.0.1", "port": 15432, "udp": False})
        for secret in ("fixture-user", "fixture-password", "test.example"):
            self.assertNotIn(secret, repr(result))
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            p.main(["bind-preview", "--directory", str(directory), "--id", "office",
                    "--port", "15432", "--activated-and-verified"])
        self.assertIn("binding-preview-not-probed", buf.getvalue())
        self.assertNotIn("fixture-password", buf.getvalue())
        dest = directory / "office.ovpn.pending"
        dest.chmod(0o644)
        with self.assertRaises(p.ProfileError):
            p.preview_prepared_binding(directory, "office", 15432, activated_and_verified=True)
        dest.chmod(0o600)
        dest.write_bytes(dest.read_bytes() + b"# changed after staging\n")
        with self.assertRaises(p.ProfileError):
            p.preview_prepared_binding(directory, "office", 15432, activated_and_verified=True)

    def test_staging_lease_rejects_changed_reviewed_content(self):
        token = p.read_profile(self.source).review_token()
        self.source.write_bytes(PROFILE.replace(b"fixture-password", b"new-secret"))
        directory = self.root / "pending"
        with self.assertRaises(p.ProfileError) as error:
            p.stage_profile(self.source, directory, "office", approved=True, expected_sha256=token)
        self.assertNotIn(token, str(error.exception))
        self.assertFalse(directory.exists())
        p.stage_profile(self.source, directory, "office", approved=True,
                        expected_sha256=p.read_profile(self.source).review_token())
        self.assertTrue((directory / "office.ovpn.pending").exists())
