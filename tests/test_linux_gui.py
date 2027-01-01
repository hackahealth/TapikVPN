"""Linux GUI controller tests: private file storage and fixed subprocess commands only."""
import json
import os
from pathlib import Path
import tempfile
import types
import unittest
from unittest.mock import Mock, patch

from tapik_bridge.linux_gui_control import (
    Commands, GuiError, read_profile, save_profile, validate_profile, MAX_PROFILE_BYTES, ROOT_PROFILE)
from tapik_bridge.linux_client import PROFILE_TEMPLATE


def valid():
    return {**PROFILE_TEMPLATE, "server": "bridge.example.org", "username": "fixture",
            "password": "TEST_SECRET", "smart_dns_mode": "on"}


@unittest.skipUnless(os.name == "posix", "Linux profile file permissions")
class Profiles(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "profile.json"

    def test_new_save_is_0600_and_preserves_unknown_fields(self):
        original, digest = read_profile(self.path)
        self.assertFalse(self.path.exists())
        original["future_setting"] = {"value": 17}
        data, new = save_profile(self.path, original, {k:v for k,v in valid().items() if k != "singbox"}, digest)
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(data["future_setting"], {"value": 17})
        loaded, fingerprint = read_profile(self.path)
        self.assertEqual((loaded, fingerprint), (data, new))
        self.assertEqual(loaded["smart_dns_mode"], "on")

    def test_existing_file_preserves_unrelated_cli_fields(self):
        original, digest = read_profile(self.path)
        data, fingerprint = save_profile(self.path, {**original, "future_setting": 7, "singbox": "/fixture/singbox"},
                                        {k:v for k,v in valid().items() if k != "singbox"}, digest)
        updated, _ = save_profile(self.path, data, {"smart_dns_mode": "off"}, fingerprint)
        self.assertEqual(updated["singbox"], "/fixture/singbox")
        self.assertEqual(updated["future_setting"], 7)
        self.assertEqual(updated["password"], "TEST_SECRET")

    def test_stale_or_invalid_edit_keeps_previous_data(self):
        edits = {k: v for k,v in valid().items() if k != "singbox"}
        saved, fp = save_profile(self.path, PROFILE_TEMPLATE, edits, None)
        original = self.path.read_bytes()
        for invalid in ({"smart_dns_mode": "unknown"}, {"tls": False}, {"port": "443"}, {"singbox": "/tmp/other"}):
            with self.assertRaises(GuiError):
                save_profile(self.path, saved, invalid, fp)
            self.assertEqual(self.path.read_bytes(), original)
        self.path.write_text(json.dumps({**saved, "smart_dns_mode": "inherit"}))
        changed = self.path.read_bytes()
        with self.assertRaises(GuiError):
            save_profile(self.path, saved, {"smart_dns_mode": "off"}, fp)
        self.assertEqual(self.path.read_bytes(), changed)

    def test_insecure_symlink_and_large_rejected(self):
        self.path.write_text("{}")
        self.path.chmod(0o644)
        with self.assertRaises(GuiError):
            read_profile(self.path)
        self.path.chmod(0o600)
        other = self.path.with_name("link.json")
        other.symlink_to(self.path)
        with self.assertRaises(GuiError):
            read_profile(other)
        with self.assertRaises(GuiError):
            save_profile(other, PROFILE_TEMPLATE, {k:v for k,v in valid().items() if k != "singbox"}, None)
        self.path.write_bytes(b"x" * (MAX_PROFILE_BYTES + 1))
        with self.assertRaises(GuiError):
            read_profile(self.path)

    def test_default_and_explicit_smart_dns(self):
        self.assertEqual(validate_profile({**valid(), "smart_dns_mode": "inherit", "tls": False})["smart_dns_mode"], "inherit")
        for mode in ("on", "off"):
            self.assertEqual(validate_profile({**valid(), "smart_dns_mode": mode})["smart_dns_mode"], mode)
            with self.assertRaises(GuiError):
                validate_profile({**valid(), "smart_dns_mode": mode, "tls": False})
        self.assertEqual(validate_profile({**valid(), "password": ""})["password"], "")


class CommandSafety(unittest.TestCase):
    def setUp(self):
        self.runner = Mock(return_value=types.SimpleNamespace(returncode=0, stdout="", stderr=""))
        self.commands = Commands(self.runner, systemctl="/usr/bin/systemctl")

    def test_service_only_after_confirmation_and_fixed_argv(self):
        for action, consent in (("start", False), ("stop", None), ("restart", True), ("start; arbitrary", True)):
            with self.assertRaises(GuiError):
                self.commands.service_action(action, confirmed=consent)
        self.runner.assert_not_called()
        self.commands.service_action("start", confirmed=True)
        args, kwargs = self.runner.call_args
        self.assertEqual(args[0], ["/usr/bin/systemctl", "--no-ask-password", "start", "tapik-linux.service"])
        self.assertIs(kwargs["shell"], False)
        self.commands.service_action("stop", confirmed=True)
        self.assertEqual(self.runner.call_args.args[0][-2:], ["stop", "tapik-linux.service"])

    def test_service_denied_does_not_echo_credential_or_retry(self):
        self.runner.return_value = types.SimpleNamespace(returncode=1, stdout="", stderr="TEST_SECRET")
        with self.assertRaises(GuiError) as error:
            self.commands.service_action("start", confirmed=True)
        self.assertNotIn("TEST_SECRET", str(error.exception))
        self.assertEqual(self.runner.call_count, 1)

    def test_status_unknown_is_not_disconnected_or_unlocked(self):
        self.runner.return_value = types.SimpleNamespace(returncode=1, stdout="permission error", stderr="TEST_SECRET")
        self.assertEqual(self.commands.status(), {"connected": None, "locked": None, "smart_dns_mode": None})
        self.runner.return_value = types.SimpleNamespace(returncode=3,
            stdout='{"connected":false,"locked":true,"smart_dns_mode":"off","password":"TEST_SECRET"}', stderr="")
        self.assertEqual(self.commands.status(), {"connected": False, "locked": True, "smart_dns_mode": "off"})
        self.runner.return_value = types.SimpleNamespace(returncode=0, stdout="LoadState=loaded\nActiveState=active\n", stderr="")
        self.assertEqual(self.commands.service_status(), "active")

    def test_dry_run_fixed_no_shell_or_secrets(self):
        self.runner.return_value = types.SimpleNamespace(returncode=1, stdout="TEST_SECRET", stderr="TEST_SECRET")
        with self.assertRaises(GuiError) as error:
            self.commands.dry_run("/tmp/synthetic profile;bad.json")
        self.assertNotIn("TEST_SECRET", str(error.exception))
        args, kw = self.runner.call_args
        self.assertEqual(args[0][-3:], ["--profile", "/tmp/synthetic profile;bad.json", "dry-run"])
        self.assertNotIn("--print", args[0])
        self.assertIs(kw["shell"], False)

    @unittest.skipUnless(hasattr(os, "geteuid"), "Linux privilege checks")
    def test_recovery_requires_explicit_root_and_never_sudo(self):
        with patch("os.geteuid", return_value=1000):
            with self.assertRaises(GuiError):
                self.commands.disconnect(confirmed=True)
        self.runner.assert_not_called()
        with patch("os.geteuid", return_value=0):
            with self.assertRaises(GuiError):
                self.commands.disconnect(confirmed=False)
            self.commands.disconnect(confirmed=True)
        self.assertEqual(self.runner.call_args.args[0][-1], "disconnect")
        self.assertNotIn("sudo", self.runner.call_args.args[0])
