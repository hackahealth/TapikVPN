"""Config Test fixtures only; all sockets/resolvers are injected (no live network)."""
import contextlib
import io
import json
from pathlib import Path
import ssl
import tempfile
import unittest
from unittest import mock

from tapik_bridge.diagnose import configtest as ct, __main__ as cli
from test_sitecheck import FakeNet, FakeSocket, FakeTLS, HOST, IP


class ConfigTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.profile = Path(self.temp.name) / "profiles.json"

    def _write(self, data):
        self.profile.write_text(json.dumps(data))

    def config(self, **kwargs):
        endpoint = kwargs.pop("endpoint", ct.direct_endpoint(HOST, 443, True))
        net = kwargs.pop("net", FakeNet())
        tls = kwargs.pop("tls_context", FakeTLS())
        resolver = kwargs.pop("resolver", lambda *_: [IP])
        return ct.run_configtest(endpoint, consent=kwargs.pop("consent", True),
                                 net=net, tls_context=tls, resolver=resolver, **kwargs)

    def test_preview_does_not_probe_even_with_profile(self):
        self._write([{"protocol": "Tapik Bridge", "server": HOST, "port": "443",
                      "username": "secret-user", "password": "secret-password", "name": "secret-name"}])
        endpoint = ct.profile_endpoint(self.profile, 1)
        resolver = mock.Mock(side_effect=AssertionError)
        net = mock.Mock()
        report = self.config(endpoint=endpoint, consent=False, resolver=resolver, net=net)
        self.assertEqual(report["result"], "preview_only")
        self.assertEqual(report["profile_index"], 1)
        self.assertEqual(report["dns"]["status"], "not_run")
        self.assertIsNone(report["tcp_attempt_failure_pct"])
        resolver.assert_not_called()
        net.tcp.assert_not_called()
        for secret in (HOST, "secret-user", "secret-password", "secret-name", IP):
            self.assertNotIn(secret, json.dumps(report))
            self.assertNotIn(secret, repr(endpoint))

    def test_linux_profile_and_windows_tls_name(self):
        self._write({"server": IP, "port": 443, "tls": True, "domain": HOST,
                     "username": "secret-user", "password": "secret-pass"})
        endpoint = ct.profile_endpoint(self.profile)
        tls = FakeTLS()
        result = self.config(endpoint=endpoint, tls_context=tls, attempts=1)
        self.assertEqual(result["dns"]["status"], "not_applicable")
        self.assertEqual(tls.calls, [HOST])
        self.assertEqual(result["authenticated_tunnel"], "not_measured")
        self.assertNotIn(HOST, json.dumps(result))
        self.assertNotIn(IP, json.dumps(result))

    def test_profile_selection_requires_single_explicit_index(self):
        self._write([{"protocol": "SOCKS5", "server": HOST, "port": 1080}])
        for index in (None, -1, 0, 2, True, "1"):
            with self.assertRaises(ct.ConfigTestError):
                ct.profile_endpoint(self.profile, index)
        self.assertFalse(ct.profile_endpoint(self.profile, 1).tls)

    def test_reject_links_paths_credential_uris_and_private_hosts(self):
        for fields in ({"protocol": "VLESS / Trojan Link"}, {"proxy_link": "vless://secret"},
                       {"ovpn_path": "private.ovpn"}, {"wg_conf": "secret"},
                       {"tor_bridges": "secret"}, {"singbox_path": "/private"}, {"unknown_url": "https://user:secret@a.example"},
                       {"server": "https://user:pass@abc.example"}, {"server": "abc.example/foo"},
                       {"server": "127.0.0.1"}, {"server": "169.254.169.254"},
                       {"bridge_tls": "false"}, {"bridge_domain": "bad.example?token=secret"}):
            profile = {"protocol": "Tapik Bridge", "server": HOST, "port": 443}
            profile.update(fields)
            self._write([profile])
            with self.subTest(fields=fields), self.assertRaises(ct.ConfigTestError) as e:
                ct.profile_endpoint(self.profile, 1)
            self.assertNotIn("secret", str(e.exception))

    def test_reject_corrupt_duplicate_oversized_profile(self):
        for raw in (b"{", b'{"server":"x","server":"y"}', b" " * (ct.MAX_PROFILE_BYTES + 1)):
            self.profile.write_bytes(raw)
            with self.assertRaises(ct.ConfigTestError):
                ct.profile_endpoint(self.profile)

    def test_direct_endpoint_strict_input(self):
        for host in ("", "localhost", "a.example:443", "https://a.example", "a.example/#secret",
                     "a.example@other.example", "192.168.1.2", "::1", "8.8.8.8%3", "224.0.0.1"):
            with self.subTest(host=host), self.assertRaises(ct.ConfigTestError):
                ct.direct_endpoint(host, 443)
        for port in (True, 0, 65536, "443;bad", "a", -1, 1.0):
            with self.assertRaises(ct.ConfigTestError):
                ct.direct_endpoint(HOST, port)
        with self.assertRaises(ct.ConfigTestError):
            ct.direct_endpoint(HOST, 443, False, HOST)

    def test_no_probe_after_non_public_dns_answer(self):
        net = FakeNet()
        report = self.config(net=net, resolver=lambda *_: [IP, "127.0.0.1"])
        self.assertEqual(net.calls, [])
        self.assertEqual(report["dns"]["status"], "failed")
        self.assertEqual(report["tcp_attempts_completed"], 0)

    def test_attempt_limits_tls_and_no_authentication(self):
        net, tls = FakeNet(), FakeTLS()
        resolver = mock.Mock(return_value=[IP, "1.1.1.1"])
        report = self.config(net=net, tls_context=tls, resolver=resolver, attempts=3)
        self.assertEqual(len(net.calls), 3)
        self.assertEqual(resolver.call_count, 1)
        self.assertTrue(all(call[:2] == (IP, 443) for call in net.calls))
        self.assertEqual(tls.calls, [HOST] * 3)
        self.assertEqual(net.sock.sent, [])
        self.assertEqual(report["tcp_attempt_failure_pct"], 0)
        self.assertEqual(report["tcp_attempts_completed"], 3)
        self.assertEqual(report["packet_loss"], "not_measured")
        self.assertEqual(report["application_quality"], "not_measured")
        self.assertEqual(report["authenticated_tunnel"], "not_measured")
        self.assertEqual(ct.config_exit_code(report), 0)

    def test_tcp_failure_metric_not_packet_loss(self):
        net = FakeNet(error=ConnectionRefusedError("secret"))
        report = self.config(net=net)
        self.assertEqual(report["tcp_attempts_completed"], 2)
        self.assertEqual(report["tcp_attempt_failure_pct"], 100)
        self.assertIsNone(report["successful_tcp_latency_ms"])
        self.assertEqual(report["attempts"][0]["tls"]["status"], "not_run")
        self.assertEqual(report["cause"], "not_determined")
        self.assertEqual(ct.config_exit_code(report), 1)
        self.assertNotIn("secret", json.dumps(report))

    def test_certificate_error_not_tcp_loss(self):
        report = self.config(tls_context=FakeTLS(ssl.SSLCertVerificationError("secret")))
        self.assertEqual(report["tcp_attempt_failure_pct"], 0)
        self.assertEqual(report["attempts"][0]["tls"]["evidence"], "certificate_verification_failed")
        self.assertEqual(ct.config_exit_code(report), 1)
        self.assertNotIn("secret", json.dumps(report))

    def test_cancellation_before_dns_is_not_a_failed_attempt(self):
        report = self.config(cancelled=lambda: True)
        self.assertEqual(report["result"], "cancelled")
        self.assertEqual(report["dns"]["status"], "cancelled")
        self.assertEqual(report["tcp_attempts_completed"], 0)
        self.assertIsNone(report["tcp_attempt_failure_pct"])
        self.assertEqual(ct.config_exit_code(report), 130)

    def test_cancel_after_connection_closes_socket(self):
        net = FakeNet()
        report = self.config(net=net, cancelled=lambda: bool(net.calls))
        self.assertEqual(report["result"], "cancelled")
        self.assertEqual(report["attempts"][0]["tcp"]["status"], "cancelled")
        self.assertEqual(report["attempts"][1]["tcp"]["status"], "not_run")
        self.assertEqual(report["tcp_attempts_completed"], 0)
        self.assertTrue(net.sock.closed)

    def test_bounds(self):
        for attempts in (0, 4, True, "2"):
            with self.assertRaises(ct.ConfigTestError):
                self.config(attempts=attempts)
        for timeout in (0, 21, True, float("nan"), "5"):
            with self.assertRaises(ct.ConfigTestError):
                self.config(timeout=timeout)

    def test_insecure_tls_context_fails_closed(self):
        tls = FakeTLS()
        tls.verify_mode = ssl.CERT_NONE
        report = self.config(tls_context=tls)
        self.assertEqual(tls.calls, [])
        self.assertEqual(report["attempts"][0]["tls"]["status"], "failed")

    def test_cli_preview_actual_entrypoint(self):
        with mock.patch.object(ct.Net, "tcp", side_effect=AssertionError) as tcp, \
                contextlib.redirect_stdout(io.StringIO()) as out:
            rc = cli.main(["--config-host", HOST, "--config-port", "443", "--config-tls"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out.getvalue())["result"], "preview_only")
        self.assertNotIn(HOST, out.getvalue())
        tcp.assert_not_called()

    def test_cli_consent_and_probe_fixture_entrypoint(self):
        with mock.patch.object(cli, "run_configtest", side_effect=lambda endpoint, **kw:
                self.config(endpoint=endpoint, **kw)) as checker, contextlib.redirect_stdout(io.StringIO()) as out:
            rc = cli.main(["--config-host", HOST, "--config-port", "443", "--config-tls", "--config-probe",
                           "--config-attempts", "1", "--config-timeout", "3"])
        self.assertEqual(rc, 0)
        self.assertTrue(checker.call_args.kwargs["consent"])
        self.assertEqual(json.loads(out.getvalue())["attempts"][0]["tcp"]["status"], "passed")

    def test_cli_invalid_and_conflicting_flags_never_probe(self):
        with mock.patch.object(cli, "run_configtest") as checker, contextlib.redirect_stderr(io.StringIO()) as err:
            rc = cli.main(["--config-host", "https://user:secret@a.example", "--config-port", "443", "--config-probe"])
            self.assertEqual(rc, 2)
            self.assertNotIn("secret", err.getvalue())
            with self.assertRaises(SystemExit):
                cli.main(["--config-host", HOST, "--config-port", "443", "--quick"])
            checker.assert_not_called()
