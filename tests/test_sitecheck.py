"""Site Check: network I/O is injected or mocked; tests never reach a live target."""
import contextlib
import io
import json
import socket
import ssl
import subprocess
import unittest
from unittest import mock

from tapik_bridge.diagnose import sitecheck as sc
from tapik_bridge.diagnose import __main__ as cli

HOST = "private-test-name.example"
IP = "8.8.8.8"   # synthetic address returned by fixture; no connections to it


class FakeSocket:
    def __init__(self, answer=b"HTTP/1.1 200 OK\r\nSecret-Header: should-not-leak\r\n", error=None):
        self.answer = io.BytesIO(answer)
        self.error = error
        self.closed = False
        self.sent = []
        self.timeouts = []

    def settimeout(self, value):
        self.timeouts.append(value)

    def sendall(self, data):
        self.sent.append(data)

    def recv(self, size):
        if self.error:
            raise self.error
        return self.answer.read(size)

    def close(self):
        self.closed = True


class FakeNet:
    def __init__(self, sock=None, error=None):
        self.sock = sock or FakeSocket()
        self.error = error
        self.calls = []

    def tcp(self, *args):
        self.calls.append(args)
        if self.error:
            raise self.error
        return self.sock


class FakeTLS:
    check_hostname = True
    verify_mode = ssl.CERT_REQUIRED

    def __init__(self, error=None):
        self.error = error
        self.calls = []

    def wrap_socket(self, sock, server_hostname):
        self.calls.append(server_hostname)
        if self.error:
            raise self.error
        return sock


class SiteCheckTest(unittest.TestCase):
    def check(self, *, target=HOST, net=None, resolver=None, tls=None, **kwargs):
        return sc.run_sitecheck(target, net=net or FakeNet(),
                                resolver=resolver or (lambda *_: [IP]),
                                tls_context=tls or FakeTLS(), **kwargs)

    def test_target_rules(self):
        self.assertEqual(sc.parse_target("HTTPS://Example.COM/"), ("https", "example.com", 443))
        self.assertEqual(sc.parse_target("http://example.com"), ("http", "example.com", 80))
        self.assertEqual(sc.parse_target("مثال.com")[1], "xn--mgbh0fb.com")
        for value in ("", "x" * 513, "http://a.example:80", "a.example/path", "https://u:p@a.example",
                      "a.example?x", "a.example#", "a.example\r\nfoo", "ftp://a.example", "localhost",
                      "127.0.0.1", "2130706433", "[::1]", "a.local", "a.internal", "a.example\\x",
                      "a%2eexample", "a..example", "http://a.example//"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                sc.parse_target(value)

    def test_explicit_bounds(self):
        for value in (0, 21, float("nan"), float("inf"), None, True, "15"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.check(timeout=value)
        for items in ([IP] * 17, ["not-address"], [0], None):
            self.assertEqual(self.check(resolver=lambda *_: items)["stages"]["dns"]["status"], "failed")

    def test_one_socket_and_verified_tls(self):
        net, tls = FakeNet(), FakeTLS()
        report = self.check(net=net, tls=tls, resolver=lambda *_: [IP, "1.1.1.1", IP])
        self.assertEqual(report["address_count"], 2)
        self.assertEqual(report["attempted_address_count"], 1)
        self.assertEqual(len(net.calls), 1)
        self.assertEqual(net.calls[0][:2], (IP, 443))
        self.assertEqual(tls.calls, [HOST])
        self.assertEqual(report["http_status"], 200)
        self.assertTrue(all(stage["status"] == "passed" for stage in report["stages"].values()))
        self.assertEqual(report["cause"], "not_determined")
        self.assertTrue(net.sock.closed)
        self.assertEqual(len(net.sock.sent), 1)
        self.assertTrue(net.sock.sent[0].startswith(b"HEAD / HTTP/1.1\r\n"))
        self.assertNotIn(b"Secret-Header", net.sock.sent[0])
        self.assertEqual(net.sock.answer.read(), b"Secret-Header: should-not-leak\r\n")
        for secret in (HOST, IP, "should-not-leak", "Secret-Header"):
            self.assertNotIn(secret, json.dumps(report))

    def test_plain_http_is_not_tls(self):
        net, tls = FakeNet(), FakeTLS()
        report = self.check(target="http://" + HOST, net=net, tls=tls)
        self.assertEqual(net.calls[0][1], 80)
        self.assertEqual(tls.calls, [])
        self.assertEqual(report["stages"]["tls"]["status"], "not_applicable")

    def test_dns_empty(self):
        net = FakeNet()
        report = self.check(net=net, resolver=lambda *_: [])
        self.assertEqual(report["stages"]["dns"]["evidence"], "no_address")
        self.assertEqual(report["stages"]["tcp"]["status"], "not_run")
        self.assertEqual(net.calls, [])

    def test_non_public_answers_never_contacted(self):
        for addr in ("127.0.0.1", "192.168.1.1", "169.254.169.254", "224.0.0.1", "::1",
                     "::ffff:8.8.8.8", "2002:7f00:1::1", "fe80::1%12"):
            net = FakeNet()
            report = self.check(net=net, resolver=lambda *_: [IP, addr])
            self.assertEqual(report["stages"]["dns"]["status"], "failed")
            self.assertEqual(net.calls, [])

    def test_dns_error_is_inconclusive_and_redacted(self):
        def fail(*_):
            raise socket.gaierror(HOST + IP)
        report = self.check(resolver=fail)
        self.assertEqual(report["stages"]["dns"]["evidence"], "resolver_error")
        self.assertEqual(report["cause"], "not_determined")
        self.assertNotIn(HOST, json.dumps(report))

    def test_tcp_error_skips_tls_and_http(self):
        report = self.check(net=FakeNet(error=ConnectionRefusedError(HOST)))
        self.assertEqual(report["stages"]["tcp"]["evidence"], "connection_refused")
        self.assertEqual(report["stages"]["tls"]["status"], "not_run")
        self.assertEqual(report["stages"]["http"]["status"], "not_run")

    def test_certificate_error_has_distinct_evidence(self):
        net = FakeNet()
        report = self.check(net=net, tls=FakeTLS(ssl.SSLCertVerificationError("secret")))
        self.assertEqual(report["stages"]["tcp"]["status"], "passed")
        self.assertEqual(report["stages"]["tls"]["evidence"], "certificate_verification_failed")
        self.assertEqual(report["stages"]["http"]["status"], "not_run")
        self.assertTrue(net.sock.closed)
        self.assertNotIn("secret", json.dumps(report))

    def test_tls_verification_cannot_be_disabled(self):
        net, tls = FakeNet(), FakeTLS()
        tls.check_hostname = False
        report = self.check(net=net, tls=tls)
        self.assertEqual(tls.calls, [])
        self.assertEqual(report["stages"]["tls"]["status"], "failed")
        self.assertTrue(net.sock.closed)

    def test_redirect_is_not_followed(self):
        net = FakeNet(FakeSocket(b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1/\r\n"))
        report = self.check(net=net)
        self.assertEqual(report["result"], "redirect_not_followed")
        self.assertEqual(report["http_status"], 302)
        self.assertEqual(sc.sitecheck_exit_code(report), 0)
        self.assertEqual(len(net.calls), 1)
        self.assertNotIn("127.0.0.1", json.dumps(report))

    def test_http_errors_are_responses_not_filtering(self):
        for code in (403, 451, 502, 503):
            net = FakeNet(FakeSocket(f"HTTP/1.1 {code} error\r\n".encode()))
            report = self.check(net=net)
            self.assertEqual(report["result"], "http_error_response")
            self.assertEqual(report["http_status"], code)
            self.assertEqual(report["cause"], "not_determined")

    def test_invalid_truncated_oversized_and_interim_status(self):
        for response in (b"", b"HTTP/1.1 200 OK", b"HTTP/1.1 601 error\r\n",
                         b"HTTP/1.1 200 " + b"x" * 512 + b"\r\n", b"HTTP/1.1 100 Continue\r\n"):
            report = self.check(net=FakeNet(FakeSocket(response)))
            self.assertIsNone(report["http_status"])
            self.assertEqual(report["stages"]["http"]["status"], "failed")
            self.assertEqual(sc.sitecheck_exit_code(report), 1)

    def test_http_timeout_and_reset(self):
        for error, evidence in ((TimeoutError(), "timeout"), (ConnectionResetError(), "connection_reset")):
            net = FakeNet(FakeSocket(error=error))
            report = self.check(net=net)
            self.assertEqual(report["stages"]["http"]["evidence"], evidence)
            self.assertTrue(net.sock.closed)

    def test_cancel_is_never_failure(self):
        net = FakeNet()
        report = self.check(net=net, cancelled=lambda: True)
        self.assertEqual(report["result"], "cancelled")
        self.assertEqual(report["stages"]["dns"]["status"], "cancelled")
        self.assertEqual(net.calls, [])
        self.assertEqual(sc.sitecheck_exit_code(report), 130)
        def stop(*_):
            raise KeyboardInterrupt
        report = self.check(resolver=stop)
        self.assertEqual(report["result"], "cancelled")

    def test_cancel_during_http_closes_socket(self):
        net = FakeNet()
        report = self.check(net=net, cancelled=lambda: bool(net.sock.sent))
        self.assertEqual(report["stages"]["http"]["status"], "cancelled")
        self.assertTrue(net.sock.closed)
        self.assertEqual(sc.sitecheck_exit_code(report), 130)

    def test_total_budget_stops_before_connect(self):
        with mock.patch.object(sc.time, "monotonic", side_effect=[0, 0, 0, 2, 2]):
            net = FakeNet()
            report = self.check(net=net, timeout=1)
        self.assertEqual(report["stages"]["dns"]["evidence"], "timeout")
        self.assertEqual(net.calls, [])

    def test_resolver_process_is_bounded_and_not_shell(self):
        with mock.patch.object(sc.subprocess, "run", return_value=subprocess.CompletedProcess(
                [], 0, stdout=b'["8.8.8.8"]')) as runner:
            self.assertEqual(sc.resolve_system(HOST, 2), [IP])
            self.assertEqual(runner.call_args.args[0][-1], HOST)
            self.assertEqual(runner.call_args.kwargs["timeout"], 2)
            self.assertNotIn("shell", runner.call_args.kwargs)
        with mock.patch.object(sc.subprocess, "run", side_effect=subprocess.TimeoutExpired("x", 2)):
            with self.assertRaises(subprocess.TimeoutExpired):
                sc.resolve_system(HOST, 2)

    def test_cli_actual_entry_uses_staged_report(self):
        with mock.patch.object(cli, "run_sitecheck", side_effect=lambda value, timeout: self.check(
                target=value, timeout=timeout)) as site, contextlib.redirect_stdout(io.StringIO()) as output:
            rc = cli.main(["--site-check", HOST, "--site-timeout", "2", "--json"])
        self.assertEqual(site.call_count, 1)
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(output.getvalue())["http_status"], 200)
        self.assertNotIn(HOST, output.getvalue())

    def test_cli_incompatible_flags_do_not_start_probes(self):
        for flag in (["--no-redact"], ["--bundle", "file.zip"], ["--proxy", "socks5://127.0.0.1"],
                     ["--groups", "dns"], ["--quick"], ["--iface", "eth0"]):
            with mock.patch.object(cli, "run_sitecheck") as site, self.assertRaises(SystemExit):
                cli.main(["--site-check", HOST] + flag)
            site.assert_not_called()
        with self.assertRaises(SystemExit):
            cli.main(["--site-timeout", "5"])

    def test_legacy_doctor_path_unchanged(self):
        with mock.patch.object(cli, "load_targets", return_value={}), mock.patch.object(cli, "run",
                return_value={}) as doctor, mock.patch.object(cli, "redact_report", return_value={}),                 mock.patch.object(cli, "exit_code", return_value=0), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["--quick", "--json"]), 0)
        doctor.assert_called_once()
        self.assertTrue(doctor.call_args.kwargs["quick"])
