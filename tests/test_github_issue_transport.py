import json
import os
import tempfile
import unittest

from tapik_bridge.issue_report_delivery import AdminDelivery, DeliveryResult, REPOSITORY
from tapik_bridge.issue_reporter import classify
from tapik_bridge.local_report_store import record_event
from tapik_bridge.github_issue_transport import (
    GitHubIssueTransport, ENABLE_ENV, TOKEN_ENV, HOST, PATH, MAX_RESPONSE,
)

TEST_TOKEN = "ghs_synthetic_demo_token_1234567890"


class Response:
    def __init__(self, status, data=b""):
        self.status = status
        self.data = data
        self.read = 0
        self.closed = False

    def read1(self, size):
        out = self.data[:size]
        self.data = self.data[size:]
        self.read += len(out)
        return out

    def close(self):
        self.closed = True


class FakeHTTPS:
    def __init__(self, response, error=False):
        self.response = response
        self.error = error
        self.calls = []
        self.closed = False

    def __call__(self, host, port, **kwargs):
        self.calls.append(("connect", host, port, kwargs))
        return self

    def request(self, method, path, **kwargs):
        self.calls.append(("request", method, path, kwargs))
        if self.error:
            raise RuntimeError("test failure with " + TEST_TOKEN)

    def getresponse(self):
        return self.response

    def close(self):
        self.closed = True


class GitHubTransportTests(unittest.TestCase):
    def setUp(self):
        self.report = classify("bridge", "runtime_crash").preview()

    def adapter(self, fake):
        return GitHubIssueTransport.from_environment(
            environ={ENABLE_ENV: "1", TOKEN_ENV: TEST_TOKEN},
            connection_factory=fake,
        )

    def test_opt_in_and_credential_validation(self):
        fake = FakeHTTPS(Response(201, b'{"number":42}'))
        with self.assertRaises(PermissionError):
            GitHubIssueTransport.from_environment(environ={TOKEN_ENV: TEST_TOKEN},
                                                 connection_factory=fake)
        with self.assertRaises(ValueError):
            GitHubIssueTransport.from_environment(
                environ={ENABLE_ENV: "1", TOKEN_ENV: "bad\r\ncredential"},
                connection_factory=fake)
        self.assertEqual(fake.calls, [])

    def test_fixed_https_request_and_safe_body(self):
        fake = FakeHTTPS(Response(201, b'{"number":42,"url":"ignored secret"}'))
        t = self.adapter(fake)
        self.assertEqual(t(REPOSITORY, self.report), DeliveryResult("sent", 42))
        self.assertEqual(fake.calls[0][:3], ("connect", HOST, 443))
        options = fake.calls[0][3]
        self.assertTrue(options["context"].check_hostname)
        self.assertGreater(options["timeout"], 0)
        request = fake.calls[1]
        self.assertEqual(request[:3], ("request", "POST", PATH))
        self.assertEqual(request[3]["headers"]["Authorization"], "Bearer " + TEST_TOKEN)
        self.assertNotIn(TEST_TOKEN.encode(), request[3]["body"])
        made = json.loads(request[3]["body"])
        self.assertEqual(json.loads(made["body"].split("\n\n", 1)[1]), self.report)
        self.assertTrue(fake.closed and fake.response.closed)

    def test_wrong_repository_and_non_schema_payload_refused(self):
        fake = FakeHTTPS(Response(201, b'{"number":42}'))
        t = self.adapter(fake)
        with self.assertRaises(ValueError):
            t("other/repo", self.report)
        with self.assertRaises(ValueError):
            t(REPOSITORY, dict(self.report, raw_stack="secret"))
        self.assertEqual(fake.calls, [])

    def test_redirects_and_non_success_not_followed(self):
        for code in (301, 302, 307, 308, 500, 503, 200, 202):
            with self.subTest(code=code):
                fake = FakeHTTPS(Response(code, b'{"number":42}'))
                self.assertEqual(self.adapter(fake)(REPOSITORY, self.report),
                                 DeliveryResult("unknown"))
                self.assertEqual(len(fake.calls), 2)
                self.assertEqual(fake.response.read, 0)

    def test_definite_rejection(self):
        for code in (400, 401, 403, 404, 410, 422, 429):
            with self.subTest(code=code):
                fake = FakeHTTPS(Response(code, b"secret"))
                self.assertEqual(self.adapter(fake)(REPOSITORY, self.report),
                                 DeliveryResult("not_sent"))
                self.assertEqual(fake.response.read, 0)

    def test_ambiguous_and_bounded_response(self):
        for data in (b"not JSON", b'{"number":true}', b'{"number":0}',
                     b'{"number":1,"number":2}', b" " * (MAX_RESPONSE + 8000)):
            fake = FakeHTTPS(Response(201, data))
            self.assertEqual(self.adapter(fake)(REPOSITORY, self.report),
                             DeliveryResult("unknown"))
            self.assertLessEqual(fake.response.read, MAX_RESPONSE + 1)
        fake = FakeHTTPS(Response(201), error=True)
        result = self.adapter(fake)(REPOSITORY, self.report)
        self.assertEqual(result, DeliveryResult("unknown"))
        self.assertNotIn(TEST_TOKEN, repr(result))

    @unittest.skipUnless(os.name == "posix", "POSIX private ledger")
    def test_existing_adapter_integration_and_no_token_in_ledger(self):
        with tempfile.TemporaryDirectory() as directory:
            os.chmod(directory, 0o700)
            record_event(directory, "bridge", "runtime_crash")
            fake = FakeHTTPS(Response(201, b'{"number":77}'))
            session = object()
            a = AdminDelivery(directory, authorize=lambda x: x is session,
                              opt_in=lambda x: x is session,
                              transport=self.adapter(fake))
            fid = self.report["fingerprint"]
            approval = a.preview(session, fid)["approval"]
            self.assertEqual(a.deliver(session, fid, approval)["issue"], 77)
            self.assertEqual(a.deliver(session, fid, approval)["issue"], 77)
            self.assertEqual(len(fake.calls), 2)
            with open(os.path.join(directory, "delivery.json"), encoding="ascii") as f:
                self.assertNotIn(TEST_TOKEN, f.read())
