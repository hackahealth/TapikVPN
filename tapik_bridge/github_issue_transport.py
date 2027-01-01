"""Opt-in GitHub Issues HTTPS transport for the trusted admin-side adapter.

This module never reads tokens on import and never follows redirects. Only
construct it in a verified server-side integration. No client can configure
the destination. Tests inject a fake HTTPS connection and never use network.
"""
import http.client
import json
import os
import re
import ssl
import time

from .issue_report_delivery import REPOSITORY, DeliveryResult
from .issue_reporter import parse_preview
from .local_report_store import _unique_pairs

HOST = "api.github.com"
PATH = "/repos/hackahealth/TapikVPN/issues"
TOKEN_ENV = "TAPIK_GITHUB_ISSUES_TOKEN"
ENABLE_ENV = "TAPIK_ISSUE_REPORTING_ENABLED"
SOCKET_TIMEOUT = 10
MAX_RESPONSE = 65536
# Explicit GitHub rejection/rate-limit statuses. Other status codes, redirects,
# any 5xx, and exceptions are conservatively treated as potentially sent.
REJECTED = frozenset((400, 401, 403, 404, 410, 422, 429))


def _body(payload):
    report = parse_preview(payload)
    data = report.preview()
    # All values are strict enum/integer/lowercase digest values. No environment,
    # stack, customer fields, paths, or free-form content enter the body.
    issue = {
        "title": f"TSLS {report.severity}: {report.component}/{report.event}",
        "body": "TSLS approved structured report\n\n"
                + json.dumps(data, sort_keys=True, indent=2, ensure_ascii=True),
    }
    return json.dumps(issue, ensure_ascii=True, separators=(",", ":")).encode("ascii")


def _read_success(response):
    """Conservatively accept a bounded 201 JSON response containing an issue ID."""
    raw = bytearray()
    deadline = time.monotonic() + SOCKET_TIMEOUT
    while len(raw) <= MAX_RESPONSE:
        if time.monotonic() > deadline:
            return DeliveryResult("unknown")
        chunk = response.read1(min(8192, MAX_RESPONSE + 1 - len(raw)))
        if not chunk:
            break
        raw.extend(chunk)
    if len(raw) > MAX_RESPONSE or time.monotonic() > deadline:
        return DeliveryResult("unknown")
    value = json.loads(raw, object_pairs_hook=_unique_pairs)
    if type(value) is not dict:
        return DeliveryResult("unknown")
    # Reject bools, strings, missing or out-of-range issue numbers.
    number = value.get("number")
    if type(number) is not int or not 1 <= number <= 2147483647:
        return DeliveryResult("unknown")
    return DeliveryResult("sent", number)


class GitHubIssueTransport:
    """Trusted host adapter; never construct credentials from API request JSON.

    The caller must also pass independently verified auth/opt-in/consent to
    AdminDelivery. This class's environment enable flag is an additional gate,
    not a replacement for those checks.
    """
    def __init__(self, token, *, enabled=False, connection_factory=None):
        if enabled is not True:
            raise PermissionError("GitHub issue transport disabled")
        if type(token) is not str or re.fullmatch(r"[A-Za-z0-9_]{20,512}", token) is None:
            raise ValueError("invalid server credential configuration")
        self._token = token
        self._connection_factory = connection_factory or http.client.HTTPSConnection

    @classmethod
    def from_environment(cls, *, environ=None, connection_factory=None):
        # Only called deliberately by an operator-configured SERVER process.
        # Tests pass a synthetic dict; no real credentials needed.
        env = os.environ if environ is None else environ
        if env.get(ENABLE_ENV) != "1":
            raise PermissionError("GitHub issue transport disabled")
        return cls(env.get(TOKEN_ENV), enabled=True, connection_factory=connection_factory)

    def __call__(self, repository, payload):
        if type(repository) is not str or repository != REPOSITORY:
            raise ValueError("GitHub issue destination refused")
        body = _body(payload)
        connection = None
        response = None
        try:
            # http.client does not follow redirects. Direct fixed host/path;
            # certificate validation and hostname checks remain enabled.
            connection = self._connection_factory(
                HOST, 443, timeout=SOCKET_TIMEOUT, context=ssl.create_default_context())
            connection.request(
                "POST", PATH, body=body, headers={
                    "Authorization": "Bearer " + self._token,
                    "Accept": "application/vnd.github+json",
                    "X-GitHub-Api-Version": "2022-11-28",
                    "Content-Type": "application/json",
                    "User-Agent": "TapikVPN-TSLS",
                })
            response = connection.getresponse()
            if response.status in REJECTED:
                return DeliveryResult("not_sent")
            if response.status != 201:
                return DeliveryResult("unknown")
            return _read_success(response)
        except Exception:
            # Never return/log raw errors, headers, body or credential material.
            return DeliveryResult("unknown")
        finally:
            for resource in (response, connection):
                if resource is not None:
                    try:
                        resource.close()
                    except Exception:
                        pass
