"""Opt-in admin-side delivery adapter; no built-in network or credential access.

Host integration must supply server-side admin auth and (manual reports) trusted
user consent for the EXACT external preview. Transport contract is injectable;
the adapter does not retrieve credentials, construct URLs, or post by itself.
An ambiguous attempt is deliberately never retried (GitHub create-issue is not
idempotent); an operator must reconcile it outside this adapter.
POSIX-only private ledger, shared lock with the local reporter queue.
"""
import hashlib
import json
import os
import secrets
from dataclasses import dataclass

from .issue_reporter import parse_preview
from .local_report_store import (
    _locked_directory, _private_file, _unique_pairs, _load, MAX_STATE,
)

REPOSITORY = "hackahealth/TapikVPN"
LEDGER = "delivery.json"
MAX_ENTRIES = 64
MAX_ATTEMPTS = 3
STATES = frozenset(("uncertain", "retryable", "sent", "exhausted"))


def _digest(payload):
    return hashlib.sha256(json.dumps(payload, sort_keys=True,
                                     separators=(",", ":")).encode("ascii")).hexdigest()


def _hex(value):
    return type(value) is str and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


@dataclass(frozen=True)
class DeliveryResult:
    """Trusted transport result: sent(issue number), definitely not sent, or unknown.

    'not_sent' must only mean no issue was created. Any timeout or ambiguous HTTP
    result must be 'unknown'. Never return raw response text or error strings.
    """
    status: str
    issue: int = 0

    def __post_init__(self):
        if (type(self.status) is not str or self.status not in ("sent", "not_sent", "unknown")
                or type(self.issue) is not int
                or (self.status == "sent" and not 1 <= self.issue <= 2147483647)
                or (self.status != "sent" and self.issue != 0)):
            raise ValueError("invalid transport result")


def _validate(value):
    if (type(value) is not dict or value.keys() != {"schema", "entries"}
            or type(value["schema"]) is not int or value["schema"] != 1
            or type(value["entries"]) is not dict or len(value["entries"]) > MAX_ENTRIES):
        raise ValueError("invalid delivery ledger")
    for fingerprint, row in value["entries"].items():
        if (not _hex(fingerprint) or type(row) is not dict
                or row.keys() != {"approval", "attempts", "state", "issue"}
                or not _hex(row["approval"])
                or type(row["attempts"]) is not int or not 1 <= row["attempts"] <= MAX_ATTEMPTS
                or type(row["state"]) is not str or row["state"] not in STATES
                or type(row["issue"]) is not int
                or (row["state"] == "sent" and not 1 <= row["issue"] <= 2147483647)
                or (row["state"] != "sent" and row["issue"] != 0)
                or (row["state"] == "retryable" and row["attempts"] >= MAX_ATTEMPTS)
                or (row["state"] == "exhausted" and row["attempts"] != MAX_ATTEMPTS)):
            raise ValueError("invalid delivery entry")
    return value


def _read(dfd):
    try:
        fd = os.open(LEDGER, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
    except FileNotFoundError:
        return {"schema": 1, "entries": {}}
    try:
        _private_file(fd)
        with os.fdopen(fd, "rb", closefd=False) as f:
            raw = f.read(MAX_STATE + 1)
        if len(raw) > MAX_STATE:
            raise ValueError("oversize delivery ledger")
        return _validate(json.loads(raw, object_pairs_hook=_unique_pairs))
    finally:
        os.close(fd)


def _write(dfd, value):
    _validate(value)
    data = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")
    if len(data) > MAX_STATE:
        raise ValueError("oversize delivery ledger")
    temp = ".delivery-" + secrets.token_hex(16)
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                 0o600, dir_fd=dfd)
    try:
        _private_file(fd)
        with os.fdopen(fd, "wb", closefd=False) as f:
            f.write(data)
            f.flush()
            os.fsync(fd)
        os.replace(temp, LEDGER, src_dir_fd=dfd, dst_dir_fd=dfd)
        os.fsync(dfd)
    finally:
        os.close(fd)
        try:
            os.unlink(temp, dir_fd=dfd)
        except FileNotFoundError:
            pass


def _report(dfd, fingerprint):
    if not _hex(fingerprint):
        raise ValueError("invalid report selection")
    for p in _load(dfd)["reports"]:
        if p["fingerprint"] == fingerprint:
            return parse_preview(p)
    raise ValueError("report not queued")


def _envelope(report):
    # Do not forward arbitrary caller fields, URLs, identifiers, stack traces or tokens.
    return {"repository": REPOSITORY, "report": report.preview()}


class AdminDelivery:
    """Server-side only. Caller supplies authenticated session policy, not a token.

    authorize(session) must verify the real admin's permission to deliver reports.
    opt_in(session) must check explicit, current admin-side consent/configuration.
    manual_consent(session, digest) must verify the initiating user's specific
    consent to external publication of exactly that preview, not only local queuing.
    These callbacks are trusted server code; never derive them from request JSON.
    """

    def __init__(self, directory, *, authorize, opt_in, transport, manual_consent=None):
        if not all(callable(x) for x in (authorize, opt_in, transport)):
            raise ValueError("required admin-side callbacks missing")
        if manual_consent is not None and not callable(manual_consent):
            raise ValueError("invalid manual consent callback")
        self.directory = directory
        self.authorize = authorize
        self.opt_in = opt_in
        self.transport = transport
        self.manual_consent = manual_consent

    def _check(self, session):
        if self.authorize(session) is not True or self.opt_in(session) is not True:
            raise PermissionError("delivery not authorized and opted in")

    def preview(self, session, fingerprint):
        self._check(session)
        with _locked_directory(self.directory) as dfd:
            envelope = _envelope(_report(dfd, fingerprint))
        return {"payload": envelope, "approval": _digest(envelope)}

    def receipt(self, session, fingerprint):
        self._check(session)
        if not _hex(fingerprint):
            raise ValueError("invalid fingerprint")
        with _locked_directory(self.directory) as dfd:
            entry = _read(dfd)["entries"].get(fingerprint)
            return None if entry is None else dict(entry)

    def deliver(self, session, fingerprint, approval):
        self._check(session)
        if not _hex(approval):
            raise ValueError("invalid approval")
        # Preview and ledger reservation must reference the exact queued data.
        with _locked_directory(self.directory) as dfd:
            report = _report(dfd, fingerprint)
            envelope = _envelope(report)
            expected = _digest(envelope)
            if approval != expected:
                raise ValueError("preview changed or not approved")
        # Consent callback takes no raw data and runs outside the queue lock.
        if report.manual and (self.manual_consent is None
                              or self.manual_consent(session, expected) is not True):
            raise PermissionError("specific external publication consent required")
        self._check(session)  # re-check following consent
        with _locked_directory(self.directory) as dfd:
            if _digest(_envelope(_report(dfd, fingerprint))) != expected:
                raise ValueError("preview changed; review it again")
            ledger = _read(dfd)
            entries = ledger["entries"]
            old = entries.get(fingerprint)
            if old and old["state"] != "retryable":
                return dict(old)
            if old and old["approval"] != expected:
                # Prior attempts are tied to an approved snapshot; cannot reset budget by changing count.
                raise ValueError("retry snapshot changed; operator reconciliation required")
            if old is None and len(entries) >= MAX_ENTRIES:
                raise ValueError("delivery ledger full")
            attempts = 1 if old is None else old["attempts"] + 1
            # Durable uncertainty BEFORE external call; crashes cannot silently repost.
            row = {"approval": expected, "attempts": attempts, "state": "uncertain", "issue": 0}
            entries[fingerprint] = row
            _write(dfd, ledger)

        try:
            # Only fixed repo and schema payload sent. No session/auth info enters transport.
            result = self.transport(REPOSITORY, envelope["report"])
            if type(result) is not DeliveryResult:
                result = DeliveryResult("unknown")
        except Exception:
            # Do not preserve exception contents; they may include a token or URL.
            result = DeliveryResult("unknown")

        with _locked_directory(self.directory) as dfd:
            ledger = _read(dfd)
            if ledger["entries"].get(fingerprint) != row:
                raise ValueError("delivery reservation changed")
            if result.status == "sent":
                row = dict(row, state="sent", issue=result.issue)
            elif result.status == "not_sent":
                row = dict(row, state="retryable" if attempts < MAX_ATTEMPTS else "exhausted")
            ledger["entries"][fingerprint] = row
            _write(dfd, ledger)
            return dict(row)
