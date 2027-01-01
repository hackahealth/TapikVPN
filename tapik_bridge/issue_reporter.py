"""Local-only TSLS report preview. No network, exceptions, free text, or host metadata.

Trusted callers must classify events from application control flow, never from
untrusted log contents. This module does not install exception hooks or transmit.
Queue is intentionally in-memory until persistent consent-aware storage exists.
"""
from dataclasses import dataclass
from hashlib import sha256
from collections import OrderedDict

SCHEMA = 1
COMPONENTS = frozenset(("client", "bridge", "worker", "updater"))
EVENTS = {
    "startup_crash": "critical",
    "runtime_crash": "critical",
    "integrity_failure": "high",
    "update_rollback_failed": "critical",
    "worker_failed": "high",
    "disconnect": None,
    "shutdown": None,
    "cancelled": None,
    "connection_timeout": None,
    "authentication_rejected": None,
}
MANUAL_REASONS = frozenset(("connection_problem", "unexpected_behavior",
                            "update_problem", "other"))
FIELDS = frozenset(("schema", "component", "event", "severity", "fingerprint",
                    "count", "manual"))


def _allowed(value, choices):
    return type(value) is str and value in choices


def _fingerprint(component, event, manual):
    # Only known enum values are passed; no secret or host-dependent input.
    stable = f"tsls:{SCHEMA}:{component}:{event}:{int(manual)}".encode("ascii")
    return sha256(stable).hexdigest()


def _validate_count(count):
    if type(count) is not int or not 1 <= count <= 65535:
        raise ValueError("invalid occurrence count")


@dataclass(frozen=True)
class Report:
    component: str
    event: str
    severity: str
    count: int = 1
    manual: bool = False

    def __post_init__(self):
        if (not _allowed(self.component, COMPONENTS) or type(self.manual) is not bool
                or type(self.severity) is not str):
            raise ValueError("invalid report")
        _validate_count(self.count)
        if self.manual:
            if not _allowed(self.event, MANUAL_REASONS) or self.severity != "manual":
                raise ValueError("invalid manual report")
        elif (not _allowed(self.event, EVENTS) or EVENTS[self.event] is None
              or self.severity != EVENTS[self.event]):
            raise ValueError("invalid automatic report")

    @property
    def fingerprint(self):
        return _fingerprint(self.component, self.event, self.manual)

    def preview(self):
        """Return only bounded, allowlisted data. No free-form field exists."""
        return {"schema": SCHEMA, "component": self.component, "event": self.event,
                "severity": self.severity, "fingerprint": self.fingerprint,
                "count": self.count, "manual": self.manual}


def parse_preview(payload):
    """Strict receiver-side schema validation for the local preview."""
    if (type(payload) is not dict or payload.keys() != FIELDS
            or type(payload["schema"]) is not int or payload["schema"] != SCHEMA):
        raise ValueError("invalid schema")
    report = Report(payload["component"], payload["event"], payload["severity"],
                    payload["count"], payload["manual"])
    if (type(payload["fingerprint"]) is not str
            or payload["fingerprint"] != report.fingerprint):
        raise ValueError("invalid fingerprint")
    return report


def classify(component, event):
    """Known control-flow events only. Expected disconnect/shutdown do not report."""
    if not _allowed(component, COMPONENTS) or not _allowed(event, EVENTS):
        raise ValueError("unknown event")
    severity = EVENTS[event]
    if severity is None:
        return None
    return Report(component, event, severity)


def manual_preview(component, reason):
    """Produce a local preview for a user's explicit selection; never enqueue/send."""
    return Report(component, reason, "manual", manual=True).preview()


class DedupeQueue:
    """Bounded FIFO using deterministic fingerprints; repeat counts saturate.

    A full queue rejects new entries (preserves previous evidence), and the
    caller can inspect the bounded rejected count. Rejected payloads aren't kept.
    Only auto-classified critical/high reports enter the queue.
    """
    def __init__(self, capacity=32):
        if type(capacity) is not int or not 1 <= capacity <= 128:
            raise ValueError("invalid capacity")
        self._capacity = capacity
        self._entries = OrderedDict()
        self._rejected = 0

    @property
    def rejected_count(self):
        return self._rejected

    def record(self, component, event):
        report = classify(component, event)
        if report is None:
            return False
        key = report.fingerprint
        old = self._entries.get(key)
        if old is not None:
            report = Report(component, event, report.severity, min(old.count + 1, 65535))
        elif len(self._entries) >= self._capacity:
            self._rejected = min(self._rejected + 1, 65535)
            return False
        self._entries[key] = report
        return True

    def previews(self):
        return [report.preview() for report in self._entries.values()]
