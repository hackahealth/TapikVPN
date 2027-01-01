"""Private, local-only TSLS report store and CLI (POSIX).

No transport or external reporting. Windows support is intentionally unavailable
until an equivalent ACL/locking implementation exists. State directory must
already exist, be owned by the current effective user, and have mode 0700.
"""
import argparse
import json
import os
import secrets
import stat
import sys
from contextlib import contextmanager

from .issue_reporter import (
    COMPONENTS, MANUAL_REASONS, Report, manual_preview, parse_preview, classify,
)

MAX_STATE = 65536
CAPACITY = 32
STATE = "reports.json"
LOCK = "reports.lock"


def _unique_pairs(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key")
        obj[key] = value
    return obj


def _private_file(fd):
    s = os.fstat(fd)
    if (not stat.S_ISREG(s.st_mode) or s.st_uid != os.geteuid()
            or stat.S_IMODE(s.st_mode) != 0o600 or s.st_nlink != 1):
        raise ValueError("unsafe report file")


@contextmanager
def _locked_directory(directory):
    if os.name != "posix" or not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
        raise RuntimeError("private report store unavailable on this platform")
    import fcntl
    dfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        s = os.fstat(dfd)
        if s.st_uid != os.geteuid() or stat.S_IMODE(s.st_mode) != 0o700:
            raise ValueError("unsafe report directory")
        lfd = os.open(LOCK, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK,
                      0o600, dir_fd=dfd)
        try:
            _private_file(lfd)
            fcntl.flock(lfd, fcntl.LOCK_EX)
            yield dfd
        finally:
            os.close(lfd)
    finally:
        os.close(dfd)


def _empty():
    return {"schema": 1, "rejected": 0, "reports": []}


def _validate(value):
    if (type(value) is not dict or value.keys() != {"schema", "rejected", "reports"}
            or type(value["schema"]) is not int or value["schema"] != 1
            or type(value["rejected"]) is not int or not 0 <= value["rejected"] <= 65535
            or type(value["reports"]) is not list or len(value["reports"]) > CAPACITY):
        raise ValueError("invalid report store")
    seen = set()
    for payload in value["reports"]:
        report = parse_preview(payload)
        if report.fingerprint in seen:
            raise ValueError("duplicate report")
        seen.add(report.fingerprint)
    return value


def _load(dfd):
    try:
        fd = os.open(STATE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
    except FileNotFoundError:
        return _empty()
    try:
        _private_file(fd)
        with os.fdopen(fd, "rb", closefd=False) as f:
            raw = f.read(MAX_STATE + 1)
        if len(raw) > MAX_STATE:
            raise ValueError("oversize report store")
        return _validate(json.loads(raw, object_pairs_hook=_unique_pairs))
    finally:
        os.close(fd)


def _save(dfd, value):
    _validate(value)
    data = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")
    if len(data) > MAX_STATE:
        raise ValueError("oversize report store")
    temp = ".reports-" + secrets.token_hex(16)
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                 0o600, dir_fd=dfd)
    try:
        _private_file(fd)
        with os.fdopen(fd, "wb", closefd=False) as f:
            f.write(data)
            f.flush()
            os.fsync(fd)
        os.replace(temp, STATE, src_dir_fd=dfd, dst_dir_fd=dfd)
        os.fsync(dfd)
    finally:
        os.close(fd)
        try:
            os.unlink(temp, dir_fd=dfd)
        except FileNotFoundError:
            pass


def _record(directory, report):
    with _locked_directory(directory) as dfd:
        value = _load(dfd)
        for i, payload in enumerate(value["reports"]):
            if payload["fingerprint"] == report.fingerprint:
                replacement = Report(report.component, report.event, report.severity,
                                     min(payload["count"] + 1, 65535), report.manual)
                value["reports"][i] = replacement.preview()
                _save(dfd, value)
                return True
        if len(value["reports"]) >= CAPACITY:
            value["rejected"] = min(value["rejected"] + 1, 65535)
            _save(dfd, value)
            return False
        value["reports"].append(report.preview())
        _save(dfd, value)
        return True


def list_reports(directory):
    with _locked_directory(directory) as dfd:
        return _load(dfd)


def record_event(directory, component, event):
    """For trusted application control flow only, not exposed as a CLI crash flag."""
    report = classify(component, event)
    if report is None:
        return False
    return _record(directory, report)


def submit_manual(directory, component, reason, confirmed_fingerprint):
    """Confirm the exact enum-only preview fingerprint before queuing locally."""
    report = parse_preview(manual_preview(component, reason))
    if type(confirmed_fingerprint) is not str or confirmed_fingerprint != report.fingerprint:
        raise ValueError("preview confirmation mismatch")
    return _record(directory, report)


def _main(argv=None):
    p = argparse.ArgumentParser(description="Local-only TSLS report preview and queue")
    sub = p.add_subparsers(dest="action", required=True)
    for action in ("preview", "submit"):
        s = sub.add_parser(action)
        s.add_argument("component", choices=sorted(COMPONENTS))
        s.add_argument("reason", choices=sorted(MANUAL_REASONS))
        if action == "submit":
            s.add_argument("--directory", required=True)
            s.add_argument("--confirm", required=True, help="fingerprint from preview")
    s = sub.add_parser("list")
    s.add_argument("--directory", required=True)
    args = p.parse_args(argv)
    try:
        if args.action == "preview":
            result = manual_preview(args.component, args.reason)
        elif args.action == "submit":
            queued = submit_manual(args.directory, args.component, args.reason, args.confirm)
            result = {"queued": queued, "local_only": True}
        else:
            result = list_reports(args.directory)
        print(json.dumps(result, sort_keys=True))
        return 0 if args.action != "submit" or queued else 1
    except (ValueError, OSError, RuntimeError):
        # Never print exception contents: paths or invalid JSON may contain private data.
        print("Report operation refused: invalid or unavailable private store/confirmation.",
              file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(_main())
