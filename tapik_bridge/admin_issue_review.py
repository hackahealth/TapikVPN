"""Owner-local, review-only TSLS controls. Does not authenticate an administrator
for external publication, prove originating-user consent, or retrieve a token.
No delivery transport is constructed or invoked here. The pure publication-rendering
function is shared with the HTTPS adapter so the preview text is exact.
"""
import argparse
import json
import os
import stat
import sys

from .issue_reporter import parse_preview
from .issue_report_delivery import REPOSITORY, _digest, _envelope, _read as _read_ledger
from .local_report_store import _locked_directory, _load, _unique_pairs
from .github_issue_transport import _body as _encode_issue_body

MAX_EXPORT = 4096


def _path(path):
    path = os.fspath(path)
    if type(path) is not str or (os.name == "nt" and path.startswith(("\\\\", "//"))):
        raise ValueError("select a local file")
    return path


def _read_export(path):
    path = _path(path)
    before = os.lstat(path)
    if not stat.S_ISREG(before.st_mode) or before.st_size > MAX_EXPORT:
        raise ValueError("invalid selected file")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                 | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
    with os.fdopen(fd, "rb") as stream:
        after = os.fstat(stream.fileno())
        if (not stat.S_ISREG(after.st_mode) or after.st_size > MAX_EXPORT
                or (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino)):
            raise ValueError("selected file changed or is not regular")
        raw = stream.read(MAX_EXPORT + 1)
    if len(raw) > MAX_EXPORT:
        raise ValueError("selected file too large")
    return json.loads(raw, object_pairs_hook=_unique_pairs)


def _review(report, source, receipt=None):
    envelope = _envelope(report)
    return {
        "status": "review_only_not_submitted",
        "source": source,
        "payload": envelope,
        "proposed_issue": json.loads(_encode_issue_body(envelope["report"])),
        "approval": _digest(envelope),
        "receipt": receipt,
        "external_publication_authorized": False,
        "requires_verified_admin": True,
        "requires_originator_external_consent": report.manual,
    }


def review_file(path):
    report = parse_preview(_read_export(path))
    # Only the strict Windows manual export format is accepted, never a file
    # asserting an automatic crash, aggregated count, or authorization flags.
    if not report.manual or report.component != "client" or report.count != 1:
        raise ValueError("expected one manual client export")
    return _review(report, "local_file_unverified_origin")


def list_queue(directory):
    with _locked_directory(directory) as dfd:
        queue = _load(dfd)
        receipts = _read_ledger(dfd)["entries"]
        return {
            "status": "review_only_not_submitted",
            "reports": [
                {"report": payload, "receipt": receipts.get(payload["fingerprint"])}
                for payload in queue["reports"]
            ],
            "rejected": queue["rejected"],
        }


def review_queue(directory, fingerprint):
    value = list_queue(directory)
    for entry in value["reports"]:
        report = parse_preview(entry["report"])
        if report.fingerprint == fingerprint:
            return _review(report, "owner_local_queue", entry["receipt"])
    raise ValueError("report not queued")


def review_receipt(directory, fingerprint):
    if (type(fingerprint) is not str or len(fingerprint) != 64
            or any(c not in "0123456789abcdef" for c in fingerprint)):
        raise ValueError("invalid report fingerprint")
    with _locked_directory(directory) as dfd:
        entry = _read_ledger(dfd)["entries"].get(fingerprint)
        return {"status": "receipt_review_only", "receipt": None if entry is None else dict(entry)}


def export_review(review, path, *, confirmed_digest):
    # Do not copy arbitrary caller fields; rebuild exact publication payload
    # using the same canonical builder and digest as AdminDelivery.
    payload = review["payload"]
    if type(payload) is not dict or payload.keys() != {"repository", "report"}:
        raise ValueError("invalid review payload")
    if payload["repository"] != REPOSITORY:
        raise ValueError("invalid publication destination")
    envelope = _envelope(parse_preview(payload["report"]))
    digest = _digest(envelope)
    if type(confirmed_digest) is not str or confirmed_digest != digest or review["approval"] != digest:
        raise ValueError("exact preview export confirmation required")
    result = {
        "status": "review_export_only",
        "payload": envelope,
        "proposed_issue": json.loads(_encode_issue_body(envelope["report"])),
        "approval": digest,
        "external_publication_authorized": False,
    }
    data = json.dumps(result, sort_keys=True, indent=2).encode("ascii") + b"\n"
    fd = os.open(_path(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL
                 | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    return {"status": "review_exported_locally_not_submitted",
            "external_publication_authorized": False}


def main(argv=None):
    p = argparse.ArgumentParser(description="Bridge owner-local issue review (no external send)")
    sub = p.add_subparsers(dest="action", required=True)
    s = sub.add_parser("list")
    s.add_argument("--directory", required=True)
    for action in ("preview", "receipt"):
        s = sub.add_parser(action)
        s.add_argument("--directory", required=True)
        s.add_argument("--fingerprint", required=True)
    s = sub.add_parser("file")
    s.add_argument("--file", required=True)
    s = sub.add_parser("export")
    group = s.add_mutually_exclusive_group(required=True)
    group.add_argument("--file")
    group.add_argument("--directory")
    s.add_argument("--fingerprint")
    s.add_argument("--output", required=True)
    s.add_argument("--confirm-preview", required=True)
    args = p.parse_args(argv)
    try:
        if args.action == "list":
            result = list_queue(args.directory)
        elif args.action == "preview":
            result = review_queue(args.directory, args.fingerprint)
        elif args.action == "receipt":
            result = review_receipt(args.directory, args.fingerprint)
        elif args.action == "file":
            result = review_file(args.file)
        else:
            if args.file and args.fingerprint or args.directory and not args.fingerprint:
                raise ValueError("choose one review source")
            review = review_file(args.file) if args.file else review_queue(args.directory, args.fingerprint)
            result = export_review(review, args.output, confirmed_digest=args.confirm_preview)
        print(json.dumps(result, sort_keys=True))
        return 0
    except (ValueError, RuntimeError, OSError, TypeError, KeyError, RecursionError):
        print("Review refused: invalid/unavailable source or confirmation; no report sent.",
              file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
