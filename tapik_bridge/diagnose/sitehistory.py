"""Local, bounded storage for explicitly selected, strictly redacted Site Check reports.

A report does not identify its target; comparisons show observations, never assert that
the two reports concern the same target or network. Imports are unverified evidence.
"""
import datetime
import json
import math
import os
from pathlib import Path
import re
import stat
import tempfile

from .sitecheck import MAX_ADDRESSES, STAGES

MAX_REPORT_BYTES = 16384
MAX_HISTORY_BYTES = 256 * 1024
MAX_ENTRIES = 100
MAX_STAGE_MS = 120000.0
_MISSING = object()
_REPORT_FIELDS = {"schema", "kind", "redacted", "scheme", "port", "address_count",
                  "attempted_address_count", "address_family", "http_status", "result", "cause", "stages"}
_PASS = {"dns": "public_address_returned", "tcp": "connection_established",
         "tls": "certificate_and_hostname_verified", "http": "status_line_received"}
_ERRORS = {"timeout", "certificate_verification_failed", "tls_error", "resolver_error",
           "connection_refused", "connection_reset", "non_public_address",
           "invalid_or_excessive_result", "incomplete_response", "network_or_local_error",
           "local_probe_error", "no_address", "interim_response_only"}
_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")


class HistoryError(ValueError):
    """Fixed error codes only; never expose file contents or exception strings."""


def _require(condition):
    if not condition:
        raise HistoryError("invalid schema or evidence")


def _integer(value, low, high):
    return type(value) is int and low <= value <= high


def _obj(value, expected):
    return type(value) is dict and set(value) == expected


def validate_report(report):
    """Accept only the redacted Site Check v1 schema, with consistent stage evidence."""
    _require(_obj(report, _REPORT_FIELDS))
    _require(type(report["schema"]) is int and report["schema"] == 1)
    _require(report["kind"] == "site_check" and report["redacted"] is True)
    _require(report["scheme"] in ("http", "https"))
    _require(report["port"] == (443 if report["scheme"] == "https" else 80)
             and type(report["port"]) is int)
    _require(report["cause"] == "not_determined")
    count, attempted, family = (report[k] for k in ("address_count", "attempted_address_count", "address_family"))
    _require(_integer(count, 0, MAX_ADDRESSES) and _integer(attempted, 0, 1) and attempted <= count)
    _require((attempted == 0 and family is None) or
             (attempted == 1 and type(family) is int and family in (4, 6)))
    stages = report["stages"]
    _require(_obj(stages, set(STAGES)))
    stopped = False
    cancelled = False
    for name in STAGES:
        row = stages[name]
        _require(_obj(row, {"status", "ms", "evidence"}))
        status, ms, evidence = row["status"], row["ms"], row["evidence"]
        if name == "tls" and report["scheme"] == "http":
            _require(status == "not_applicable" and ms is None and evidence is None)
            continue
        if stopped:
            _require(status == "not_run" and ms is None and evidence is None)
            continue
        _require(type(ms) in (int, float) and 0 <= ms <= MAX_STAGE_MS and math.isfinite(ms))
        if status == "passed":
            _require(evidence == _PASS[name])
        elif status == "cancelled":
            _require(evidence == "cancelled")
            stopped = cancelled = True
        elif status == "failed":
            _require(type(evidence) is str and evidence in _ERRORS)
            stopped = True
        else:
            raise HistoryError("invalid schema or evidence")
    _require((stages["dns"]["status"] == "passed") == (count > 0))
    if stages["tcp"]["status"] == "passed":
        _require(attempted == 1)
    elif stages["tcp"]["status"] == "not_run":
        _require(attempted == 0)
    code = report["http_status"]
    if stages["http"]["status"] == "passed":
        _require(_integer(code, 200, 599))
        expected = "http_error_response" if code >= 400 else "redirect_not_followed" if code >= 300 else "http_response"
    else:
        _require(code is None)
        expected = "cancelled" if cancelled else "inconclusive"
    _require(report["result"] == expected)
    return report


def _no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise HistoryError("duplicate JSON key")
        result[key] = value
    return result


def _constant(_):
    raise HistoryError("non-finite JSON number")


def _path(path):
    p = Path(path)
    if p.suffix.lower() != ".json":
        raise HistoryError("expected a .json file")
    return p


def _read(path, maximum, *, missing=False):
    p = _path(path)
    try:
        before = p.lstat()
        _require(stat.S_ISREG(before.st_mode))
        # NONBLOCK avoids a FIFO race; NOFOLLOW adds an extra guard where available.
        fd = os.open(p, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
                     | getattr(os, "O_BINARY", 0))
        with os.fdopen(fd, "rb") as handle:
            actual = os.fstat(handle.fileno())
            _require(stat.S_ISREG(actual.st_mode) and os.path.samestat(before, actual))
            if actual.st_size > maximum:
                raise HistoryError("JSON file exceeds size limit")
            data = handle.read(maximum + 1)
        if len(data) > maximum:
            raise HistoryError("JSON file exceeds size limit")
    except FileNotFoundError:
        if missing:
            return _MISSING
        raise HistoryError("JSON file not found") from None
    except (OSError, ValueError) as exc:
        if isinstance(exc, HistoryError):
            raise
        raise HistoryError("cannot read JSON file") from None
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=_no_duplicates, parse_constant=_constant)
    except (UnicodeError, ValueError, RecursionError):
        raise HistoryError("invalid JSON data") from None


def _utc_now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _read_history(path):
    data = _read(path, MAX_HISTORY_BYTES, missing=True)
    if data is _MISSING:
        return {"schema": 1, "kind": "site_check_history", "entries": []}
    _require(_obj(data, {"schema", "kind", "entries"}))
    _require(type(data["schema"]) is int and data["schema"] == 1 and data["kind"] == "site_check_history")
    _require(type(data["entries"]) is list and len(data["entries"]) <= MAX_ENTRIES)
    for i, entry in enumerate(data["entries"], 1):
        _require(_obj(entry, {"id", "recorded_at", "source", "report"}))
        _require(type(entry["id"]) is int and entry["id"] == i)
        _require(entry["source"] in ("local", "imported_unverified"))
        timestamp = entry["recorded_at"]
        _require(type(timestamp) is str and _TIME.fullmatch(timestamp))
        try:
            datetime.datetime.strptime(timestamp, "%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            raise HistoryError("invalid history timestamp") from None
        validate_report(entry["report"])
    return data


def read_history(path):
    return _read_history(path)


def _write_atomic(path, data):
    p = _path(path)
    body = json.dumps(data, indent=2, ensure_ascii=True, allow_nan=False).encode("ascii") + b"\n"
    if len(body) > MAX_HISTORY_BYTES:
        raise HistoryError("history size limit")
    temp = None
    try:
        with tempfile.NamedTemporaryFile(mode="wb", dir=p.parent, prefix=".site-history-", delete=False) as fp:
            temp = fp.name
            fp.write(body)
            fp.flush()
            os.fsync(fp.fileno())
        os.replace(temp, p)
        temp = None
    except OSError:
        raise HistoryError("cannot save history") from None
    finally:
        if temp is not None:
            try:
                os.unlink(temp)
            except OSError:
                pass


def append_report(path, report, *, source="local"):
    validate_report(report)
    _require(source in ("local", "imported_unverified"))
    p = _path(path)
    # Atomic replacement protects the previous history; serialize writers via a
    # lock file. A leftover lock (e.g. process crash) fails closed, never stolen.
    lock = p.with_name(p.name + ".lock")
    try:
        fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except OSError:
        raise HistoryError("history lock unavailable") from None
    try:
        history = _read_history(p)
        if len(history["entries"]) >= MAX_ENTRIES:
            raise HistoryError("history entry limit; choose a new file")
        entry = {"id": len(history["entries"]) + 1, "recorded_at": _utc_now(),
                 "source": source, "report": report}
        history["entries"].append(entry)
        _write_atomic(p, history)
        return entry["id"]
    finally:
        os.close(fd)
        try:
            os.unlink(lock)
        except OSError:
            pass


def import_report(path, input_path):
    # Never accept filenames or URLs inside report content, nor history documents
    # presented as individual reports. The caller selects both local JSON paths.
    report = validate_report(_read(input_path, MAX_REPORT_BYTES))
    return append_report(path, report, source="imported_unverified")


def compare_entries(path, first, second):
    history = _read_history(path)
    _require(_integer(first, 1, len(history["entries"])) and _integer(second, 1, len(history["entries"])))
    a, b = (history["entries"][i - 1] for i in (first, second))
    ra, rb = a["report"], b["report"]
    comparable = ra["result"] != "cancelled" and rb["result"] != "cancelled" and ra["scheme"] == rb["scheme"]
    stages = {}
    for name in STAGES:
        aa, bb = ra["stages"][name], rb["stages"][name]
        both_passed = comparable and aa["status"] == bb["status"] == "passed"
        stages[name] = {"first_status": aa["status"], "second_status": bb["status"],
                        "first_ms": aa["ms"], "second_ms": bb["ms"],
                        "delta_ms": round(bb["ms"] - aa["ms"], 2) if both_passed else None}
    return {"schema": 1, "kind": "site_check_comparison", "target_identity": "not_recorded",
            "same_target_or_path": "unknown", "cause": "not_determined",
            "first_id": first, "second_id": second, "first_source": a["source"], "second_source": b["source"],
            "first_result": ra["result"], "second_result": rb["result"],
            "first_scheme": ra["scheme"], "second_scheme": rb["scheme"],
            "first_http_status": ra["http_status"], "second_http_status": rb["http_status"],
            "stages": stages}
