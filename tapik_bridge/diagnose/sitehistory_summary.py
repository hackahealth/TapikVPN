"""Offline summary of validated, deliberately anonymous Site Check history.

This does not infer target identity, route quality, ISP filtering, availability,
packet loss or throughput. Config Test results are not a stored history format.
"""
import json
import statistics

from . import sitehistory
from .sitecheck import STAGES

_RESULTS = ("http_response", "redirect_not_followed", "http_error_response", "inconclusive", "cancelled")
_STATUSES = ("passed", "failed", "not_run", "not_applicable", "cancelled")
_SOURCES = ("local", "imported_unverified")
_SCHEMES = ("http", "https")
MAX_SUMMARY_BYTES = 256 * 1024


def _counts(values, allowed):
    return {name: values.count(name) for name in allowed}


def _times(samples):
    if not samples:
        return {"count": 0, "min_ms": None, "median_ms": None, "max_ms": None,
                "first_id": None, "last_id": None, "last_minus_first_observation_ms": None}
    values = [value for _, value in samples]
    return {"count": len(values), "min_ms": round(min(values), 2), "median_ms": round(statistics.median(values), 2),
            "max_ms": round(max(values), 2), "first_id": samples[0][0], "last_id": samples[-1][0],
            "last_minus_first_observation_ms": round(values[-1] - values[0], 2) if len(values) > 1 else None}


def summarize(path):
    """Read one bounded, validated history file; no probes, writes, URL/host/IP or path output.

    Latency samples are observed elapsed stage durations from successful stages of
    non-cancelled reports, not RTT/packet loss or an assertion about the target.
    Other stage outcomes remain visible but do not enter latency statistics.
    Provenance and scheme are kept separate; import timestamps are recording times.
    """
    history = sitehistory.read_history(path)
    entries = history["entries"]
    groups = []
    observations = []
    for entry in entries:
        report = entry["report"]
        measured = report["result"] != "cancelled"
        stages = {}
        for name in STAGES:
            stage = report["stages"][name]
            stages[name] = {"status": stage["status"], "evidence": stage["evidence"],
                            "observed_duration_ms": stage["ms"],
                            "latency_sample_ms": stage["ms"] if measured and stage["status"] == "passed" else None}
        observations.append({"id": entry["id"], "recorded_at": entry["recorded_at"], "source": entry["source"],
                             "scheme": report["scheme"], "result": report["result"],
                             "http_status": report["http_status"], "stages": stages})

    for source in _SOURCES:
        for scheme in _SCHEMES:
            members = [row for row in observations if row["source"] == source and row["scheme"] == scheme]
            if not members:
                continue
            stages = {}
            for name in STAGES:
                facts = [row["stages"][name] for row in members]
                labels = sorted(set(row["evidence"] for row in facts if row["evidence"] is not None))
                samples = [(row["id"], row["stages"][name]["latency_sample_ms"]) for row in members
                           if row["stages"][name]["latency_sample_ms"] is not None]
                stages[name] = {
                    "outcomes": _counts([row["status"] for row in facts], _STATUSES),
                    "evidence_counts": _counts([row["evidence"] for row in facts], labels),
                    "successful_stage_duration": _times(samples)}
            groups.append({"source": source, "scheme": scheme, "entry_count": len(members),
                           "results": _counts([row["result"] for row in members], _RESULTS), "stages": stages})

    summary = {"schema": 1, "kind": "site_check_history_summary", "redacted": True,
               "target_identity": "not_recorded", "same_target_or_path": "unknown", "cause": "not_determined",
               "packet_loss": "not_measured", "throughput": "not_measured",
               "sample_order": "history_entry_id", "recorded_at_meaning": "local_record_or_import_time",
               "latency_sample_policy": "passed_stage_non_cancelled_reports_only",
               "entry_count": len(entries), "groups": groups, "observations": observations}
    if len(json.dumps(summary, indent=2, allow_nan=False).encode("utf-8")) > MAX_SUMMARY_BYTES:
        raise sitehistory.HistoryError("summary size limit")
    return summary
