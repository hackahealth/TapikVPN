#!/usr/bin/env python3
"""Stage only hash-audited Android source candidates; never publish, build, or execute."""
import argparse
import json
from pathlib import Path
import sys
import zipfile

import build_android_notice_candidate as b

STATUS = "SOURCE_CANDIDATES_ONLY_NOT_RELEASE_CLEARANCE"


def catalog():
    return {cid: {"path": "sources/" + cid + ".archive", **row}
            for cid, row in sorted(b.SOURCE_CANDIDATES.items())}


def stage(read, output, sources=None, manifest=None):
    """Write a deterministic partial source pack; absent archives remain missing.
    A present but corrupt archive or notice is a hard error. The reader returns
    None only for a genuinely absent source. Inputs are never extracted/executed.
    """
    sources = catalog() if sources is None else sources
    manifest = b.starter_manifest() if manifest is None else manifest
    records = {}
    missing = sorted(set(manifest["components"]) - set(sources))
    total = 0
    with zipfile.ZipFile(output, "w", allowZip64=True) as archive:
        for cid, spec in sorted(sources.items()):
            b.token(cid, "component id")
            b.need(spec["path"] == "sources/" + cid + ".archive", "unexpected source path")
            data = read(spec["path"])
            if data is None:
                missing.append(cid)
                continue
            b.need(isinstance(data, bytes) and 0 < len(data) <= b.MAX_FILE,
                   "source size invalid: " + cid)
            b.need(b.sha(data) == spec["archive_sha256"], "source hash mismatch: " + cid)
            if "archive_size" in spec:
                b.need(len(data) == spec["archive_size"], "source size mismatch: " + cid)
            notices = b.source_notices(data, sorted(spec["notice_sha256"]))
            for path, digest in spec["notice_sha256"].items():
                b.need(b.sha(notices[path]) == digest, "notice hash mismatch: " + cid + "/" + path)
            total += len(data) + sum(map(len, notices.values()))
            b.need(total <= b.MAX_TOTAL, "source staging size limit exceeded")
            receipt = {"status": STATUS, "id": cid, "archive_url": spec["archive_url"],
                       "sha256": spec["archive_sha256"], "bytes": len(data),
                       "notice_sha256": spec["notice_sha256"],
                       "notice_evidence_kind": spec.get("notice_evidence_kind", "AUDITED_SOURCE_NOTICE_MEMBER_CANDIDATES"),
                       "source_to_binary_correspondence_verified": False}
            raw = b.canonical(receipt)
            provenance = "evidence/components/" + cid + ".txt"
            b.put(archive, spec["path"], data)
            b.put(archive, provenance, raw)
            for path, content in sorted(notices.items()):
                b.put(archive, "notices/components/" + cid + "/" + path, content)
            manifest["components"][cid]["source_provenance"] = {"path": provenance, "sha256": b.sha(raw)}
            records[cid] = receipt
        report = {"schema": 1, "status": STATUS, "public_release_clearance": False,
                  "source_candidates_verified": len(records), "missing_components": sorted(missing),
                  "receipts": records}
        b.put(archive, "SOURCE-STAGING-REPORT.json", b.canonical(report))
        b.put(archive, "audit.partial.json", b.canonical(manifest))
    return report


def main(argv=None):
    argv = sys.argv[1:] if argv is None else list(argv)
    if "--runtime-delta" in argv:
        # Existing 105-source staging remains unchanged unless explicitly selected.
        import stage_android_runtime_sources
        argv.remove("--runtime-delta")
        return stage_android_runtime_sources.main(argv)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--catalog", action="store_true", help="print pinned public source acquisition plan")
    parser.add_argument("--input-dir", type=Path)
    parser.add_argument("--out", type=Path, help="new source-candidates ZIP")
    args = parser.parse_args(argv)
    if args.catalog:
        if args.input_dir or args.out:
            parser.error("--catalog cannot be combined with stage inputs")
        sys.stdout.write(b.canonical(catalog()).decode())
        return 0
    if args.input_dir is None or args.out is None:
        parser.error("--input-dir and --out are required")
    created = False
    try:
        root = args.input_dir.resolve(strict=True)
        b.need(root.is_dir(), "input directory missing")
        b.need(args.out.name.endswith(".source-candidates.zip"), "output suffix must be .source-candidates.zip")
        def read(path):
            node = root
            for part in b.safe_rel(path).parts:
                node = node / part
                b.need(not node.is_symlink(), "symlink refused: " + path)
                if not node.exists():
                    return None
            return b.read_local(root, path)
        with args.out.open("xb") as out:
            created = True
            report = stage(read, out)
        print(STATUS + ": " + str(report["source_candidates_verified"]) + " verified, " +
              str(len(report["missing_components"])) + " missing; " + str(args.out))
        return 0
    except (b.Blocked, OSError, ValueError, TypeError, KeyError, RuntimeError) as exc:
        if created:
            args.out.unlink(missing_ok=True)
        print("BLOCKED: " + str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
