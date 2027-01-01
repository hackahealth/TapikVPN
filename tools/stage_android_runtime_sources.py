#!/usr/bin/env python3
"""Strict source-only runtime candidate acquisition/staging from pinned audit evidence.

No APK, binary artifact, release or full correspondence clearance. The opt-in
acquisition mode fetches absent pins from the audited public publisher URLs;
the offline staging mode validates every supplied byte again.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import re
import sys
import urllib.parse
import urllib.request
import zipfile

import build_android_notice_candidate as b
import stage_android_source_candidates as legacy

STATUS = "RUNTIME_SOURCE_CANDIDATES_ONLY_NOT_RELEASE_CLEARANCE"
AGGREGATE_COMMIT = "4b275612e6eabf95f9333d8309e483033563be4a"
PINNED_BLOBS = {
    "docs/android-transitive-source-audit-jan02-aggregate.json": "f957dfd3c5a0acd5da42f80eb52541bf09a169da",
    "docs/android-runtime-resolved-evidence-2027-01-02.json": "88f408882fe1a8cfc2cfea8996c5a8fcfd517ebe",
    "docs/android-runtime-additional-source-audit-2027-01-02.json": "0a192f66d5a3f5735ea652a2561e5227b3d18174",
    "docs/android-native-source-archive-catalog-2027-01-02.json": "b41671d88c99ef509b0610ee299948a8d46cd18e",
    "docs/android-tor-iptproxy-native-evidence-2027-01-01.json": "bd150f17e464d0fa806b3d02bbf6dc6598029cf9",
    "docs/android-java-published-source-catalog-2027-01-02.json": "bf6dd2415da58350bb4849fc091ddc78d18e6372",
    "LICENSE": "42232af7e5e7c244f0113cfde44e13078409eb30",
    "THIRD_PARTY.md": "3dd46b272098b0848396fccb2bc0eb675c48fc02",
    "docs/DISTRIBUTION_ATTRIBUTION.md": "3de6c93b10f985f4afbff6d151d5f4a27168bf2f",
}
AGGREGATE_PATH = "docs/android-transitive-source-audit-jan02-aggregate.json"
GRAPH_PATH = "docs/android-runtime-resolved-evidence-2027-01-02.json"
DELTA_PATH = "docs/android-runtime-additional-source-audit-2027-01-02.json"
GRAPH_SHA256 = "fadc74d2c6a99e2dbae5faed78cfe5c9c6ea748895e22f2a942579bb02569a5a"
HOSTS = {
    "archive.ubuntu.com", "codeload.github.com", "dl.google.com", "github.com",
    "gitlab.com", "go.dev", "proxy.golang.org", "raw.githubusercontent.com",
    "repo.maven.apache.org", "storage.googleapis.com", "www.apache.org",
}
SHA = re.compile(r"[0-9a-f]{64}")


def git_blob(data):
    return hashlib.sha1(("blob %s\0" % len(data)).encode() + data).hexdigest()


def read_evidence(root):
    """Fail closed if any exact audited evidence document is altered."""
    evidence = {}
    def pinned(path, digest):
        raw = b.read_local(root, path)
        b.need(git_blob(raw) == digest, "pinned evidence Git blob mismatch: " + path)
        evidence[path] = raw
        return raw
    for path, digest in PINNED_BLOBS.items():
        pinned(path, digest)
    agg = json.loads(evidence[AGGREGATE_PATH])
    b.need(agg.get("public_release_clearance") is False, "unexpected aggregate release status")
    b.need(agg.get("runtime_report_sha256") == GRAPH_SHA256 == b.sha(evidence[GRAPH_PATH]),
           "runtime graph identity mismatch")
    lanes = agg["exact_lane_blobs"]
    b.need(len(lanes) == 6 and {r["part"] for r in lanes} == set(range(1, 7)), "six distinct audit lanes required")
    for r in lanes:
        path = "docs/android-transitive-source-audit-jan02-part%d.json" % r["part"]
        b.need(r["path"] == path and re.fullmatch(r"[0-9a-f]{40}", r["blob_sha"]), "invalid audit lane identity")
        pinned(path, r["blob_sha"])
    b.need(b.sha(evidence["LICENSE"]) == b.ROOT_LICENSE_SHA, "project MIT license changed")
    return evidence


def allowed_url(value, redirect=False):
    try:
        p = urllib.parse.urlsplit(value)
        return (p.scheme == "https" and p.hostname in HOSTS and p.username is None and
                p.password is None and p.port in (None, 443) and not p.fragment and
                (not p.query or (redirect and p.hostname == "storage.googleapis.com")))
    except (AttributeError, TypeError, ValueError):
        return False


def validate_coverage(agg, delta, graph):
    """Cross-check coordinate classes, exact binaries and POM pins against CI."""
    b.need(agg["summary"]["additional_artifact_bearing_coordinates"] == 53 and
           agg["summary"]["additional_metadata_only_coordinates"] == 5, "aggregate scope changed")
    b.need(agg["public_release_clearance"] is False and delta["public_release_clearance"] is False and
           graph["public_release_clearance"] is False, "unexpected release clearance")
    for attr, n in (("artifact_bearing", 53), ("metadata_only", 5)):
        a = agg[attr]
        d = delta["additional_" + attr] if attr == "artifact_bearing" else delta["additional_metadata_only"]
        bycoord = {x["coordinate"]: x for x in d}
        b.need(len(a) == len(d) == len(bycoord) == n and
               {x["coordinate"] for x in a} == set(bycoord), "resolved coordinate coverage mismatch")
        for row in a:
            expected = bycoord[row["coordinate"]]
            have = {(x["basename"], x["ci_sha256"], x["ci_bytes"]) for x in row["artifacts"]}
            want = {(x["basename"], x["sha256"], x["bytes"]) for x in expected["artifacts"]}
            b.need(have == want == {(x["basename"], x["publisher_sha256"], x["publisher_bytes"])
                                    for x in row["artifacts"]}, "CI artifact digest mismatch: " + row["coordinate"])
            b.need(all(x["exact_ci_sha256_and_bytes_match"] for x in row["artifacts"]), "publisher binary pin not confirmed")
            p = row["publisher_pom"]
            b.need(p["sha256"] == expected["publisher_pom"]["publisher_pom_sha256"] and
                   p["bytes"] == expected["publisher_pom"]["bytes"], "POM identity mismatch: " + row["coordinate"])
    a_set = {r["coordinate"] for r in agg["artifact_bearing"]}
    m_set = {r["coordinate"] for r in agg["metadata_only"]}
    direct = graph["six_declared_AAR_pin_comparison"]
    b.need(not (a_set & m_set) and len(direct) == 6 and
           all(x["matching_resolved_artifact_seen"] for x in direct.values()) and
           set(graph["graph"]["components"]) == a_set | m_set | set(direct) | {":app"},
           "graph resolved components do not match audited coordinate partition")


def create_manifest(evidence, legacy_rows=None):
    agg = json.loads(evidence[AGGREGATE_PATH])
    delta = json.loads(evidence[DELTA_PATH])
    graph = json.loads(evidence[GRAPH_PATH])
    validate_coverage(agg, delta, graph)
    part6 = json.loads(evidence["docs/android-transitive-source-audit-jan02-part6.json"])
    part6_rows = {r["coordinate"]: r for r in part6["components"]}
    inputs = {}
    rows = {}
    source_paths = {}
    legacy_rows = legacy.catalog() if legacy_rows is None else legacy_rows

    def item(path, url, digest, length, kind, **extra):
        path = str(b.safe_rel(path))
        b.need(allowed_url(url), "unapproved audited publisher URL: " + path)
        b.need(isinstance(digest, str) and SHA.fullmatch(digest), "invalid source pin: " + path)
        b.need(length is None or (isinstance(length, int) and 0 < length <= b.MAX_FILE), "invalid size pin: " + path)
        record = dict(path=path, url=url, sha256=digest, bytes=length, kind=kind, **extra)
        old = inputs.get(path)
        b.need(old is None or old == record, "conflicting pinned input: " + path)
        inputs[path] = record
        return path

    for cid, old in sorted(legacy_rows.items()):
        b.token(cid, "legacy component")
        item(old["path"], old["archive_url"], old["archive_sha256"], old.get("archive_size"),
             "legacy_source_archive", notice_sha256=old["notice_sha256"],
             notice_evidence_kind=old.get("notice_evidence_kind", "AUDITED_SOURCE_NOTICE_MEMBER_CANDIDATES"))

    for group in ("artifact_bearing", "metadata_only"):
        for row in agg[group]:
            c = row["coordinate"]
            cid = "runtime-" + b.sha(c.encode())[:24]
            source = row["source"]
            source_path = None
            if source["sha256"] is not None:
                digest = source["sha256"]
                source_path = "sources/runtime-source-" + digest + ".archive"
                # Same exact source archive (ConstraintLayout tag) is stored once.
                part = part6_rows.get(c, {}).get("source_candidate_staging", {})
                sample = part.get("notice_sha256", {})
                evidence_kind = part.get("notice_evidence_kind", "SOURCE_ARCHIVE_PIN_HEADER_REVIEW_REQUIRED")
                if source_path in inputs:
                    b.need(inputs[source_path]["notice_sha256"] == sample, "shared archive sample mismatch")
                item(source_path, source["url"], digest, source["bytes"], "runtime_source_archive",
                     notice_sha256=sample, notice_evidence_kind=evidence_kind)
                source_paths[digest] = source_path
            else:
                b.need(group == "metadata_only" and source["kind"] == "no_published_sources_jar_for_metadata_only_bom",
                       "missing audited source archive for artifact-bearing coordinate")
            pom = row["publisher_pom"]
            pom_path = item("metadata/" + cid + "/pom", pom["url"], pom["sha256"], pom["bytes"], "publisher_pom")
            module = row["publisher_module"]
            module_path = None
            if module["http_status"] == 200:
                module_path = item("metadata/" + cid + "/gradle.module", module["url"], module["sha256"],
                                   module["bytes"], "publisher_module")
            inherited = pom.get("inherited_license_evidence")
            inherited_path = (item("metadata/" + cid + "/parent.pom", inherited["source_url"], inherited["sha256"],
                                   inherited["bytes"], "publisher_parent_pom") if inherited else None)
            rows[c] = dict(coordinate=c, classification=group, source_path=source_path, source_kind=source["kind"],
                           publisher_pom_path=pom_path, publisher_module_path=module_path,
                           publisher_parent_pom_path=inherited_path, ci_artifact_hashes=row["artifacts"],
                           exceptions=row["exceptions"], source_to_binary_correspondence_verified=False)
            empty = source.get("upstream_empty_module_evidence")
            if empty:
                for path, f in sorted(empty["upstream_files"].items()):
                    name = "supplemental/kotlin-v1.8.22/" + path
                    item(name, f["url"], f["sha256"], f["bytes"], "upstream_file_evidence")

    # All six direct Maven POMs from actual graph, not just the additional 58.
    direct = graph["six_declared_AAR_pin_comparison"]
    java_by_coordinate = {r["coordinate"]: (cid, r) for cid, r in b.JAVA_CANDIDATES.items()}
    publishers = {x["coordinate"]: x for x in graph["publisher_pom_candidates"]}
    b.need(set(publishers) == set(rows) | set(direct), "publisher metadata graph coverage mismatch")
    direct_metadata = {}
    for c in sorted(direct):
        p = publishers[c]
        cid = "runtime-" + b.sha(c.encode())[:24]
        direct_metadata[c] = {"publisher_pom_path": item("metadata/" + cid + "/pom", p["publisher_pom_url"], p["publisher_pom_sha256"], p["bytes"], "publisher_pom")}
        if c in java_by_coordinate:
            name, j = java_by_coordinate[c]
            b.need(j["pom"]["sha256"] == p["publisher_pom_sha256"], "direct Java POM pin mismatch")
            m = j["gradle_module"]
            direct_metadata[c]["publisher_module_path"] = item("metadata/" + cid + "/gradle.module", m["url"], m["sha256"], m["bytes"], "publisher_module")
    b.need(len(rows) == 58 and len(source_paths) == 55, "runtime source archive deduplication scope changed")

    supplements = agg["supplemental_source_and_notice_evidence"]
    apache = supplements["official_apache_2_0_text"]
    b.need(apache["sha256"] == b.JAVA_APACHE_LICENSE_SHA, "Apache full text pin mismatch")
    item("evidence/java-apache-2.0-license", apache["url"], apache["sha256"], 11358, "full_license_text")
    # Preserve the publisher's exact Material tag archive and its original root
    # license in addition to the same-coordinate Maven source JAR.
    java_doc = json.loads(evidence["docs/android-java-published-source-catalog-2027-01-02.json"])
    material = java_doc["material_upstream_tag_source_candidate"]
    item("sources/runtime-material-tag.archive", material["url"], material["sha256"], material["bytes"],
         "supplemental_original_notice_archive", notice_sha256=material["license_members"],
         notice_evidence_kind="EXACT_ORIGINAL_UPSTREAM_LICENSE_CANDIDATE")
    coroutine = supplements["kotlinx_coroutines_1_6_4"]
    members = {coroutine["archive_member_prefix"] + n: coroutine["notices"][n]["sha256"]
               for n in coroutine["required_notice_relative_paths"]}
    b.need(set(coroutine["required_notice_relative_paths"]) == {"LICENSE.txt", "license/NOTICE.txt"},
           "required Kotlinx original license and notice missing")
    item("sources/runtime-kotlinx-coroutines-tag.archive", coroutine["url"], coroutine["sha256"],
         coroutine["bytes"], "supplemental_original_notice_archive", notice_sha256=members,
         notice_evidence_kind="EXACT_ORIGINAL_UPSTREAM_LICENSE_AND_NOTICE")
    return {
        "schema": 1, "status": STATUS, "aggregate_commit": AGGREGATE_COMMIT,
        "inputs": {p: inputs[p] for p in sorted(inputs)}, "legacy_source_count": len(legacy_rows),
        "runtime_source_archive_count": len(source_paths), "runtime_coordinates": rows,
        "six_direct_AAR_pins": direct, "direct_publisher_metadata": direct_metadata, "public_release_clearance": False,
        "evidence_files": {p: {"sha256": b.sha(raw), "bytes": len(raw), "git_blob": git_blob(raw)}
                           for p, raw in sorted(evidence.items())},
    }


def verify_input(record, data):
    b.need(isinstance(data, bytes) and 0 < len(data) <= b.MAX_FILE, "invalid input size: " + record["path"])
    b.need(b.sha(data) == record["sha256"], "SHA-256 mismatch: " + record["path"])
    b.need(record["bytes"] is None or len(data) == record["bytes"], "length mismatch: " + record["path"])
    members = record.get("notice_sha256", {})
    notices = b.source_notices(data, sorted(members)) if members else {}
    for name, digest in members.items():
        b.need(b.sha(notices[name]) == digest, "source notice/sample digest mismatch: " + name)
    return notices


def stage(manifest, evidence, read, output, require_complete=False):
    missing, receipts = [], []
    total = 0
    with zipfile.ZipFile(output, "w", allowZip64=True) as archive:
        for path, record in sorted(manifest["inputs"].items()):
            b.need(path == record["path"], "input path mismatch")
            b.safe_rel(path)
            data = read(path)
            if data is None:
                missing.append(path)
                continue
            notices = verify_input(record, data)
            total += len(data) + sum(map(len, notices.values()))
            b.need(total <= b.MAX_TOTAL, "combined stage size limit exceeded")
            b.put(archive, path, data)
            prefix = ("notices/original-upstream/" if record["kind"] == "supplemental_original_notice_archive"
                      else "evidence/pinned-source-member-candidates/")
            evidence_kind = record.get("notice_evidence_kind")
            for name, value in sorted(notices.items()):
                b.put(archive, prefix + path.removeprefix("sources/") + "/" + name, value)
            receipts.append(dict(path=path, sha256=record["sha256"], bytes=len(data),
                                 verified_notice_or_sample_members=record.get("notice_sha256", {}),
                                 notice_evidence_kind=evidence_kind))
        for path, raw in sorted(evidence.items()):
            need = manifest["evidence_files"][path]
            b.need(b.sha(raw) == need["sha256"], "audited evidence changed: " + path)
            b.put(archive, "audit/" + path, raw)
        report = {
            "schema": 1, "status": STATUS, "public_release_clearance": False,
            "known_inputs": len(manifest["inputs"]), "verified_inputs": len(receipts),
            "all_known_inputs_verified": not missing, "missing_inputs": missing,
            "receipts": receipts, "source_binary_correspondence_verified": False,
            "remaining": "Full APK/source/build/notice scope and recipient access review still required.",
        }
        b.need(not require_complete or not missing, "missing %d pinned inputs" % len(missing))
        b.put(archive, "RUNTIME-SOURCE-CANDIDATE-MANIFEST.json", b.canonical(manifest))
        b.put(archive, "RUNTIME-SOURCE-STAGING-REPORT.json", b.canonical(report))
    return report


class PublisherRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        b.need(allowed_url(newurl, True), "unapproved publisher redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch_pinned(record):
    b.need(allowed_url(record["url"]), "unapproved publisher URL")
    opener = urllib.request.build_opener(PublisherRedirect())
    with opener.open(urllib.request.Request(record["url"], headers={"User-Agent": "TapikVPN Source Audit/1"}), timeout=60) as r:
        b.need(allowed_url(r.geturl(), True), "unapproved final publisher location")
        data = r.read(b.MAX_FILE + 1)
    verify_input(record, data)
    return data


def local_optional(root, path):
    node = root
    for part in b.safe_rel(path).parts:
        node = node / part
        b.need(not node.is_symlink(), "symlink refused: " + path)
        if not node.exists():
            return None
    return b.read_local(root, path)


def acquire_one(record, read, write, fetch=fetch_pinned):
    existing = read(record["path"])
    if existing is not None:
        verify_input(record, existing)
        return "already_verified"
    data = fetch(record)
    verify_input(record, data)
    write(record["path"], data)
    return "acquired"


def acquire_all(records, read, write, fetch=fetch_pinned, workers=4):
    b.need(isinstance(workers, int) and 1 <= workers <= 8, "acquisition workers must be 1..8")
    def task(record):
        try:
            return record["path"], acquire_one(record, read, write, fetch)
        except (b.Blocked, OSError, RuntimeError, ValueError, TypeError, KeyError):
            return record["path"], "blocked"
    with ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(task, (records[p] for p in sorted(records))))


def write_new(root, path, data):
    node = root
    for part in b.safe_rel(path).parts[:-1]:
        node = node / part
        node.mkdir(exist_ok=True)
        b.need(not node.is_symlink() and node.is_dir(), "unsafe input directory")
    target = root / path
    b.need(not target.is_symlink(), "symlink refused: " + path)
    created = False
    try:
        with target.open("xb") as f:
            created = True
            f.write(data)
    except OSError:
        if created:
            target.unlink(missing_ok=True)
        raise


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--catalog", action="store_true", help="print deterministic acquisition manifest")
    parser.add_argument("--acquire", action="store_true", help="fetch only absent pinned inputs; no ZIP")
    parser.add_argument("--input-dir", type=Path)
    parser.add_argument("--jobs", type=int, default=4, help="acquisition concurrency 1..8; no re-fetch of valid files")
    parser.add_argument("--out", type=Path, help="new .runtime-source-candidates.zip")
    parser.add_argument("--require-complete", action="store_true", help="fail if any known input is missing")
    a = parser.parse_args(argv)
    created = False
    try:
        evidence = read_evidence(Path(__file__).resolve().parents[1])
        manifest = create_manifest(evidence)
        if a.catalog:
            b.need(not a.input_dir and not a.out and not a.acquire and not a.require_complete, "catalog mode is read-only")
            print(b.canonical(manifest).decode(), end="")
            return 0
        b.need(a.input_dir is not None, "input directory required")
        root = a.input_dir.resolve(strict=True)
        b.need(root.is_dir(), "input directory missing")
        read = lambda path: local_optional(root, path)
        if a.acquire:
            b.need(not a.out and not a.require_complete, "acquisition mode does not build output")
            results = acquire_all(manifest["inputs"], read, lambda p,d: write_new(root,p,d), workers=a.jobs)
            for path, status in results:
                print(status + ": " + path, flush=True)
            blocked = sum(status == "blocked" for _, status in results)
            print("ACQUISITION_CANDIDATES_ONLY: " + str(blocked) + " blocked; no release clearance")
            return 2 if blocked else 0
        b.need(a.out is not None and a.out.name.endswith(".runtime-source-candidates.zip"), "output suffix required")
        with a.out.open("xb") as f:
            created = True
            report = stage(manifest, evidence, read, f, a.require_complete)
        print(STATUS + ": " + str(report["verified_inputs"]) + " verified; " +
              str(len(report["missing_inputs"])) + " missing")
        return 0
    except (b.Blocked, OSError, RuntimeError, ValueError, TypeError, KeyError) as exc:
        if created:
            a.out.unlink(missing_ok=True)
        # Never show network URLs/redirect query strings in error output.
        print("BLOCKED: runtime candidate input, evidence or acquisition failed (" + type(exc).__name__ + ")", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
