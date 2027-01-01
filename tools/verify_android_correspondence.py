"""Offline Android candidate evidence verifier. Never grants publication clearance."""
import argparse
import hashlib
import json
import re
import stat
import sys
import zipfile
from pathlib import Path, PurePosixPath

GRAPH_SHA256 = "fadc74d2c6a99e2dbae5faed78cfe5c9c6ea748895e22f2a942579bb02569a5a"
SOURCE_MANIFEST_SHA256 = "079a542dfd14579dc68e20fbbf55cbbd7b763d02dbb173de00f533424400a8dc"
SOURCE_MANIFEST = "RUNTIME-SOURCE-CANDIDATE-MANIFEST.json"
SOURCE_RECEIPTS = "RUNTIME-SOURCE-STAGING-REPORT.json"
GRAPH = "audit/docs/android-runtime-resolved-evidence-2027-01-02.json"
NOTICE = "assets/notices/components/manifest.json"
ABIS = ("arm64-v8a", "armeabi-v7a", "x86", "x86_64")
MAX_MEMBER = 512 * 1024 * 1024
HEX = re.compile(r"[0-9a-f]{64}")
COMMIT = re.compile(r"[0-9a-f]{40}")
NATIVE = re.compile(r"lib/([^/]+)/([^/]+\.so)")
AAR_NATIVE = re.compile(r"jni/([^/]+)/([^/]+\.so)")


class Invalid(ValueError):
    pass


def require(condition, msg):
    if not condition:
        raise Invalid(msg)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def checked_path(value):
    require(isinstance(value, str) and value and not value.startswith("/") and
            "\\" not in value and all(p not in ("", ".", "..") for p in value.split("/")) and
            not any(ord(c) < 32 for c in value), "unsafe relative path")
    return value


def file_under(root, relative):
    node = root
    for part in checked_path(relative).split("/"):
        node = node / part
        require(not node.is_symlink(), "symlink refused: " + relative)
    return node


def stream_digest(stream):
    h = hashlib.sha256()
    count = 0
    for block in iter(lambda: stream.read(1024 * 1024), b""):
        count += len(block)
        require(count <= MAX_MEMBER, "input exceeds size limit")
        h.update(block)
    return h.hexdigest(), count


def file_digest(p):
    with p.open("rb") as f:
        return stream_digest(f)


def zip_index(z):
    result = {}
    for info in z.infolist():
        if info.is_dir():
            checked_path(info.filename.rstrip("/"))
            continue
        name = checked_path(info.filename)
        require(name not in result and info.file_size <= MAX_MEMBER and
                not stat.S_ISLNK(info.external_attr >> 16), "unsafe/duplicate archive member: " + name)
        result[name] = info
    return result


def zip_digest(z, info):
    with z.open(info) as f:
        digest, count = stream_digest(f)
    require(count == info.file_size, "archive length mismatch")
    return digest, count


def json_member(z, index, name):
    require(name in index and index[name].file_size <= 16 * 1024 * 1024,
            "missing/oversize JSON: " + name)
    raw = z.read(index[name])
    return raw, json.loads(raw)


def expected_pair(row):
    h, n = row["sha256"], row["bytes"]
    require(isinstance(h, str) and HEX.fullmatch(h) and type(n) is int and n >= 0,
            "invalid digest record")
    return h, n


def verify_sources(z, report, manifest_sha=SOURCE_MANIFEST_SHA256, graph_sha=GRAPH_SHA256,
                   known_count=268):
    index = zip_index(z)
    raw, manifest = json_member(z, index, SOURCE_MANIFEST)
    require(sha(raw) == manifest_sha, "source acquisition manifest differs from pinned evidence")
    _, receipt = json_member(z, index, SOURCE_RECEIPTS)
    raw, graph = json_member(z, index, GRAPH)
    require(sha(raw) == graph_sha and graph["public_release_clearance"] is False, "runtime graph differs")
    require(receipt["public_release_clearance"] is False and
            receipt["source_binary_correspondence_verified"] is False,
            "unexpected source receipt claims")
    inputs = manifest["inputs"]
    require(len(inputs) == known_count == receipt["known_inputs"], "source count mismatch")
    receipts = {r["path"]:r for r in receipt["receipts"]}
    require(len(receipts) == len(receipt["receipts"]) == receipt["verified_inputs"],
            "source receipt duplicates/count mismatch")
    missing = set(inputs) - set(receipts)
    require(set(receipts) <= set(inputs) and missing == set(receipt["missing_inputs"]) and
            receipt["all_known_inputs_verified"] is (not missing), "source receipt coverage mismatch")
    for path, row in sorted(inputs.items()):
        checked_path(path)
        require(row["path"] == path, "source path identity mismatch")
        if path in missing:
            require(path not in index, "unreceipted source input")
            report["missing"].append("source:" + path)
            continue
        r = receipts[path]
        require(path in index and zip_digest(z, index[path]) == expected_pair(r) and
                r["sha256"] == row["sha256"] and
                (row.get("bytes") is None or r["bytes"] == row["bytes"]),
                "source input/hash receipt mismatch: " + path)
    report["verified_source_inputs"] = len(receipts)
    return graph["graph"]


def inspect_runtime(graph, runtime_root, report):
    artifacts = {}
    for row in graph["artifacts"]:
        pair = expected_pair(row)
        name = checked_path(row["basename"])
        require("/" not in name, "artifact basename is not basename")
        key = (row["coordinate"], name)
        require(key not in artifacts or artifacts[key] == pair, "conflicting runtime artifact rows")
        artifacts[key] = pair
    native = {}
    for (coord, name), pair in sorted(artifacts.items()):
        rel = pair[0] + "/" + name
        p = file_under(runtime_root, rel)
        if not p.is_file():
            report["missing"].append("runtime:" + coord + "/" + name)
            continue
        require(file_digest(p) == pair, "runtime artifact mismatch: " + coord)
        report["verified_runtime_artifacts"] += 1
        if not name.endswith(".aar"):
            continue
        with zipfile.ZipFile(p) as z:
            for member, info in zip_index(z).items():
                if AAR_NATIVE.fullmatch(member):
                    target = "lib/" + member.removeprefix("jni/")
                    item = (coord, zip_digest(z, info))
                    require(target not in native or native[target] == item,
                            "conflicting AAR native inputs: " + target)
                    native[target] = item
    return native


def evidence_matches(root, row, path_key, hash_key, report, label):
    path, digest = row.get(path_key), row.get(hash_key)
    if not isinstance(path,str) or not isinstance(digest,str) or not HEX.fullmatch(digest):
        report["unresolved"].append(label)
        return
    p = file_under(root,path)
    if not p.is_file():
        report["missing"].append(label)
    else:
        require(file_digest(p)[0] == digest, "build evidence mismatch: " + path)


def inspect_apk(apk, graph, native, build, report, evidence_root):
    idx = zip_index(apk)
    require("AndroidManifest.xml" in idx and "classes.dex" in idx, "APK missing manifest/DEX")
    # Track all uncompressed entries; signing metadata has no source correspondence
    # but remains covered by the outer APK hash and explicit member inventory.
    actual = {p:zip_digest(apk,i) for p,i in idx.items()}
    members = build["members"]
    for p in sorted(set(actual) | set(members)):
        if p not in actual or p not in members:
            report["missing"].append("APK inventory:" + p)
            continue
        require(actual[p] == expected_pair(members[p]), "APK member mismatch: " + p)
    # The compiler/packager mapping must cover every resolved coordinate, including metadata-only.
    expected = set(graph["components"])
    coordinates = build["coordinates"]
    require(set(coordinates) <= expected, "build mapping contains unknown coordinate")
    for component in sorted(expected):
        c = coordinates.get(component)
        if not c:
            report["missing"].append("component mapping:" + component)
            continue
        kind = c.get("disposition")
        refs = c.get("apk_members")
        if kind not in ("included", "metadata_only", "not_packaged") or not isinstance(refs, list):
            report["unresolved"].append("component mapping:" + component)
            continue
        if (kind == "included" and not refs) or (kind != "included" and refs) or any(p not in actual for p in refs):
            report["unresolved"].append("component mapping:" + component)
        if kind == "included" and any(component not in members.get(p,{}).get("origins",[]) for p in refs):
            report["unresolved"].append("component member reverse mapping:" + component)
        if kind == "metadata_only" and component not in graph["components_without_artifact_requires_review"]:
            report["unresolved"].append("unexpected metadata-only component:" + component)
        # Capture artifact-level build evidence separately; do not assert its semantic sufficiency.
        evidence_matches(evidence_root,c,"evidence_path","evidence_sha256",report,"component build evidence:" + component)
    for pathname, (coord, pair) in sorted(native.items()):
        if pathname not in actual:
            report["missing"].append("AAR native:" + pathname)
        elif actual[pathname] != pair:
            # AGP may strip or transform ELF files; requires authentic matched pre/post build records.
            report["unresolved"].append("AAR native differs (transformation not proven): " + pathname)
        else:
            report["native_exact_matches"] += 1
            if pathname not in coordinates.get(coord, {}).get("apk_members", []):
                report["unresolved"].append("AAR native origin mapping:" + pathname)
    local = build["local_native"]
    for abi in ABIS:
        for library in ("libopenvpn.so","libhev-socks5-tunnel.so"):
            p = "lib/" + abi + "/" + library
            if p not in actual or p not in local:
                report["missing"].append("local native:" + p)
    for p in sorted(actual):
        if NATIVE.fullmatch(p) and p not in native:
            row = local.get(p)
            if row is None:
                report["unresolved"].append("native origin:" + p)
            else:
                require(actual[p] == expected_pair(row), "local native output mismatch: " + p)
                output = row.get("output_path")
                if not isinstance(output,str):
                    report["unresolved"].append("local native actual build output:" + p)
                else:
                    built = file_under(evidence_root,output)
                    if not built.is_file():
                        report["missing"].append("local native actual build output:" + p)
                    else:
                        require(file_digest(built) == actual[p], "local native retained output mismatch: " + p)
                evidence_matches(evidence_root,row,"build_evidence_path","build_evidence_sha256",report,"local native build evidence:" + p)
    for p in sorted(actual):
        # All unsigned payload entries must be tied to explicit build origins.
        # APK signing metadata is covered by the immutable outer digest.
        if p.startswith("META-INF/") and p.rsplit("/",1)[-1].endswith((".SF",".RSA",".DSA",".EC","MANIFEST.MF")):
            continue
        origin = members.get(p,{}).get("origins")
        if not isinstance(origin,list) or not origin or any(
                c not in expected and c not in local and c != "packaging" for c in origin):
            report["unresolved"].append("APK member origin:" + p)
        else:
            if (re.fullmatch(r"classes(?:[0-9]+)?\.dex",p) or p in ("AndroidManifest.xml","resources.arsc")) and not any(c in expected for c in origin):
                report["unresolved"].append("compiled APK payload without project/component origin:" + p)
            for c in origin:
                if c in expected and p not in coordinates.get(c,{}).get("apk_members",[]):
                    report["unresolved"].append("inconsistent component member mapping:" + p)
    for p in sorted(set(local)-set(actual)):
        report["missing"].append("local native ledger:" + p)
    if NOTICE not in idx:
        report["missing"].append("component notice manifest")
        return
    raw, notice = json_member(apk, idx, NOTICE)
    require(sha(raw) == build["notice_manifest_sha256"], "notice manifest hash mismatch")
    require(notice["schema"] == "tapik-apk-component-notices-v1", "incorrect notice schema")
    notices = notice["components"]
    require(set(notices) <= expected | set(local), "notice manifest has unknown component")
    for component in sorted(expected | set(local)):
        record = notices.get(component)
        if not isinstance(record, dict):
            report["missing"].append("component notice:" + component)
            continue
        paths = record.get("notices")
        if record.get("disposition") == "not_packaged" and paths == [] and component in expected and coordinates.get(component,{}).get("disposition") in ("metadata_only","not_packaged"):
            continue
        if not isinstance(paths, list) or not paths:
            report["unresolved"].append("notice scope:" + component)
            continue
        for n in paths:
            p = checked_path(n["path"])
            require(p.startswith("assets/notices/components/") and p != NOTICE and p in actual and
                    actual[p] == expected_pair(n), "notice file mismatch: " + p)
    report["apk_members"] = len(actual)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apk",type=Path,required=True)
    parser.add_argument("--source-bundle",type=Path,required=True)
    parser.add_argument("--runtime-input-dir",type=Path,required=True)
    parser.add_argument("--build-evidence",type=Path,required=True)
    parser.add_argument("--evidence-dir",type=Path,required=True)
    parser.add_argument("--source-sha",required=True)
    args = parser.parse_args(argv)
    report = {"schema":1,"public_release_clearance":False,"source_binary_correspondence_verified":False,
              "known_input_mapping_consistent":False,"verified_source_inputs":0,
              "verified_runtime_artifacts":0,"native_exact_matches":0,"missing":[],"unresolved":[]}
    try:
        build = json.loads(args.build_evidence.read_text())
        require(build["schema"] == "tapik-apk-build-evidence-v1" and COMMIT.fullmatch(args.source_sha) and build["source_sha"] == args.source_sha,
                "invalid build evidence identity")
        require(file_digest(args.apk)[0] == build["apk_sha256"], "APK hash mismatch")
        # Source ZIP may exceed the per-member cap: hash streaming with its explicit local size bound.
        h = hashlib.sha256()
        with args.source_bundle.open("rb") as f:
            for block in iter(lambda: f.read(1024*1024),b""):
                h.update(block)
        require(h.hexdigest() == build["source_bundle_sha256"], "source bundle hash mismatch")
        with zipfile.ZipFile(args.source_bundle) as z:
            graph = verify_sources(z, report)
        native = inspect_runtime(graph,args.runtime_input_dir,report)
        with zipfile.ZipFile(args.apk) as z:
            inspect_apk(z,graph,native,build,report,args.evidence_dir)
        report.update(source_sha=args.source_sha,apk_sha256=build["apk_sha256"],source_bundle_sha256=build["source_bundle_sha256"],runtime_graph_sha256=GRAPH_SHA256)
        report["known_input_mapping_consistent"] = not report["missing"] and not report["unresolved"]
    except (Invalid, ValueError, KeyError, TypeError, OSError, zipfile.BadZipFile, RuntimeError) as exc:
        report["error"] = str(exc)
    print(json.dumps(report,indent=2,sort_keys=True))
    return 0 if report["known_input_mapping_consistent"] else 2


if __name__ == "__main__":
    sys.exit(main())
