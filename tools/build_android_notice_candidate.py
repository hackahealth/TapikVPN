#!/usr/bin/env python3
"""Offline Android source/notice **candidate** builder. Never signs or edits APKs."""
import argparse
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import tarfile
import zipfile
from urllib.parse import urlsplit

BASELINE = "179fc9746179dd511b639cef8445408cd0687914"
STATUS = "CANDIDATE_ONLY_NOT_RELEASE_CLEARANCE"
MAX_FILE = 512 * 1024 * 1024
MAX_TOTAL = 2 * 1024 * 1024 * 1024
MAX_MEMBER = 8 * 1024 * 1024
MAX_MEMBERS = 100000

# Known minimum from the reviewed build recipes, AARs, gitlinks and Go metadata.
# id: (exact revision, required license basenames, exact source hash if verified or recipe-pinned,
#      inspected exact AAR sha256 or None).
REQUIRED = {
    "openvpn": ("2.6.14", ("COPYING", "COPYRIGHT.GPL"), "9eb6a6618352f9e7b771a9d38ae1631b5edfeed6d40233e243e602ddf2195e7a", None),
    "mbedtls": ("3.6.5", ("LICENSE",), "4a11f1777bb95bf4ad96721cac945a26e04bf19f57d905f241fe77ebeddf46d8", None),
    "lzo": ("2.10", ("COPYING",), "c0f892943208266f9b6543b3ae308fab6284c5c90e627931446fb49b4221a072", None),
    "lz4": ("1.9.4", ("LICENSE",), "0b0e3aa07c8c063ddf40b082bdf7e37a1562bda40a0ff5272957f3e987e0e54b", None),
    "hev": ("74a76b9eca60f34b72f333f8664d353a0c9adf20", ("LICENSE",), "bc46e073388c585ebfcdeda7620034264dd8e518ab322cfb2287a2a7abd46821", None),
    "hev-core": ("d9c3901151692cd890f4a441f84d7c9cdb84540a", ("LICENSE",), "a2565b7e09d02b89d9b4743964fc26adea8035fe128a0617105d161a358de33b", None),
    "hev-task-system": ("9d9ecaeda89b063111def23cce37c4737a5c177d", ("LICENSE",), "5ba7a77697ba1b4f90c462a08a2bf81bb4f10378bc7be5e78ba9cabe05f35022", None),
    "hev-yaml": ("0c82efd10dc67b9e7f159d2c7f5d1dc3c1b5bc11", ("LICENSE",), "f61eb7e3b3365c8173fc7cb7e6e9e8aa22cb7e35edf7e5247f7f27d1531a7d14", None),
    "hev-lwip": ("8115cd6150ab32500db3d4d8bd8ad7ec6648534c", ("LICENSE",), "464e1e5f3755b18024dc5e049d557cf3ce497c8bf5ad4aba683444f3f0368f45", None),
    "libyaml-upstream": ("2c891fc7a770e8ba2fec34fc6b545c672beb37e6", ("License",), "77987051b6f5bee8ba472f1efbe0053663a58d8d3e7a2f0f4a27d178adbf8844", None),
    "wireguard-android": ("1.0.20230706", ("COPYING",), None, "df8f5358d3a350d707b5614a493fc3e4dbd0e60a8aae9d9a0cd3fe10d94a2f64"),
    "wireguard-tools": ("b4f6b4f229d291daf7c35c6f1e7f4841cc6d69bc", ("COPYING",), "57cac672018905c6d4fa129889067dc35a947a7349ee2d770b510e5a6b382ec6", None),
    "wireguard-go": ("v0.0.0-20230223181233-21636207a675", ("LICENSE",), "4b0deeeb803e9d0175b10e6fc8e6a746e1104cfca7259b6d9efd9bd28573cdea", None),
    "wg-x-crypto": ("v0.7.0", ("LICENSE", "PATENTS"), "7754a7c66b7800ff6e47903c609aa07d0484501826ae047d2ee1a7d5e24fd012", None),
    "wg-x-net": ("v0.8.0", ("LICENSE", "PATENTS"), "c28918deb668906821c4e3b5da3643c262ff4ccc48b1b2e021ce188694af9dba", None),
    "wg-x-sys": ("v0.6.0", ("LICENSE", "PATENTS"), "8c15860e3850e3cea5a7186bb79b8cf98f513d9ac5498099d3bddfd49c6dfc3f", None),
    "wg-elf-cleaner": ("7efc05090675ec6161b7def862728086a26c3b1f", ("COPYING",), "63dc08a61c50c6b342c9eb00877d9dd5852a1fe7ca29f46236c019a734d36e79", None),
    "wg-go-source": ("go1.20.3", ("LICENSE", "PATENTS"), "e447b498cde50215c4f7619e5124b0fc4e25fb5d16ea47271c47f278e7aa763a", None),
    "tor-android": ("0.4.9.18.1", ("LICENSE",), None, "85083f2e4dcffdda46849b10cda81cbfaf7e484fb0fad3c23b91ee5f7c9ab061"),
    "tor": ("5c3821948ec0b73c670decad8cfbd07302c56d25", ("LICENSE",), None, None),
    "tor-libevent": ("79ddfb460847999b807cba76d04e73891f29c6ee", ("LICENSE",), None, None),
    "tor-openssl": ("938b2b47eb2a7c2d12fd0f23aa14b560249883ca", ("LICENSE.txt",), None, None),
    "tor-zstd": ("916e8e70b33317d469a41ee837e47317807815c8", ("LICENSE",), None, None),
    "tor-zlib": ("99623ef7097352da7993ba614161fd6a311e046e", ("LICENSE",), None, None),
    "tor-elf-cleaner": ("e4f87f8d13541779756f4907c6957d2a000653da", ("COPYING",), None, None),
    "ipt-go-toolchain": ("go1.27.4", ("LICENSE", "PATENTS"), "73cfb8571aec0c01177687db87163d46aa20e9779672772891aa17654d9a6099", None),
    "iptproxy": ("5.10.0", ("LICENSE",), None, "b93f7af359b0d6cf01ecd469cc3db52562ee147afbb3a4e93ad15ee122126631"),
    "lyrebird": ("v0.0.0-20261201155143-0332f937b740", ("LICENSE", "LICENSE-GPL3.txt"), None, None),
    "snowflake": ("v2.15.4", ("LICENSE",), None, None),
    "dnstt-replace": ("f1b9b97a269f83bad41d2ceef291b4d2c161cd11", ("COPYING",), None, None),
    "androidx-core-ktx": ("1.13.1", (), None, None),
    "androidx-appcompat": ("1.7.0", (), None, None),
    "material": ("1.12.0", (), None, None),
}
AAR_LIBS = {
    "wireguard-android": (("arm64-v8a", "armeabi-v7a", "x86", "x86_64"),
                          ("libwg-go.so", "libwg-quick.so", "libwg.so")),
    "tor-android": (("arm64-v8a", "armeabi-v7a", "x86_64"), ("libtor.so",)),
    "iptproxy": (("arm64-v8a", "armeabi-v7a", "x86_64"), ("libgojni.so",)),
}
SOURCE_GROUPS = {
    "openvpn-linked": ("openvpn", "lzo", "mbedtls", "lz4"),
    "wireguard-native": ("wireguard-android", "wireguard-tools", "wireguard-go", "wg-x-crypto", "wg-x-net", "wg-x-sys", "wg-elf-cleaner", "wg-go-source"),
    "tor-combined": ("tor-android", "tor", "tor-libevent", "tor-openssl", "tor-zstd", "tor-zlib", "tor-elf-cleaner"),
    "iptproxy-combined": ("iptproxy", "lyrebird", "snowflake", "dnstt-replace", "ipt-go-toolchain"),
}
GLOBAL_FILES = ("release-runtime-graph", "java-apache-2.0-license", "abi-inventory", "build-inputs",
                "recursive-source-resolution", "license-scope-review", "source-delivery-plan", "geoip-data-attribution")
ROOT_NOTICES = ("LICENSE", "THIRD_PARTY.md", "DISTRIBUTION_ATTRIBUTION.md")
ROOT_LICENSE_SHA = "f40d07fdca1791d8c2a791505fb729c6516f59177eecc5a8613e2538918c447f"
# Exact known member paths (not merely a coincidental same basename).
EXACT_MEMBERS = {
    "openvpn": ("openvpn-2.6.14/COPYING", "openvpn-2.6.14/COPYRIGHT.GPL"),
    "libyaml-upstream": ("libyaml-2c891fc7a770e8ba2fec34fc6b545c672beb37e6/License",),
    "mbedtls": ("mbedtls-3.6.5/LICENSE", "mbedtls-3.6.5/framework/LICENSE"),
    "lzo": ("lzo-2.10/COPYING",),
    "lz4": ("lz4-1.9.4/lib/LICENSE", "lz4-1.9.4/LICENSE"),
}

# Pin the evidence file itself, then require every verified module archive from the
# actual shipped IPtProxy Go metadata. The two unhashed replacements are already
# separately required above; this still does not prove binary equivalence.
IPT_EVIDENCE_SHA = "914b4b868caeb6e1d64b9c10b5e0744f59d4ab248e3a36f42c386ded1da1b2d6"
IPT_MODULES = {}
SOURCE_CANDIDATES = {}
JAVA_CATALOG_SHA = "2f874cb652d005b1abdf2551a88d92daaaef4db886177dbfd734e1370911316e"
JAVA_APACHE_LICENSE_SHA = "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30"
JAVA_CANDIDATES = {}
NATIVE_CATALOG_SHA = "c17b923e3dfdea037de72934f512c463355fe87ccf991d67839953d3d84387c0"
NOTICE_SUFFIXES = {"tor": ("src/ext/equix/LICENSE", "src/ext/equix/hashx/LICENSE")}

def _load_ipt_source_evidence():
    path = Path(__file__).resolve().parents[1]/"docs/android-tor-iptproxy-native-evidence-2027-01-01.json"
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != IPT_EVIDENCE_SHA:
        raise RuntimeError("IPtProxy audited source evidence missing or altered")
    rows = json.loads(raw)["IPtProxy-5.10.0"]["source_module_evidence"]
    matches = [r for r in rows if r.get("data_status")=="matched" and r.get("h1_matches_binary") is True]
    if len(matches)!=74 or len(rows)!=76:
        raise RuntimeError("IPtProxy audited module count mismatch")
    for r in matches:
        mod, version = r["module"], r["version"]
        name = ("lyrebird" if mod.endswith("/lyrebird") else "snowflake" if mod.endswith("/snowflake/v2") else
                "ipt-module-"+hashlib.sha256((mod+"@"+version).encode()).hexdigest()[:20])
        if name in IPT_MODULES or not r["notice_files"]:
            raise RuntimeError("duplicate or incomplete module evidence")
        members=tuple(sorted(r["notice_files"]))
        names=tuple(sorted({PurePosixPath(n).name for n in members}))
        if name in REQUIRED:
            if REQUIRED[name][0] != version:
                raise RuntimeError("IPtProxy dependency version differs from inventory")
        REQUIRED[name]=(version,names,r["archive_sha256"],None)
        EXACT_MEMBERS[name]=members
        IPT_MODULES[name]={"module":mod,"url":r["source_archive"]}
        SOURCE_CANDIDATES[name] = {"archive_url": r["source_archive"],
                                   "archive_sha256": r["archive_sha256"],
                                   "notice_sha256": {p: v["sha256"] for p,v in r["notice_files"].items()}}
    SOURCE_GROUPS["iptproxy-combined"] += tuple(sorted(set(IPT_MODULES)-set(SOURCE_GROUPS["iptproxy-combined"])))

_load_ipt_source_evidence()

def _load_native_source_catalog():
    path = Path(__file__).resolve().parents[1]/"docs/android-native-source-archive-catalog-2027-01-02.json"
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != NATIVE_CATALOG_SHA:
        raise RuntimeError("native source archive catalog missing or altered")
    catalog = json.loads(raw)["components"]
    if len(catalog) != 28 or set(catalog) & set(SOURCE_CANDIDATES):
        raise RuntimeError("native source archive catalog mismatch")
    for cid, row in catalog.items():
        revision, names, pin, aar = REQUIRED[cid]
        members = tuple(sorted(row["notice_sha256"]))
        if not members or (pin is not None and pin != row["archive_sha256"]):
            raise RuntimeError("native source pin or notice mismatch: " + cid)
        if not set(names).issubset({PurePosixPath(n).name for n in members}):
            raise RuntimeError("native source notice name missing: " + cid)
        if not set(EXACT_MEMBERS.get(cid, ())).issubset(members):
            raise RuntimeError("native source exact notice path missing: " + cid)
        REQUIRED[cid] = (revision, names, row["archive_sha256"], aar)
        EXACT_MEMBERS[cid] = members
        SOURCE_CANDIDATES[cid] = row
    if set(REQUIRED)-set(SOURCE_CANDIDATES) != {
        "androidx-core-ktx", "androidx-appcompat", "material"
    }:
        raise RuntimeError("source catalog incomplete or unexpected")

_load_native_source_catalog()

def _load_java_source_catalog():
    path = Path(__file__).resolve().parents[1]/"docs/android-java-published-source-catalog-2027-01-02.json"
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != JAVA_CATALOG_SHA:
        raise RuntimeError("Java source catalog missing or altered")
    doc = json.loads(raw)
    catalog = doc["components"]
    if set(catalog) != set(REQUIRED)-set(SOURCE_CANDIDATES):
        raise RuntimeError("Java source catalog mismatch")
    if doc["apache_full_license"]["sha256"] != JAVA_APACHE_LICENSE_SHA:
        raise RuntimeError("Apache license evidence hash mismatch")
    for cid, row in catalog.items():
        revision, names, old_source_pin, old_aar_pin = REQUIRED[cid]
        if old_source_pin or old_aar_pin or row["coordinate"].split(":")[-1] != revision:
            raise RuntimeError("Java source revision mismatch: " + cid)
        if row["source_to_binary_correspondence_verified"] is not False or not row["notice_sha256"]:
            raise RuntimeError("Java source-candidate evidence scope mismatch: " + cid)
        if row["source_published_sha256_in_module"] not in (None, row["archive_sha256"]):
            raise RuntimeError("Java published source digest mismatch: " + cid)
        REQUIRED[cid] = (revision, names, row["archive_sha256"], row["published_aar_sha256"])
        EXACT_MEMBERS[cid] = tuple(sorted(row["notice_sha256"]))
        AAR_LIBS[cid] = ((), ())
        JAVA_CANDIDATES[cid] = row
        SOURCE_CANDIDATES[cid] = row
    if set(REQUIRED) != set(SOURCE_CANDIDATES):
        raise RuntimeError("minimum source-candidate catalog mismatch")

_load_java_source_catalog()

class Blocked(ValueError):
    """Missing or inconsistent evidence, not a legal decision."""

def need(condition, message):
    if not condition:
        raise Blocked(message)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def canonical(obj):
    return (json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode()

def safe_rel(value):
    need(isinstance(value, str) and value and not "\\" in value and ":" not in value
         and not value.startswith("/") and not re.search(r"[\x00-\x1f]", value),
         "unsafe relative file path")
    path = PurePosixPath(value)
    need(bool(path.parts) and path.as_posix() == value and all(p not in ("", ".", "..") for p in path.parts),
         "unsafe relative file path: " + value)
    return path

def token(value, label):
    need(isinstance(value, str) and re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,100}", value) is not None, "invalid " + label)
    return value

def text_field(value, label):
    need(isinstance(value, str) and bool(value.strip()) and len(value) <= 8192, "missing " + label)
    return value

def source_url(value):
    value = text_field(value, "source URL")
    parsed = urlsplit(value)
    need(parsed.scheme == "https" and bool(parsed.hostname) and parsed.username is None and parsed.password is None,
         "expected public HTTPS source URL without userinfo")
    return value

def read_local(root, path):
    try:
        # Refuse symlink inputs even if their targets happen to remain inside root.
        current = root
        for part in safe_rel(path).parts:
            current = current / part
            need(not current.is_symlink(), "symlink input refused: " + path)
        need(current.is_file(), "missing input: " + path)
        need(0 < current.stat().st_size <= MAX_FILE, "input size outside limit: " + path)
        with current.open("rb") as f:
            data = f.read(MAX_FILE + 1)
        need(0 < len(data) <= MAX_FILE, "input size outside limit: " + path)
        return data
    except OSError as exc:
        raise Blocked("unable to read input: " + path) from exc

def zip_member_info(archive, wanted):
    info = archive.infolist()
    need(len(info) <= MAX_MEMBERS, "too many ZIP members")
    matches = [item for item in info if item.filename == wanted]
    need(len(matches) == 1, "missing or duplicate member: " + wanted)
    item = matches[0]
    need(not item.is_dir() and not stat.S_ISLNK(item.external_attr >> 16) and 0 < item.file_size <= MAX_MEMBER, "invalid notice member: " + wanted)
    return archive.read(item)

def source_notices(source, members):
    """Read selected notice bytes only; never extract or execute an input archive."""
    for name in members:
        safe_rel(name)
    if zipfile.is_zipfile(io.BytesIO(source)):
        try:
            with zipfile.ZipFile(io.BytesIO(source)) as archive:
                return {name: zip_member_info(archive, name) for name in members}
        except (OSError, RuntimeError, zipfile.BadZipFile, NotImplementedError) as exc:
            raise Blocked("unreadable source ZIP") from exc
    try:
        with tarfile.open(fileobj=io.BytesIO(source), mode="r|*") as archive:
            wanted = set(members)
            found = {}
            declared_size = 0
            for count, item in enumerate(archive):
                need(count < MAX_MEMBERS, "too many TAR members")
                declared_size += item.size
                need(0 <= item.size <= MAX_TOTAL and declared_size <= MAX_TOTAL, "TAR uncompressed size exceeds verification limit")
                if item.name in wanted:
                    need(item.name not in found, "duplicate member: " + item.name)
                    need(item.isfile() and 0 < item.size <= MAX_MEMBER, "invalid notice member: " + item.name)
                    f = archive.extractfile(item)
                    need(f is not None, "unreadable member: " + item.name)
                    found[item.name] = f.read(MAX_MEMBER + 1)
            need(set(found) == wanted, "missing source notice members: " + ", ".join(sorted(wanted - set(found))))
            return found
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise Blocked("invalid source archive") from exc

def put(archive, name, data):
    item = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
    item.create_system = 3
    item.external_attr = (0o100644 << 16)
    item.compress_type = zipfile.ZIP_DEFLATED
    archive.writestr(item, data)

def make_candidate(manifest, read, output, required=None, groups=None, aar_libs=None, exact_members=None, root_license_hash=ROOT_LICENSE_SHA):
    """Validate all operator inputs and write reproducible pack to a new stream.

    Optional inventory parameters are for synthetic test fixtures, not CLI options.
    Does not prove source/binary correspondence, legal permission or graph completeness.
    """
    production_inventory = required is None
    required = REQUIRED if required is None else required
    groups = SOURCE_GROUPS if groups is None else groups
    aar_libs = AAR_LIBS if aar_libs is None else aar_libs
    exact_members = EXACT_MEMBERS if exact_members is None else exact_members
    need(isinstance(manifest, dict) and manifest.get("schema") == 1, "unsupported manifest schema")
    need(manifest.get("inventory_baseline") == BASELINE, "wrong audited inventory baseline")
    release = text_field(manifest.get("release_source_commit"), "release source commit")
    need(re.fullmatch(r"[0-9a-f]{40}", release) is not None, "invalid release source commit")
    version = text_field(manifest.get("release_version"), "release version")
    need(re.fullmatch(r"[0-9]+(?:\.[0-9]+){1,3}(?:[-+][A-Za-z0-9.-]+)?", version) is not None, "invalid release version")
    apk_sha = manifest.get("candidate_apk_sha256")
    need(isinstance(apk_sha, str) and re.fullmatch(r"[0-9a-f]{64}", apk_sha) is not None,
         "candidate APK digest required; this builder does not inspect or edit APK")
    components = manifest.get("components")
    need(isinstance(components, dict), "components map missing")
    need(set(required).issubset(components), "missing required components: " + ", ".join(sorted(set(required) - set(components))))
    evidence = manifest.get("evidence")
    need(isinstance(evidence, dict) and set(evidence) == set(GLOBAL_FILES), "missing or unexpected global closure/review evidence")
    roots = manifest.get("root_notices")
    need(isinstance(roots, dict) and set(roots) == set(ROOT_NOTICES), "missing or unexpected root notices")
    corresponding = manifest.get("corresponding_source_groups")
    need(isinstance(corresponding, dict) and set(corresponding) == set(groups), "missing or unexpected corresponding-source groups")

    records, payload, total = [], {}, 0

    def file(spec, destination, pinned=None, include=True):
        nonlocal total
        need(isinstance(spec, dict), "file specification missing: " + destination)
        path = str(safe_rel(spec.get("path")))
        digest = spec.get("sha256")
        need(isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest) is not None, "invalid SHA-256: " + destination)
        if pinned:
            need(digest == pinned, "declared SHA-256 differs from audited pin: " + destination)
        try:
            data = read(path)
        except (OSError, KeyError) as exc:
            raise Blocked("missing input: " + path) from exc
        need(isinstance(data, bytes) and 0 < len(data) <= MAX_FILE, "empty or oversized file: " + path)
        total += len(data)
        need(total <= MAX_TOTAL, "combined input size limit exceeded")
        need(sha(data) == digest, "SHA-256 mismatch: " + path)
        need(not any(record["name"] == destination for record in records), "duplicate destination: " + destination)
        records.append({"name": destination, "sha256": digest, "size": len(data), "included": include})
        if include:
            payload[destination] = data
        return data

    for name in ROOT_NOTICES:
        file(roots[name], "notices/project/" + name, root_license_hash if name == "LICENSE" else None)
    for name in GLOBAL_FILES:
        file(evidence[name], "evidence/" + name, JAVA_APACHE_LICENSE_SHA if production_inventory and name == "java-apache-2.0-license" else None)
    summaries = []
    for cid in sorted(components):
        token(cid, "component id")
        entry = components[cid]
        need(isinstance(entry, dict), "invalid component: " + cid)
        revision = text_field(entry.get("revision"), cid + " revision")
        license_expression = text_field(entry.get("license_expression"), cid + " license expression")
        holder = text_field(entry.get("copyright"), cid + " copyright/holder")
        url = source_url(entry.get("source_url"))
        why = text_field(entry.get("redistribution_scope"), cid + " redistribution scope")
        declared = required.get(cid)
        if declared:
            need(revision == declared[0], "revision mismatch: " + cid)
        pinned_source = declared[2] if declared else None
        pinned_aar = declared[3] if declared else None
        s = entry.get("source")
        archive = file(s, "sources/" + cid + "/source.archive", pinned_source)
        provenance = entry.get("source_provenance")
        file(provenance, "evidence/components/" + cid + "/source-provenance")
        notices = entry.get("notice_members")
        need(isinstance(notices, list) and notices and len(notices) <= 200 and all(isinstance(n, str) for n in notices),
             "exact source notice members required: " + cid)
        need(len(notices) == len(set(notices)), "duplicate notice member: " + cid)
        base_names = {PurePosixPath(str(safe_rel(n))).name for n in notices}
        if declared:
            need(set(declared[1]).issubset(base_names), "required notice missing: " + cid)
        need(set(exact_members.get(cid, ())).issubset(notices), "required exact license path missing: " + cid)
        need(all(any(n.endswith("/"+suffix) or n==suffix for n in notices) for suffix in NOTICE_SUFFIXES.get(cid, ())), "required nested license path missing: " + cid)
        raw_notices = source_notices(archive, notices)
        if production_inventory and cid in SOURCE_CANDIDATES:
            for path, digest in SOURCE_CANDIDATES[cid]["notice_sha256"].items():
                need(sha(raw_notices[path]) == digest, "audited notice hash mismatch: " + cid + "/" + path)
        for name, data in sorted(raw_notices.items()):
            # Notice content comes directly from the hash-verified input source archive.
            destination = "notices/components/" + cid + "/" + name
            records.append({"name": destination, "sha256": sha(data), "size": len(data), "included": True})
            total += len(data)
            need(total <= MAX_TOTAL, "combined input size limit exceeded")
            payload[destination] = data
        if production_inventory and cid in JAVA_CANDIDATES:
            metadata = entry.get("published_metadata")
            need(isinstance(metadata, dict) and set(metadata) == {"pom", "gradle_module"},
                 "Java publisher metadata required: " + cid)
            for name in ("pom", "gradle_module"):
                file(metadata[name], "evidence/components/" + cid + "/" + name,
                     JAVA_CANDIDATES[cid][name]["sha256"])
        if pinned_aar:
            artifact = file(entry.get("aar"), "input-artifact/" + cid + ".aar", pinned_aar, include=False)
            try:
                with zipfile.ZipFile(io.BytesIO(artifact)) as aar:
                    names = aar.namelist()
                    need(len(names) <= MAX_MEMBERS and len(names) == len(set(names)), "invalid AAR member list: " + cid)
                    abis, libs = aar_libs[cid]
                    if production_inventory and cid in JAVA_CANDIDATES:
                        need("classes.jar" in names, "Java AAR classes.jar missing: " + cid)
                    need(all("jni/" + abi + "/" + lib in names for abi in abis for lib in libs), "missing expected AAR native member: " + cid)
            except (zipfile.BadZipFile, OSError) as exc:
                raise Blocked("invalid AAR: " + cid) from exc
        summaries.append({"id": cid, "revision": revision, "license_expression_operator_declared": license_expression,
                          "copyright_operator_declared": holder, "source_url": url, "redistribution_scope_operator_declared": why,
                          "known_minimum": bool(declared), "notice_evidence_kind": SOURCE_CANDIDATES.get(cid, {}).get("notice_evidence_kind", "AUDITED_SOURCE_NOTICE_MEMBER_CANDIDATES")})
    for name in sorted(groups):
        value = corresponding[name]
        need(isinstance(value, dict) and isinstance(value.get("components"), list), "invalid corresponding source group: " + name)
        members = value["components"]
        need(all(isinstance(m, str) for m in members) and len(members) == len(set(members))
             and set(groups[name]).issubset(members) and set(members).issubset(components), "corresponding source group missing components: " + name)
        # Compilation inputs, patches/configuration, installation/build instructions and
        # reviewed scope are required as separate operator-supplied evidence. Their presence
        # is NOT evidence that the actual source is complete or that legal scope is settled.
        for kind in ("build-recipes", "patches-and-config", "installation-instructions", "scope-review"):
            file(value.get(kind), "corresponding-source/" + name + "/" + kind)
    report = {
        "schema": 1, "status": STATUS, "inventory_baseline": BASELINE,
        "release_source_commit": release, "release_version": version, "candidate_apk_sha256": apk_sha,
        "components": summaries, "files": sorted(records, key=lambda x: x["name"]),
        "corresponding_source_groups": {k: sorted(corresponding[k]["components"]) for k in sorted(groups)},
        "public_release_clearance": False,
        "remaining_gates": [
            "independently reconcile actual final APK ABI/DEX/assets and all resolved Java/Go/native dependencies",
            "verify source-to-binary correspondence, license scope, obligations and actual build/installation completeness",
            "verify full notices in newly signed APK, source availability for recipient and public distribution method",
            "manual independent approval required; no release authorization inferred from operator files or candidate archive",
        ],
    }
    with zipfile.ZipFile(output, "w", allowZip64=True) as out:
        for name in sorted(payload):
            put(out, name, payload[name])
        put(out, "CANDIDATE-MANIFEST.json", canonical(report))
    return report

def load_json(path):
    def pairs(items):
        result = {}
        for key, value in items:
            need(key not in result, "duplicate JSON key: " + key)
            result[key] = value
        return result
    need(path.is_file() and not path.is_symlink() and path.stat().st_size <= 1024 * 1024, "manifest missing or oversized")
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=pairs)

def starter_manifest():
    def spec(path, digest=None):
        return {"path": path, "sha256": digest or "REPLACE_WITH_EXACT_SHA256"}
    components = {}
    for cid, (revision, notice_names, source_hash, aar_hash) in sorted(REQUIRED.items()):
        c = {"revision": revision, "license_expression": "", "copyright": "", "source_url": "",
             "redistribution_scope": "", "source": spec("sources/" + cid + ".archive", source_hash),
             "source_provenance": spec("evidence/components/" + cid + ".txt"),
             "notice_members": list(EXACT_MEMBERS.get(cid, ())) or
                               ["REPLACE_WITH_EXACT_SOURCE_PATH/" + n for n in notice_names]}
        if cid in SOURCE_CANDIDATES:
            c["source_url"] = SOURCE_CANDIDATES[cid]["archive_url"]
        if cid in NOTICE_SUFFIXES:
            c["notice_members"] += ["REPLACE_WITH_EXACT_SOURCE_PATH/"+n for n in NOTICE_SUFFIXES[cid]
                                    if not any(p.endswith("/"+n) or p == n for p in c["notice_members"])]
        if aar_hash:
            c["aar"] = spec("aar/" + cid + ".aar", aar_hash)
        if cid in JAVA_CANDIDATES:
            c["published_metadata"] = {
                name: {**spec("metadata/" + cid + "/" + name, JAVA_CANDIDATES[cid][name]["sha256"]),
                       "source_url": JAVA_CANDIDATES[cid][name]["url"]}
                for name in ("pom", "gradle_module")
            }
        components[cid] = c
    return {"schema": 1, "inventory_baseline": BASELINE,
            "release_source_commit": "", "release_version": "", "candidate_apk_sha256": "",
            "root_notices": {n: spec("project/" + n, ROOT_LICENSE_SHA if n == "LICENSE" else None) for n in ROOT_NOTICES},
            "evidence": {n: ({**spec("evidence/" + n, JAVA_APACHE_LICENSE_SHA), "source_url": "https://www.apache.org/licenses/LICENSE-2.0.txt"} if n == "java-apache-2.0-license" else spec("evidence/" + n)) for n in GLOBAL_FILES},
            "components": components,
            "corresponding_source_groups": {
                name: {"components": list(members), **{
                    kind: spec("groups/" + name + "/" + kind)
                    for kind in ("build-recipes", "patches-and-config", "installation-instructions", "scope-review")}}
                for name, members in sorted(SOURCE_GROUPS.items())}}

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--template", action="store_true", help="print incomplete starter JSON; no file changes")
    parser.add_argument("--input-dir", type=Path)
    parser.add_argument("--manifest", default="audit.json", help="relative JSON input path")
    parser.add_argument("--out", type=Path, help="new .zip file; existing files are refused")
    args = parser.parse_args(argv)
    if args.template:
        if args.input_dir or args.out:
            parser.error("--template cannot be combined with build inputs")
        print(canonical(starter_manifest()).decode(), end="")
        return 0
    if args.input_dir is None or args.out is None:
        parser.error("--input-dir and --out are required for candidate build")
    created = False
    try:
        root = args.input_dir.resolve(strict=True)
        need(root.is_dir(), "input directory missing")
        manifest_path = root
        for part in safe_rel(args.manifest).parts:
            manifest_path = manifest_path / part
            need(not manifest_path.is_symlink(), "symlink manifest path refused")
        manifest = load_json(manifest_path)
        need(args.out.suffix.lower() == ".zip", "output must be a new .zip file")
        with args.out.open("xb") as out:
            created = True
            report = make_candidate(manifest, lambda path: read_local(root, path), out)
        print(report["status"] + ": " + str(args.out))
        return 0
    except (Blocked, OSError, ValueError, TypeError, KeyError, RuntimeError) as exc:
        if created:
            args.out.unlink(missing_ok=True)
        print("BLOCKED: " + str(exc), file=sys.stderr)
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
