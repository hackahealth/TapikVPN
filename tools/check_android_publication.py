"""Fail-closed public APK evidence check. Never creates or publishes a release."""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import zipfile
from pathlib import Path
from urllib.parse import urlsplit

HEX = re.compile(r"[0-9a-f]{64}")
COMMIT = re.compile(r"[0-9a-f]{40}")
NOTICE = "assets/notices/components/manifest.json"
APPROVAL = "TAPIK_ANDROID_RELEASE_APPROVAL_JSON"


class GateError(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise GateError(reason)


def digest(path):
    with path.open("rb") as stream:
        result = hashlib.sha256()
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            result.update(block)
        return result.hexdigest()


def check(apk, source_sha, signer, approval, checkout_sha):
    require(isinstance(approval, dict), "release approval must be an object")
    require(approval.get("schema_version") == 1, "unsupported release approval schema")
    require(COMMIT.fullmatch(source_sha) and checkout_sha == source_sha and
            approval.get("source_sha") == source_sha, "source checkout/approval mismatch")
    for flag in ("approved_for_public_release", "source_binary_correspondence_verified",
                 "license_review_approved", "source_recipient_delivery_verified"):
        require(approval.get(flag) is True, f"missing affirmative {flag}")
    require(isinstance(approval.get("approval_id"), str) and
            bool(approval["approval_id"].strip()), "missing independent approval reference")
    for key in ("apk_sha256", "source_bundle_sha256", "notice_manifest_sha256",
                "signer_cert_sha256"):
        require(isinstance(approval.get(key), str) and HEX.fullmatch(approval[key]),
                f"invalid {key}")
    url = urlsplit(approval.get("source_bundle_url", ""))
    require(url.scheme == "https" and bool(url.hostname) and not url.username and
            not url.password and not url.query and not url.fragment,
            "missing stable public source bundle location")
    require(apk.is_file() and not apk.is_symlink() and digest(apk) == approval["apk_sha256"],
            "APK differs from approved bytes")
    with zipfile.ZipFile(apk) as archive:
        names = archive.namelist()
        require(len(names) == len(set(names)), "duplicate APK members")
        require("AndroidManifest.xml" in names and "classes.dex" in names,
                "APK missing manifest or bytecode")
        require(NOTICE in names, "APK missing component notice manifest")
        info = archive.getinfo(NOTICE)
        require(0 < info.file_size <= 4 * 1024 * 1024, "invalid component notice manifest size")
        require(hashlib.sha256(archive.read(NOTICE)).hexdigest() ==
                approval["notice_manifest_sha256"], "component notice manifest mismatch")
    verified = subprocess.run([str(signer), "verify", "--verbose", "--print-certs",
                               "--min-sdk-version", "21", str(apk)],
                              capture_output=True, text=True, check=False)
    require(verified.returncode == 0, "APK signature verification failed")
    signers = re.findall(r"^Signer #\d+ certificate SHA-256 digest:\s*([0-9a-fA-F]{64})\s*$",
                         verified.stdout, re.MULTILINE)
    require([v.lower() for v in signers] == [approval["signer_cert_sha256"]],
            "APK signing certificate differs from approved signer")
    for phrase in ("Verified using v1 scheme (JAR signing): true",
                   "Verified using v2 scheme (APK Signature Scheme v2): true",
                   "Verified using v3 scheme (APK Signature Scheme v3): true"):
        require(phrase in verified.stdout, "required APK signing scheme missing")
    require(digest(apk) == approval["apk_sha256"], "APK changed during verification")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apk", type=Path, required=True)
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--apksigner", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        raw = os.environ.get(APPROVAL, "")
        require(bool(raw), "protected independent public release approval is absent")
        checkout = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True,
                                  text=True, check=True).stdout.strip()
        check(args.apk, args.source_sha, args.apksigner, json.loads(raw), checkout)
    except (GateError, OSError, ValueError, TypeError, zipfile.BadZipFile,
            subprocess.SubprocessError):
        # Approval contains private review metadata; do not echo it, even on malformed input.
        print("Public APK gate refused: missing/invalid or mismatched release evidence.", file=sys.stderr)
        return 1
    print("Public APK gate: approved source, artifact, notices and signer match.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
