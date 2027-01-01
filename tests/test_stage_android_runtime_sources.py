"""Offline tests for exact resolved-runtime source-only staging."""
import io
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import build_android_notice_candidate as b
import stage_android_source_candidates as legacy
import stage_android_runtime_sources as r


class RuntimeStageTests(unittest.TestCase):
    def setUp(self):
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as archive:
            archive.writestr("pkg/LICENSE.txt", b"synthetic original license")
            archive.writestr("pkg/NOTICE.txt", b"synthetic original notice")
        self.data = stream.getvalue()
        self.path = "sources/runtime-fixture.archive"
        self.record = {
            "path": self.path, "url": "https://codeload.github.com/example/example/zip/fixture",
            "sha256": b.sha(self.data), "bytes": len(self.data),
            "kind": "supplemental_original_notice_archive", "notice_evidence_kind": "EXACT_ORIGINAL_UPSTREAM_LICENSE_AND_NOTICE",
            "notice_sha256": {"pkg/LICENSE.txt": b.sha(b"synthetic original license"),
                              "pkg/NOTICE.txt": b.sha(b"synthetic original notice")},
        }
        self.evidence = {"docs/fixture.json": b"fixture"}
        self.manifest = {"inputs": {self.path: self.record}, "public_release_clearance": False,
                         "evidence_files": {"docs/fixture.json": {"sha256": b.sha(b"fixture")}}}

    def pack(self, data, require_complete=False):
        output = io.BytesIO()
        report = r.stage(self.manifest, self.evidence, lambda path: data, output, require_complete)
        return report, output.getvalue()

    def test_deterministic_complete_pack_without_clearance(self):
        report, packed = self.pack(self.data, True)
        self.assertEqual(packed, self.pack(self.data, True)[1])
        self.assertTrue(report["all_known_inputs_verified"])
        self.assertFalse(report["public_release_clearance"])
        self.assertFalse(report["source_binary_correspondence_verified"])
        with zipfile.ZipFile(io.BytesIO(packed)) as a:
            self.assertEqual(a.read(self.path), self.data)
            self.assertEqual(a.read("notices/original-upstream/runtime-fixture.archive/pkg/NOTICE.txt"),
                             b"synthetic original notice")
            self.assertEqual(a.read("audit/docs/fixture.json"), b"fixture")
            self.assertEqual(json.loads(a.read("RUNTIME-SOURCE-STAGING-REPORT.json")), report)

    def test_partial_pack_and_require_complete(self):
        report, _ = self.pack(None)
        self.assertEqual(report["missing_inputs"], [self.path])
        self.assertFalse(report["all_known_inputs_verified"])
        with self.assertRaisesRegex(b.Blocked, "missing 1"):
            self.pack(None, True)

    def test_wrong_archive_hash_rejected(self):
        with self.assertRaisesRegex(b.Blocked, "SHA-256 mismatch"):
            self.pack(self.data+b"changed")

    def test_wrong_original_notice_hash_rejected(self):
        self.record["notice_sha256"]["pkg/NOTICE.txt"] = "0"*64
        with self.assertRaisesRegex(b.Blocked, "notice/sample digest mismatch"):
            self.pack(self.data)

    def test_acquisition_never_refetches_existing_valid_bytes(self):
        fetch, write = Mock(), Mock()
        self.assertEqual(r.acquire_one(self.record, lambda p: self.data, write, fetch), "already_verified")
        fetch.assert_not_called()
        write.assert_not_called()
        with self.assertRaises(b.Blocked):
            r.acquire_one(self.record, lambda p: b"wrong", write, fetch)
        fetch.assert_not_called()
        write.assert_not_called()

    def test_acquisition_verifies_before_write(self):
        write = Mock()
        self.assertEqual(r.acquire_one(self.record, lambda p: None, write, lambda x: self.data), "acquired")
        write.assert_called_once_with(self.path, self.data)
        write.reset_mock()
        with self.assertRaises(b.Blocked):
            r.acquire_one(self.record, lambda p: None, write, lambda x: b"wrong")
        write.assert_not_called()

    def test_acquisition_continues_independent_records(self):
        other = dict(self.record, path="sources/other.archive")
        records = {self.path: self.record, other["path"]: other}
        written = {}
        def fetch(record):
            if record["path"] == self.path: return b"wrong"
            return self.data
        result = dict(r.acquire_all(records, lambda p: None, lambda p,d: written.update({p:d}), fetch, workers=2))
        self.assertEqual(result[self.path], "blocked")
        self.assertEqual(result[other["path"]], "acquired")
        self.assertEqual(written, {other["path"]: self.data})

    def test_url_allowlist_and_redirect_policy(self):
        self.assertTrue(r.allowed_url("https://proxy.golang.org/example/@v/v1.zip"))
        self.assertFalse(r.allowed_url("http://proxy.golang.org/example"))
        self.assertFalse(r.allowed_url("https://someone:secret@proxy.golang.org/example"))
        self.assertFalse(r.allowed_url("https://other.example/file"))
        self.assertFalse(r.allowed_url("https://storage.googleapis.com/object?sig=fixture"))
        self.assertTrue(r.allowed_url("https://storage.googleapis.com/object?sig=fixture", True))

    def test_runtime_delta_legacy_mode_is_opt_in(self):
        with patch.object(r, "main", return_value=0) as run:
            self.assertEqual(legacy.main(["--runtime-delta","--catalog"]), 0)
            run.assert_called_once_with(["--catalog"])

    def test_production_catalog_complete_scope_and_deduplication(self):
        evidence = r.read_evidence(Path(__file__).resolve().parents[1])
        manifest = r.create_manifest(evidence)
        self.assertEqual(manifest["legacy_source_count"], 105)
        self.assertEqual(manifest["runtime_source_archive_count"], 55)
        rows = manifest["runtime_coordinates"]
        self.assertEqual(len(rows), 58)
        self.assertEqual(sum(x["classification"]=="artifact_bearing" for x in rows.values()),53)
        self.assertEqual(sum(x["classification"]=="metadata_only" for x in rows.values()),5)
        self.assertEqual(sum(x["source_path"] is None for x in rows.values()),2)
        self.assertFalse(manifest["public_release_clearance"])
        a=rows["androidx.constraintlayout:constraintlayout:2.0.1"]["source_path"]
        c=rows["androidx.constraintlayout:constraintlayout-solver:2.0.1"]["source_path"]
        self.assertEqual(a,c)
        self.assertEqual(manifest["inputs"][a]["sha256"],"8dc6f9a98341281d632e11bea5505cec71eb61b1d26c215dfdc30f2711ea649a")
        tag=manifest["inputs"]["sources/runtime-kotlinx-coroutines-tag.archive"]
        self.assertEqual(tag["sha256"],"edb747e337c3b744ef832ac6db5269294a190f0e674b778e01e881bbb2f0828c")
        self.assertTrue(any(k.endswith("/license/NOTICE.txt") for k in tag["notice_sha256"]))
        self.assertTrue(any(k.endswith("/LICENSE.txt") for k in tag["notice_sha256"]))
        material=manifest["inputs"]["sources/runtime-material-tag.archive"]
        self.assertEqual(material["sha256"],"e0f61bf90f9ecafdffd419f981d07b4986cfb1a9aaea0a3f242014067ea1a3cb")
        self.assertTrue(any(k.endswith("/LICENSE") for k in material["notice_sha256"]))
        self.assertEqual(sum(r["kind"]=="publisher_pom" for r in manifest["inputs"].values()),64)
        self.assertEqual(sum(r["kind"]=="publisher_parent_pom" for r in manifest["inputs"].values()),1)
        self.assertEqual(len(manifest["evidence_files"]),15)
        self.assertEqual(manifest["inputs"]["evidence/java-apache-2.0-license"]["sha256"], b.JAVA_APACHE_LICENSE_SHA)


if __name__ == "__main__":
    unittest.main()
