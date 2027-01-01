"""Offline synthetic source staging receipts; no network or artifact execution."""
import io
import json
from pathlib import Path
import sys
import unittest
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import build_android_notice_candidate as b
import stage_android_source_candidates as s


class SourceStageTests(unittest.TestCase):
    def setUp(self):
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as archive:
            archive.writestr("pkg/LICENSE", b"synthetic notice")
        self.data = stream.getvalue()
        self.spec = {"example": {"path": "sources/example.archive",
                                  "archive_sha256": b.sha(self.data),
                                  "archive_url": "https://example.org/pkg.zip",
                                  "archive_size": len(self.data),
                                  "notice_sha256": {"pkg/LICENSE": b.sha(b"synthetic notice")}}}

    def run_stage(self, data):
        output = io.BytesIO()
        report = s.stage(lambda path: data, output, self.spec,
                         {"components": {"example": {}, "unresolved": {}}})
        return report, output.getvalue()

    def test_partial_stage_and_receipt(self):
        report, packed = self.run_stage(self.data)
        self.assertEqual(packed, self.run_stage(self.data)[1])
        self.assertFalse(report["public_release_clearance"])
        self.assertEqual(report["missing_components"], ["unresolved"])
        self.assertEqual(report["source_candidates_verified"], 1)
        with zipfile.ZipFile(io.BytesIO(packed)) as archive:
            self.assertEqual(archive.read("sources/example.archive"), self.data)
            self.assertEqual(archive.read("notices/components/example/pkg/LICENSE"), b"synthetic notice")
            manifest = json.loads(archive.read("audit.partial.json"))
            receipt = manifest["components"]["example"]["source_provenance"]
            self.assertEqual(receipt["sha256"], b.sha(archive.read(receipt["path"])))
            self.assertFalse(json.loads(archive.read(receipt["path"]))["source_to_binary_correspondence_verified"])
            self.assertFalse(json.loads(archive.read("SOURCE-STAGING-REPORT.json"))["public_release_clearance"])

    def test_missing_remains_missing(self):
        report, _ = self.run_stage(None)
        self.assertEqual(report["source_candidates_verified"], 0)
        self.assertEqual(report["missing_components"], ["example", "unresolved"])

    def test_wrong_source_digest(self):
        with self.assertRaisesRegex(b.Blocked, "source hash mismatch"):
            self.run_stage(self.data + b"changed")

    def test_wrong_notice_digest(self):
        self.spec["example"]["notice_sha256"]["pkg/LICENSE"] = "0"*64
        with self.assertRaisesRegex(b.Blocked, "notice hash mismatch"):
            self.run_stage(self.data)

    def test_path_mismatch(self):
        self.spec["example"]["path"] = "../source"
        with self.assertRaisesRegex(b.Blocked, "unexpected source path"):
            self.run_stage(self.data)

    def test_production_catalog_and_release_template(self):
        c = s.catalog()
        self.assertEqual(len(c), 105)
        self.assertEqual(len(b.REQUIRED), 105)
        self.assertEqual(set(b.REQUIRED)-set(c), set())
        self.assertEqual(set(b.JAVA_CANDIDATES), {"androidx-core-ktx","androidx-appcompat","material"})
        self.assertEqual(manifest_pin := b.starter_manifest()["evidence"]["java-apache-2.0-license"]["sha256"], b.JAVA_APACHE_LICENSE_SHA)
        for cid, row in b.JAVA_CANDIDATES.items():
            component = b.starter_manifest()["components"][cid]
            self.assertEqual(component["aar"]["sha256"],row["published_aar_sha256"])
            self.assertEqual(component["published_metadata"]["pom"]["sha256"], row["pom"]["sha256"])
            self.assertEqual(component["published_metadata"]["gradle_module"]["sha256"], row["gradle_module"]["sha256"])
            self.assertEqual(row["notice_evidence_kind"],"SAMPLED_SOURCE_HEADERS_ONLY_FULL_APACHE_TEXT_SEPARATELY_REQUIRED")
            self.assertFalse(row["source_to_binary_correspondence_verified"])
        manifest = b.starter_manifest()
        self.assertEqual(manifest["release_source_commit"], "")
        for cid, row in c.items():
            entry = manifest["components"][cid]
            self.assertEqual(entry["source"]["sha256"], row["archive_sha256"])
            self.assertEqual(entry["source_url"], row["archive_url"])
            self.assertEqual(set(entry["notice_members"]), set(row["notice_sha256"]))
            self.assertEqual(entry["license_expression"], "")
        self.assertEqual(c["openvpn"]["archive_sha256"], "9eb6a6618352f9e7b771a9d38ae1631b5edfeed6d40233e243e602ddf2195e7a")
        self.assertTrue(any(p.endswith("/src/ext/mulodi/LICENSE.TXT") for p in c["tor"]["notice_sha256"]))


if __name__ == "__main__":
    unittest.main()
