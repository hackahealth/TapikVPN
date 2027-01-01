"""Synthetic offline notice-candidate tests. No network, APK, or real dependency files."""
import copy
from contextlib import redirect_stdout, redirect_stderr
import io
import json
from pathlib import Path
import sys
import tarfile
import unittest
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import build_android_notice_candidate as b

def zip_bytes(entries):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        for name, value in entries:
            archive.writestr(name, value)
    return stream.getvalue()

def tar_bytes(entries, link=False):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w:gz") as archive:
        for name, value in entries:
            item = tarfile.TarInfo(name)
            item.size = len(value)
            if link:
                item.type = tarfile.SYMTYPE
                item.linkname = "/outside"
                item.size = 0
            archive.addfile(item, None if link else io.BytesIO(value))
    return stream.getvalue()

class CandidateTests(unittest.TestCase):
    def setUp(self):
        self.input = {}
        self.source = zip_bytes([("pkg/LICENSE", b"fixture permission notice")])
        self.aar = zip_bytes([("jni/arm64-v8a/libexample.so", b"not executable")])
        self.required = {"example": ("revision", ("LICENSE",), b.sha(self.source), b.sha(self.aar))}
        self.groups = {"group": ("example",)}
        self.aar_libs = {"example": (("arm64-v8a",), ("libexample.so",))}
        self.members = {"example": ("pkg/LICENSE",)}
        self.manifest = {
            "schema": 1, "inventory_baseline": b.BASELINE, "release_source_commit": "a" * 40,
            "release_version": "1.2.3", "candidate_apk_sha256": "b" * 64,
            "components": {"example": {
                "revision": "revision", "license_expression": "fixture",
                "copyright": "fixture holder", "source_url": "https://example.org/source",
                "redistribution_scope": "fixture only",
                "source": self.add("source.zip", self.source), "notice_members": ["pkg/LICENSE"],
                "source_provenance": self.add("provenance", b"fixture source evidence"),
                "aar": self.add("example.aar", self.aar),
            }},
            "root_notices": {n: self.add("root-" + n, n.encode()) for n in b.ROOT_NOTICES},
            "evidence": {n: self.add(n, b"fixture review") for n in b.GLOBAL_FILES},
            "corresponding_source_groups": {"group": {
                "components": ["example"], **{n: self.add(n, b"fixture source material")
                  for n in ("build-recipes", "patches-and-config", "installation-instructions", "scope-review")}
            }},
        }

    def add(self, path, data):
        self.input[path] = data
        return {"path": path, "sha256": b.sha(data)}

    def build(self):
        output = io.BytesIO()
        report = b.make_candidate(self.manifest, self.input.__getitem__, output,
                         required=self.required, groups=self.groups, aar_libs=self.aar_libs,
                         exact_members=self.members, root_license_hash=b.sha(b"LICENSE"))
        return report, output.getvalue()

    def test_candidate_exact_notices_reproducibility_and_artifact_omission(self):
        report, data = self.build()
        self.assertEqual(data, self.build()[1])
        self.assertFalse(report["public_release_clearance"])
        self.assertEqual(report["status"], b.STATUS)
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            self.assertEqual(archive.read("notices/components/example/pkg/LICENSE"), b"fixture permission notice")
            self.assertEqual(archive.read("sources/example/source.archive"), self.source)
            self.assertNotIn("input-artifact/example.aar", archive.namelist())
            self.assertEqual(json.loads(archive.read("CANDIDATE-MANIFEST.json")), report)
            for record in report["files"]:
                if record["included"]:
                    self.assertEqual(b.sha(archive.read(record["name"])), record["sha256"])

    def test_missing_component(self):
        del self.manifest["components"]["example"]
        with self.assertRaisesRegex(b.Blocked, "missing required components"): self.build()

    def test_missing_global_review(self):
        del self.manifest["evidence"]["license-scope-review"]
        with self.assertRaisesRegex(b.Blocked, "global closure"): self.build()

    def test_missing_corresponding_group(self):
        self.manifest["corresponding_source_groups"] = {}
        with self.assertRaisesRegex(b.Blocked, "corresponding-source groups"): self.build()

    def test_group_recipe_missing(self):
        del self.manifest["corresponding_source_groups"]["group"]["build-recipes"]
        with self.assertRaisesRegex(b.Blocked, "file specification"): self.build()

    def test_group_cannot_omit_required_component(self):
        self.manifest["corresponding_source_groups"]["group"]["components"] = []
        with self.assertRaisesRegex(b.Blocked, "group missing components"): self.build()

    def test_revision_mismatch(self):
        self.manifest["components"]["example"]["revision"] = "different"
        with self.assertRaisesRegex(b.Blocked, "revision mismatch"): self.build()

    def test_attacker_rehash_does_not_override_source_pin(self):
        self.manifest["components"]["example"]["source"] = self.add("replacement", b"forged")
        with self.assertRaisesRegex(b.Blocked, "audited pin"): self.build()

    def test_wrong_input_bytes(self):
        self.input["source.zip"] += b"modified"
        with self.assertRaisesRegex(b.Blocked, "SHA-256 mismatch"): self.build()

    def test_original_project_license_pin(self):
        self.manifest["root_notices"]["LICENSE"] = self.add("relabel", b"new owner")
        with self.assertRaisesRegex(b.Blocked, "audited pin"): self.build()

    def test_declared_notice_must_exist(self):
        self.manifest["components"]["example"]["notice_members"] = ["pkg/LICENSE", "pkg/NOTICE"]
        with self.assertRaisesRegex(b.Blocked, "missing or duplicate member"): self.build()

    def test_exact_license_path(self):
        self.manifest["components"]["example"]["notice_members"] = ["other/LICENSE"]
        with self.assertRaisesRegex(b.Blocked, "exact license path"): self.build()

    def test_archive_duplicate_notice_rejected(self):
        import warnings
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            self.source = zip_bytes([("pkg/LICENSE", b"one"), ("pkg/LICENSE", b"two")])
        self.manifest["components"]["example"]["source"] = self.add("source.zip", self.source)
        self.required["example"] = ("revision", ("LICENSE",), b.sha(self.source), b.sha(self.aar))
        with self.assertRaisesRegex(b.Blocked, "duplicate member"): self.build()

    def test_tar_exact_notice(self):
        self.assertEqual(b.source_notices(tar_bytes([("pkg/LICENSE", b"notice")]), ["pkg/LICENSE"]),
                         {"pkg/LICENSE": b"notice"})

    def test_zip_notice_symlink_refused(self):
        import stat
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as archive:
            zi = zipfile.ZipInfo("pkg/LICENSE")
            zi.create_system = 3
            zi.external_attr = (stat.S_IFLNK | 0o777) << 16
            archive.writestr(zi, "outside")
        with self.assertRaisesRegex(b.Blocked, "invalid notice member"):
            b.source_notices(stream.getvalue(), ["pkg/LICENSE"])

    def test_tar_link_refused(self):
        with self.assertRaisesRegex(b.Blocked, "invalid notice member"):
            b.source_notices(tar_bytes([("pkg/LICENSE", b"")], link=True), ["pkg/LICENSE"])

    def test_traversal_refused(self):
        self.manifest["components"]["example"]["source"]["path"] = "../secret"
        with self.assertRaisesRegex(b.Blocked, "unsafe relative"): self.build()

    def test_missing_native_member_even_with_fixture_hash(self):
        self.aar = zip_bytes([("classes.jar", b"fixture")])
        self.required["example"] = ("revision", ("LICENSE",), b.sha(self.source), b.sha(self.aar))
        self.manifest["components"]["example"]["aar"] = self.add("example.aar", self.aar)
        with self.assertRaisesRegex(b.Blocked, "missing expected AAR"): self.build()

    def test_unavailable_source_provenance(self):
        self.input.pop("provenance")
        with self.assertRaisesRegex(b.Blocked, "missing input"): self.build()

    def test_extra_transitive_dependency_requires_notice_and_provenance(self):
        self.manifest["components"]["extra"] = copy.deepcopy(self.manifest["components"]["example"])
        del self.manifest["components"]["extra"]["source_provenance"]
        with self.assertRaisesRegex(b.Blocked, "file specification"): self.build()

    def test_template_cli_is_visibly_incomplete(self):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            self.assertEqual(b.main(["--template"]), 0)
        template = json.loads(buffer.getvalue())
        self.assertEqual(set(template["components"]), set(b.REQUIRED))
        self.assertEqual(template["components"]["openvpn"]["source"]["sha256"], b.REQUIRED["openvpn"][2])
        self.assertEqual(template["release_source_commit"], "")
        with self.assertRaisesRegex(b.Blocked, "release source commit"):
            b.make_candidate(template, lambda p: b"bad", io.BytesIO())

    def test_cli_missing_input_is_blocked(self):
        buffer = io.StringIO()
        with redirect_stderr(buffer):
            self.assertEqual(b.main(["--input-dir", "/nonexistent-fixture-path", "--out", "never-created.zip"]), 2)
        self.assertIn("BLOCKED", buffer.getvalue())

    def configure_java_fixture(self):
        """Exercise production-path Java evidence guards with isolated synthetic bytes."""
        from unittest.mock import patch
        self.aar = zip_bytes([("classes.jar", b"fixture class archive")])
        self.required["example"] = ("revision", ("LICENSE",), b.sha(self.source), b.sha(self.aar))
        self.manifest["components"]["example"]["aar"] = self.add("java.aar", self.aar)
        self.aar_libs["example"] = ((), ())
        pom = self.add("fixture.pom", b"fixture pom")
        module = self.add("fixture.module", b"fixture module")
        self.manifest["components"]["example"]["published_metadata"] = {"pom": pom, "gradle_module": module}
        row = {"pom": pom, "gradle_module": module,
               "notice_sha256": {"pkg/LICENSE": b.sha(b"fixture permission notice")},
               "notice_evidence_kind": "SAMPLED_SOURCE_HEADERS_ONLY_FULL_APACHE_TEXT_SEPARATELY_REQUIRED"}
        pin = self.manifest["evidence"]["java-apache-2.0-license"]["sha256"]
        return patch.multiple(b, REQUIRED=self.required, EXACT_MEMBERS=self.members,
                              AAR_LIBS=self.aar_libs, SOURCE_GROUPS=self.groups,
                              JAVA_CANDIDATES={"example": row}, SOURCE_CANDIDATES={"example": row},
                              JAVA_APACHE_LICENSE_SHA=pin)

    def build_java_fixture(self):
        return b.make_candidate(self.manifest, self.input.__getitem__, io.BytesIO(),
                                root_license_hash=b.sha(b"LICENSE"))

    def test_java_production_evidence_accepts_pinned_license_metadata_and_aar(self):
        with self.configure_java_fixture():
            report = self.build_java_fixture()
            self.assertFalse(report["public_release_clearance"])
            self.assertEqual(report["components"][0]["notice_evidence_kind"],
                             "SAMPLED_SOURCE_HEADERS_ONLY_FULL_APACHE_TEXT_SEPARATELY_REQUIRED")
            self.assertIn("evidence/components/example/pom", {f["name"] for f in report["files"]})

    def test_java_production_full_license_pin_cannot_be_rehashed(self):
        with self.configure_java_fixture():
            self.manifest["evidence"]["java-apache-2.0-license"] = self.add("fake-license", b"new text")
            with self.assertRaisesRegex(b.Blocked, "audited pin"):
                self.build_java_fixture()

    def test_java_production_publisher_metadata_cannot_be_rehashed(self):
        with self.configure_java_fixture():
            self.manifest["components"]["example"]["published_metadata"]["pom"] = self.add("fake-pom", b"new metadata")
            with self.assertRaisesRegex(b.Blocked, "audited pin"):
                self.build_java_fixture()

    def test_java_production_aar_requires_classes_jar(self):
        with self.configure_java_fixture():
            missing = zip_bytes([("other", b"fixture")])
            self.required["example"] = ("revision", ("LICENSE",), b.sha(self.source), b.sha(missing))
            self.manifest["components"]["example"]["aar"] = self.add("missing.aar", missing)
            with self.assertRaisesRegex(b.Blocked, "Java AAR classes.jar missing"):
                self.build_java_fixture()

    def test_production_inventory_has_nonoptional_copyleft_sources(self):
        self.assertTrue({"openvpn", "lzo", "wireguard-tools", "lyrebird"} <= set(b.REQUIRED))
        self.assertIn("LICENSE-GPL3.txt", b.REQUIRED["lyrebird"][1])
        self.assertIn("wireguard-native", b.SOURCE_GROUPS)
        self.assertIn("tor-combined", b.SOURCE_GROUPS)
        self.assertIn("COPYRIGHT.GPL", b.REQUIRED["openvpn"][1])
        self.assertIn("libyaml-upstream", b.REQUIRED)
        self.assertEqual(len(b.IPT_MODULES), 74)
        self.assertTrue(set(b.IPT_MODULES) <= set(b.SOURCE_GROUPS["iptproxy-combined"]))
        self.assertIn("src/ext/equix/hashx/LICENSE", b.NOTICE_SUFFIXES["tor"])
        self.assertTrue(all(b.REQUIRED[c][2] and b.EXACT_MEMBERS[c] for c in b.IPT_MODULES))
        self.assertTrue(all(b.REQUIRED[c][2] for c in ("hev", "hev-core", "hev-task-system", "hev-lwip", "hev-yaml", "libyaml-upstream", "wireguard-tools")))
        self.assertEqual(b.ROOT_LICENSE_SHA, "f40d07fdca1791d8c2a791505fb729c6516f59177eecc5a8613e2538918c447f")

if __name__ == "__main__":
    unittest.main()
