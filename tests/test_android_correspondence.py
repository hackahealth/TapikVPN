import io
import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from tools.verify_android_correspondence import (
    ABIS, GRAPH, NOTICE, SOURCE_MANIFEST, SOURCE_RECEIPTS, Invalid, sha,
    verify_sources, inspect_runtime, inspect_apk,
)

def archive(entries):
    f=io.BytesIO()
    with zipfile.ZipFile(f,"w") as z:
        for k,v in entries.items(): z.writestr(k,v)
    f.seek(0)
    return zipfile.ZipFile(f)

def j(x):
    return json.dumps(x).encode()

def pair(x):
    return {"sha256":sha(x),"bytes":len(x)}

def report():
    return {"missing":[],"unresolved":[],"verified_runtime_artifacts":0,"native_exact_matches":0}

class OfflineCorrespondenceTest(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.evidence=b"synthetic build record"
        (self.root/"evidence").write_bytes(self.evidence)
        (self.root/"native-output").write_bytes(b"test local native")
        self.graph={"components":[":app","g:a:1"],"components_without_artifact_requires_review":[],
                    "artifacts":[]}

    def source_fixture(self, data=b"actual", claimed=b"actual", absent=False):
        manifest=j({"inputs":{"sources/a":{"path":"sources/a",**pair(claimed)}}})
        g=j({"graph":self.graph,"public_release_clearance":False})
        receipt=j({"known_inputs":1,"verified_inputs":0 if absent else 1,
                   "public_release_clearance":False,"source_binary_correspondence_verified":False,
                   "all_known_inputs_verified":not absent,"missing_inputs":["sources/a"] if absent else [],
                   "receipts":[] if absent else [{"path":"sources/a",**pair(claimed)}]})
        entries={SOURCE_MANIFEST:manifest,SOURCE_RECEIPTS:receipt,GRAPH:g}
        if not absent: entries["sources/a"]=data
        return archive(entries),sha(manifest),sha(g)

    def test_source_receipt_verified(self):
        z,m,g=self.source_fixture()
        r=report()
        self.assertEqual(verify_sources(z,r,m,g,1),self.graph)
        self.assertEqual(r["verified_source_inputs"],1)

    def test_source_tamper_and_missing(self):
        z,m,g=self.source_fixture(data=b"tamper")
        with self.assertRaises(Invalid): verify_sources(z,report(),m,g,1)
        z,m,g=self.source_fixture(absent=True)
        r=report()
        verify_sources(z,r,m,g,1)
        self.assertEqual(r["missing"],["source:sources/a"])

    def test_runtime_binary_matches_and_derives_native(self):
        with io.BytesIO() as f:
            with zipfile.ZipFile(f,"w") as z: z.writestr("jni/arm64-v8a/liba.so",b"native")
            data=f.getvalue()
        digest=sha(data)
        d=self.root/digest
        d.mkdir()
        (d/"a.aar").write_bytes(data)
        self.graph["artifacts"]=[{"coordinate":"g:a:1","basename":"a.aar",**pair(data)}]
        r=report()
        got=inspect_runtime(self.graph,self.root,r)
        self.assertEqual(got["lib/arm64-v8a/liba.so"],("g:a:1",(sha(b"native"),6)))
        (d/"a.aar").write_bytes(b"tamper")
        with self.assertRaises(Invalid): inspect_runtime(self.graph,self.root,report())

    def make_apk(self):
        entries={"AndroidManifest.xml":b"manifest","classes.dex":b"dex",
                 "lib/arm64-v8a/liba.so":b"native"}
        local={}
        for abi in ABIS:
            for lib in ("libopenvpn.so","libhev-socks5-tunnel.so"):
                p=f"lib/{abi}/{lib}"
                entries[p]=b"test local native"
                local[p]={**pair(entries[p]),"output_path":"native-output","build_evidence_path":"evidence",
                          "build_evidence_sha256":sha(self.evidence)}
        npath="assets/notices/components/license.txt"
        entries[npath]=b"synthetic text"
        records={x:{"notices":[{"path":npath,**pair(entries[npath])}]} for x in [":app","g:a:1",*local]}
        entries[NOTICE]=j({"schema":"tapik-apk-component-notices-v1","components":records})
        coords={":app":{"disposition":"included","apk_members":["AndroidManifest.xml","classes.dex"],
                       "evidence_path":"evidence","evidence_sha256":sha(self.evidence)},
                "g:a:1":{"disposition":"included","apk_members":["lib/arm64-v8a/liba.so"],
                        "evidence_path":"evidence","evidence_sha256":sha(self.evidence)}}
        members={p:{**pair(v),"origins":[p] if p in local else
                    ["g:a:1"] if p=="lib/arm64-v8a/liba.so" else
                    [":app"] if p in coords[":app"]["apk_members"] else ["packaging"]}
                 for p,v in entries.items()}
        build={"members":members,"coordinates":coords,"local_native":local,
               "notice_manifest_sha256":sha(entries[NOTICE])}
        return entries,build

    def native(self):
        return {"lib/arm64-v8a/liba.so":("g:a:1",(sha(b"native"),6))}

    def test_consistent_synthetic_mapping(self):
        entries,build=self.make_apk()
        r=report()
        inspect_apk(archive(entries),self.graph,self.native(),build,r,self.root)
        self.assertEqual(r["missing"]+r["unresolved"],[])
        self.assertEqual(r["native_exact_matches"],1)

    def test_native_transform_not_assumed_and_unknown_origin(self):
        entries,build=self.make_apk()
        p="lib/arm64-v8a/liba.so"
        entries[p]=b"transformed"
        build["members"][p].update(pair(entries[p]))
        r=report()
        inspect_apk(archive(entries),self.graph,self.native(),build,r,self.root)
        self.assertTrue(any("transformation not proven" in x for x in r["unresolved"]))

    def test_notice_tamper(self):
        entries,build=self.make_apk()
        p="assets/notices/components/license.txt"
        entries[p]=b"tampered"
        build["members"][p].update(pair(entries[p]))
        with self.assertRaisesRegex(Invalid,"notice file mismatch"):
            inspect_apk(archive(entries),self.graph,self.native(),build,report(),self.root)

    def test_unresolved_mapping_and_wrong_evidence_digest(self):
        entries,build=self.make_apk()
        del build["coordinates"]["g:a:1"]
        r=report()
        inspect_apk(archive(entries),self.graph,self.native(),build,r,self.root)
        self.assertIn("component mapping:g:a:1",r["missing"])
        entries,build=self.make_apk()
        build["coordinates"]["g:a:1"]["evidence_sha256"]="0"*64
        with self.assertRaisesRegex(Invalid,"build evidence mismatch"):
            inspect_apk(archive(entries),self.graph,self.native(),build,report(),self.root)

if __name__=="__main__":
    unittest.main()
