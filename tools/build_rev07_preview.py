#!/usr/bin/env python3
"""Build an isolated Rev07 preview. Never writes downloads/ or uploads release files."""
import argparse
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path
import build_release as br

ROOT=br.ROOT
SOURCE="26982524e52655bd67f9c6ec5401d38776e843d1"
VALIDATED="0169385138f79f924b5eaf247bd59e163fd8e026"
VERSION="1.0.3"
CERT="1240587e28f2bf45f1eb87d310c685c0e44d7b104239971966bcdb60dd2fadaf"
NAME="TapikVPN-Rev07-preview-1.0.3.zip"

def overlay():
    for path,key,old in [
        ("tapik_bridge/__init__.py","__version__","1.0.2"),
        ("vpn_client.py","CLIENT_VERSION","1.0.2"),
        ("tapik_bridge/linux_client.py","CLIENT_VERSION","1.0.2")]:
        p=ROOT/path; text=p.read_text(); oldpart=f'{key} = "{old}"'
        assert text.count(oldpart)==1,path
        p.write_text(text.replace(oldpart,f'{key} = "{VERSION}"'))
    for path in ["chrome-extension/manifest.json","chrome-extension/package.json","chrome-extension/package-lock.json"]:
        p=ROOT/path;doc=json.loads(p.read_text());assert doc["version"]=="1.0.0",path
        doc["version"]=VERSION
        if path.endswith("package-lock.json"):
            assert doc["packages"][""]["version"]=="1.0.0"
            doc["packages"][""]["version"]=VERSION
        p.write_text(json.dumps(doc,indent=2,ensure_ascii=False)+"\n")
    p=ROOT/"android/app/build.gradle.kts";text=p.read_text()
    assert text.count('versionName = "1.0.2"')==1 and text.count("versionCode = 12")==1
    p.write_text(text.replace('versionName = "1.0.2"',f'versionName = "{VERSION}"').replace("versionCode = 12","versionCode = 13"))
    assert set(br.versions().values())=={VERSION}

def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

def archived_members(files,prefix="",base=ROOT):
    return br.members(sorted(set(files)),prefix,base)

def zip_artifacts(out):
    pkg=br.package_files()
    docs=["docs/new-bridge-security-checklist.md","docs/REV07_VALIDATION.md","docs/trusted-edge.md",
          "docs/ingress-selection.md","docs/managed-pluggable-transports-pilot.md","docs/TAPIK_PROTOCOL_SECURITY_BASELINE.md",
          "docs/ANDROID_MULTI_INGRESS.md","docs/egress-policy.md","docs/direct-smartdns-proxy.md"]
    worker=["deploy/cloudflare-worker/README.md","deploy/cloudflare-worker/worker.mjs","deploy/cloudflare-worker/wrangler.toml"]
    specs=[
      ("server",f"TapikBridge-server-{VERSION}.zip",br.SERVER+pkg+docs+worker,"TapikBridge/",ROOT),
      ("windows",f"TapikVPN-windows-{VERSION}.zip",br.WINDOWS+pkg+docs,"",ROOT),
      ("linux",f"TapikVPN-linux-{VERSION}.zip",br.LINUX+pkg+docs+["tapik_linux_gui.py","deploy/tapik-linux-gui.desktop"],"TapikVPN-linux/",ROOT),
      ("chrome",f"TapikVPN-chrome-{VERSION}.zip",br.CHROME+["companion-contract.mjs"],"",ROOT/"chrome-extension")]
    result={}
    for kind,name,paths,prefix,base in specs:
        target=out/name
        br.write_zip(target,archived_members(paths,prefix,base))
        with tempfile.TemporaryDirectory() as d:
            duplicate=Path(d)/name
            br.write_zip(duplicate,archived_members(paths,prefix,base))
            assert sha(target)==sha(duplicate),kind
        with zipfile.ZipFile(target) as z:
            assert z.testzip() is None
            assert len(z.namelist())==len(set(z.namelist()))
        result[kind]=br.entry(target,VERSION)
    return result

def old_compat(out,manifest):
    # Use the actual previously published 1.0.2 archive, not candidate updater code.
    published=json.loads((ROOT/"downloads/latest.json").read_text())
    for e in published["files"].values():
        old=ROOT/"downloads"/e["name"]
        assert old.stat().st_size==e["size"] and sha(old)==e["sha256"]
    oldzip=ROOT/"downloads"/published["files"]["server"]["name"]
    with tempfile.TemporaryDirectory() as tmp:
        tmp=Path(tmp)
        with zipfile.ZipFile(oldzip) as z:
            assert all(not n.startswith("/") and ".." not in Path(n).parts for n in z.namelist())
            z.extractall(tmp)
        oldroot=tmp/"TapikBridge"
        code="""import json,pathlib,sys,tempfile,zipfile
from tapik_bridge import __version__,github_update,selfupdate
from tapik_bridge.client import apply_windows_update
assert __version__=="1.0.2"
out=pathlib.Path(sys.argv[1])
m=json.loads((out/"latest.json").read_text())
for kind,entry in m["files"].items():
    assert github_update.newer(m,"1.0.2",kind)==entry
    assert github_update.newer(m,"1.0.3",kind) is None
with zipfile.ZipFile(out/m["files"]["server"]["name"]) as z:
    paths={p for _,p in selfupdate._members(z)}
    assert "tapik_bridge/server.py" in paths and "tapik_bridge/trusted_edge.py" in paths
    assert "bridge_server.json" not in paths
with tempfile.TemporaryDirectory() as d:
    root=pathlib.Path(d)
    for name in ("profiles.json","settings.json"):
        (root/name).write_text("fixture")
    assert "vpn_client.py" in apply_windows_update(out/m["files"]["windows"]["name"],d)
    assert 'CLIENT_VERSION = "1.0.3"' in (root/"vpn_client.py").read_text()
    assert all((root/name).read_text()=="fixture" for name in ("profiles.json","settings.json"))
print("Released 1.0.2 offline manifest selection + server member filters + Windows extraction PASS")
"""
        subprocess.run([sys.executable,"-c",code,str(out.resolve())],cwd=oldroot,check=True)

def build(apk,out,cert):
    assert cert.lower()==CERT
    assert set(br.versions().values())=={VERSION}
    out=out.resolve()
    if out==br.DOWNLOADS.resolve() or br.DOWNLOADS.resolve() in out.parents:
        raise ValueError("No preview output in published downloads")
    out.mkdir(parents=True,exist_ok=False)
    assert apk.is_file()
    with zipfile.ZipFile(apk) as z: assert "AndroidManifest.xml" in z.namelist() and z.testzip() is None
    files=zip_artifacts(out)
    target=out/f"TapikVPN-android-{VERSION}.apk"
    target.write_bytes(apk.read_bytes())
    files["android"]=br.entry(target,VERSION)
    latest={"version":VERSION,"notes":"Rev07 PREVIEW; manual authorized test only, not public updater channel.",
            "files":{k:files[k] for k in ("android","windows","server","linux")}}
    (out/"latest.json").write_text(json.dumps(latest,indent=2)+"\n")
    (out/"SHA256SUMS.txt").write_text("".join(f'{e["sha256"]}  {e["name"]}\n' for e in files.values()))
    (out/"bundle-manifest.json").write_text(json.dumps({"source":SOURCE,"validated_source":VALIDATED,
      "candidate":VERSION,"android_version_code":13,"android_signer_sha256":CERT,
      "channel":"manual-preview-not-public-update","files":files},indent=2)+"\n")
    (out/"PREVIEW.txt").write_text("AUTHORIZED TEST CANDIDATE ONLY. No production deployment or auto-update publication. "
      "Actual Shecan/provider, Worker/CDN origin, PT runtime, Chrome/Android direct and backend proof remain unverified. "
      "Fresh keys/credentials and operator verification required. See included documents.\n")
    old_compat(out,latest)
    for e in files.values():
        p=out/e["name"]
        assert p.stat().st_size==e["size"] and sha(p)==e["sha256"]
    target=out/NAME
    members=sorted((p.name,p) for p in out.iterdir() if p.is_file())
    br.write_zip(target,members)
    with zipfile.ZipFile(target) as z:
        assert z.testzip() is None and set(z.namelist())=={name for name,_ in members}
        for e in files.values():
            assert hashlib.sha256(z.read(e["name"])).hexdigest()==e["sha256"]
    (out/(NAME+".sha256")).write_text(f"{sha(target)}  {NAME}\n")
    print(f"{NAME} {target.stat().st_size} bytes sha256={sha(target)}")

def main():
    p=argparse.ArgumentParser();p.add_argument("--prepare",action="store_true");p.add_argument("--apk",type=Path);p.add_argument("--out",type=Path);p.add_argument("--cert")
    a=p.parse_args()
    if a.prepare:
        overlay()
    else:
        if not (a.apk and a.out and a.cert):p.error("APK, output, verified cert required")
        build(a.apk,a.out,a.cert)
if __name__=="__main__":main()
