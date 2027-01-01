#!/usr/bin/env python3
"""Build an isolated Service Routing preview. Never writes downloads/ or uploads release files."""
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
SOURCE="59712bb07ad84d59e4b89ae3e4c6a392bb3773f2"
REQUEST="docs/SERVICE_ROUTING_PACKAGE_REQUEST.json"
PACKAGE_FILES={"tools/build_service_routing_preview.py",".github/workflows/service-routing-preview-bundle.yml","tests/test_service_routing_preview_build.py","docs/service-routing-preview-build.md"}
VERSION="1.0.5"
CERT="1240587e28f2bf45f1eb87d310c685c0e44d7b104239971966bcdb60dd2fadaf"
NAME="TapikVPN-ServiceRouting-preview-1.0.5.zip"

def git(*args):
    return subprocess.check_output(["git","-C",str(ROOT),*args],text=True).strip()


def validate_request():
    """Build solely the immutable, approved integration plus packaging code."""
    request=json.loads((ROOT/REQUEST).read_text())
    expected={"source":SOURCE,"candidate":VERSION,"android_version_code":15,
              "approved_for":"manual-test-artifact-only"}
    if set(request)!=(set(expected)|{"packaging_sha"}) or any(request[k]!=v for k,v in expected.items()):
        raise ValueError("invalid candidate build request")
    parent=git("rev-parse","HEAD^")
    if git("rev-list","--parents","-n","1","HEAD").split()[1:]!=[parent]:
        raise ValueError("approval must be a one-parent commit")
    if git("rev-list","--parents","-n","1",parent).split()[1:]!=[SOURCE]:
        raise ValueError("packaging must have exactly the integrated source as sole parent")
    if request["packaging_sha"]!=parent:
        raise ValueError("request must approve the exact packaging parent SHA")
    if git("rev-parse","HEAD^^")!=SOURCE:
        raise ValueError("wrong immutable integrated source")
    if set(git("diff","--name-only",SOURCE,parent).splitlines())!=PACKAGE_FILES:
        raise ValueError("unexpected changes in packaging source")
    if git("diff","--name-only",parent,"HEAD")!=REQUEST:
        raise ValueError("approval commit must only add the approved request")
    if (ROOT/"downloads/latest.json").read_bytes()!=subprocess.check_output(
            ["git","-C",str(ROOT),"show",f"{SOURCE}:downloads/latest.json"]):
        raise ValueError("public downloads/latest.json differs from source")
    request["request_sha"]=git("rev-parse","HEAD")
    return request


def verify_certificate(text):
    found=re.findall(r"Signer #\d+ certificate SHA-256 digest: ([0-9a-fA-F]+)",text)
    if [x.lower() for x in found]!=[CERT]:
        raise ValueError("Android signer differs from the released certificate")
    for scheme in ("v1 scheme (JAR signing)","v2 scheme (APK Signature Scheme v2)","v3 scheme (APK Signature Scheme v3)"):
        if f"Verified using {scheme}: true" not in text:
            raise ValueError(f"Required signature missing: {scheme}")


def verify_version(text):
    if not re.search(r"^package: name='com\.tapik\.vpn' .*versionCode='15'.*versionName='1\.0\.5'",text,re.M):
        raise ValueError("wrong Android candidate version/code")


def verify_apk(apk,tools):
    # Verification only; signer's private key is never present in this script.
    for target in (ROOT/"downloads/TapikVPN-android-1.0.2.apk",apk):
        verify_certificate(subprocess.check_output([str(tools/"apksigner"),"verify","--verbose","--print-certs",
                                                    "--min-sdk-version","21",str(target)],text=True))
    verify_version(subprocess.check_output([str(tools/"aapt"),"dump","badging",str(apk)],text=True))
    subprocess.run([str(tools/"zipalign"),"-c","4",str(apk)],check=True)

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
    p.write_text(text.replace('versionName = "1.0.2"',f'versionName = "{VERSION}"').replace("versionCode = 12","versionCode = 15"))
    assert set(br.versions().values())=={VERSION}

def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

def archived_members(files,prefix="",base=ROOT):
    return br.members(sorted(set(files)),prefix,base)

def zip_artifacts(out):
    pkg=br.package_files()
    assert all((ROOT/n).is_file() for n in (
        "android/app/src/main/java/com/tapik/vpn/BridgeServicePolicy.kt",
        "android/app/src/main/res/values/service_policy.xml",
        "android/app/src/main/res/values-fa/service_policy.xml")), "Android service routing source missing"
    docs=["docs/new-bridge-security-checklist.md","docs/REV07_VALIDATION.md","docs/trusted-edge.md",
          "docs/ingress-selection.md","docs/managed-pluggable-transports-pilot.md","docs/TAPIK_PROTOCOL_SECURITY_BASELINE.md",
          "docs/ANDROID_MULTI_INGRESS.md","docs/egress-policy.md","docs/direct-smartdns-proxy.md",
          "docs/bridge-connection-options.md","docs/openvpn-egress-sidecar.md",
          "docs/windows-service-routing.md","docs/linux-gui.md","docs/ANDROID_BRIDGE_ROUTE_CHOICE.md"]
    worker=["deploy/cloudflare-worker/README.md","deploy/cloudflare-worker/worker.mjs","deploy/cloudflare-worker/wrangler.toml"]
    specs=[
      ("server",f"TapikBridge-server-{VERSION}.zip",br.SERVER+pkg+docs+worker,"TapikBridge/",ROOT),
      ("windows",f"TapikVPN-windows-{VERSION}.zip",br.WINDOWS+pkg+docs,"",ROOT),
      ("linux",f"TapikVPN-linux-{VERSION}.zip",br.LINUX+pkg+docs+["tapik_linux_gui.py","deploy/tapik-linux-gui.desktop"],"TapikVPN-linux/",ROOT),
      ("chrome",f"TapikVPN-chrome-{VERSION}.zip",br.CHROME+["companion-contract.mjs","account-inspection.mjs"],"",ROOT/"chrome-extension")]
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
            if kind=="chrome":
                names=set(z.namelist())
                assert {"account-inspection.mjs","companion-contract.mjs"}<=names
                # Check every local JavaScript import used by packaged modules.
                for module in sorted(n for n in names if n.endswith((".mjs",".js"))):
                    parent=Path(module).parent
                    for dep in re.findall(r'["\'](\./[A-Za-z0-9_./-]+\.mjs)["\']',z.read(module).decode("utf-8")):
                        assert (parent / dep).as_posix() in names,(module,dep)
            else:
                pkgroot=prefix+"tapik_bridge/"
                assert {pkgroot+n for n in ("route_access.py","gui_route_access.py","openvpn_egress.py",
                    "service_routing.py","service_routing_setup.py","gui_service_routing.py",
                    "smartdns_setup.py","gui_smartdns_setup.py","client_service_routing.py",
                    "windows_service_dialog.py","linux_gui_control.py","linux_client.py")}<=set(z.namelist()),kind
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
m=json.loads((out/"preview-updater-manifest.json").read_text())
for kind,entry in m["files"].items():
    assert github_update.newer(m,"1.0.2",kind)==entry
    assert github_update.newer(m,"1.0.5",kind) is None
with zipfile.ZipFile(out/m["files"]["server"]["name"]) as z:
    paths={p for _,p in selfupdate._members(z)}
    assert "tapik_bridge/server.py" in paths and "tapik_bridge/trusted_edge.py" in paths
    assert "bridge_server.json" not in paths
with tempfile.TemporaryDirectory() as d:
    root=pathlib.Path(d)
    for name in ("profiles.json","settings.json"):
        (root/name).write_text("fixture")
    assert "vpn_client.py" in apply_windows_update(out/m["files"]["windows"]["name"],d)
    assert 'CLIENT_VERSION = "1.0.5"' in (root/"vpn_client.py").read_text()
    assert all((root/name).read_text()=="fixture" for name in ("profiles.json","settings.json"))
print("Released 1.0.2 offline manifest selection + server member filters + Windows extraction PASS")
"""
        subprocess.run([sys.executable,"-c",code,str(out.resolve())],cwd=oldroot,check=True)

def build(apk,out,build_tools,request):
    verify_apk(apk,build_tools)
    assert set(br.versions().values())=={VERSION}
    out=out.resolve()
    if out==ROOT.resolve() or ROOT.resolve() in out.parents:
        raise ValueError("Preview output must remain outside the repository")
    out.mkdir(parents=True,exist_ok=False)
    assert apk.is_file()
    with zipfile.ZipFile(apk) as z: assert "AndroidManifest.xml" in z.namelist() and z.testzip() is None
    files=zip_artifacts(out)
    target=out/f"TapikVPN-android-{VERSION}.apk"
    target.write_bytes(apk.read_bytes())
    files["android"]=br.entry(target,VERSION)
    latest={"version":VERSION,"notes":"ServiceRouting PREVIEW; manual authorized test only, not public updater channel.",
            "files":{k:files[k] for k in ("android","windows","server","linux")}}
    (out/"preview-updater-manifest.json").write_text(json.dumps(latest,indent=2)+"\n")
    (out/"SHA256SUMS.txt").write_text("".join(f'{e["sha256"]}  {e["name"]}\n' for e in files.values()))
    (out/"bundle-manifest.json").write_text(json.dumps({"source":SOURCE,"packaging_source":request["packaging_sha"],"request_commit":request["request_sha"],
      "candidate":VERSION,"android_version_code":15,"android_signer_sha256":CERT,
      "channel":"manual-preview-not-public-update","files":files,
      "feature_support":{"service_routing":["server","windows","linux","android"],
                         "chrome":"1.0.4 companion functionality repackaged; no per-service routing selector"}},indent=2)+"\n")
    (out/"PREVIEW.txt").write_text("AUTHORIZED TEST CANDIDATE ONLY. No production deployment or auto-update publication. "
      "Per-service selection preview: Bridge, Windows, Linux and Android. Chrome has 1.0.4 companion functionality only (same package version, no per-service routing selector). " 
      "Actual Shecan/provider, Worker/CDN origin, PT runtime, Chrome/Android direct and backend proof remain unverified. "
      "Routes, registration, actual providers, classic VPN daemons, Android/Chrome native device and visual GUI acceptance remain field checks. OpenVPN supports only an already-isolated local SOCKS sidecar; direct .ovpn startup is absent. See included documents.\n")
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
    p=argparse.ArgumentParser();mode=p.add_mutually_exclusive_group();mode.add_argument("--verify-request",action="store_true");mode.add_argument("--prepare",action="store_true");p.add_argument("--apk",type=Path);p.add_argument("--out",type=Path);p.add_argument("--build-tools",type=Path)
    a=p.parse_args()
    request=validate_request()
    if a.verify_request:
        print("Exact source, packaging and explicit approval validated.")
        return
    if a.prepare:
        overlay()
    else:
        if not (a.apk and a.out and a.build_tools):p.error("APK, output, SDK build-tools directory required")
        build(a.apk,a.out,a.build_tools,request)
if __name__=="__main__":main()
