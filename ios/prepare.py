"""Fetch only the reviewed WG revision; create a disposable vendor tree, then generate Xcode project."""
import pathlib
import subprocess

ROOT = pathlib.Path(__file__).resolve().parent
REV = "2fec12a6e1f6e3460b6ee483aa00ad29cddadab1"
URL = "https://github.com/WireGuard/wireguard-apple.git"

def main():
    vendor = ROOT / "vendor" / "wireguard-apple"
    if vendor.exists():
        raise SystemExit("Vendor directory already exists. Move it aside before preparing again.")
    vendor.mkdir(parents=True)
    def run(*cmd):
        return subprocess.check_output(cmd, cwd=vendor, text=True)
    run("git", "init", "-q")
    run("git", "fetch", "--depth=1", URL, REV)
    run("git", "checkout", "--detach", "FETCH_HEAD")
    if run("git", "rev-parse", "HEAD").strip() != REV:
        raise SystemExit("WireGuard revision mismatch")
    manifest = vendor / "Package.swift"
    contents = manifest.read_text()
    if not contents.startswith("// swift-tools-version:5.3"):
        raise SystemExit("Unexpected manifest header")
    manifest.write_text(contents.replace("// swift-tools-version:5.3", "// swift-tools-version:5.5", 1))
    header = vendor / "Sources/WireGuardKitC/WireGuardKitC.h"
    header.write_text("#include <sys/types.h>\n" + header.read_text())
    (ROOT / "Generated").mkdir(exist_ok=True)
    subprocess.run(["xcodegen", "generate"], cwd=ROOT, check=True)

if __name__ == "__main__":
    main()
