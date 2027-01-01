"""Emulator UI smoke: offline previews, private rejection and declined consent only.

No profile is created, no authorized probe action is accepted, and the test uses
reserved .example fixture domains rather than any real target.
"""
import argparse
import re
import subprocess
import time
import xml.etree.ElementTree as ET
from pathlib import Path

PACKAGE = "com.tapik.vpn"
DUMP = "/sdcard/tapik-target-diag-smoke.xml"
ID = PACKAGE + ":id/target_diag_"


def adb(*args, binary=False):
    return subprocess.check_output(["adb", *args], text=not binary, stderr=subprocess.STDOUT, timeout=25)


def wait_node(predicate, *, swipe=False):
    for i in range(7):
        try:
            adb("shell", "uiautomator", "dump", DUMP)
            root = ET.fromstring(adb("shell", "cat", DUMP))
            for node in root.iter("node"):
                row = node.attrib
                if predicate(row):
                    coords = re.findall(r"\d+", row.get("bounds", ""))
                    if len(coords) == 4:
                        x1, y1, x2, y2 = map(int, coords)
                        if x2 > x1 and y2 > y1:
                            return row
        except (ET.ParseError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
            pass
        if swipe and i >= 1:
            size = adb("shell", "wm", "size")
            width, height = map(int, re.findall(r"(\d+)x(\d+)", size)[-1])
            low, high = height*3//4, height//3
            start, end = (low, high) if i % 2 else (high, low)
            adb("shell", "input", "swipe", str(width//2), str(start),
                str(width//2), str(end), "300")
        time.sleep(.6)
    raise AssertionError("Expected diagnostics UI node missing")


def resource(name, **kwargs):
    return wait_node(lambda n: n.get("resource-id") == ID + name, **kwargs)


def tap(node):
    x1, y1, x2, y2 = map(int, re.findall(r"\d+", node["bounds"]))
    adb("shell", "input", "tap", str((x1+x2)//2), str((y1+y2)//2))


def change_target(value):
    tap(resource("input", swipe=True))
    adb("shell", "input", "keyevent", "KEYCODE_MOVE_END")
    adb("shell", "input", "keyevent", *(["KEYCODE_DEL"] * 40))
    adb("shell", "input", "text", value)
    ime = adb("shell", "dumpsys", "input_method")
    if re.search(r"(?:mInputShown|mIsInputViewShown)=true", ime):
        adb("shell", "input", "keyevent", "KEYCODE_BACK")
    assert resource("input", swipe=True).get("text") == value


def output_contains(*parts):
    out = wait_node(lambda n: n.get("resource-id") == ID + "output" and
                    all(part in n.get("text", "") for part in parts), swipe=True)
    assert "fixture.example" not in out.get("text", "")
    assert "localhost" not in out.get("text", "")
    return out


def decline_consent():
    tap(resource("probe_button", swipe=True))
    wait_node(lambda n: "authorized to test this endpoint" in n.get("text", ""))
    tap(wait_node(lambda n: n.get("resource-id") == "android:id/button2"))
    output_contains("Preview only", "Not measured")
    assert resource("cancel_button", swipe=True).get("enabled") == "false"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--screenshot", type=Path)
    args = parser.parse_args()

    # Previous route smoke leaves a freshly installed, disconnected app.
    wait_node(lambda n: n.get("text") == "Disconnected")
    tap(wait_node(lambda n: n.get("content-desc") == "More options"))
    tap(wait_node(lambda n: n.get("text") == "Site / Config diagnostics"))
    resource("input")
    assert resource("probe_button", swipe=True).get("enabled") == "false"

    change_target("fixture.example")
    tap(resource("preview_button", swipe=True))
    output_contains("Preview only (no network activity)", "DNS: Not measured",
                           "TCP: Not measured", "TLS: Not measured", "HTTP: Not measured")
    assert resource("probe_button", swipe=True).get("enabled") == "true"
    if args.screenshot:
        args.screenshot.write_bytes(adb("exec-out", "screencap", "-p", binary=True))
    decline_consent()

    # A changed target invalidates the previous preview; private/single-label is rejected.
    change_target("localhost")
    assert resource("probe_button", swipe=True).get("enabled") == "false"
    tap(resource("preview_button", swipe=True))
    output_contains("Invalid or unsupported public target", "No network activity")
    assert resource("probe_button", swipe=True).get("enabled") == "false"

    tap(resource("config_mode", swipe=True))
    change_target("fixture.example")
    tap(resource("preview_button", swipe=True))
    output_contains("Preview only (no network activity)", "HTTP: Not applicable",
                    "Authenticated VPN, packet loss and application quality are not measured")
    assert resource("probe_button", swipe=True).get("enabled") == "true"
    decline_consent()

    adb("shell", "input", "keyevent", "KEYCODE_BACK")
    wait_node(lambda n: n.get("text") == "Disconnected")
    print("Diagnostics UI smoke: offline Site/Config previews, invalid target refusal and declined consent; no external probe/profile.")


if __name__ == "__main__":
    main()
