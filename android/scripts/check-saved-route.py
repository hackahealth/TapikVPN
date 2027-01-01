import re, subprocess, time, xml.etree.ElementTree as ET

def adb(*args):
    return subprocess.check_output(["adb", *args], text=True, stderr=subprocess.STDOUT)

def wait_node(predicate):
    for _ in range(4):
        try:
            adb("shell", "uiautomator", "dump", "/sdcard/tapik-route-smoke.xml")
            root = ET.fromstring(adb("shell", "cat", "/sdcard/tapik-route-smoke.xml"))
            for node in root.iter("node"):
                if predicate(node.attrib):
                    return node.attrib
        except (ET.ParseError, subprocess.CalledProcessError):
            pass
        time.sleep(1)
    raise AssertionError("Expected route chooser UI node missing")

def tap(node):
    x1, y1, x2, y2 = map(int, re.findall(r"\d+", node["bounds"]))
    assert x2 > x1 and y2 > y1
    adb("shell", "input", "tap", str((x1 + x2)//2), str((y1 + y2)//2))

tap(wait_node(lambda n: n.get("content-desc") == "More options"))
tap(wait_node(lambda n: n.get("text") == "Choose saved route"))
wait_node(lambda n: "No supported saved Tapik Bridge or Tor profile" in n.get("text", ""))
wait_node(lambda n: "Direct Smart DNS without a Bridge is not implemented on Android" in n.get("text", ""))
adb("shell", "input", "keyevent", "KEYCODE_BACK")
wait_node(lambda n: n.get("text") == "Disconnected")
print("Saved-route chooser safely refuses a fresh install with no supported profile")
