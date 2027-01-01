"""Test the same C entry point invoked by both the app and its packet extension.
Run: python3 ios/Tests/test_profile.py   (requires POSIX C compiler).
"""
import base64, ctypes, os, pathlib, plistlib, subprocess, sys, tempfile, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT.parent))
from tapik_bridge.wireguard import client_conf

class ProfileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        path = pathlib.Path(cls.tmp.name) / "profile.so"
        subprocess.run(["cc", "-std=c99", "-Wall", "-Wextra", "-Werror", "-fPIC",
                        "-shared", str(ROOT / "lib/Profile.c"), "-o", str(path)], check=True)
        cls.parse = ctypes.CDLL(str(path)).tapik_profile_field
        cls.parse.argtypes = [ctypes.c_char_p,ctypes.c_size_t,ctypes.c_int,ctypes.c_void_p,ctypes.c_size_t]
        cls.parse.restype = ctypes.c_int
        # Synthetic public values; never use as keys. No network or provider is used.
        cls.sample = dict(private_key=base64.b64encode(bytes(range(32))).decode(),
            public_key=base64.b64encode(bytes(range(32,64))).decode(),
            address="10.22.0.2", dns="192.0.2.53", mtu=1420, port=51820, keepalive=25)
        cls.text = client_conf(cls.sample, "gw.example", "آزمایش")
    @classmethod
    def tearDownClass(cls): cls.tmp.cleanup()

    def field(self, text, n=6):
        raw = text.encode() if isinstance(text, str) else text
        buf = ctypes.create_string_buffer(256)
        ok = self.parse(raw, len(raw), n, buf, len(buf))
        self.assertTrue(ok or buf.value == b"")
        return buf.value.decode() if ok else None
    def test_exporter(self):
        for i, v in enumerate([self.sample["private_key"], "10.22.0.2/32", self.sample["dns"],
                "1420", self.sample["public_key"], "0.0.0.0/0, ::/0", "gw.example:51820", "25"]):
            self.assertEqual(self.field(self.text, i), v)
    def test_addresses(self):
        for h, expected in [("198.51.100.2", "198.51.100.2:51820"),
                           ("2001:db8::1", "[2001:db8::1]:51820")]:
            self.assertEqual(self.field(client_conf(self.sample,h)), expected)
    def test_no_keepalive_and_crlf(self):
        self.assertEqual(self.field(client_conf(dict(self.sample,keepalive=0),"gw.example").replace("\n","\r\n"),7), "")
    def test_invalid_profiles(self):
        invalid = [self.text + "[Peer]\n", self.text + "PostUp = forbidden",
            self.text + "Endpoint = extra.example:42", self.text.replace("[Interface]", "[Peer]"),
            self.text.replace("[Peer]", ""), self.text.replace("PublicKey", "PrivateKey"),
            self.text.replace("0.0.0.0/0, ::/0", "0.0.0.0/0"), self.text.replace("/32", "/0"),
            self.text.replace("1420", "1279"), self.text.replace("51820", "65536"),
            self.text.replace("gw.example", "-host"), self.text.replace("gw.example","127.999.0.1"),
            self.text.replace("gw.example","a..b"), self.text.replace("gw.example","YOUR-SERVER-ADDRESS"),
            self.text.replace("gw.example","name:pass@host"), self.text.replace("gw.example","host/dir"),
            self.text.replace(self.sample["private_key"], "A"*43+"="), self.text.replace("192.0.2.53","not-ip"),
            self.text.replace("25\n","25x\n"), self.text + "\0", self.text + "#"*17000, ""]
        for bad in invalid:
            with self.subTest(case=invalid.index(bad)): self.assertIsNone(self.field(bad))
    def test_storage_and_consent_contracts(self):
        ent = plistlib.loads((ROOT / "Profile.entitlements").read_bytes())
        self.assertEqual(ent["keychain-access-groups"], ["$(AppIdentifierPrefix)$(TAP_BUNDLE).profiles"])
        app = (ROOT / "App/TapikProfileApp.swift").read_text()
        ext = (ROOT / "Tunnel/PacketTunnelProvider.swift").read_text()
        vault = (ROOT / "Shared/ProfileVault.swift").read_text()
        self.assertIn("kSecAttrAccessibleWhenUnlockedThisDeviceOnly", vault)
        self.assertIn("kSecAttrSynchronizable as String: false", vault)
        self.assertIn("try ProfileVault.read()", ext)
        self.assertIn("isOnDemandEnabled = false", app)
        self.assertIn("startVPNTunnel()", app)
        for word in ("startTunnel(options:", "providerConfiguration =", "URLSession", "UserDefaults", "UIPasteboard", "print("):
            self.assertNotIn(word, app)

if __name__ == "__main__": unittest.main(verbosity=2)
