"""QR encoder (phase 13): known matrices (made with the python-qrcode package, same version and mask),
capacity limits, text/SVG output and the admin --qr options."""
import hashlib
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tapik_bridge import qr  # noqa: E402


def digest(matrix):
    return hashlib.sha256("\n".join("".join("1" if c else "0" for c in row) for row in matrix).encode()).hexdigest()[:16]


VECTORS = [
    ("hello", "M", 0, 1, "52a7aa67e7296ede"),
    ("vless://abc@1.2.3.4:443?x=1#t" * 3, "Q", 3, 8, "18d3c457c70005ef"),
    ("[Interface]\nPrivateKey = x\n" * 20, "L", 5, 16, "a5267190ec5551ee"),
    ("0123456789" * 120, "H", 6, 39, "4a5a141a06f04f84"),
    ("z" * 2953, "L", 7, 40, "54509303b2b413de"),
]


class EncoderTest(unittest.TestCase):
    def test_known_matrices(self):
        for data, ecl, mask, version, want in VECTORS:
            m = qr.encode(data, ecl=ecl, mask=mask, boost=False)
            self.assertEqual(len(m), version * 4 + 17, (ecl, version))
            self.assertEqual(digest(m), want, (ecl, version, mask))

    def test_matches_python_qrcode_when_installed(self):
        try:
            import qrcode
            from qrcode import constants, util
        except ImportError:
            self.skipTest("qrcode package not installed")
        levels = {"L": constants.ERROR_CORRECT_L, "M": constants.ERROR_CORRECT_M,
                  "Q": constants.ERROR_CORRECT_Q, "H": constants.ERROR_CORRECT_H}
        for data in (b"a", b"hysteria2://u:p@5.6.7.8:443?obfs=salamander#x", bytes(range(256)) * 2):
            for ecl in "LMQH":
                for mask in range(8):
                    mine = qr.encode(data, ecl=ecl, mask=mask, boost=False)
                    ref = qrcode.QRCode(version=(len(mine) - 17) // 4, error_correction=levels[ecl], border=0,
                                        mask_pattern=mask)
                    ref.add_data(util.QRData(data, mode=util.MODE_8BIT_BYTE))
                    ref.make(fit=False)
                    self.assertEqual(ref.get_matrix(), mine, (ecl, mask, len(data)))

    def test_auto_mask_and_boost(self):
        m = qr.encode("hello")          # fits version 1 with H, so the level is raised to H
        self.assertEqual(len(m), 21)
        # format bits next to the top-left finder: level H (10) -> after the 0x5412 xor the first bit is 0
        self.assertEqual(m, qr.encode("hello", ecl="H"))

    def test_limits(self):
        self.assertTrue(qr.fits("x" * 2953))
        self.assertFalse(qr.fits("x" * 2954))
        with self.assertRaises(qr.QrError):
            qr.encode("x" * 3000)
        with self.assertRaises(qr.QrError):
            qr.encode("x", ecl="Z")
        self.assertEqual(len(qr.encode("آ" * 10)), 21 + 4)   # UTF-8 bytes: 20 bytes -> version 2 at M

    def test_text_and_svg(self):
        m = qr.encode("hi", ecl="L")
        n = len(m)
        dark_term = qr.to_text(m, border=2).splitlines()
        self.assertEqual(len(dark_term), (n + 4 + 1) // 2)
        self.assertTrue(all(len(line) == n + 4 for line in dark_term))
        self.assertEqual(dark_term[0], "\u2588" * (n + 4))       # quiet zone drawn light on a dark terminal
        light_term = qr.to_text(m, border=2, dark_terminal=False).splitlines()
        self.assertEqual(light_term[0], " " * (n + 4))
        svg = qr.to_svg(m, scale=4, border=4)
        self.assertTrue(svg.startswith("<svg"))
        self.assertIn(f'width="{(n + 8) * 4}"', svg)
        self.assertEqual(svg.count("h4v4"), sum(map(sum, m)))


class AdminTest(unittest.TestCase):
    def test_links_qr(self):
        from tapik_bridge import admin
        with tempfile.TemporaryDirectory() as d:
            cfg = os.path.join(d, "bridge_server.json")
            with patch("builtins.print"):
                admin.main(["--config", cfg, "init"])
                admin.main(["--config", cfg, "add", "ali"])
            prefix = os.path.join(d, "ali")
            with patch("builtins.print") as out:
                admin.main(["--config", cfg, "links", "ali", "--host", "5.6.7.8", "--qr", "--qr-file", prefix])
            printed = "\n".join(str(c.args[0]) for c in out.call_args_list if c.args)
            self.assertIn("\u2588", printed)
            svgs = [f for f in os.listdir(d) if f.startswith("ali-") and f.endswith(".svg")]
            self.assertTrue(svgs)


if __name__ == "__main__":
    unittest.main()
