"""VLESS+Reality / Hysteria2 engine (roadmap phase 12): settings, keys, config, links, and (with
SINGBOX_TEST_BINARY) a real sing-box server + client carrying traffic into a stand-in for the Bridge's
internal SOCKS5 port."""
import base64
import json
import os
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path

from tapik_bridge import engine as en
from tapik_bridge import inbounds
from tapik_bridge.links import link_to_outbound

CORE = os.environ.get("SINGBOX_TEST_BINARY", "")
CFG = {"port": 8443, "users": [{"name": "alice", "password": "pw-1"}]}


class SettingsTest(unittest.TestCase):
    def test_defaults_off(self):
        s = en.settings({"port": 443})
        self.assertFalse(s["reality"]["enabled"] or s["hysteria2"]["enabled"])
        self.assertEqual((s["reality"]["port"], s["hysteria2"]["port"]), (2053, 443))   # hy2: Bridge port, UDP

    def test_validation(self):
        for bad in ({"reality": {"port": 70000}}, {"reality": {"sni": "a b"}}, {"reality": {"sni": ""}},
                    {"reality": {"enabled": True, "port": 8443}}):
            with self.assertRaises(ValueError, msg=str(bad)):
                en.settings({"port": 8443, "engine": bad})

    def test_keys(self):
        priv, pub = en.reality_keypair()
        for k in (priv, pub):
            self.assertNotIn("=", k)
            self.assertEqual(len(base64.urlsafe_b64decode(k + "=")), 32)
        state = {}
        self.assertTrue(en.ensure_state(state))
        self.assertEqual(len(state["short_id"]), 16)
        self.assertFalse(en.ensure_state(state))
        self.assertEqual(en.ENGINE_PORT, inbounds.ENGINE_PORT)


class ConfigTest(unittest.TestCase):
    def setUp(self):
        self.state = {}
        en.ensure_state(self.state)
        self.cfg = dict(CFG, engine={"reality": {"enabled": True}, "hysteria2": {"enabled": True, "obfs": True}})

    def test_build_config(self):
        eng = en.settings(self.cfg)
        cfg = en.build_config(eng, self.state, [("alice", "pw-1", ""), ("bob", "pw-2", "")], 40000,
                              {"alice": "t1", "bob": "t2"}, "/c.pem", "/k.pem")
        tags = [i["tag"] for i in cfg["inbounds"]]
        self.assertEqual(tags, ["reality-in", "hysteria2-in"])
        reality = cfg["inbounds"][0]
        self.assertEqual(reality["users"][0]["flow"], "xtls-rprx-vision")
        self.assertEqual(reality["tls"]["reality"]["short_id"], [self.state["short_id"]])
        self.assertEqual(cfg["inbounds"][1]["obfs"]["type"], "salamander")
        socks = [o for o in cfg["outbounds"] if o["type"] == "socks"]
        self.assertEqual({o["username"] for o in socks},
                         {"reality/alice", "hysteria2/alice", "reality/bob", "hysteria2/bob"})
        self.assertTrue(all(o["server"] == "127.0.0.1" and o["server_port"] == 40000 for o in socks))
        self.assertEqual(cfg["route"]["rules"][-1], {"action": "reject"})          # nothing leaves unaccounted
        rule = cfg["route"]["rules"][0]
        self.assertEqual((rule["inbound"], rule["auth_user"]), (["reality-in"], ["alice"]))

    def test_links_round_trip(self):
        links = en.user_links(self.cfg, CFG["users"][0], "203.0.113.9", self.state)
        r = link_to_outbound(links["reality"])
        self.assertEqual((r["type"], r["server_port"], r["flow"]), ("vless", 2053, "xtls-rprx-vision"))
        self.assertEqual(r["tls"]["reality"]["public_key"], self.state["reality_public"])
        self.assertEqual(r["tls"]["server_name"], "www.microsoft.com")
        self.assertEqual(r["uuid"], en.vless_uuid("alice", "pw-1"))
        h = link_to_outbound(links["hysteria2"])
        self.assertEqual((h["type"], h["server_port"], h["password"]), ("hysteria2", 8443, "pw-1"))
        self.assertTrue(h["tls"]["insecure"])
        self.assertEqual(h["obfs"], {"type": "salamander", "password": self.state["obfs_password"]})
        both = inbounds.user_links(self.cfg, CFG["users"][0], "203.0.113.9", self.state)
        self.assertIn("reality", both)
        self.assertIn("vless", both)
        self.assertNotIn("reality", inbounds.user_links(self.cfg, CFG["users"][0], "203.0.113.9"))
        off = dict(CFG, engine={})
        self.assertEqual(en.user_links(off, CFG["users"][0], "203.0.113.9", self.state), {})

    def test_firewall_rules(self):
        self.assertEqual(en.firewall_rules(en.settings(self.cfg)), [("tcp", 2053, "Reality"), ("udp", 8443, "Hysteria2")])


class BridgeSideTest(unittest.IsolatedAsyncioTestCase):
    """The engine's SOCKS5 connections are accepted by the real Bridge only with the engine token."""

    async def asyncSetUp(self):
        import asyncio
        from tapik_bridge.server import BridgeServer
        self.tmp = tempfile.TemporaryDirectory()
        self.s = BridgeServer(str(Path(self.tmp.name) / "config.json"))
        self.s.apply_config({"allow_private": True, "users": [{"name": "test", "password": "pw"}]})

        async def echo(r, w):
            try:
                while data := await r.read(65536):
                    w.write(data)
                    await w.drain()
            finally:
                w.close()
        self.echo = await asyncio.start_server(echo, "127.0.0.1", 0)
        self.target = self.echo.sockets[0].getsockname()[1]
        self.s.engine.tokens = {"test": "tok"}
        self.listener = await asyncio.start_server(self.s.engine._handle, "127.0.0.1", 0)
        self.port = self.listener.sockets[0].getsockname()[1]

    async def asyncTearDown(self):
        self.listener.close()
        self.echo.close()
        self.tmp.cleanup()

    async def socks(self, user, password):
        import asyncio
        r, w = await asyncio.open_connection("127.0.0.1", self.port)
        try:
            w.write(b"\x05\x01\x02")
            await w.drain()
            assert await r.readexactly(2) == b"\x05\x02"
            u, p = user.encode(), password.encode()
            w.write(b"\x01" + bytes([len(u)]) + u + bytes([len(p)]) + p)
            await w.drain()
            if await r.readexactly(2) != b"\x01\x00":
                return None
            w.write(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", self.target))
            await w.drain()
            reply = await r.readexactly(10)
            if reply[1] != 0:
                return None
            w.write(b"ping")
            await w.drain()
            return await asyncio.wait_for(r.readexactly(4), 5)
        finally:
            w.close()

    async def test_token_and_protocol(self):
        self.assertEqual(await self.socks("reality/test", "tok"), b"ping")
        self.assertEqual(await self.socks("hysteria2/test", "tok"), b"ping")
        self.assertIsNone(await self.socks("reality/test", "pw"))          # the user's password is not enough
        self.assertIsNone(await self.socks("other/test", "tok"))
        self.assertIsNone(await self.socks("test", "tok"))


class FakeInternalSocks(threading.Thread):
    """Stands in for the Bridge's internal SOCKS5: checks the engine's token, echoes the payload back."""

    def __init__(self, tokens):
        super().__init__(daemon=True)
        self.tokens, self.seen = tokens, []
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]

    def run(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self.serve, args=(conn,), daemon=True).start()

    def serve(self, conn):
        def exact(n):
            data = b""
            while len(data) < n:
                part = conn.recv(n - len(data))
                if not part:
                    raise OSError("closed")
                data += part
            return data
        with conn:
            try:
                head = exact(2)
                exact(head[1])
                conn.sendall(b"\x05\x02")
                exact(1)
                name = exact(exact(1)[0]).decode()
                password = exact(exact(1)[0]).decode()
                proto, _, user = name.partition("/")
                if self.tokens.get(user) != password:
                    conn.sendall(b"\x01\x01")
                    return
                conn.sendall(b"\x01\x00")
                req = exact(4)
                if req[3] == 3:
                    host = exact(exact(1)[0]).decode()
                elif req[3] == 1:
                    host = socket.inet_ntoa(exact(4))
                else:
                    host = socket.inet_ntop(socket.AF_INET6, exact(16))
                port = struct.unpack("!H", exact(2))[0]
                self.seen.append((proto, user, host, port))
                conn.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
                while True:
                    data = conn.recv(4096)
                    if not data:
                        return
                    conn.sendall(data)
            except OSError:
                return


def free_port(kind=socket.SOCK_STREAM):
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@unittest.skipUnless(CORE and os.path.isfile(CORE), "SINGBOX_TEST_BINARY is not available")
class RealEngine(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.procs = []
        self.logs = []

    def tearDown(self):
        for p in self.procs:
            p.terminate()
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()
        for log in self.logs:
            log.close()
        self.tmp.cleanup()

    def run_singbox(self, cfg, name):
        path = Path(self.tmp.name) / f"{name}.json"
        path.write_text(json.dumps(cfg))
        check = subprocess.run([CORE, "check", "-c", str(path)], capture_output=True, text=True)
        self.assertEqual(check.returncode, 0, check.stdout + check.stderr)
        log = open(Path(self.tmp.name) / f"{name}.log", "w")
        self.logs.append(log)
        self.procs.append(subprocess.Popen([CORE, "run", "-c", str(path)], stdout=log, stderr=log))

    def tls13_target(self, cert, key):
        """Local TLS 1.3 site that Reality borrows its handshake from (no internet needed)."""
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.set_alpn_protocols(["h2", "http/1.1"])
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        sock.listen(16)

        def loop():
            while True:
                try:
                    conn, _ = sock.accept()
                except OSError:
                    return

                def one(c=conn):
                    try:
                        with ctx.wrap_socket(c, server_side=True) as t:
                            t.recv(1)
                    except (OSError, ssl.SSLError):
                        pass
                threading.Thread(target=one, daemon=True).start()
        threading.Thread(target=loop, daemon=True).start()
        self.addCleanup(sock.close)
        return sock.getsockname()[1]

    def through(self, socks_port, payload=b"hello-engine"):
        deadline = time.time() + 15
        last = None
        while time.time() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", socks_port), timeout=5) as s:
                    s.sendall(b"\x05\x01\x00")
                    assert s.recv(2) == b"\x05\x00"
                    host = b"echo.test"
                    s.sendall(b"\x05\x01\x00\x03" + bytes([len(host)]) + host + struct.pack("!H", 80))
                    reply = s.recv(10)
                    if len(reply) < 2 or reply[1] != 0:
                        raise OSError(f"connect refused {reply!r}")
                    s.sendall(payload)
                    got = b""
                    while len(got) < len(payload):
                        part = s.recv(4096)
                        if not part:
                            break
                        got += part
                    if got == payload:
                        return True
                    raise OSError(f"got {got!r}")
            except (OSError, AssertionError) as error:
                last = error
                time.sleep(0.5)
        self.fail(f"no traffic through the engine: {last}")

    def test_reality_and_hysteria2_end_to_end(self):
        from tapik_bridge.server import generate_cert
        cert, key = os.path.join(self.tmp.name, "c.pem"), os.path.join(self.tmp.name, "k.pem")
        generate_cert(cert, key, "tapik.bridge")
        target = self.tls13_target(cert, key)
        tokens = {"alice": "token-a"}
        fake = FakeInternalSocks(tokens)
        fake.start()
        self.addCleanup(fake.sock.close)
        state = {}
        en.ensure_state(state)
        rport, hport = free_port(), free_port(socket.SOCK_DGRAM)
        cfg = dict(CFG, engine={"reality": {"enabled": True, "port": rport, "sni": "tapik.bridge"},
                                "hysteria2": {"enabled": True, "port": hport, "obfs": True}})
        server = en.build_config(en.settings(cfg), state, [("alice", "pw-1", "")], fake.port, tokens, cert, key)
        server["inbounds"][0]["listen"] = "127.0.0.1"
        server["inbounds"][1]["listen"] = "127.0.0.1"
        server["inbounds"][0]["tls"]["reality"]["handshake"] = {"server": "127.0.0.1", "server_port": target}
        self.run_singbox(server, "server")
        links = en.user_links(cfg, CFG["users"][0], "127.0.0.1", state)
        for kind in ("reality", "hysteria2"):
            out = link_to_outbound(links[kind])
            cport = free_port()
            client = {"log": {"level": "warn"},
                      "inbounds": [{"type": "mixed", "listen": "127.0.0.1", "listen_port": cport}],
                      "outbounds": [out], "route": {"final": "proxy"}}
            self.run_singbox(client, f"client-{kind}")
            self.through(cport)
        self.assertIn(("reality", "alice", "echo.test", 80), fake.seen)
        self.assertIn(("hysteria2", "alice", "echo.test", 80), fake.seen)


if __name__ == "__main__":
    unittest.main()
