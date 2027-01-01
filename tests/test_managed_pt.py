import dataclasses
import hashlib
import os
import pathlib
import socket
import sys
import tempfile
import time
import unittest
from unittest import mock

from tapik_bridge import managed_pt as pt


# Synthetic managed helper; no real provider, no external destination connection.
CLIENT = r'''
import os, socket, sys
assert os.environ["TOR_PT_MANAGED_TRANSPORT_VER"] == "1"
assert os.environ["TOR_PT_EXIT_ON_STDIN_CLOSE"] == "1"
assert os.environ["TOR_PT_CLIENT_TRANSPORTS"] == "obfs4"
assert "TOR_PT_PROXY" not in os.environ and "TOR_PT_SERVER_TRANSPORTS" not in os.environ
assert "HTTP_PROXY" not in os.environ and "TAPIK_TEST_SECRET" not in os.environ
assert os.getcwd() == os.environ["TOR_PT_STATE_LOCATION"]
assert os.stat(os.getcwd()).st_mode & 0o777 == 0o700
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(("127.0.0.1", 0))
s.listen(1)
print("VERSION 1", flush=True)
print("CMETHOD obfs4 socks5 127.0.0.1:%d" % s.getsockname()[1], flush=True)
print("CMETHODS DONE", flush=True)
conn, _ = s.accept()
conn.settimeout(3)
def recvn(n):
    r = b""
    while len(r)<n:
        b=conn.recv(n-len(r))
        assert b
        r+=b
    return r
v, n, method = recvn(3)
assert (v,n) == (5,1) and method in (0,2)
conn.sendall(bytes((5,method)))
if method == 2:
    v, ul = recvn(2)
    u = recvn(ul); pl=recvn(1)[0]; p=recvn(pl)
    assert v==1 and u==b"cert=fixture\\=value;iat-mode=0" and p==b"\0"
    conn.sendall(b"\x01\x00")
assert recvn(10) == b"\x05\x01\x00\x01\xc0\x00\x02\x0a\x11\x5c"
# A SOCKS reply alone is NOT authenticated. We only exchange mock local bytes.
conn.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
assert recvn(8) == b"fixture?"
conn.sendall(b"fixture!")
conn.close(); s.close()
sys.stdin.buffer.read()
'''

SERVER = r'''
import os, sys
assert os.environ["TOR_PT_SERVER_TRANSPORTS"] == "webtunnel"
assert os.environ["TOR_PT_SERVER_BINDADDR"] == "webtunnel-127.0.0.1:4412"
assert os.environ["TOR_PT_ORPORT"] == "127.0.0.1:4413"
assert os.environ["TOR_PT_EXTENDED_SERVER_PORT"] == ""
assert "TOR_PT_CLIENT_TRANSPORTS" not in os.environ
assert os.environ["TOR_PT_SERVER_TRANSPORT_OPTIONS"] == "webtunnel:path=/fixture"
print("VERSION 1", flush=True)
print("SMETHOD webtunnel 127.0.0.1:4412 ARGS:path=/fixture,token=fixture==", flush=True)
print("SMETHODS DONE", flush=True)
sys.stdin.buffer.read()
'''


@unittest.skipUnless(sys.platform == "linux", "Linux proc-fd helper pilot")
class ManagedPTTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        self.sessions = []

    def tearDown(self):
        for s in self.sessions:
            s.close()
        self.tmp.cleanup()

    def profile(self, script=CLIENT, **kw):
        path = self.root / f"fixture-{len(list(self.root.iterdir()))}"
        path.write_text(f"#!{sys.executable}\n" + script)
        path.chmod(0o700)
        values = dict(transport="obfs4", role="client", executable=str(path),
                      sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
                      enabled=True, operator_authorized=True, peer=pt.Endpoint("192.0.2.10", 4444))
        values.update(kw)
        return pt.Profile(**values)

    def start(self, profile):
        s = pt.start(profile)
        self.sessions.append(s)
        return s

    def test_client_real_subprocess_socks_and_authentication_callback(self):
        with mock.patch.dict(os.environ, {"TOR_PT_PROXY":"socks5://invalid", "HTTP_PROXY":"invalid",
                                           "TAPIK_TEST_SECRET":"do-not-inherit"}):
            p = self.profile(arguments=(("cert","fixture=value"),("iat-mode","0")))
            s = self.start(p)
        self.assertTrue(s.available)
        state = s._state.name
        seen = []
        def auth(sock, peer, deadline):
            seen.append(peer)
            self.assertLess(time.monotonic(), deadline)
            sock.sendall(b"fixture?")
            self.assertEqual(sock.recv(8), b"fixture!")
            return sock  # synthetic callback, not real Tapik TLS/HMAC verification
        stream = s.connect_authenticated(auth)
        self.assertEqual(seen, [p.peer])
        self.assertGreaterEqual(stream.fileno(), 0)
        with self.assertRaises(pt.PTError):
            s.connect_authenticated(auth)
        s.close()
        self.assertFalse(s.available)
        self.assertFalse(os.path.exists(state))
        self.assertEqual(stream.fileno(), -1)

    def test_client_refuses_missing_or_failed_inner_auth(self):
        s = self.start(self.profile())
        with self.assertRaises(pt.PTError):
            s.connect_authenticated(None)
        self.assertTrue(s.available)
        with self.assertRaisesRegex(pt.PTError, "^PT authenticated connection failed$"):
            s.connect_authenticated(lambda *_: None)
        self.assertFalse(s.available)

    def test_server_exact_loopback_inner_and_args(self):
        p = self.profile(SERVER, transport="webtunnel",role="server",peer=None,
                         bind=pt.Endpoint("127.0.0.1",4412),inner=pt.Endpoint("127.0.0.1",4413),
                         arguments=(("path","/fixture"),))
        s = self.start(p)
        self.assertEqual(s.server_capability(), (p.bind, (("path","/fixture"),("token","fixture=="))))
        self.assertNotIn("fixture", repr(p))
        with self.assertRaises(pt.PTError):
            s.connect_authenticated(lambda *_: self.fail("server never initiates client connection"))

    def test_fail_closed_ownership_and_executable_validation(self):
        p = self.profile()
        for changes in ({"enabled":False},{"operator_authorized":False},{"transport":"snowflake"},
                        {"transport":"unknown"},{"peer":None},{"executable":"relative"}):
            with self.assertRaises(pt.PTError):
                dataclasses.replace(p,**changes)
        with self.assertRaises(pt.PTError):
            pt.Endpoint("example.com",443)
        with self.assertRaises(pt.PTError):
            pt.Endpoint("0.0.0.0",443)
        with self.assertRaises(pt.PTError):
            pt.start(dataclasses.replace(p,sha256="0"*64))
        os.chmod(p.executable,0o777)
        with self.assertRaises(pt.PTError):
            pt.start(p)
        os.chmod(p.executable,0o700)
        link=self.root/"symlink"
        link.symlink_to(p.executable)
        with self.assertRaises(pt.PTError):
            pt.start(dataclasses.replace(p,executable=str(link)))
        with self.assertRaises(pt.PTError):
            self.profile(SERVER,role="server",peer=None,bind=pt.Endpoint("127.0.0.1",4412),
                         inner=pt.Endpoint("192.0.2.10",4413))

    def test_strict_startup_protocol(self):
        for text in (
            "CMETHOD obfs4 socks5 127.0.0.1:1111\nVERSION 1\nCMETHODS DONE\n",
            "VERSION 2\n",
            "VERSION 1\nCMETHOD obfs4 socks4 127.0.0.1:1111\nCMETHODS DONE\n",
            "VERSION 1\nCMETHOD obfs4 socks5 192.0.2.1:1111\nCMETHODS DONE\n",
            "VERSION 1\nCMETHOD webtunnel socks5 127.0.0.1:1111\nCMETHODS DONE\n",
            "VERSION 1\nCMETHODS DONE\n",
            "VERSION 1\nCMETHOD obfs4 socks5 127.0.0.1:1111\nCMETHOD obfs4 socks5 127.0.0.1:1111\nCMETHODS DONE\n",
            "VERSION 1\nENV-ERROR SENSITIVE-CHILD-DIAGNOSTIC\n",
            "VERSION 1\n"+("x"*2500)+"\n",
            "VERSION 1\n"+("UNKNOWN x\n"*200),
        ):
            script="import sys\nsys.stdout.write("+repr(text)+");sys.stdout.flush();sys.stdin.buffer.read()\n"
            with self.subTest(text=text[:35]):
                with self.assertRaises(pt.PTError) as error:
                    pt.start(self.profile(script))
                self.assertNotIn("SENSITIVE", str(error.exception))

    def test_startup_timeout_and_process_cleanup(self):
        p = self.profile("import time\ntime.sleep(60)\n")
        started=time.monotonic()
        with mock.patch.object(pt,"STARTUP_SECONDS",0.2):
            with self.assertRaises(pt.PTError):
                pt.start(p)
        self.assertLess(time.monotonic()-started,3)
        # Cleanup is verified separately for an established session and state.
        s=self.start(self.profile())
        pid=s._proc.pid
        state=s._state.name
        s.close()
        self.assertIsNotNone(s._proc.poll())
        self.assertFalse(os.path.exists(state))
        with self.assertRaises(ProcessLookupError):
            os.kill(pid,0)

    def test_runtime_error_invalidates_without_exposing_child_message(self):
        script = ("import sys,time\nprint('VERSION 1',flush=True)\n"
                  "print('CMETHOD obfs4 socks5 127.0.0.1:1111',flush=True)\n"
                  "print('CMETHODS DONE',flush=True)\ntime.sleep(.3)\n"
                  "print('ENV-ERROR SENSITIVE-CHILD-DIAGNOSTIC',flush=True)\nsys.stdin.buffer.read()\n")
        session=self.start(self.profile(script))
        until=time.monotonic()+2
        while session.available and time.monotonic()<until:
            time.sleep(.01)
        self.assertFalse(session.available)
        with self.assertRaisesRegex(pt.PTError,"^PT session unavailable or consumed$"):
            session.connect_authenticated(lambda *_: self.fail("unavailable helper cannot connect"))

    def test_server_mismatched_bind_refuses(self):
        p=self.profile(SERVER,transport="webtunnel",role="server",peer=None,
                       bind=pt.Endpoint("127.0.0.1",4412),inner=pt.Endpoint("127.0.0.1",4413),
                       arguments=(("path","/fixture"),))
        path=pathlib.Path(p.executable)
        path.write_text(path.read_text().replace("SMETHOD webtunnel 127.0.0.1:4412","SMETHOD webtunnel 127.0.0.1:4414"))
        with self.assertRaisesRegex(pt.PTError,"^PT server listener differs from authorization$"):
            pt.start(dataclasses.replace(p,sha256=hashlib.sha256(path.read_bytes()).hexdigest()))

    def test_pt_auth_length_and_escape(self):
        self.assertEqual(pt._client_auth((("key","a;b=c\\d"),)), (b"key=a\\;b\\=c\\\\d",b"\0"))
        with self.assertRaises(pt.PTError):
            self.profile(arguments=(("duplicate","a"),("duplicate","b")))
        with self.assertRaises(pt.PTError):
            self.profile(arguments=(("a","x"*250),("b","x"*250),("c","x"*250)))


if __name__ == "__main__":
    unittest.main()
