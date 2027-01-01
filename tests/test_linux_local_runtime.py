"""Independent Linux GUI controller: local-only actual SOCKS fixture; optional Tk smoke."""
import asyncio
import contextlib
import os
import time
import unittest
from unittest.mock import Mock,patch

from tapik_bridge.linux_gui_control import Commands,GuiError
from tapik_bridge.linux_runtime_dialog import parse_port
from tapik_bridge.linux_runtime_session import LinuxLocalRuntimeSession
from tapik_bridge.local_runtime_proxy import Endpoint,RuntimeProxyError
from tapik_bridge.protocol import encode_address,read_socks_address

class ControllerTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.seen=[]
        self.runtime_writers=set()
        self.runtime=await asyncio.start_server(self.echo_runtime,"127.0.0.1",0)
        self.runtime_port=self.runtime.sockets[0].getsockname()[1]
        self.runner=Mock(side_effect=AssertionError("no system command allowed"))
        self.commands=Commands(run=self.runner)
        self.bridge=Mock()
        self.commands.proxy=self.bridge

    async def asyncTearDown(self):
        await asyncio.to_thread(self.commands.close_local_runtime)
        self.runtime.close()
        for writer in self.runtime_writers.copy():
            writer.close()
        await self.runtime.wait_closed()
        self.runner.assert_not_called()
        self.bridge.stop.assert_not_called()

    async def echo_runtime(self,reader,writer):
        self.runtime_writers.add(writer)
        try:
            if await reader.readexactly(3)!=b"\x05\x01\x00": return
            writer.write(b"\x05\x00");await writer.drain()
            if await reader.readexactly(3)!=b"\x05\x01\x00": return
            host,port=await read_socks_address(reader)
            self.seen.append((host,port))
            writer.write(b"\x05\x00\x00"+encode_address("0.0.0.0",0));await writer.drain()
            while data:=await reader.read(4096):
                writer.write(data);await writer.drain()
        except (OSError,asyncio.IncompleteReadError): pass
        finally:
            writer.close();self.runtime_writers.discard(writer)

    async def app(self,endpoint):
        r,w=await asyncio.open_connection(endpoint.host,endpoint.port)
        w.write(b"\x05\x01\x02");await w.drain()
        self.assertEqual(await r.readexactly(2),b"\x05\x02")
        u,p=endpoint.username.encode(),endpoint.password.encode()
        w.write(bytes([1,len(u)])+u+bytes([len(p)])+p);await w.drain()
        self.assertEqual(await r.readexactly(2),b"\x01\x00")
        w.write(b"\x05\x01\x00"+encode_address("www.example.com",443));await w.drain()
        self.assertEqual(await r.readexactly(10),b"\x05\x00\x00\x01"+b"\x00"*6)
        return r,w

    async def test_actual_runtime_controller_separate_from_bridge_and_stop(self):
        endpoint=await asyncio.to_thread(self.commands.start_local_runtime,self.runtime_port,confirmed=True)
        self.assertIs(self.commands.local_runtime_endpoint(),endpoint)
        self.assertEqual(endpoint.host,"127.0.0.1")
        self.assertNotIn(endpoint.password,repr(endpoint))
        self.assertIs(self.commands.proxy,self.bridge)
        self.assertEqual(self.seen,[])
        with self.assertRaises(GuiError):
            await asyncio.to_thread(self.commands.start_local_runtime,self.runtime_port,confirmed=True)
        r,w=await self.app(endpoint)
        try:
            w.write(b"fixture");await w.drain()
            self.assertEqual(await asyncio.wait_for(r.readexactly(7),2),b"fixture")
            status=await asyncio.to_thread(self.commands.stop_local_runtime)
            self.assertIsNone(self.commands.local_runtime_endpoint())
            self.assertNotIn(endpoint.password,status)
            self.assertIs(self.commands.proxy,self.bridge)
            self.assertEqual(await asyncio.wait_for(r.read(1),2),b"")
            with self.assertRaises(OSError): await asyncio.open_connection(endpoint.host,endpoint.port)
        finally:
            w.close();await w.wait_closed()
        next_endpoint=await asyncio.to_thread(self.commands.start_local_runtime,self.runtime_port,confirmed=True)
        self.assertNotEqual(next_endpoint.password,endpoint.password)
        await asyncio.to_thread(self.commands.stop_local_runtime)

    async def test_consent_validation_unavailable_and_permanent_close(self):
        for bad in (True,0,65536,"1080"):
            with self.assertRaises(GuiError):
                await asyncio.to_thread(self.commands.start_local_runtime,bad,confirmed=True)
        with self.assertRaises(GuiError):
            await asyncio.to_thread(self.commands.start_local_runtime,self.runtime_port,confirmed=False)
        self.assertIsNone(self.commands.local_runtime_endpoint())
        self.runtime.close();await self.runtime.wait_closed()
        with self.assertRaises(GuiError):
            await asyncio.to_thread(self.commands.start_local_runtime,self.runtime_port,confirmed=True)
        self.assertIsNone(self.commands.local_runtime_endpoint())
        await asyncio.to_thread(self.commands.close_local_runtime)
        with self.assertRaises(GuiError):
            await asyncio.to_thread(self.commands.start_local_runtime,self.runtime_port,confirmed=True)

    async def test_stop_cancels_pending_probe(self):
        started=asyncio.Event()
        async def delayed(r,w):
            self.runtime_writers.add(w)
            try:
                await r.readexactly(3)
                started.set()
                await r.read()
            finally:
                w.close();self.runtime_writers.discard(w)
        server=await asyncio.start_server(delayed,"127.0.0.1",0)
        sess=LinuxLocalRuntimeSession()
        try:
            pending=asyncio.create_task(asyncio.to_thread(sess.start,server.sockets[0].getsockname()[1],confirmed=True))
            await asyncio.wait_for(started.wait(),2)
            await asyncio.wait_for(asyncio.to_thread(sess.stop),3)
            with self.assertRaises(RuntimeProxyError): await pending
            self.assertIsNone(sess.endpoint)
        finally:
            await asyncio.to_thread(sess.close)
            server.close();await server.wait_closed()

class DialogState(unittest.TestCase):
    def test_port_validation(self):
        self.assertEqual(parse_port("10808"),10808)
        for value in ("","0","65536"," 10808","10808 ","1080.5","localhost:1080","۸۰۰۰"):
            with self.assertRaises(GuiError): parse_port(value)

    def test_tk_consent_credentials_and_stop_if_display_available(self):
        if not os.environ.get("DISPLAY"):
            self.skipTest("Tk runtime dialog smoke requires DISPLAY")
        import tkinter as tk
        from tkinter import ttk
        from tapik_bridge.linux_runtime_dialog import open_runtime_dialog
        root=tk.Tk()
        current=[None]
        ep=Endpoint("127.0.0.1",34567,"fixture-user","fixture-password")
        commands=Mock()
        commands.local_runtime_endpoint.side_effect=lambda:current[0]
        def start(port,confirmed):
            self.assertEqual((port,confirmed),(10808,True))
            current[0]=ep;return ep
        def stop():
            current[0]=None;return "Stopped."
        commands.start_local_runtime.side_effect=start
        commands.stop_local_runtime.side_effect=stop
        def walk(w):
            yield w
            for child in w.winfo_children():yield from walk(child)
        try:
            window=open_runtime_dialog(root,commands);root.update()
            def button(title): return next(w for w in walk(window) if isinstance(w,ttk.Button) and w.cget("text")==title)
            with patch("tkinter.messagebox.askyesno",return_value=False):
                button("Start local runtime app proxy").invoke()
            commands.start_local_runtime.assert_not_called()
            with patch("tkinter.messagebox.askyesno",return_value=True):
                button("Start local runtime app proxy").invoke()
            deadline=time.monotonic()+2
            while time.monotonic()<deadline:
                root.update()
                if any(isinstance(w,ttk.Entry) and w.get()=="fixture-password" for w in walk(window)):break
                time.sleep(.01)
            entry=next(w for w in walk(window) if isinstance(w,ttk.Entry) and w.get()=="fixture-password")
            self.assertEqual(entry.cget("show"),"*")
            button("Stop local runtime app proxy").invoke()
            deadline=time.monotonic()+2
            while time.monotonic()<deadline:
                root.update()
                if entry.get()=="": break
                time.sleep(.01)
            self.assertEqual(entry.get(),"")
            commands.stop_local_runtime.assert_called_once()
        finally:
            root.destroy()
