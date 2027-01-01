import asyncio
import json
import struct
import unittest

from tapik_bridge.chrome_dns_companion_contract import encode_frame, MAX_FRAME
from tapik_bridge.chrome_native_host import BridgeSession, OperatorPolicy, run_native_host


ORIGIN = "chrome-extension://" + "a"*32 + "/"
REQ = {"version":1,"action":"inspect_smart_dns","request_id":"1"*32,"mode":"on","port":18990}


class Client:
    def __init__(self):
        self._mux = object()
        self.connected = self.use_tls = self.use_mux = True
        self.smart_dns_mode = "on"
        self.account_info = {"smart_dns":{"version":1,"mode":"on","client_choice":True,"configured":True}}
        self.stopped = False

    async def stop_async(self):
        self.stopped = True


class Listener:
    stopped = False

    def evidence(self):
        return (18990, True, True)

    def stop(self):
        self.stopped = True

    async def wait_closed(self):
        pass


class Tests(unittest.IsolatedAsyncioTestCase):
    async def setup_channel(self, *, origin=ORIGIN, enabled=True, lease=5):
        self.client, self.listener = Client(), Listener()
        self.started = 0
        self.done = asyncio.Event()
        policy = OperatorPolicy(enabled, ORIGIN, "on", 18990, "localprofile01")

        async def factory(p):
            self.assertEqual(p, policy)
            self.started += 1
            return BridgeSession(self.client,self.client._mux,self.listener,p.mode)

        async def handle(r,w):
            try:
                await run_native_host(r,w,caller_origin=origin,policy=policy,
                                      start_session=factory,lease_seconds=lease)
            finally:
                self.done.set()

        self.server = await asyncio.start_server(handle,"127.0.0.1",0)
        self.r,self.w = await asyncio.open_connection("127.0.0.1",self.server.sockets[0].getsockname()[1])

    async def finish(self):
        self.w.close()
        try:
            await self.w.wait_closed()
        except ConnectionError:
            pass
        await asyncio.wait_for(self.done.wait(),3)
        self.server.close()
        await self.server.wait_closed()

    async def send(self, req=REQ):
        self.w.write(encode_frame(req))
        await self.w.drain()
        size, = struct.unpack("=I",await self.r.readexactly(4))
        return json.loads(await self.r.readexactly(size))

    async def test_exact_candidate_and_disconnect_stops(self):
        await self.setup_channel()
        result = await self.send()
        self.assertEqual(result["status"],"candidate_only")
        self.assertNotIn("localprofile01",json.dumps(result))
        self.assertEqual(self.started,1)
        await self.finish()
        self.assertTrue(self.listener.stopped and self.client.stopped)

    async def test_revoked_or_replaced_mux_closes(self):
        await self.setup_channel()
        self.assertEqual((await self.send())["status"],"candidate_only")
        self.client._mux=object()
        self.assertEqual((await self.send())["status"],"unavailable")
        await self.finish()
        self.assertTrue(self.client.stopped)

    async def test_timeout_stops_without_browser_traffic(self):
        await self.setup_channel(lease=1)
        await self.send()
        await asyncio.wait_for(self.done.wait(),3)
        await self.finish()
        self.assertTrue(self.listener.stopped and self.client.stopped)

    async def test_wrong_mode_disabled_and_bad_origin_no_start(self):
        for origin,enabled,request in ((ORIGIN,False,REQ),(ORIGIN,True,dict(REQ,mode="off")),
                                       ("chrome-extension://"+"b"*32,True,None)):
            await self.setup_channel(origin=origin,enabled=enabled)
            if request:
                self.assertEqual((await self.send(request))["status"],"unavailable")
            await self.finish()
            self.assertEqual(self.started,0)

    async def test_oversized_and_secret_request_fail_closed(self):
        for frame in (struct.pack("=I",MAX_FRAME+1),encode_frame(dict(REQ,password="not allowed"))):
            await self.setup_channel()
            self.w.write(frame)
            await self.w.drain()
            await asyncio.wait_for(self.done.wait(),3)
            await self.finish()
            self.assertEqual(self.started,0)

    async def test_invalid_ack_not_activated(self):
        await self.setup_channel()
        self.client.account_info["smart_dns"]["configured"]=False
        self.assertEqual((await self.send())["status"],"unavailable")
        await self.finish()
        self.assertTrue(self.client.stopped)
