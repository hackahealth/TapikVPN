"""Linux service policy UI model, profile and CLI guards; no host networking."""
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from tapik_bridge import linux_client as lc
from tapik_bridge.client_service_routing import discovery
from tapik_bridge.linux_gui_control import (GuiError, read_profile, save_profile, service_policy_rows,
    selected_service_policy, validate_profile)

INFO = {"service_routing":{"version":1,"enabled":True,
    "groups":[{"id":"ai","label":"AI","routes":["smartdns","direct","block"]},
              {"id":"telegram","label":"Telegram","routes":["office","block"]},
              {"id":"custom","label":"Custom sites","routes":["tor-1","block"]}],
    "default_routes":["direct","block"]}}
POLICY = {"version":1,"groups":{"ai":"smartdns","telegram":"office","custom":"tor-1"},"default":"block"}


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.catalog = discovery(INFO)
        self.prof = dict(lc.PROFILE_TEMPLATE,server="bridge.example.org",username="fixture",password="test")

    def test_rows_and_exact_secure_profile_save(self):
        rows = {key:(label,routes) for key,label,routes in service_policy_rows(self.catalog)}
        self.assertEqual(rows["ai"][1],("block","smartdns","direct"))
        self.assertEqual(rows["custom"][0],"Custom sites")
        values = {"": "block", **POLICY["groups"]}
        self.assertEqual(selected_service_policy(self.catalog,values),POLICY)
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/"profile.json"
            p, stamp = save_profile(path,self.prof,{"service_routing":POLICY},None)
            self.assertEqual(p["service_routing"],POLICY)
            self.assertEqual(path.stat().st_mode & 0o777,0o600)
            self.assertEqual(read_profile(path),(p,stamp))
            legacy, _ = save_profile(path,p,{"service_routing":None},stamp)
            self.assertIsNone(legacy["service_routing"])

    def test_ungranted_invalid_and_incomplete_never_replace(self):
        values = {"": "block", **POLICY["groups"]}
        for bad in ({**values,"telegram":"smartdns"},{**values,"":"smartdns"},
                    {**values,"bad":"direct"},{**values,"ai":""}):
            with self.assertRaises(GuiError):
                selected_service_policy(self.catalog,bad)
        for extra in ({"tls":False},{"smart_dns_mode":"on"},{"egress_route":"direct"}):
            with self.assertRaises(GuiError):
                validate_profile(dict(self.prof,service_routing=POLICY,**extra))

    def test_named_and_service_modes_do_not_start_tun(self):
        with patch.object(lc,"require_root") as root,patch.object(lc,"clean") as clean:
            self.assertEqual(lc.run_connected(dict(self.prof,service_routing=POLICY)),2)
            root.assert_not_called(); clean.assert_not_called()

    def test_policy_transmitted_to_real_client_constructor(self):
        with patch.object(lc,"BridgeClient") as cls,patch.object(lc,"ln_device_id",return_value="fixture"):
            lc._bridge_client(dict(self.prof,service_routing=POLICY),["127.0.0.1"])
        self.assertEqual(cls.call_args.kwargs["service_routing"],POLICY)

    def test_account_cli_only_advertises_catalog(self):
        card = lc.LinuxAccount("fixture balance","fixture state",(),self.catalog)
        with patch.object(lc,"load_profile",return_value=self.prof),patch.object(lc,"discover_account",return_value=card):
            with contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(lc.main(["account"]),0)
        self.assertIn("telegram (Telegram): block, office",output.getvalue())

    def test_cli_policy_validation_precedes_any_network_start(self):
        card = lc.LinuxAccount("fixture balance","fixture state",(),self.catalog)
        with patch.object(lc,"load_profile",return_value=self.prof),patch.object(lc,"discover_account",return_value=card),patch.object(lc,"open_named_proxy") as proxy:
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(lc.main(["proxy","--service-default","block","--service-group","ai=office"]),2)
            proxy.assert_not_called()
            proxy.return_value = Mock(listen_port=12345)
            with patch.object(lc.time,"sleep",side_effect=KeyboardInterrupt),contextlib.redirect_stdout(io.StringIO()):
                rc = lc.main(["proxy","--service-default","block","--service-group","ai=smartdns",
                    "--service-group","telegram=office","--service-group","custom=tor-1"])
            self.assertEqual(rc,0)
            self.assertEqual(proxy.call_args.args[0]["service_routing"],POLICY)
            proxy.return_value.stop.assert_called_once()

# Integration against the real Bridge policy module carried independently on
# dev/service-routing-core-38. Local sockets only.
import asyncio
import test_linux_account_routes as fixture


class CoreIntegration(unittest.IsolatedAsyncioTestCase):
    asyncSetUp = fixture.IsolatedRoutes.asyncSetUp
    asyncTearDown = fixture.IsolatedRoutes.asyncTearDown

    async def test_saved_service_policy_real_authenticated_mux_and_block(self):
        cfg = {"allow_private":True, "upstream_fallback":"block",
               "users":[{"name":"alice","password":"fixture-key","require_named_egress":True}],
               "egress_policy":{"enabled":True,"approved_routes":["direct"],
                  "users":{"alice":{"allowed":["direct"],"default":"direct"}}},
               "service_routing":{"enabled":True,"groups":[
                  {"id":"ai","label":"AI","domains":["ai.example.com"]},
                  {"id":"social","label":"Social","domains":["social.example.com"]}],
                  "users":{"alice":{"groups":{"ai":["direct"],"social":["block"]},
                                    "default_routes":["block"]}}}}
        self.bridge.apply_config(cfg)
        await self.bridge.router.configure(cfg)
        card = await asyncio.to_thread(lc.discover_account,self.profile)
        policy = selected_service_policy(card.service_catalog,{"":"block","ai":"direct","social":"block"})
        client = await asyncio.to_thread(lc.open_named_proxy,dict(self.profile,service_routing=policy))
        try:
            self.assertEqual(client.negotiated_service_routing,policy)
            reader,writer = await asyncio.open_connection("127.0.0.1",client.listen_port)
            try:
                writer.write(bytes.fromhex("050100")); await writer.drain()
                self.assertEqual(await reader.readexactly(2),bytes.fromhex("0500"))
                domain = b"social.example.com"
                writer.write(bytes.fromhex("05010003")+bytes([len(domain)])+domain+bytes.fromhex("01bb"))
                await writer.drain()
                reply = await asyncio.wait_for(reader.readexactly(2),2)
                self.assertNotEqual(reply[1],0)
            finally:
                writer.close()
                await writer.wait_closed()
        finally:
            await asyncio.to_thread(client.stop)
