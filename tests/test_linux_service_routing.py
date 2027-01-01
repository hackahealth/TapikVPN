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
        self.assertEqual(rows["ai"][1],("smartdns","direct","block"))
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
        self.assertIn("telegram (Telegram): office, block",output.getvalue())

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
