"""Quick Start: use real config files/validators and no runtime network."""
import copy
import tempfile
import unittest
from pathlib import Path
from tapik_bridge import admin,quick_setup,route_access


class QuickSetupTests(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.path=str(Path(d.name)/"bridge.json")
        self.base={"users":[],"port":443,"tls":True,"host_note":"fixture"}
        admin.save(self.path,copy.deepcopy(self.base))

    def test_review_save_undo_and_no_automatic_grant(self):
        target=quick_setup.first_user(self.base,"first-account","fixture-strong-password",5.5,30,1)
        self.assertEqual(admin.load(self.path),self.base)
        self.assertNotIn("fixture-strong-password",quick_setup.preview_account(target,"first-account"))
        self.assertNotIn("egress_policy",target)
        account=target["users"][0]
        self.assertFalse(account["smart_dns_client_choice"])
        self.assertEqual(account["quota_gb"],5.5)
        saved=quick_setup.save_reviewed(self.path,self.base,target)
        self.assertEqual(saved,admin.load(self.path))
        restored=quick_setup.save_reviewed(self.path,saved,self.base)
        self.assertEqual(restored,self.base)

    def test_stale_config_rejects_save_and_undo(self):
        target=quick_setup.first_user(self.base,"first-account","fixture-strong-password",0,0,0)
        other=dict(self.base,port=9443)
        admin.save(self.path,other)
        with self.assertRaisesRegex(ValueError,"changed"):
            quick_setup.save_reviewed(self.path,self.base,target)
        self.assertEqual(admin.load(self.path),other)

    def test_malformed_new_user_rejected(self):
        for name,pw,quota,days,devices in (
            ("bad:name","fixture-strong-password",0,0,0),("new","weak",0,0,0),
            ("new","fixture-strong-password",float("nan"),0,0),("new","fixture-strong-password",float("inf"),0,0),
            ("new","fixture-strong-password",0,-1,0),("new","fixture-strong-password",0,0,-1)):
            with self.subTest(name=name,quota=str(quota)),self.assertRaises(ValueError):
                quick_setup.first_user(self.base,name,pw,quota,days,devices)
        self.assertEqual(admin.load(self.path),self.base)

    def test_status_count_not_health(self):
        cfg=route_access.register(self.base,"local-tor","tor",9050)
        state=quick_setup.dashboard(cfg,{"time":99},now=100)
        self.assertEqual(state["registered"],1)
        self.assertEqual(state["named_candidates"],1)
        self.assertEqual(state["provider_health"],"not-tested")
        self.assertEqual(state["heartbeat"],"recent")
        self.assertEqual(quick_setup.dashboard(cfg,{"time":10},now=100)["heartbeat"],"not-confirmed")
        self.assertEqual(quick_setup.dashboard(cfg,{"time":101},now=100)["heartbeat"],"not-confirmed")
        self.assertEqual(state["accounts"],0)

    def test_registration_does_not_create_grants(self):
        target=route_access.register(self.base,"local-tor","tor",9050)
        saved=quick_setup.save_reviewed(self.path,self.base,target)
        self.assertEqual(saved["users"],[])
        self.assertNotIn("egress_policy",saved)
        self.assertEqual(saved["upstreams"][0]["start"],False)

    def test_service_group_editor_retains_opt_in_udp_flag(self):
        from unittest.mock import patch
        from tapik_bridge import service_routing_setup as setup
        cfg=dict(self.base,service_routing={"enabled":True,"groups":[],"users":{},"udp_direct":True})
        with patch.object(setup,"validated",return_value=None):
            self.assertTrue(setup.configure_groups(cfg,[])["service_routing"]["udp_direct"])
            self.assertFalse(setup.configure_groups(cfg,[],udp_direct=False)["service_routing"]["udp_direct"])
            self.assertNotIn("udp_direct",setup.configure_groups(cfg,[],enabled=False)["service_routing"])

    def test_provider_summary_only_metadata(self):
        from tapik_bridge.gui_provider_intake import profile_summary,subscription_summary,subscription_stage_summary
        ovpn=profile_summary({"remote_count":1,"transports":["tcp"],"authentication":"client certificate",
                              "secrets":"fixture-secret"})
        self.assertIn("Prepared only",ovpn)
        self.assertNotIn("fixture-secret",ovpn)
        sub=subscription_summary({"items":[{"protocol":"vless","endpoint":"private-address","password":"fixture-secret"}]})
        self.assertIn("health unknown",sub)
        self.assertNotIn("private-address",sub)
        self.assertNotIn("fixture-secret",sub)

        staged=subscription_stage_summary({"item_id":"item-001","protocol":"vless","registration_candidate":{"name":"office","password":"fixture-secret"},"secret":"fixture-secret"})
        self.assertIn("provider health unknown",staged)
        self.assertNotIn("fixture-secret",staged)
