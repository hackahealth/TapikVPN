"""Local dashboard acceptance: actual loopback HTTP, only synthetic local snapshots."""
import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from tapik_bridge import local_status_dashboard as dashboard


class Fixture(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path=Path(self.temp.name)/"config.json";self.datadir=self.path.parent/"data";self.datadir.mkdir()
        self.name="private-user@example.org";self.now=int(time.time())
        self.cfg={"data_dir":"data","users":[{"name":self.name,"password":"private-password-fixture","quota_gb":1,"require_named_egress":True,
                                           "blocked_devices":["private-device"],"enabled":True}],
                  "upstreams":[{"name":"office","type":"socks5","server":"127.0.0.1","port":1099,"udp":False}],
                  "egress_policy":{"enabled":True,"approved_routes":["direct","office"],"users":{self.name:{"allowed":["office"],"default":"office"}}},
                  "service_routing":{"enabled":True,"groups":[{"id":"work","label":"<script>private-label</script>","domains":["private-domain.example.org"]}],
                                     "users":{self.name:{"groups":{"work":["office","block"]},"default_routes":["block"]}}}}
        self.live={"time":self.now,"users":{self.name:{"bytes":17,"sessions":2,"connections":3,"devices":1,"last_ip":"192.0.2.5","top":[["private-site",1]]}},
                   "sessions":[{"name":"private-device","ip":"192.0.2.5"}],"wireguard":{"private_key":"private-WG"}}
        self.usage={self.name:{"bytes":10,"last_ip":"192.0.2.9","days":{}}}
        self.write(self.path,self.cfg,self.now-2)
        self.write(self.datadir/"live.json",self.live,self.now)
        self.write(self.datadir/"usage.json",self.usage,self.now-3)

    def write(self,path,value,stamp):
        path.write_text(json.dumps(value));os.utime(path,(stamp,stamp))


class Snapshot(Fixture):
    def test_validated_grants_quota_and_redaction(self):
        with patch("socket.getaddrinfo",side_effect=AssertionError),patch("subprocess.Popen",side_effect=AssertionError):
            doc=dashboard.snapshot(self.path,now=self.now)
        self.assertEqual(doc["sample_state"],"fresh-local-sample")
        row=doc["accounts"][0]
        self.assertEqual(row["remaining_bytes"],1024**3-17)
        self.assertEqual(doc["sessions_total"],2)
        self.assertEqual([r["id"] for r in row["routes"]],["office"])
        self.assertFalse(row["bridge_default_allowed"])
        self.assertEqual(row["service_groups"][0]["id"],"work")
        self.assertEqual(row["service_default_choices"],["block"])
        raw=json.dumps(doc)+dashboard.render(doc)
        for secret in (self.name,"private-password-fixture","private-device","private-label","private-site",
                       "private-domain.example.org","192.0.2.5","192.0.2.9","private-WG","1099"):
            self.assertNotIn(secret,raw)
        self.assertFalse(doc["health_verified"])

    def test_native_selected_account_exact_choice_and_no_secret(self):
        from tapik_bridge.gui_route_access import account_review_text
        other={"name":"other-account","password":"other-password","quota_gb":5,"quota_period":"month"}
        self.cfg["users"].insert(0,other)
        self.live["users"][other["name"]]={"bytes":1024**3,"devices":2,"sessions":2,"connections":3}
        self.write(self.path,self.cfg,self.now-2)
        self.write(self.datadir/"live.json",self.live,self.now)
        selected=dashboard.selected_account_snapshot(self.path,self.name,now=self.now)
        row=selected["account"]
        self.assertEqual(row["remaining_bytes"],1024**3-17)
        self.assertEqual([r["id"] for r in row["routes"]],["office"])
        self.assertEqual(row["devices"],1)
        status=account_review_text(selected)
        self.assertIn("recent local sample",status)
        self.assertIn("Named choices: office",status)
        self.assertIn("provider health and login are not tested",status)
        second=dashboard.selected_account_snapshot(self.path,other["name"],now=self.now)
        self.assertEqual(second["account"]["routes"],[])
        self.assertIn("5.00 GiB / month",account_review_text(second))
        raw=json.dumps(selected)+status+json.dumps(second)+account_review_text(second)
        for secret in (self.name,other["name"],"private-password-fixture","other-password","private-domain.example.org"):
            self.assertNotIn(secret,raw)
        with self.assertRaises(dashboard.DashboardError):
            dashboard.selected_account_snapshot(self.path,"missing",now=self.now)
        self.assertNotIn("quota_period",dashboard.snapshot(self.path,now=self.now)["accounts"][0])

    def test_native_selected_account_stale_and_unknown_are_not_zero(self):
        from tapik_bridge.gui_route_access import account_review_text
        self.live["time"]=self.now-60
        self.write(self.datadir/"live.json",self.live,self.now-60)
        selected=dashboard.selected_account_snapshot(self.path,self.name,now=self.now)
        self.assertIsNone(selected["account"]["remaining_bytes"])
        status=account_review_text(selected)
        self.assertIn("Remaining: unknown",status)
        self.assertIn("historical only",status)
        self.assertIn("devices: unknown",status)
        self.cfg["users"][0]["quota_gb"]=0
        self.write(self.path,self.cfg,self.now-2)
        selected=dashboard.selected_account_snapshot(self.path,self.name,now=self.now)
        self.assertIn("Remaining: unlimited",account_review_text(selected))

    def test_native_zero_usage_is_confirmed_not_unknown(self):
        from tapik_bridge.gui_route_access import account_review_text
        self.live["users"][self.name].update(bytes=0,devices=0,sessions=0,connections=0)
        self.write(self.datadir/"live.json",self.live,self.now)
        status=account_review_text(dashboard.selected_account_snapshot(self.path,self.name,now=self.now))
        self.assertIn("Used: 0 B",status)
        self.assertIn("Remaining: 1.00 GiB",status)
        self.assertIn("devices: 0",status)

    def test_stale_unknown_and_config_changed(self):
        for stamp in (self.now-dashboard.FRESH_SECONDS-1,self.now+60):
            self.live["time"]=stamp
            self.write(self.datadir/"live.json",self.live,stamp)
            doc=dashboard.snapshot(self.path,now=self.now)
            row=doc["accounts"][0]
            self.assertEqual(row["used_bytes"],10)
            self.assertEqual(row["usage_source"],"historical-persisted")
            self.assertIsNone(row["remaining_bytes"])
            self.assertIsNone(doc["sessions_total"])
        self.live["time"]=self.now
        self.write(self.datadir/"live.json",self.live,self.now)
        self.write(self.path,self.cfg,self.now+1)
        self.assertIsNone(dashboard.snapshot(self.path,now=self.now+1)["sessions_total"])
        (self.datadir/"usage.json").unlink()
        self.assertIsNone(dashboard.snapshot(self.path,now=self.now+1)["accounts"][0]["used_bytes"])

    def test_refuses_invalid_policy_and_duplicate_fields(self):
        self.cfg["service_routing"]["users"][self.name]["groups"]["work"]=["direct"]
        self.write(self.path,self.cfg,self.now)
        with self.assertRaisesRegex(dashboard.DashboardError,"invalid configured route policy"):
            dashboard.snapshot(self.path,now=self.now)
        self.path.write_text('{"users":[],"users":[]}')
        with self.assertRaises(dashboard.DashboardError):
            dashboard.snapshot(self.path,now=self.now)


class HTTP(Fixture):
    def test_actual_local_readonly_auth_and_no_write(self):
        before={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in (self.path,self.datadir/"live.json",self.datadir/"usage.json")}
        server,pw=dashboard.create_dashboard(self.path)
        self.assertEqual(server.server_address[0],"127.0.0.1")
        port=server.server_port
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(lambda:(server.shutdown(),thread.join(3)))
        token="Basic "+base64.b64encode(("local:"+pw).encode()).decode()
        def request(path="/",headers=None,method="GET"):
            conn=http.client.HTTPConnection("127.0.0.1",port,timeout=3)
            try:
                conn.request(method,path,headers=headers or {})
                rsp=conn.getresponse()
                return rsp.status,dict(rsp.getheaders()),rsp.read()
            finally:conn.close()
        status,hdr,_=request()
        self.assertEqual(status,401)
        self.assertIn("Basic realm",hdr["WWW-Authenticate"])
        self.assertEqual(request(headers={"Authorization":"Basic wrong"})[0],401)
        self.assertEqual(request(headers={"Host":"attacker.example.org","Authorization":token})[0],403)
        self.assertEqual(request(headers={"Origin":"https://other.example.org","Authorization":token})[0],403)
        self.assertEqual(request(headers={"Sec-Fetch-Site":"cross-site","Authorization":token})[0],403)
        status,hdr,blob=request("/status.json",{"Authorization":token})
        self.assertEqual(status,200);self.assertIn("no-store",hdr["Cache-Control"])
        self.assertEqual(hdr["X-Frame-Options"],"DENY")
        self.assertEqual(json.loads(blob)["accounts_total"],1)
        self.assertNotIn(b"private-password-fixture",blob)
        self.assertNotIn(self.name.encode(),blob)
        status,hdr,html=request("/",{"Authorization":token})
        self.assertEqual(status,200);self.assertIn(b"account-0001",html);self.assertNotIn(b"private-label",html)
        self.assertEqual(request("/../../config.json",{"Authorization":token})[0],404)
        self.assertEqual(request("/config.json",{"Authorization":token},method="POST")[0],405)
        self.assertEqual(before,{p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in (self.path,self.datadir/"live.json",self.datadir/"usage.json")})
        self.path.write_text("private-invalid-content")
        status,_,data=request("/status.json",{"Authorization":token})
        self.assertEqual(status,503);self.assertNotIn(b"private-invalid-content",data)

    def test_public_bind_not_an_option(self):
        with self.assertRaises(dashboard.DashboardError):
            dashboard.create_dashboard(self.path,port=80)
        with self.assertRaises(TypeError):
            dashboard.create_dashboard(self.path,host="0.0.0.0")

class Entrypoint(Fixture):
    def test_cli_preflight_and_explicit_shutdown(self):
        import contextlib, io
        from unittest.mock import Mock
        server=Mock(server_port=12345)
        server.serve_forever.side_effect=KeyboardInterrupt()
        with patch.object(dashboard,"create_dashboard",return_value=(server,"temporary-local-password-1234")) as start, contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(dashboard.main(["--config",str(self.path)]),0)
            start.assert_called_once_with(str(self.path),port=0,data_dir=None)
            server.serve_forever.assert_called_once()
            server.server_close.assert_called_once()
        self.assertIn("127.0.0.1:12345",out.getvalue())
        self.assertNotIn("private-password-fixture",out.getvalue())
        self.path.write_text("invalid")
        with patch.object(dashboard,"create_dashboard") as start,contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(dashboard.main(["--config",str(self.path)]),2)
            start.assert_not_called()
