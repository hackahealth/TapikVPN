"""Actual GUI lifecycle adapter reuses existing local-only authenticated HTTP server."""
import base64
import http.client
import json
from pathlib import Path
import tempfile
import unittest
from tapik_bridge.local_dashboard import LocalDashboard, route_summary
from tapik_bridge.local_status_dashboard import DashboardError


class DashboardTests(unittest.TestCase):
    def setUp(self):
        root=tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.path=Path(root.name)/"config.json"
        self.config={"tls":True,"users":[{"name":"user-secret-fixture","password":"pw-fixture"}],
                     "upstreams":[{"name":"local-proxy","type":"socks5","server":"127.0.0.1","port":9012,"udp":False}],
                     "egress_policy":{"enabled":True,"approved_routes":["local-proxy"],
                                      "users":{"user-secret-fixture":{"allowed":["local-proxy"],"default":"local-proxy"}}}}
        self.path.write_text(json.dumps(self.config))
        self.viewer=LocalDashboard(self.path,data_dir=Path(root.name))
        self.addCleanup(self.viewer.stop)
        self.viewer.start()
        self.auth="Basic "+base64.b64encode(("local:"+self.viewer.password).encode()).decode()

    def request(self,path="/status.json",auth=True,method="GET",headers=None):
        host,port=self.viewer.host.split(":")
        conn=http.client.HTTPConnection(host,int(port),timeout=4)
        try:
            values=dict(headers or {})
            if auth:values["Authorization"]=self.auth
            conn.request(method,path,headers=values)
            response=conn.getresponse()
            return response.status,dict(response.getheaders()),response.read()
        finally:conn.close()

    def test_actual_authenticated_loopback_json_html_and_redaction(self):
        self.assertEqual(self.viewer.host.split(":")[0],"127.0.0.1")
        self.assertGreater(int(self.viewer.host.split(":")[1]),0)
        status,head,body=self.request(auth=False)
        self.assertEqual(status,401)
        self.assertIn("Basic",head["WWW-Authenticate"])
        self.assertNotIn(self.viewer.password.encode(),body)
        status,head,body=self.request()
        self.assertEqual(status,200)
        data=json.loads(body)
        self.assertFalse(data["health_verified"])
        self.assertEqual(data["sample_state"],"stale-or-unavailable")
        self.assertEqual(data["accounts"][0]["account"],"account-0001")
        self.assertEqual(data["accounts"][0]["routes"][0]["id"],"local-proxy")
        self.assertEqual(route_summary(self.config)["socks5"],{"registered":1,"eligible":1,"approved":1,"grant_links":1})
        self.assertIn("no-store",head["Cache-Control"])
        self.assertEqual(head["Referrer-Policy"],"no-referrer")
        _,html_headers,page=self.request("/")
        self.assertIn("frame-ancestors 'none'",html_headers["Content-Security-Policy"])
        for private in (b"user-secret-fixture",b"pw-fixture",b"9012",self.viewer.password.encode()):
            self.assertNotIn(private,body+page+repr(head).encode())
        self.assertNotIn(self.viewer.password,self.viewer.url)

    def test_no_public_host_query_cross_origin_or_write(self):
        for path,auth,method,headers,expected in (
            ("/status.json",True,"GET",{"Host":"evil.invalid"},403),
            ("/status.json?secret=1",True,"GET",{},404),
            ("/status.json",True,"GET",{"Origin":"http://other.invalid"},403),
            ("/status.json",True,"POST",{},405),
            ("/status.json",True,"OPTIONS",{},405),
            ("/status.json",False,"GET",{"Authorization":"Basic incorrect"},401)):
            self.assertEqual(self.request(path,auth,method,headers)[0],expected)

    def test_shutdown_rotation_and_invalid_config_never_start(self):
        previous=self.viewer.password
        previous_url=self.viewer.url
        self.assertEqual(self.viewer.start(),previous_url)
        self.viewer.stop()
        self.assertIsNone(self.viewer.url)
        self.assertIsNone(self.viewer.password)
        self.viewer.start()
        self.assertNotEqual(previous,self.viewer.password)
        self.assertEqual(self.request()[0],401)
        self.viewer.stop()
        self.path.write_text("invalid")
        with self.assertRaises(DashboardError):self.viewer.start()
        self.assertFalse(self.viewer.running)
