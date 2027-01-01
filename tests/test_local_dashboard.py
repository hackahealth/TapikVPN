"""Actual local HTTP entrypoint, no real Bridge/provider/network changes."""
import base64
import http.client
import json
import unittest
from tapik_bridge.local_dashboard import LocalDashboard, route_summary
from tapik_bridge import quick_setup


class DashboardTests(unittest.TestCase):
    def setUp(self):
        self.now=100
        self.viewer=LocalDashboard(clock=lambda:self.now)
        self.addCleanup(self.viewer.stop)
        config={"tls":True,"users":[{"name":"user-secret-fixture","password":"pw-fixture"}],
                "upstreams":[{"name":"route-secret-fixture","type":"socks5","server":"127.0.0.1","port":9012,"udp":False}],
                "egress_policy":{"enabled":True,"approved_routes":["route-secret-fixture"],
                                 "users":{"user-secret-fixture":{"allowed":["route-secret-fixture"],"default":"route-secret-fixture"}}}}
        summary=quick_setup.dashboard(config,{"time":100},now=100)
        self.viewer.update(dict(summary,route_categories=route_summary(config),
                                injected="secret-injected",secret={"name":"private"}))
        self.viewer.start()
        self.auth="Basic "+base64.b64encode(("bridge:"+self.viewer.password).encode()).decode()

    def request(self,path="/status",auth=True,method="GET",headers=None):
        host,port=self.viewer.host.split(":")
        conn=http.client.HTTPConnection(host,int(port),timeout=3)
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
        self.assertEqual(data["provider_health"],"not-tested")
        self.assertEqual(data["heartbeat"],"recent")
        self.assertEqual(data["route_categories"]["socks5"],{"registered":1,"eligible":1,"approved":1,"grant_links":1})
        self.assertIn("no-store",head["Cache-Control"])
        self.assertEqual(head["Referrer-Policy"],"no-referrer")
        _,html_headers,page=self.request("/")
        self.assertIn(b"Read-only",page)
        self.assertIn("frame-ancestors 'none'",html_headers["Content-Security-Policy"])
        for private in (b"user-secret-fixture",b"pw-fixture",b"route-secret-fixture",b"9012",b"secret-injected",self.viewer.password.encode()):
            self.assertNotIn(private,body+page+repr(head).encode())
        self.assertNotIn(self.viewer.password,self.viewer.url)

    def test_no_public_host_query_cross_origin_or_write(self):
        for path,auth,method,headers,expected in (
            ("/status",True,"GET",{"Host":"evil.invalid"},403),
            ("/status?secret=1",True,"GET",{},404),
            ("/status",True,"GET",{"Origin":"http://other.invalid"},404),
            ("/status",True,"POST",{},405),
            ("/status",True,"OPTIONS",{},405),
            ("/status",False,"GET",{"Authorization":"Basic incorrect"},401)):
            self.assertEqual(self.request(path,auth,method,headers)[0],expected)

    def test_stale_snapshot_untrusted_values_and_viewer_restart(self):
        self.now=116
        state=json.loads(self.request()[2])
        self.assertEqual(state["configuration_status"],"stale")
        self.assertEqual(state["heartbeat"],"not-confirmed")
        self.assertIsNone(state["accounts"])
        self.viewer.update({"accounts":"secret","heartbeat":"secret","route_categories":{"socks5":{"approved":"secret"}}})
        state=json.loads(self.request()[2])
        self.assertIsNone(state["accounts"])
        self.assertIsNone(state["route_categories"]["socks5"]["approved"])
        previous=self.viewer.password
        previous_url=self.viewer.url
        self.assertEqual(self.viewer.start(),previous_url)
        self.viewer.stop()
        self.assertIsNone(self.viewer.url)
        self.assertIsNone(self.viewer.password)
        self.viewer.start()
        self.assertNotEqual(previous,self.viewer.password)
        self.assertEqual(self.request()[0],401)
