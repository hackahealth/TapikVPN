import json
import struct
import unittest
from dataclasses import replace

from tapik_bridge.chrome_dns_companion_contract import (
    MAX_FRAME, HostSessionEvidence, encode_frame, decode_request, respond,
)


class NativeContractTests(unittest.TestCase):
    def setUp(self):
        self.origin="chrome-extension://"+"a"*32+"/"
        self.request={"version":1,"action":"inspect_smart_dns","request_id":"0"*32,
                      "mode":"on","port":18080}
        self.frame=encode_frame(self.request)
        self.evidence=HostSessionEvidence(18080,1,105,True,True,True,True,
                                          {"version":1,"mode":"on","client_choice":True,"configured":True})

    def reply(self, evidence=None):
        raw=respond(self.frame,caller_origin=self.origin,allowed_origin=self.origin,now=100,evidence=evidence)
        self.assertEqual(struct.unpack("=I",raw[:4])[0],len(raw)-4)
        return json.loads(raw[4:])

    def test_allowed_origin_and_bounded_frame(self):
        self.assertEqual(decode_request(self.frame,caller_origin=self.origin.rstrip("/"),
                                        allowed_origin=self.origin),self.request)
        with self.assertRaises(PermissionError):
            decode_request(self.frame,caller_origin="chrome-extension://"+"b"*32+"/",
                           allowed_origin=self.origin)
        for frame in (b"\0"*4, self.frame+b" ", b"x"*(MAX_FRAME+5)):
            with self.assertRaises(ValueError):
                decode_request(frame,caller_origin=self.origin,allowed_origin=self.origin)

    def test_request_rejects_credentials_extra_fields_and_standalone(self):
        for patch in ({"password":"secret"},{"origin":self.origin},{"verified":True},
                      {"mode":"direct"},{"port":True},{"request_id":"invalid"}):
            with self.assertRaises(ValueError):
                decode_request(encode_frame(dict(self.request,**patch)),caller_origin=self.origin,
                               allowed_origin=self.origin)

    def test_default_unavailable_exact_candidate_without_secrets(self):
        self.assertEqual(self.reply()["status"],"unavailable")
        result=self.reply(self.evidence)
        self.assertEqual(result["status"],"candidate_only")
        self.assertEqual(result["ack"]["effective_mode"],"on")
        self.assertEqual(result["listener"],{"host":"127.0.0.1","port":18080,
                                             "kind":"http-connect-authenticated"})
        self.assertEqual(result["request_id"],self.request["request_id"])
        self.assertNotIn("password",json.dumps(result))

    def test_wrong_or_expired_session_evidence_refused(self):
        for patch in ({"active":False},{"tls_mux_authenticated":False},{"loopback_only":False},
                      {"local_connect_authenticated":False},{"port":18081},{"expires_at":100},
                      {"expires_at":131},{"generation":True},
                      {"ack":dict(self.evidence.ack,mode="off")},
                      {"ack":dict(self.evidence.ack,client_choice=False)},
                      {"ack":dict(self.evidence.ack,configured=False)},
                      {"ack":dict(self.evidence.ack,token="secret")}):
            with self.subTest(patch=patch):
                self.assertEqual(self.reply(replace(self.evidence,**patch))["status"],"unavailable")
