"""Patterniha mixed community intake tests. All entries are synthetic."""
import base64
import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tapik_bridge import patterniha_intake as community
from tapik_bridge import subscription_intake as intake

NOW=1700000000
UID="a1111111-b222-4333-8444-a55555555555"
A=f"vless://{UID}@vpn.example.org:443?security=tls&type=tcp&encryption=none#private-label"
B="trojan://private-secret@relay.example.org:443?security=tls"
RAW=("\n".join(["# private comment",A,"hysteria2://private-unknown@relay.example.org:443",
               "not-a-link",A.replace("private-label","different-label"),
               f"vless://{UID}@vpn.example.org:443?security=reality&pbk=private-data",
               "trojan://private-invalid@127.0.0.1:443?security=tls",B])+"\n").encode()
SOURCE=community.Source("authorization-001",NOW+3600,True,"0"*40)

class Review(unittest.TestCase):
    def test_mixed_and_base64_no_network_or_secret(self):
        with patch("socket.getaddrinfo",side_effect=AssertionError),patch("socket.create_connection",side_effect=AssertionError),patch("subprocess.Popen",side_effect=AssertionError):
            result=community.preview(RAW,SOURCE,now=NOW)
            b=community.preview(base64.urlsafe_b64encode(RAW).rstrip(b"="),SOURCE,now=NOW)
        self.assertEqual(result["counts"],{"validated":2,"unsupported":2,"malformed":2,"duplicate":1})
        self.assertEqual(b["items"],result["items"])
        self.assertEqual([r["id"] for r in result["items"] if r["selectable"]],["item-001","item-007"])
        self.assertEqual(result["items"][3]["duplicate_of"],"item-001")
        self.assertFalse(result["fetches"] or result["scans"] or result["connects"])
        self.assertEqual(result["source"]["repository"],community.SOURCE_REPO)
        self.assertFalse(result["source"]["source_revision_verified"])
        for secret in (UID,"private-secret","private-label","different-label","private-unknown","private-data","private-comment","vpn.example.org","relay.example.org","127.0.0.1"):
            self.assertNotIn(secret,repr(result))
            self.assertNotIn(secret,repr(b))

    def test_refuses_unapproved_expired_and_invalid_size(self):
        for src in (community.Source("ref",NOW+3600,False),community.Source("ref",NOW,True),
                    community.Source("ref",NOW+3600,True,"wrong"),community.Source("ref",NOW+32*86400,True)):
            with self.assertRaises(community.CommunityError):
                community.preview(RAW,src,now=NOW)
        for raw in (b"x"*(intake.MAX_INPUT+1),b"\xff",b"x\n"*129):
            with self.assertRaises(community.CommunityError):
                community.preview(raw,SOURCE,now=NOW)
        no=community.preview(b"bad\nhttp://example.org/\n",SOURCE,now=NOW)
        self.assertEqual(no["status"],"no-eligible-candidates")
        self.assertEqual(no["counts"],{"validated":0,"unsupported":1,"malformed":1,"duplicate":0})
        self.assertEqual(community.preview(b"just not a URI",SOURCE,now=NOW)["counts"]["malformed"],1)

    def test_exact_feed_and_item_selection(self):
        doc=community.preview(RAW,SOURCE,now=NOW)
        kw=dict(now=NOW,feed_confirmation=doc["review_sha256"])
        good=community.selection_preview(RAW,SOURCE,candidate_id="item-007",**kw)
        one=community.selection_preview(RAW,SOURCE,candidate_id="item-001",**kw)
        self.assertNotEqual(good["selection_sha256"],one["selection_sha256"])
        self.assertEqual(good["protocol"],"trojan")
        for rejected in ("item-002","item-003","item-004","item-005","item-006","missing"):
            with self.assertRaises(community.CommunityError):
                community.selection_preview(RAW,SOURCE,candidate_id=rejected,**kw)
        with self.assertRaises(community.CommunityError):
            community.selection_preview(RAW+b"\n",SOURCE,candidate_id="item-007",**kw)
        with self.assertRaises(community.CommunityError):
            community.selection_preview(RAW,community.Source("different",NOW+3600,True,"0"*40),candidate_id="item-007",**kw)


@unittest.skipUnless(os.name=="posix" and hasattr(os,"O_NOFOLLOW"),"secure private staging unavailable")
class Entry(unittest.TestCase):
    def test_actual_cli_single_private_export_and_intake(self):
        with tempfile.TemporaryDirectory() as d,patch.object(community.time,"time",return_value=NOW):
            root=Path(d);feed=root/"export.txt";feed.write_bytes(RAW)
            args=["--file",str(feed),"--terms-ref","authorization-001","--valid-until",str(NOW+3600),"--authorized","--export-commit","0"*40]
            def call(action,extra=(),expected=0):
                result,error=io.StringIO(),io.StringIO()
                with contextlib.redirect_stdout(result),contextlib.redirect_stderr(error):
                    self.assertEqual(community.main([action,*args,*extra]),expected)
                for private in (UID,"private-secret","private-label","relay.example.org"):
                    self.assertNotIn(private,result.getvalue()+error.getvalue())
                return json.loads(result.getvalue()) if expected==0 else None
            review=call("preview")
            choose=["--feed-confirm",review["review_sha256"],"--candidate","item-007"]
            selected=call("selection-preview",choose)
            self.assertEqual(list(root.glob("*.json")),[])
            stage=[*choose,"--out-dir",str(root)]
            call("select",[*stage,"--confirm","incorrect"],expected=2)
            self.assertEqual(list(root.glob("*.json")),[])
            result=call("select",[*stage,"--confirm",selected["selection_sha256"]])
            self.assertFalse(result["connects"] or result["routes_registered"])
            path=root/result["private_export_name"]
            self.assertEqual(path.stat().st_mode & 0o777,0o600)
            data=json.loads(path.read_text())["outbounds"]
            self.assertEqual(len(data),1); self.assertEqual(data[0]["type"],"trojan")
            self.assertEqual(data[0]["password"],"private-secret")
            private_review=intake.preview(path.read_bytes(),SOURCE.provenance(),now=NOW,fmt="sing-box")
            self.assertEqual(private_review["confirmation_sha256"],selected["single_review_sha256"])
            private_approve=intake.approve(path.read_bytes(),SOURCE.provenance(),now=NOW,fmt="sing-box",
                                            confirmation=private_review["confirmation_sha256"])
            self.assertEqual(private_approve["status"],"operator-approved-metadata-only")
            original=path.read_bytes()
            call("select",[*stage,"--confirm",selected["selection_sha256"]],expected=2)
            self.assertEqual(path.read_bytes(),original)
