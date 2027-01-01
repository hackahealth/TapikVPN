"""Synthetic domain-list-community offline import and existing editor round-trip."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tapik_bridge import domain_list_intake as dl
from tapik_bridge.service_routing_setup import configure_groups,groups_from_text

SOURCE=dl.Source("category-demo","permission-001",True,"a"*40)
RAW="""# synthetic community category
sub.EXAMPLE.org
domain:example.org. # parent already covers subdomain
domain:EXAMPLE.ORG
full:exact.other.org
regexp:^private-secret[.]example$
keyword:private-keyword
include:private-list
domain:optional.example.org @ads
invalid
domain:127.0.0.1
xn--bcher-kva.example.org
domain:bücher.example.org
domain:other.org
""".encode()
KW=dict(group_id="work",label="خدمات کاری")

class Review(unittest.TestCase):
 def test_suffix_semantics_duplicates_and_partial_review(self):
  # Nothing connects or resolves while preparing groups.
  with patch("socket.getaddrinfo",side_effect=AssertionError),patch("socket.create_connection",side_effect=AssertionError),patch("subprocess.Popen",side_effect=AssertionError):
   blocked=dl.preview(RAW,SOURCE,**KW)
   preview=dl.preview(RAW,SOURCE,allow_partial=True,**KW)
  self.assertFalse(blocked["can_emit"])
  self.assertTrue(preview["can_emit"])
  self.assertEqual(preview["draft_group"]["domains"],["example.org","other.org"])
  self.assertEqual(preview["counts"],{"redundant-overlap":2,"accepted":2,"duplicate":2,
      "unsupported-full":1,"unsupported-regexp":1,"unsupported-keyword":1,"unsupported-include":1,
      "unsupported-attributes":1,"invalid-domain":2})
  self.assertNotIn("exact.other.org",repr(preview))
  self.assertNotIn("private-secret",repr(preview))
  self.assertNotIn("private-keyword",repr(preview))
  self.assertNotIn("private-list",repr(preview))
  self.assertNotIn("optional.example.org",repr(preview))
  self.assertFalse(preview["network_accessed"] or preview["policy_written"] or preview["account_granted"])
  self.assertNotEqual(blocked["review_sha256"],preview["review_sha256"])
  emitted=dl.reviewed_group(RAW,SOURCE,confirmation=preview["review_sha256"],allow_partial=True,**KW)
  self.assertEqual(groups_from_text(emitted["group_row"]),[emitted["group"]])
  # Exercise the real administrator policy config validator on a synthetic copy.
  cfg={"users":[{"name":"fixture","password":"secret"}],
       "egress_policy":{"enabled":True,"approved_routes":["direct"],"users":{"fixture":{"allowed":["direct"],"default":"direct"}}}}
  draft=configure_groups(cfg,groups_from_text(emitted["group_row"]))
  self.assertEqual(draft["service_routing"]["groups"],[emitted["group"]])
  self.assertEqual(draft["service_routing"]["users"],{})
  self.assertNotIn("service_routing",cfg)

 def test_exact_confirmation_binds_raw_source_label_and_existing(self):
  raw=b"domain:example.org"
  existing=b"other | other | other.org"
  preview=dl.preview(raw,SOURCE,existing_groups=existing,**KW)
  self.assertTrue(preview["can_emit"])
  self.assertTrue(preview["existing_groups_checked"])
  for data,source,kwargs in ((raw+b"\n",SOURCE,KW),(raw,dl.Source("new","permission-001",True),KW),
                             (raw,SOURCE,dict(KW,label="changed"))):
   with self.assertRaises(dl.DomainListError):
    dl.reviewed_group(data,source,confirmation=preview["review_sha256"],existing_groups=existing,**kwargs)
  with self.assertRaises(dl.DomainListError):
   dl.reviewed_group(raw,SOURCE,confirmation=preview["review_sha256"],existing_groups=existing+b"\n",**KW)
  conflict=dl.preview(raw,SOURCE,existing_groups=b"other | other | sub.example.org",allow_partial=True,**KW)
  self.assertFalse(conflict["can_emit"])
  self.assertEqual(conflict["conflicts"][0]["kind"],"existing-group-overlap")
  with self.assertRaises(dl.DomainListError):
   dl.reviewed_group(raw,SOURCE,confirmation=conflict["review_sha256"],existing_groups=b"other | other | sub.example.org",allow_partial=True,**KW)
  same=dl.preview(raw,SOURCE,existing_groups=b"work | existing | elsewhere.org",**KW)
  self.assertFalse(same["can_emit"])

 def test_full_exact_domain_not_broadened_and_limits(self):
  exact=dl.preview(b"full:example.org\nregexp:.*\ninclude:another\ndomain:ads.org @ads",SOURCE,allow_partial=True,**KW)
  self.assertFalse(exact["can_emit"]);self.assertEqual(exact["domain_count"],0)
  many=("\n".join("domain:d%d.example.org"%i for i in range(129))).encode()
  oversized=dl.preview(many,SOURCE,allow_partial=True,**KW)
  self.assertTrue(oversized["capacity_exceeded"]);self.assertFalse(oversized["can_emit"])
  for data in (b"",b"x"*32769,b"\xff",b"# comment only"):
   with self.assertRaises(dl.DomainListError):dl.preview(data,SOURCE,**KW)
  with self.assertRaises(dl.DomainListError):dl.preview(b"domain:example.org",dl.Source("category","permission",False),**KW)
  with self.assertRaises(dl.DomainListError):dl.preview(b"domain:example.org",SOURCE,group_id="id",label="fake | injected")
  with self.assertRaises(dl.DomainListError):
   dl.preview(b"domain:example.org",SOURCE,existing_groups=b"x | existing | suffix.org\ny | other | child.suffix.org",**KW)

@unittest.skipUnless(os.name=="posix" and hasattr(os,"O_NOFOLLOW"),"secure local read unavailable")
class Entry(unittest.TestCase):
 def test_cli_preview_emit_readonly(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/"category.txt";p.write_bytes(RAW)
   e=Path(d)/"groups.txt";e.write_text("existing | Other | independent.org")
   before={f.name:hashlib.sha256(f.read_bytes()).hexdigest() for f in (p,e)}
   args=["--file",str(p),"--existing-groups-file",str(e),"--category","category-demo","--terms-ref","permission-001",
          "--authorized","--group-id","work","--label","خدمات کاری","--allow-partial"]
   def run(action,extra=(),expected=0):
    output,error=io.StringIO(),io.StringIO()
    with contextlib.redirect_stdout(output),contextlib.redirect_stderr(error):
     self.assertEqual(dl.main([action,*args,*extra]),expected)
    return json.loads(output.getvalue()) if expected==0 else None
   review=run("preview")
   run("emit",["--confirm","wrong"],expected=2)
   result=run("emit",["--confirm",review["review_sha256"]])
   self.assertEqual(groups_from_text(result["group_row"]),[result["group"]])
   self.assertEqual(before,{f.name:hashlib.sha256(f.read_bytes()).hexdigest() for f in (p,e)})
   self.assertEqual(len(list(Path(d).iterdir())),2)
