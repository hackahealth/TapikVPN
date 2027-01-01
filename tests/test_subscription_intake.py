import base64, contextlib, io, json, os, pathlib, tempfile, unittest, time
from unittest.mock import patch
from tapik_bridge import subscription_intake as intake

NOW=1700000000
P=intake.Provenance("local-office","provider-account","policy-001",NOW+86400,True)
ID="a1111111-b222-4333-8444-a55555555555"
LINKS=(
 f"vless://{ID}@vpn.example.org:443?security=tls&type=tcp&encryption=none#private-label",
 "trojan://secret-example@relay.example.org:443?security=tls",
 "ss://YWVzLTI1Ni1nY206bG9jYWwtc2VjcmV0@proxy.example.org:443#private-ss",
)
RAW="\n".join(LINKS).encode()
def b64(value):return base64.urlsafe_b64encode(value).decode().rstrip("=")
VMESS="vmess://"+b64(json.dumps({"add":"vmess.example.org","port":"443","id":ID,"aid":"0","scy":"auto","net":"tcp","type":"none","tls":"tls","ps":"secret-label"}).encode())

class Parser(unittest.TestCase):
 def test_plain_base64_vmess_and_json(self):
  raw=RAW+b"\n"+VMESS.encode()
  links=intake.preview(raw,P,now=NOW)
  coded=intake.preview(b64(raw).encode(),P,now=NOW)
  expected=["vless","trojan","shadowsocks","vmess"]
  self.assertEqual([e["protocol"] for e in links["items"]],expected)
  self.assertEqual(coded["items"],links["items"])
  src={"outbounds":[{"type":"trojan","server":"relay.example.org","server_port":443,"password":"not-shared","tls":{"enabled":True}}]}
  result=intake.preview(json.dumps(src).encode(),P,now=NOW)
  self.assertEqual(result["items"][0]["protocol"],"trojan")
  for secret in ("secret-example","private-label","local-secret",ID,"relay.example.org","vpn.example.org","secret-label"):
   self.assertNotIn(secret,repr(links))
   self.assertNotIn(secret,repr(coded))
  self.assertFalse(result["connects"])
  self.assertFalse(result["routes_registered"])
  self.assertFalse(result["credentials_exported"])

 def test_manifest_confirm_exact_bytes_provenance_and_expiry(self):
  review=intake.preview(RAW,P,now=NOW)
  ok=intake.approve(RAW,P,now=NOW,confirmation=review["confirmation_sha256"])
  self.assertEqual(ok["status"],"operator-approved-metadata-only")
  for raw,auth in ((RAW+b"\n",P),(RAW,intake.Provenance("other","provider-account","policy-001",NOW+86400,True))):
   with self.assertRaises(intake.IntakeError):intake.approve(raw,auth,now=NOW,confirmation=review["confirmation_sha256"])
  for auth in (intake.Provenance("x","provider-account","terms",NOW+1,False),
               intake.Provenance("x","unknown-source","terms",NOW+1,True),
               intake.Provenance("x","provider-account","terms",NOW,True),
               intake.Provenance("x","provider-account","terms",NOW+32*86400,True)):
   with self.assertRaises(intake.IntakeError):intake.preview(RAW,auth,now=NOW)

 def test_invalid_inputs_all_or_nothing_and_redaction(self):
  cases=[b"",b"\xff",b"x"*(intake.MAX_INPUT+1),RAW+b"\n"+LINKS[0].encode(),
         b"https://subscription.example.org/token=private-marker",
         b"trojan://private-marker@127.0.0.1:443?security=tls",
         b"trojan://private-marker@relay.example.org:0?security=tls",
         b"trojan://private-marker@relay.example.org?security=tls",
         b"trojan://private-marker@[2001:4860::1%eth0]:443?security=tls",
         b"trojan://private-marker@relay.example.org:443?allowInsecure=1",
         b"trojan://private-marker@relay.example.org:443?security=none",
         f"vless://{ID}@relay.example.org:443?security=reality&pbk=private-marker".encode(),
         f"vless://{ID}@relay.example.org:443?security=tls&type=ws".encode(),
         b"ss://YWVzLTI1Ni1nY206bG9jYWwtc2VjcmV0@proxy.example.org:443?plugin=private-marker",
         b'{"outbounds":[],"route":{"final":"private-marker"}}',b'{"outbounds":[],"outbounds":[]}',
         b'{"outbounds":[{"type":"direct","tag":"private-marker"}]}',
         b'{"outbounds":[{"type":"trojan","server":"relay.example.org","server_port":true,"password":"private-marker","tls":{"enabled":true}}]}',
         b'{"outbounds":[{"type":"trojan","server":"relay.example.org","server_port":443,"password":"private-marker","tls":{"enabled":true,"insecure":true}}]}']
  for raw in cases:
   with self.subTest(rawlen=len(raw)):
    with self.assertRaises(intake.IntakeError) as ctx:intake.preview(raw,P,now=NOW)
    self.assertNotIn("private-marker",str(ctx.exception))
    self.assertNotIn("secret-example",str(ctx.exception))

 def test_no_remote_calls(self):
  # Real offline parser; no socket resolution/connect/fetch or shell.
  with patch("socket.getaddrinfo",side_effect=AssertionError),patch("socket.create_connection",side_effect=AssertionError),patch("subprocess.Popen",side_effect=AssertionError):
   self.assertEqual(len(intake.preview(RAW,P,now=NOW)["items"]),3)

@unittest.skipUnless(os.name=="posix" and hasattr(os,"O_NOFOLLOW"),"secure local file access unavailable")
class Entry(unittest.TestCase):
 def test_cli_preview_approve_and_refuse_symlink(self):
  with tempfile.TemporaryDirectory() as d:
   f=pathlib.Path(d)/"local.txt";f.write_bytes(RAW)
   expires=str(int(time.time())+3600)
   def args(action,path=f):
    return [action,"--file",str(path),"--source-id","fixture","--basis","operator-owned","--terms-ref","permission-1","--valid-until",expires,"--authorized"]
   out,err=io.StringIO(),io.StringIO()
   with contextlib.redirect_stdout(out),contextlib.redirect_stderr(err):
    self.assertEqual(intake.main(args("preview")),0)
   record=json.loads(out.getvalue())
   out=io.StringIO()
   with contextlib.redirect_stdout(out),contextlib.redirect_stderr(err):
    self.assertEqual(intake.main(args("approve")+["--confirm",record["confirmation_sha256"]]),0)
   self.assertEqual(json.loads(out.getvalue())["status"],"operator-approved-metadata-only")
   link=pathlib.Path(d)/"symlink";link.symlink_to(f)
   with contextlib.redirect_stderr(err):
    self.assertEqual(intake.main(args("preview",link)),2)
   self.assertNotIn(str(f),err.getvalue())
   self.assertNotIn("secret-example",out.getvalue())

class Recommendation(unittest.TestCase):
 def test_rank_only_current_approved_measured(self):
  approved=intake.approve(RAW,P,now=NOW,confirmation=intake.preview(RAW,P,now=NOW)["confirmation_sha256"])
  digest=approved["confirmation_sha256"]
  record=dict(source_confirmation=digest,measured_at=NOW,latency_ms=90,successes=3,attempts=3,operator_measured=True,state="healthy")
  items=[dict(record,id="item-001"),dict(record,id="item-002",latency_ms=50),dict(record,id="item-003",latency_ms=1,measured_at=NOW-301)]
  result=intake.recommend(approved,items,now=NOW)
  self.assertEqual(result["item_id"],"item-002")
  self.assertFalse(result["connects"]);self.assertFalse(result["automatic_fallback"])
  self.assertIsNone(intake.recommend(approved,[dict(record,id="item-001",operator_measured=False)],now=NOW))
  self.assertIsNone(intake.recommend(approved,items,now=NOW+86400))

@unittest.skipUnless(os.name=="posix" and hasattr(os,"O_NOFOLLOW"),"secure local stage unavailable")
class Stage(unittest.TestCase):
 def test_private_file_and_actual_registry_validation(self):
  record=intake.preview(RAW,P,now=NOW)
  kw=dict(now=NOW,fmt="auto",subscription_confirmation=record["confirmation_sha256"],item_id="item-001",
          route_id="office-route",listen_port=11443,pinned_ip="93.184.216.34",isolated=True)
  glimpse=intake.stage_preview(RAW,P,**kw)
  self.assertNotIn("vpn.example.org",repr(glimpse));self.assertNotIn(ID,repr(glimpse))
  self.assertNotIn("93.184.216.34",repr(glimpse));self.assertFalse(glimpse["connects"])
  from tapik_bridge.egress_registry import _local_endpoint
  registration=glimpse["registration_candidate"]
  self.assertEqual(_local_endpoint(registration).port,11443)
  with tempfile.TemporaryDirectory() as tmp:
   root=pathlib.Path(tmp)
   self.assertEqual(list(root.iterdir()),[])
   with self.assertRaises(intake.IntakeError):
    intake.stage(RAW,P,confirmation="wrong",out_dir=root,**kw)
   with self.assertRaises(intake.IntakeError):
    intake.stage(RAW,P,confirmation=glimpse["confirmation_sha256"],out_dir=root,**dict(kw,pinned_ip="8.8.8.8"))
   self.assertEqual(list(root.iterdir()),[])
   with patch("socket.getaddrinfo",side_effect=AssertionError),patch("subprocess.Popen",side_effect=AssertionError):
    result=intake.stage(RAW,P,confirmation=glimpse["confirmation_sha256"],out_dir=root,**kw)
   file=root/result["private_config_name"]
   self.assertEqual(file.stat().st_mode & 0o777,0o600)
   cfg=json.loads(file.read_text())
   self.assertEqual(cfg["inbounds"][0]["listen"],"127.0.0.1")
   self.assertEqual(cfg["outbounds"][0]["server"],kw["pinned_ip"])
   self.assertEqual(cfg["outbounds"][0]["tls"]["server_name"],"vpn.example.org")
   self.assertEqual(cfg["outbounds"][0]["uuid"],ID)
   self.assertEqual(cfg["outbounds"][0]["network"],"tcp")
   self.assertEqual(cfg["route"]["final"],"approved-provider")
   self.assertEqual(cfg["route"]["rules"][0],{"network":"udp","action":"reject"})
   self.assertEqual(len(cfg["outbounds"]),1)
   self.assertFalse(result["routes_registered"])
   self.assertTrue(result["contains_private_credentials"])
   before=file.read_bytes()
   with self.assertRaises(intake.IntakeError):
    intake.stage(RAW,P,confirmation=glimpse["confirmation_sha256"],out_dir=root,**kw)
   self.assertEqual(file.read_bytes(),before)
  for changes in ({"isolated":False},{"pinned_ip":"127.0.0.1"},{"listen_port":True},{"item_id":"other"},{"route_id":"direct"}):
   with self.assertRaises(intake.IntakeError):intake.stage_preview(RAW,P,**dict(kw,**changes))

 def test_cli_stage_exact_review(self):
  with tempfile.TemporaryDirectory() as tmp, patch.object(intake.time,"time",return_value=NOW):
   folder=pathlib.Path(tmp);src=folder/"fixture.txt";src.write_bytes(RAW)
   argv=["--file",str(src),"--source-id","fixture","--basis","operator-owned","--terms-ref","permission-1",
         "--valid-until",str(P.expires_at),"--authorized"]
   def call(action,extra):
    stream=io.StringIO()
    with contextlib.redirect_stdout(stream):
     self.assertEqual(intake.main([action,*argv,*extra]),0)
    return json.loads(stream.getvalue())
   approved=call("preview",[])
   stageargs=["--subscription-confirmation",approved["confirmation_sha256"],"--item-id","item-002",
              "--route-id","local-cli","--listen-port","11443","--pinned-ip","93.184.216.34","--isolated"]
   check=call("stage-preview",stageargs)
   self.assertEqual(list(folder.glob("*.json")),[])
   result=call("stage",stageargs+["--confirm",check["confirmation_sha256"],"--out-dir",str(folder)])
   self.assertEqual(result["protocol"],"trojan")
   self.assertNotIn("secret-example",repr(result))
   cfg=json.loads((folder/result["private_config_name"]).read_text())
   self.assertEqual(cfg["outbounds"][0]["password"],"secret-example")
   self.assertFalse(result["connects"])
