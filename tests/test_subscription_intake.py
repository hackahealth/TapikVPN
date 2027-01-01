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
