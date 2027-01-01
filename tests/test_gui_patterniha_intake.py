"""Actual Bridge GUI callback tests with synthetic files/widgets, no provider access."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock,patch
from tapik_bridge import gui_patterniha_intake as ui
from tapik_bridge import gui_provider_intake as provider
from tapik_bridge import patterniha_intake as community
from tapik_bridge import subscription_intake as intake

UID="a1111111-b222-4333-8444-a55555555555"
A=f"vless://{UID}@vpn.example.org:443?security=tls&type=tcp&encryption=none#private-label"
B="trojan://private-secret@relay.example.org:443?security=tls"
RAW=("\n".join([A,"hysteria2://secret-unsupported@relay.example.org:443","not-a-link",A,B])+"\n").encode()
NOW=1700000000

class Var:
    def __init__(self,master=None,value=""):self.v=value;self.callbacks=[]
    def get(self):return self.v
    def set(self,v):
        self.v=v
        for callback in self.callbacks:callback()
    def trace_add(self,_,callback):self.callbacks.append(callback)

class Widget:
    all=[]
    def __init__(self,*a,**kw):
        self.kw=kw;self.contents="";self.destroyed=False;self.all.append(self)
    def pack(self,*a,**kw):pass
    def configure(self,**kw):self.kw.update(kw)
    def title(self,*a):pass
    def transient(self,*a):pass
    def grab_set(self):pass
    def protocol(self,*a):pass
    def destroy(self):self.destroyed=True
    def delete(self,*a):self.contents=""
    def insert(self,_,v):self.contents+=v

TK=SimpleNamespace(Toplevel=Widget,Text=Widget,StringVar=Var,BooleanVar=Var,TclError=RuntimeError)
TTK=SimpleNamespace(Frame=Widget,Label=Widget,Entry=Widget,Checkbutton=Widget,Button=Widget,Combobox=Widget)

def button(title):
    return next(w for w in Widget.all if w.kw.get("text")==title and "command" in w.kw)

def click(title):button(title).kw["command"]()

@unittest.skipUnless(ui.private_supported(),"actual strict local I/O POSIX only")
class RealCallbacks(unittest.TestCase):
    def setUp(self):
        Widget.all.clear()
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.path=Path(self.temp.name)/"export";self.path.write_bytes(RAW)
        self.out=Path(self.temp.name)/"private";self.out.mkdir(mode=0o700)
        self.messages=Mock();self.pick=Mock()
        self.pick.askopenfilename.return_value=str(self.path)
        self.pick.askdirectory.return_value=str(self.out)
        self.addCleanup(patch.stopall)
        patch.object(ui,"tk",TK).start();patch.object(ui,"ttk",TTK).start()
        patch.object(ui,"messagebox",self.messages).start();patch.object(ui,"filedialog",self.pick).start()
        self.clock=patch.object(ui.time,"time",return_value=NOW).start()
        for name in ("socket.getaddrinfo","socket.create_connection","subprocess.Popen"):
            patch(name,side_effect=AssertionError("no network or process")).start()
        self.win=ui.open_dialog(Widget())
        vals=[w.kw["textvariable"] for w in Widget.all if "textvariable" in w.kw]
        self.status,self.terms,self.days,self.rev,self.fmt,self.item=vals
        self.check=next(w.kw["variable"] for w in Widget.all if "variable" in w.kw)
        self.report=next(w for w in Widget.all if w.kw.get("width")==78)
        self.combo=next(w for w in Widget.all if w.kw.get("textvariable") is self.item)
        self.terms.set("permission-001")
        click("Browse local export…")
    def assert_redacted(self):
        all_text=self.report.contents+self.status.get()+repr(self.messages.mock_calls)
        for secret in (UID,"vpn.example.org","relay.example.org","private-secret","private-label","secret-unsupported"):
            self.assertNotIn(secret,all_text)
    def review(self):
        self.check.set(True)
        click("Preview mixed export")
        self.assertEqual(self.combo.kw["values"],("item-001","item-005"))
        self.assertEqual(self.item.get(),"")
        self.item.set("item-005");click("Review selected candidate")
        self.assertEqual(button("Stage exact candidate…").kw["state"],"normal")
    def test_explicit_selection_cancel_and_exact_private_handoff(self):
        with patch.object(intake,"_read_local",wraps=intake._read_local) as reader:
            click("Preview mixed export")
            reader.assert_not_called()
        self.review()
        self.assertIn("validated: 2; unsupported: 1; malformed: 1; duplicate: 1",self.report.contents)
        self.assert_redacted()
        self.messages.askyesno.return_value=False;click("Stage exact candidate…")
        self.assertEqual(list(self.out.iterdir()),[])
        self.messages.askyesno.return_value=True;click("Stage exact candidate…")
        p=self.out/"tapik-patterniha-item-005.json"
        self.assertEqual(p.stat().st_mode & 0o777,0o600)
        data=json.loads(p.read_text());self.assertEqual(len(data["outbounds"]),1)
        self.assertEqual(data["outbounds"][0]["password"],"private-secret")
        # Existing authorized subscription workflow accepts the exact output.
        src=community.Source("permission-001",NOW+7*86400,True)
        preview=intake.preview(p.read_bytes(),src.provenance(),now=NOW,fmt="sing-box")
        self.assertEqual(len(preview["items"]),1)
        self.assertFalse(preview["connects"] or preview["routes_registered"])
        self.assert_redacted()
        original=p.read_bytes()
        click("Review selected candidate");click("Stage exact candidate…")
        self.assertEqual(p.read_bytes(),original)
        self.assertIn("Staging refused",self.report.contents)
    def test_tamper_during_modal(self):
        self.review()
        def tamper(*a,**kw):
            self.path.write_bytes(RAW+b"\n");return True
        self.messages.askyesno.side_effect=tamper;click("Stage exact candidate…")
        self.assertEqual(list(self.out.iterdir()),[])
        self.assertEqual(button("Stage exact candidate…").kw["state"],"disabled")
    def test_expiry_candidate_and_fields_change_fail_closed(self):
        self.review()
        self.item.set("item-004");click("Review selected candidate")
        self.assertEqual(button("Stage exact candidate…").kw["state"],"disabled")
        self.item.set("item-005");click("Review selected candidate")
        self.clock.return_value=NOW+8*86400
        self.messages.askyesno.return_value=True;click("Stage exact candidate…")
        self.assertEqual(list(self.out.iterdir()),[])
        self.clock.return_value=NOW;self.review()
        self.terms.set("changed");click("Stage exact candidate…")
        self.assertEqual(list(self.out.iterdir()),[])
        self.assertEqual(button("Stage exact candidate…").kw["state"],"disabled")
    def test_field_change_during_modal(self):
        self.review()
        def change(*a,**kw):self.item.set("item-001");return True
        self.messages.askyesno.side_effect=change;click("Stage exact candidate…")
        self.assertEqual(list(self.out.iterdir()),[])
    def test_nonprivate_directory_denied(self):
        self.review();self.out.chmod(0o755)
        self.messages.askyesno.return_value=True;click("Stage exact candidate…")
        self.assertEqual(list(self.out.iterdir()),[])

class Entry(unittest.TestCase):
    def test_unsupported_platform_no_file_read_or_write(self):
        Widget.all.clear()
        with patch.object(ui,"tk",TK),patch.object(ui,"ttk",TTK),patch.object(ui,"private_supported",return_value=False),patch.object(ui,"filedialog") as dialog,patch.object(intake,"_read_local") as read:
            ui.open_dialog(Widget())
            for title in ("Browse local export…","Preview mixed export","Stage exact candidate…"):
                self.assertEqual(button(title).kw["state"],"disabled");click(title)
            dialog.askopenfilename.assert_not_called();read.assert_not_called()
    def test_existing_provider_dialog_button(self):
        Widget.all.clear()
        with patch.object(provider,"tk",TK),patch.object(provider,"ttk",TTK),patch.object(ui,"open_dialog") as opener,patch.object(intake,"_read_local") as read:
            provider.show_subscription(Widget())
            click("Review Patterniha community export… (offline)")
            opener.assert_called_once()
            read.assert_not_called()

if __name__=="__main__":unittest.main()
