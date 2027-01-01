"""Community category GUI: actual callback wiring, synthetic widgets and local inputs."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock,patch

from tapik_bridge import gui_domain_list_intake as ui
from tapik_bridge.domain_list_intake import Source,DomainListError
from tapik_bridge.service_routing_setup import groups_from_text

RAW=b"domain:example.org\nfull:private.example.net\ndomain:sub.example.org"
DRAFT="existing | Existing | other.org\n"
class ReviewFlow(unittest.TestCase):
    def test_binding_file_draft_partial_and_auth(self):
        with tempfile.TemporaryDirectory() as folder:
            p=Path(folder)/"category";p.write_bytes(RAW)
            source=Source("category","permission-001",True)
            selection=ui.Selection(str(p),source,"news","News",False)
            state,report=ui.prepare(selection,DRAFT)
            self.assertFalse(report["can_emit"])
            with self.assertRaises(DomainListError):
                ui.append_reviewed(state,selection,DRAFT,confirmed=True)
            selection=ui.Selection(str(p),source,"news","News",True)
            state,report=ui.prepare(selection,DRAFT)
            self.assertTrue(report["can_emit"])
            self.assertEqual(report["omitted"],2)
            self.assertEqual(report["draft_group"]["domains"],["example.org"])
            with self.assertRaises(DomainListError):
                ui.append_reviewed(state,selection,DRAFT,confirmed=False)
            for changed,draft in ((selection,DRAFT+"\n"),(ui.Selection(str(p),source,"other","News",True),DRAFT)):
                with self.assertRaises(DomainListError):
                    ui.append_reviewed(state,changed,draft,confirmed=True)
            result=ui.append_reviewed(state,selection,DRAFT,confirmed=True)
            self.assertEqual(groups_from_text(result)[1],{"id":"news","label":"News","domains":["example.org"]})
            p.write_bytes(RAW+b"\n")
            with self.assertRaises(DomainListError):
                ui.append_reviewed(state,selection,DRAFT,confirmed=True)
            p.write_bytes(RAW)
            state,report=ui.prepare(selection,"existing | Existing | child.example.org")
            self.assertFalse(report["can_emit"])
            with self.assertRaises(DomainListError):
                ui.prepare(ui.Selection(str(p),Source("category","permission",False),"news","News",True),DRAFT)

    def test_bounded_reader_and_symlink(self):
        with tempfile.TemporaryDirectory() as folder:
            p=Path(folder)/"source";p.write_bytes(b"x"*32769)
            with self.assertRaises(DomainListError):ui.read_category(p)
            p.write_bytes(RAW)
            self.assertEqual(ui.read_category(p),RAW)
            if os.name=="posix":
                link=Path(folder)/"link";link.symlink_to(p)
                with self.assertRaises(DomainListError):ui.read_category(link)
            with self.assertRaises(DomainListError):ui.read_category(folder)


class Var:
    def __init__(self,master=None,value=""):
        self.v=value; self.callbacks=[]
    def get(self):return self.v
    def set(self,value):
        self.v=value
        for cb in self.callbacks:cb()
    def trace_add(self,_,cb):self.callbacks.append(cb)


class Widget:
    all=[]
    def __init__(self,*args,**kw):
        self.kw=kw; self.contents="";self.destroyed=False
        self.all.append(self)
    def pack(self,*a,**kw):pass
    def grid(self,*a,**kw):pass
    def columnconfigure(self,*a,**kw):pass
    def configure(self,**kw):self.kw.update(kw)
    def title(self,*a):pass
    def transient(self,*a):pass
    def grab_set(self):pass
    def protocol(self,*a):pass
    def destroy(self):self.destroyed=True
    def delete(self,*a):self.contents=""
    def insert(self,_,value):self.contents+=value
    def get(self,*a):return self.contents


class RealCallback(unittest.TestCase):
    def setUp(self):
        Widget.all.clear()
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.path=Path(self.temp.name)/"category.txt";self.path.write_bytes(RAW)
        self.rows=Widget();self.rows.contents=DRAFT
        self.messages=Mock();self.pick=Mock()
        self.pick.askopenfilename.return_value=str(self.path)
        self.addCleanup(patch.stopall)
        patch.object(ui,"tk",SimpleNamespace(Toplevel=Widget,Text=Widget,StringVar=Var,BooleanVar=Var,TclError=RuntimeError)).start()
        patch.object(ui,"ttk",SimpleNamespace(Frame=Widget,Label=Widget,Entry=Widget,Checkbutton=Widget,Button=Widget)).start()
        patch.object(ui,"messagebox",self.messages).start()
        patch.object(ui,"filedialog",self.pick).start()
        self.win=ui.open_dialog(None,self.rows)
        self.buttons={w.kw["text"]:w for w in Widget.all if "command" in w.kw}
        # Exercise real Browse callback and edit variables via widgets.
        self.buttons["Browse…"].kw["command"]()
        vals=[w.kw["textvariable"] for w in Widget.all if "textvariable" in w.kw]
        self.assertEqual(vals[0].get(),str(self.path))
        for v,value in zip(vals[1:],("category","permission-001","","news","News")):v.set(value)
        checks=[w.kw["variable"] for w in Widget.all if "variable" in w.kw]
        self.authorize,self.partial=checks
        self.preview=self.buttons["Preview / review"]
        self.append=self.buttons["Append reviewed row"]

    def click(self,button):button.kw["command"]()

    def test_real_modal_preview_omissions_and_confirm_append_only(self):
        self.click(self.preview)
        self.assertEqual(self.append.kw["state"],"disabled")
        self.authorize.set(True);self.click(self.preview)
        self.assertEqual(self.append.kw["state"],"disabled")
        self.partial.set(True);self.click(self.preview)
        self.assertEqual(self.append.kw["state"],"normal")
        self.messages.askyesno.return_value=False
        self.click(self.append)
        self.assertEqual(self.rows.contents,DRAFT)
        self.messages.askyesno.return_value=True
        self.click(self.append)
        self.assertTrue(self.win.destroyed)
        self.assertEqual(groups_from_text(self.rows.contents)[1]["domains"],["example.org"])

    def test_changed_file_during_confirmation_cannot_append(self):
        self.authorize.set(True);self.partial.set(True);self.click(self.preview)
        def tamper(*args,**kwargs):
            self.path.write_bytes(RAW+b"\n")
            return True
        self.messages.askyesno.side_effect=tamper
        self.click(self.append)
        self.assertEqual(self.rows.contents,DRAFT)
        self.assertFalse(self.win.destroyed)
        self.assertEqual(self.append.kw["state"],"disabled")

    def test_draft_changes_block_append(self):
        self.authorize.set(True);self.partial.set(True);self.click(self.preview)
        self.rows.contents=DRAFT+"new | New | another.org\n"
        self.messages.askyesno.return_value=True
        self.click(self.append)
        self.assertEqual(self.append.kw["state"],"disabled")
        self.messages.askyesno.assert_not_called()

class GroupEditorEntry(unittest.TestCase):
    def test_existing_bridge_editor_button_enters_modal_not_save(self):
        from tapik_bridge import gui_service_routing as groups
        Widget.all.clear()
        win,frame=Widget(),Widget()
        existing={"enabled":True,"groups":[{"id":"first","label":"First","domains":["already.org"]}],"users":{}}
        panel=SimpleNamespace(cfg=lambda:{"service_routing":existing},config_path="never-written")
        with patch.object(groups,"_window",return_value=(win,frame)), \
             patch.object(groups,"tk",SimpleNamespace(BooleanVar=Var,Text=Widget)), \
             patch.object(groups,"ttk",SimpleNamespace(Checkbutton=Widget,Label=Widget,Frame=Widget,Button=Widget)), \
             patch.object(ui,"open_dialog") as dialog,patch.object(groups.setup,"save") as save:
            groups.edit_groups(panel)
            button=next(w for w in Widget.all if w.kw.get("text")=="Review community category… (offline)")
            button.kw["command"]()
            dialog.assert_called_once()
            target,rows=dialog.call_args.args
            self.assertIs(target,win)
            self.assertIn("first | First | already.org",rows.contents)
            save.assert_not_called()
            self.assertEqual(existing["groups"],[{"id":"first","label":"First","domains":["already.org"]}])
