"""Exercise the Windows account dialog through its normal controls using a synthetic Bridge."""
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch
from tapik_bridge import windows_account_dialog as dialog
from tapik_bridge.client_route_catalog import account, apply_choice
from tapik_bridge.windows_egress import route_for_profile


def profile():
    return dict(protocol="Tapik Bridge", server="fixture.invalid", port=443, username="fixture",
                password="synthetic", use_tun=True)


def row(name="alpha", **kw):
    return dict({"id":name, "kind":"socks5", "available":True, "transport":"tcp-ip-only", "health":"unknown"}, **kw)


def info(rows=None, **extra):
    return dict({"route_catalog":{"version":1,"bridge_default_allowed":True,"smart_dns_choice":True,
                                  "routes":[row()] if rows is None else rows},
                 "smart_dns":{"version":1,"configured":True,"client_choice":True},
                 "remaining_bytes":1048576,"days_remaining":0}, **extra)


class Contract(unittest.TestCase):
    def test_quota(self):
        self.assertIn("1.00 MiB", account(info()).balance)
        self.assertIn("0 روز", account(info()).balance)
        self.assertIn("0 B", account(info(remaining_bytes=0)).balance)
        self.assertIn("نامحدود",account(info(remaining_bytes=None)).balance)
        self.assertIn("بدون انقضا",account(info(days_remaining=None)).balance)
        self.assertEqual(account({}).balance.count("نامشخص"),2)
        for bad in (-1,True,2.0,"private",2**66):
            self.assertIn("نامشخص",account(info(remaining_bytes=bad)).balance)

    def test_legacy_invalid(self):
        for data in ({},info(route_catalog={}),info(rows=[row(),row()]),info(rows=[row("x\ny")]),info(rows=[row(available=1)])):
            self.assertFalse(account(data).choices)

    def test_acl_scope(self):
        i=info(rows=[row(),row("down",available=False),row("future",kind="other")])
        a=account(i)
        self.assertEqual([r.mode for r in a.choices[:3]],["inherit","on","off"])
        named,down,future = a.choices[3:]
        self.assertTrue(named.enabled)
        for denied in (down,future):
            self.assertFalse(denied.enabled)
            with self.assertRaises(ValueError):
                apply_choice(profile(),a,denied)
        p=profile()
        self.assertEqual(route_for_profile(apply_choice(p,a,named)),"alpha")
        self.assertTrue(p["use_tun"])
        i["route_catalog"]["bridge_default_allowed"]=False
        i["route_catalog"]["smart_dns_choice"]=False
        self.assertEqual([r.mode for r in account(i).choices],["named"]*3)

    def test_provider_privacy_and_dns_grants(self):
        for field in ("configured","client_choice"):
            i=info(); i["smart_dns"][field]=False
            self.assertNotIn("on",[r.mode for r in account(i).choices])
        a=account(info(rows=[row(server="private.internal",password="private-password")], updates={"auth":"secret"}))
        for secret in ("private.internal","private-password","secret"):
            self.assertNotIn(secret,repr(a))
        i=info(); i["smart_dns"]["provider"]="shecan"
        self.assertIn("شکن",[c.label for c in account(i).choices if c.mode=="on"][0])

    def test_discovery_not_a_relay(self):
        factory=Mock()
        factory.return_value.test.return_value=info()
        p=dict(profile(),bridge_egress_route="old")
        kwargs=dict(known_hosts="fixture",version="1",device_id="local",device_name="test",factory=factory)
        self.assertTrue(dialog.fetch(p, **kwargs).choices)
        self.assertTrue(factory.call_args.kwargs["use_tls"])
        self.assertNotIn("egress_route",factory.call_args.kwargs)
        self.assertEqual(factory.call_args.kwargs["smart_dns_mode"],"inherit")
        factory.return_value.start.assert_not_called()
        with self.assertRaises(ValueError):
            dialog.fetch(dict(p,bridge_tls=False),**kwargs)


class Widget:
    items=[]
    callbacks=[]
    def __init__(self,*args,**kw):
        self.kw=kw; self.rows=[]; self.events={}; self.selection=(); self.items.append(self)
    def pack(self,*a,**kw): pass
    def configure(self,**kw): self.kw.update(kw)
    def insert(self,_,v): self.rows.append(v)
    def itemconfig(self,*a,**kw): pass
    def bind(self,event,fn): self.events[event]=fn
    def curselection(self): return self.selection
    def after(self,ms,fn): self.callbacks.append(fn)
    def __getattr__(self,name):
        if name not in ("title","transient","grab_set","set","yview","destroy"):raise AttributeError(name)
        return lambda *a,**kw:None


class Entry(unittest.TestCase):
    def setUp(self):
        Widget.items.clear(); Widget.callbacks.clear()
        self.app=SimpleNamespace(profiles=[profile()],selected_profile_idx=0,settings={},
             is_connected=False,is_connecting=False,is_disconnecting=False,save_json=Mock(),select_profile=Mock())
        self.msg=Mock()
        self.addCleanup(patch.stopall)
        patch.object(dialog,"messagebox",self.msg).start()
        patch.object(dialog,"tk",SimpleNamespace(Toplevel=Widget,Listbox=Widget)).start()
        patch.object(dialog,"ttk",SimpleNamespace(Frame=Widget,Label=Widget,Button=Widget,Scrollbar=Widget)).start()
        patch.object(dialog.threading,"Thread",lambda *,target,daemon:SimpleNamespace(start=target)).start()

    def open(self,result):
        reader=Mock(return_value=result)
        if isinstance(result,Exception): reader.side_effect=result
        dialog.open_dialog(self.app,known_hosts="fixture",version="1",device_name="test",profiles_file="mock",fetcher=reader)
        Widget.callbacks.pop(0)()

    def controls(self):
        menu=next(w for w in Widget.items if w.rows)
        button=next(w for w in Widget.items if w.kw.get("text")=="ذخیره برای اتصال بعدی")
        return menu,button

    def test_save_actual_dialog_command(self):
        self.open(account(info()))
        menu,button=self.controls()
        self.assertEqual(button.kw["state"],"disabled")
        menu.selection=(3,); menu.events["<<ListboxSelect>>"]()
        self.assertEqual(button.kw["state"],"normal")
        self.msg.askyesno.return_value=False
        button.kw["command"](); self.app.save_json.assert_not_called()
        self.msg.askyesno.return_value=True
        button.kw["command"](); self.app.save_json.assert_called_once()
        self.assertEqual(self.app.profiles[0]["bridge_egress_route"],"alpha")
        self.assertFalse(self.app.profiles[0]["use_tun"])

    def test_failed_auth(self):
        self.open(ValueError("private-password"))
        self.assertNotIn("private-password", str([w.kw for w in Widget.items]))
        self.assertFalse(any(w.rows for w in Widget.items))
        self.app.save_json.assert_not_called()

    def test_no_change_while_connected_expired_or_unavailable(self):
        self.open(account(info(rows=[row(available=False),row("other")])))
        menu,button=self.controls()
        for i,connected,stale in [(3,False,False),(4,True,False),(4,False,True)]:
            self.app.is_connected=connected
            if stale: self.app.profiles[0]["server"]="another.invalid"
            menu.selection=(i,);menu.events["<<ListboxSelect>>"](); button.kw["command"]()
            self.app.save_json.assert_not_called()
