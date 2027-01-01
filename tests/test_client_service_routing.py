"""Test service-routing client contracts and explicit profile flows without providers."""
import asyncio
import json
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock
from tapik_bridge.client_service_routing import discovery,normalize_policy,validate_ack,PROFILE_KEY
from tapik_bridge.windows_service_dialog import profile_with_policy
from tapik_bridge.client_route_catalog import account
from tapik_bridge.windows_egress import profile_mode,route_for_profile,save_profile_mode,LOCAL_MODE
from tapik_bridge.client import BridgeClient,BridgeError


def cat():
    return {"version":1,"enabled":True,"groups":[{"id":"ai","label":"AI","routes":["office"]},
            {"id":"custom","label":"Custom group","routes":["direct","tor1"]}],"default_routes":["direct"]}


POL={"version":1,"groups":{"ai":"office","custom":"tor1"},"default":"block"}


def bridge(**kw):
    return BridgeClient("fixture.invalid",443,"fixture","fixture-secret",service_routing=POL,**kw)


class Model(unittest.TestCase):
    def test_groups_grants_and_explicit_default(self):
        c=discovery({"service_routing":cat()})
        self.assertEqual(c.groups[0].routes,("block","office"))
        self.assertEqual(normalize_policy(POL,c),POL)
        self.assertEqual(account({"service_routing":cat()}).service_routing,c)
        for item in ({**POL,"groups":{"ai":"office"}},{**POL,"default":"tor1"},
                     {**POL,"groups":{"ai":"direct","custom":"tor1"}},{**POL,"version":True}):
            with self.assertRaises(ValueError):
                normalize_policy(item,c)

    def test_profile_modes(self):
        p=dict(protocol="Tapik Bridge",use_tun=True)
        c=discovery({"service_routing":cat()})
        p2=profile_with_policy(p,c,POL["groups"],POL["default"])
        self.assertTrue(p["use_tun"])
        self.assertFalse(p2["use_tun"])
        self.assertEqual(p2[PROFILE_KEY],POL)
        self.assertEqual(profile_mode(p2),"service")
        self.assertEqual(route_for_profile(p2),"service-routing")
        self.assertNotIn(PROFILE_KEY,save_profile_mode(p2,"inherit"))
        self.assertEqual(profile_mode(save_profile_mode(p2,"named","office")),"named")
        with self.assertRaises(ValueError):
            profile_with_policy(dict(p,bridge_tls=False),c,POL["groups"],"block")

    def test_ack_and_bounded_discovery(self):
        self.assertIsNone(discovery({"service_routing":{**cat(),"enabled":False}}))
        self.assertIsNone(discovery({"service_routing":{**cat(),"groups":[cat()["groups"][0]]*2}}))
        self.assertEqual(validate_ack({"service_routing_ack":{**POL,"accepted":True}},POL),POL)
        for ack in ({},{**POL,"accepted":False},{**POL,"accepted":True,"default":"direct"}):
            with self.assertRaises(ValueError):
                validate_ack({"service_routing_ack":ack},POL)

    def test_client_wire_is_immutable(self):
        p={"version":1,"groups":dict(POL["groups"]),"default":"block"}
        client=BridgeClient("fixture.invalid",443,"fixture","secret",service_routing=p)
        p["groups"]["ai"]="other"
        self.assertEqual(json.loads(client._hello())["service_routing"],POL)
        client.service_routing["groups"]["ai"]="other"
        self.assertEqual(client.service_routing,POL)
        self.assertNotIn("service_routing",json.loads(BridgeClient("fixture.invalid",443,"x","y")._hello()))
        for args in ({"use_tls":False},{"use_mux":False},{"listen_host":"0.0.0.0"},
                     {"egress_route":"office"},{"smart_dns_mode":"on"}):
            with self.assertRaises(ValueError):
                bridge(**args)
        with self.assertRaises(BridgeError):
            client._validate_service_routing({"service_routing_ack":{**POL,"accepted":True,"default":"direct"}})


class Streams(unittest.IsolatedAsyncioTestCase):
    async def test_no_fallback_legacy_or_udp_or_numeric(self):
        client=bridge()
        client._get_session=AsyncMock(return_value=None)
        client._open_bridge=AsyncMock()
        for udp,host,port in ((True,None,None),(False,"8.8.8.8",443),(False,"example.org",53),
                              (False,"example.org",443)):
            with self.assertRaises(BridgeError):
                await client._open_stream(udp,host,port)
        client._open_bridge.assert_not_called()

    async def test_live_ack_open_keeps_original_hostname(self):
        c=bridge()
        session=SimpleNamespace(closed=False,service_routing_ack=POL,open_stream=AsyncMock(return_value="fixture-stream"))
        c._mux=session
        c._get_session=AsyncMock(return_value=session)
        self.assertEqual(await c._open_stream(False,"Example.org",443),"fixture-stream")
        payload=session.open_stream.call_args.args[1]
        self.assertIn(b"example.org",payload)
        session.service_routing_ack={**POL,"default":"direct"}
        with self.assertRaises(BridgeError):
            await c._open_stream(False,"example.org",443)

    async def test_missing_ack_blocks_listener(self):
        c=bridge()
        c._get_session=AsyncMock(return_value=None)
        with self.assertRaises(BridgeError):
            await c.start_async()

class FakeWidget:
    all=[]
    def __init__(self,*args,**kwargs):
        self.kw=kwargs; self.items=[];self.selection=();self.events={}
        self.all.append(self)
    def pack(self,*args,**kwargs): pass
    def configure(self,**kwargs): self.kw.update(kwargs)
    def delete(self,*args): self.items=[]; self.selection=()
    def insert(self,_,label): self.items.append(label)
    def selection_set(self,index): self.selection=(index,)
    def curselection(self): return self.selection
    def bind(self,event,callback): self.events[event]=callback
    def __getattr__(self,name):
        if name not in ("activate","title","transient","grab_set","destroy","set","yview"):
            raise AttributeError(name)
        return lambda *a,**k:None


class Value:
    def __init__(self,master=None): self.value=""
    def set(self,v):self.value=v
    def get(self):return self.value


class Editor(unittest.TestCase):
    def test_user_entry_select_default_and_service_then_save(self):
        from unittest.mock import patch
        from tapik_bridge import windows_service_dialog as dlg
        FakeWidget.all.clear()
        widgets=SimpleNamespace(Frame=FakeWidget,Label=FakeWidget,Scrollbar=FakeWidget,
                                Combobox=FakeWidget,Button=FakeWidget)
        tk=SimpleNamespace(Toplevel=FakeWidget,Listbox=FakeWidget,StringVar=Value)
        messages=Mock()
        current=Mock(return_value=True)
        save=Mock(return_value=True)
        with patch.object(dlg,"ttk",widgets), patch.object(dlg,"tk",tk), patch.object(dlg,"messagebox",messages):
            dlg.open_editor(None,profile={"protocol":"Tapik Bridge"},catalog=discovery({"service_routing":cat()}),
                           current=current,save=save)
            rows=next(w for w in FakeWidget.all if w.items)
            combo=next(w for w in FakeWidget.all if "<<ComboboxSelected>>" in w.events)
            button=next(w for w in FakeWidget.all if w.kw.get("text")=="ذخیره برای اتصال بعدی")
            button.kw["command"](); save.assert_not_called()
            for i,value in enumerate(("block — مسدود","office","tor1")):
                rows.selection_set(i); rows.events["<<ListboxSelect>>"]()
                combo.kw["textvariable"].set(value); combo.events["<<ComboboxSelected>>"]()
            messages.askyesno.return_value=False
            button.kw["command"](); save.assert_not_called()
            messages.askyesno.return_value=True
            current.return_value=False
            button.kw["command"](); save.assert_not_called()
            current.return_value=True
            button.kw["command"](); save.assert_called_once()
            selection=save.call_args.args[0]
            self.assertEqual(selection[PROFILE_KEY],POL)
            self.assertFalse(selection["use_tun"])
