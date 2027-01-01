"""Opt-in local Linux companion. Staging never changes a live traffic session."""
import asyncio
import copy
import hashlib
import json
import os
import re
import secrets
import socket
import stat
import tempfile
import time
from pathlib import Path

from .chrome_account_status import MAX, _address, _same_user
from .client_service_routing import discovery, normalize_policy
from .protocol import BridgeError

TOKEN = re.compile(r"[0-9a-f]{32}\Z")
LIST = "inspect_service_policy"
STAGE = "stage_service_policy"


def validate_request(req):
    if type(req) is not dict or type(req.get("version")) is not int or req["version"] != 1:
        raise ValueError("invalid version")
    _address(req.get("port"))
    if not isinstance(req.get("nonce"), str) or not TOKEN.fullmatch(req["nonce"]):
        raise ValueError("invalid request")
    keys = {"version","action","port","nonce"}
    if req.get("action") == STAGE:
        keys.update(("token","policy"))
        if not isinstance(req.get("token"), str) or not TOKEN.fullmatch(req["token"]):
            raise ValueError("invalid ticket")
        normalize_policy(req.get("policy"))
    elif req.get("action") != LIST:
        raise ValueError("unsupported operation")
    if set(req) != keys:
        raise ValueError("unexpected fields")


def _store(client):
    raw = os.environ.get("XDG_RUNTIME_DIR", "")
    if not os.path.isabs(raw):
        raise ValueError("private XDG_RUNTIME_DIR required")
    root = Path(raw)
    st = root.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
        raise ValueError("XDG_RUNTIME_DIR must be private and user-owned")
    # Bind to local listener and exact operator-selected remote identity; expose no address or username.
    key = [client.server,client.port,client.username,client.domain,client.path,client.listen_port]
    digest = hashlib.sha256(json.dumps(key,ensure_ascii=True).encode()).hexdigest()
    return root / ("tapik-chrome-policy-"+digest+".json")


def save(client, policy):
    path = _store(client)
    with tempfile.NamedTemporaryFile(mode="w",dir=path.parent,delete=False) as out:
        tmp = Path(out.name)
        try:
            json.dump(normalize_policy(policy),out); out.flush(); os.fsync(out.fileno())
            os.replace(tmp,path)
        finally:
            tmp.unlink(missing_ok=True)


async def blocked_editor_policy(client):
    """Edit bootstrap never sends application traffic over an unintended exit."""
    cat = discovery(await asyncio.wait_for(client.ping(),6))
    if cat is None:
        raise ValueError("Bridge did not advertise an enabled service catalog")
    return normalize_policy({"version":1,"groups":{g.id:"block" for g in cat.groups},"default":"block"},cat)


async def read_for_reconnect(client):
    """Only before opening a listener; fail if missing, obsolete, revoked or malformed."""
    path = _store(client)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)) as src:
        s = os.fstat(src.fileno())
        if not stat.S_ISREG(s.st_mode) or s.st_uid != os.geteuid() or s.st_mode & 0o077 or s.st_size > MAX:
            raise ValueError("unsafe staged policy")
        policy = json.loads(src.read(MAX+1))
    cat = discovery(await asyncio.wait_for(client.ping(),6))
    if cat is None:
        raise ValueError("Bridge did not advertise an enabled service catalog")
    return normalize_policy(policy,cat)


def _public(cat):
    return {"version":1,"enabled":True,"groups":[{"id":g.id,"label":g.label,"routes":list(g.routes)} for g in cat.groups],
            "default_routes":list(cat.default_routes)}


def _live(client,mux):
    s = client._socks_server
    return (mux is not None and not mux.closed and client._mux is mux and client.connected and s and s.is_serving()
            and any(sock.getsockname()[:2] == ("127.0.0.1",client.listen_port) for sock in s.sockets or ()))


class Editor:
    def __init__(self,client):
        self.client = client
        self.ticket = None
        self.lock = asyncio.Lock()

    async def handle(self,req):
        validate_request(req)
        c = self.client
        mux = c._mux
        if req["port"] != c.listen_port or self.lock.locked() or not _live(c,mux):
            raise ValueError("disconnected")
        async with self.lock:
            ticket = self.ticket
            self.ticket = None  # all tickets single-use; only one outstanding editor
            if req["action"] == STAGE and (not ticket or ticket[1] is not mux or time.monotonic() > ticket[2]
                                           or not secrets.compare_digest(req["token"],ticket[0])):
                raise ValueError("stale edit")
            probe = copy.copy(c)
            probe.account_info = {}
            cat = discovery(await asyncio.wait_for(probe.ping(),5))
            if cat is None or not _live(c,mux):
                raise ValueError("grant not available")
            if req["action"] == LIST:
                token = secrets.token_hex(16)
                self.ticket = token,mux,time.monotonic()+120,cat
                return {"status":"catalog","token":token,"catalog":_public(cat)}
            if cat != ticket[3]:
                raise ValueError("grants changed")
            save(c,normalize_policy(req["policy"],cat))
            return {"status":"staged"}


async def start_editor(client):
    if (client.listen_host != "127.0.0.1" or not client.use_tls or not client.domain or not client.use_mux
            or client.egress_route is not None or client.smart_dns_mode != "inherit"):
        raise ValueError("Policy editor requires compatible CA-verified localhost companion")
    _store(client)
    editor = Editor(client)

    async def handler(reader,writer):
        try:
            if not _same_user(writer.get_extra_info("socket")): return
            raw = await asyncio.wait_for(reader.readline(),2)
            if not raw.endswith(b"\n") or len(raw)>MAX: return
            reply = await editor.handle(json.loads(raw))
            wire = json.dumps(reply,separators=(",",":"),ensure_ascii=False).encode()
            if len(wire) <= MAX:
                writer.write(wire); await asyncio.wait_for(writer.drain(),1)
        except (ValueError,OSError,TimeoutError,BridgeError,RuntimeError,TypeError):
            pass
        finally:
            writer.close()
    return await asyncio.start_unix_server(handler,_address(client.listen_port)+".policy",backlog=4,limit=MAX)


def native_call(req):
    """Separate socket: legacy read-only companion can never stage a policy."""
    validate_request(req)
    reply = {"version":1,"port":req["port"],"nonce":req["nonce"],"status":"unavailable"}
    try:
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(7); s.connect(_address(req["port"])+".policy")
            if not _same_user(s): return reply
            raw = json.dumps(req,separators=(",",":")).encode()
            if len(raw) >= MAX: return reply
            s.sendall(raw+b"\n")
            with s.makefile("rb") as f: data = f.read(MAX+1)
            if len(data)>MAX: return reply
            value = json.loads(data)
        if req["action"] == STAGE and value == {"status":"staged"}:
            reply["status"]="staged"
        elif req["action"] == LIST and type(value) is dict and value.get("status")=="catalog":
            cat = discovery({"service_routing":value.get("catalog")})
            tok = value.get("token")
            if cat and isinstance(tok,str) and TOKEN.fullmatch(tok):
                reply.update(status="catalog",token=tok,catalog=_public(cat))
    except (ValueError,OSError,TypeError):
        pass
    return reply
