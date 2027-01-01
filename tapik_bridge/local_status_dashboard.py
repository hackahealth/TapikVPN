"""Read-only localhost dashboard inspired by Behno-VPN's MIT web panel.

Independent implementation: no external panel code, config edits, control files,
provider sockets, credentials export, background server, public bind or remote login.
"""
from __future__ import annotations

import argparse
import base64
import datetime
import hashlib
import hmac
import html
import json
import math
import os
from pathlib import Path
import secrets
import stat
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

from .egress_registry import BoundEgressRegistry
from .route_access import validate_strict
from .service_routing import ServiceRouting
from .smartdns import SmartDNS

MAX_CONFIG=2*1024*1024
MAX_STATE=8*1024*1024
MAX_ACCOUNTS=1024
FRESH_SECONDS=30
GB=1024**3


class DashboardError(ValueError):
    """Safe local diagnostic without a source path or private source contents."""


def _pairs(pairs):
    out={}
    for key,value in pairs:
        if key in out:
            raise DashboardError("duplicate JSON field")
        out[key]=value
    return out


def _read(path,limit):
    # Only explicitly selected regular files, no final symlink/FIFO/device,
    # bounded memory, no write. Match opened descriptor to pre-open identity.
    try:
        pre=os.lstat(path)
        if not stat.S_ISREG(pre.st_mode) or pre.st_size>limit:
            raise DashboardError("not a bounded regular file")
        flags=os.O_RDONLY|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0)|getattr(os,"O_BINARY",0)
        fd=os.open(path,flags)
        with os.fdopen(fd,"rb") as stream:
            st=os.fstat(stream.fileno())
            if (not stat.S_ISREG(st.st_mode) or st.st_size>limit
                    or (st.st_dev,st.st_ino)!=(pre.st_dev,pre.st_ino)):
                raise DashboardError("unsafe or replaced source file")
            raw=stream.read(limit+1)
        if not raw or len(raw)>limit:
            raise DashboardError("empty or oversized source file")
        data=json.loads(raw.decode("utf-8"),object_pairs_hook=_pairs,
                        parse_constant=lambda _: (_ for _ in ()).throw(DashboardError("invalid JSON")))
        if not isinstance(data,dict):
            raise DashboardError("JSON document must be an object")
        return data,st.st_mtime
    except (OSError,ValueError,UnicodeError,RecursionError):
        raise DashboardError("local JSON snapshot unavailable or invalid") from None


def _optional(path):
    try:
        return _read(path,MAX_STATE)
    except DashboardError:
        return {},None


def _count(value):
    return value if type(value) is int and 0<=value<=2**63-1 else None


def _timestamp(value):
    try:
        if type(value) not in (int,float) or not math.isfinite(value) or value<=0:
            return None
        return float(value)
    except (OverflowError,ValueError):
        return None


def _days(entry,now):
    raw=entry.get("expires")
    if raw in (None,""):
        return None,True
    if type(raw) is not str:
        return None,False
    try:
        day=datetime.date.fromisoformat(raw[:10])
        end=datetime.datetime.combine(day,datetime.time.max).timestamp()
        return max(0,math.ceil((end-now)/86400)),end>now
    except (ValueError,OverflowError,OSError):
        return None,False


def _quota(entry):
    value=entry.get("quota_gb",0)
    if isinstance(value,bool):
        raise DashboardError("invalid configured quota")
    try:
        amount=float(value or 0)*GB
        if not math.isfinite(amount) or not 0<=amount<=2**63-1:
            raise ValueError
        return int(amount) or None
    except (ValueError,TypeError,OverflowError):
        raise DashboardError("invalid configured quota") from None


def _data_dir(config_path,cfg,explicit):
    if explicit is not None:
        return Path(explicit)
    val=cfg.get("data_dir","bridge_data")
    if type(val) is not str or not val:
        raise DashboardError("invalid data directory")
    folder=Path(val)
    if folder.is_absolute() or ".." in folder.parts:
        raise DashboardError("select the data directory explicitly")
    return config_path.absolute().parent/folder


def _snapshot(config_path,*,data_dir=None,now=None,selected_account=None):
    """Project only non-secret fields using validators; never return raw config/live state."""
    now=time.time() if now is None else now
    if _timestamp(now) is None:
        raise DashboardError("invalid clock")
    p=Path(config_path)
    cfg,cfg_mtime=_read(p,MAX_CONFIG)
    users=cfg.get("users",[])
    if not isinstance(users,list) or len(users)>MAX_ACCOUNTS:
        raise DashboardError("invalid or oversized account set")
    entries={}
    for u in users:
        if (not isinstance(u,dict) or type(u.get("name")) is not str or not u["name"]
                or len(u["name"])>255 or u["name"] in entries
                or type(u.get("enabled",True)) is not bool
                or type(u.get("smart_dns_client_choice",False)) is not bool):
            raise DashboardError("invalid account data")
        entries[u["name"]]=u
    if selected_account is not None and selected_account not in entries:
        raise DashboardError("account not configured")
    try:
        validate_strict(cfg)
        registry=BoundEgressRegistry.from_bridge_config(cfg)
        policy=ServiceRouting.from_config(cfg,registry)
        smart=SmartDNS.from_config(cfg)
    except (ValueError,TypeError,AttributeError,KeyError,OverflowError,RecursionError):
        raise DashboardError("invalid configured route policy") from None
    directory=_data_dir(p,cfg,data_dir)
    live,live_mtime=_optional(directory/"live.json")
    usage,usage_mtime=_optional(directory/"usage.json")
    sample=_timestamp(live.get("time"))
    reported=live.get("users")
    # No stale data reclassified as live. The server may change config between
    # writes; require matching account set and a sample after the read config.
    live_fresh=(sample is not None and -2<=now-sample<=FRESH_SECONDS and
                sample>=cfg_mtime and isinstance(reported,dict) and set(reported)==set(entries)
                and live_mtime is not None and abs(live_mtime-sample)<=FRESH_SECONDS)
    rows=[]
    for index,(name,entry) in enumerate(entries.items(),1):
        if selected_account is not None and name != selected_account:
            continue
        quota=_quota(entry)
        days,date_ok=_days(entry,now)
        fresh_item=reported.get(name) if live_fresh else None
        if not isinstance(fresh_item,dict):
            fresh_item={}
        live_bytes=_count(fresh_item.get("bytes"))
        prior=usage.get(name)
        prior=prior if isinstance(prior,dict) else {}
        historical=_count(prior.get("bytes"))
        used=live_bytes if live_bytes is not None else historical
        remaining=max(0,quota-live_bytes) if quota is not None and live_bytes is not None else None
        enabled=entry.get("enabled",True)
        state=("disabled" if not enabled else "expired-or-invalid-date" if not date_ok else
               "quota-exhausted" if remaining==0 else "configured-enabled")
        grant=registry.policy.grants.get(name) if registry is not None else None
        routes=[]
        for route in sorted(grant.allowed) if grant else ():
            ep=registry.endpoints.get(route)
            kind=ep.kind if ep is not None else "direct"
            provider="openvpn-sidecar" if ep is not None and ep.provider=="openvpn-sidecar" else None
            routes.append({"id":route,"kind":kind,"provider":provider,"health":"unknown"})
        service=policy.catalog(name) if policy is not None else None
        # Omit submitted group labels/domains: route/group IDs are the bounded
        # public identifiers already defined by validated policy.
        groups=([{"id":g["id"],"routes":g["routes"]} for g in service["groups"]]
                if isinstance(service,dict) and service.get("enabled") is True else [])
        rows.append({"account":f"account-{index:04d}","state":state,"days_remaining":days,"expiry_unlimited":entry.get("expires") in (None,""),
                     "quota_bytes":quota,"quota_unlimited":quota is None,"used_bytes":used,
                     "usage_source":"fresh-local-sample" if live_bytes is not None else
                                    "historical-persisted" if historical is not None else "unknown",
                     "remaining_bytes":remaining,
                     "sessions":_count(fresh_item.get("sessions")),"devices":_count(fresh_item.get("devices")),
                     "connections":_count(fresh_item.get("connections")),
                     "bridge_default_allowed":entry.get("require_named_egress",False) is not True,
                     "smart_dns_choice":smart is not None and entry.get("smart_dns_client_choice") is True and entry.get("require_named_egress",False) is not True,
                     "routes":routes,"service_groups":groups,
                     "service_default_choices":service["default_routes"] if groups or (service and service.get("enabled") is True) else []})
    if selected_account is not None:
        row=rows[0]
        row["quota_period"]="month" if entries[selected_account].get("quota_period")=="month" else "account"
        return {"account":row,
                "sample_state":"fresh-local-sample" if live_fresh else "stale-or-unavailable",
                "sample_age_seconds":max(0,int(now-sample)) if sample is not None and sample<=now+2 else None}
    count_sum=lambda key: (sum(r[key] for r in rows) if live_fresh and all(r[key] is not None for r in rows) else None)
    return {"version":1,"scope":"local-read-only-config-and-samples",
            "health_verified":False,"sample_state":"fresh-local-sample" if live_fresh else "stale-or-unavailable",
            "sample_age_seconds":max(0,int(now-sample)) if sample is not None and sample<=now+2 else None,
            "accounts_total":len(rows),"accounts":rows,
            "sessions_total":count_sum("sessions"),"devices_total":count_sum("devices"),
            "streams_total":count_sum("connections")}


def snapshot(config_path,*,data_dir=None,now=None):
    """Public local viewer projection stays anonymous, with unchanged JSON schema."""
    return _snapshot(config_path,data_dir=data_dir,now=now)


def selected_account_snapshot(config_path,name,*,data_dir=None,now=None):
    """Native local operator preview. Return one selected account, never raw credentials.

    This is deliberately not exposed as an HTTP endpoint. The name is used to
    select an exact record from the same validated configuration snapshot,
    never inferred from the order of a separately read anonymous table.
    """
    if type(name) is not str or not name:
        raise DashboardError("select an account")
    return _snapshot(config_path,data_dir=data_dir,now=now,selected_account=name)


def _value(v):
    if v is None:return "نامشخص"
    return str(v)


def _human(n):
    if n is None:return "نامشخص"
    for unit,size in (("GiB",2**30),("MiB",2**20),("KiB",1024)):
        if n>=size:return f"{n/size:,.2f} {unit}"
    return f"{n} B"


def render(data):
    esc=lambda value:html.escape(_value(value),quote=True)
    rows=[]
    for entry in data["accounts"]:
        routes=", ".join(r["id"] for r in entry["routes"]) or "—"
        groups="; ".join(g["id"]+": "+", ".join(g["routes"]) for g in entry["service_groups"]) or "—"
        defaults=", ".join(entry["service_default_choices"]) or "—"
        cells=[entry["account"],entry["state"],
               "نامحدود" if entry["quota_unlimited"] else _human(entry["quota_bytes"]),
               _human(entry["used_bytes"]),
               "نامحدود" if entry["quota_unlimited"] else _human(entry["remaining_bytes"]),
               entry["usage_source"],"بدون انقضا" if entry["expiry_unlimited"] else entry["days_remaining"],entry["sessions"],entry["devices"],entry["connections"],
               "مجاز" if entry["bridge_default_allowed"] else "مسدود",routes,
               "مجاز" if entry["smart_dns_choice"] else "خیر",groups,defaults]
        rows.append("<tr>"+"".join("<td>"+esc(v)+"</td>" for v in cells)+"</tr>")
    return """<!DOCTYPE html><html lang="fa" dir="rtl"><head><meta charset="utf-8">
<title>پنل محلی تاپیک — فقط خواندن</title><style>body{font:15px system-ui;color:#192f44;margin:28px;background:#f5f8fa}h1{font-size:24px}section,table{background:white;border:1px solid #ccdce7;border-radius:10px;padding:12px}section{margin:12px 0}a{color:#185a9d}table{border-collapse:collapse;min-width:1100px}th,td{padding:9px;border-bottom:1px solid #dce5ed;text-align:right;white-space:normal}th{background:#e5eff7}caption{padding:10px} .scroll{overflow:auto}small{color:#4c5e6b}</style></head>
<body><h1>وضعیت محلی TapikVPN Bridge</h1><section><b>حساب‌ها:</b> """+esc(data["accounts_total"])+""" | نشست‌ها: """+esc(data["sessions_total"])+""" | دستگاه‌ها: """+esc(data["devices_total"])+""" | جریان‌ها: """+esc(data["streams_total"])+"""<p>منبع وضعیت: """+esc(data["sample_state"])+""" | سن نمونه (ثانیه): """+esc(data["sample_age_seconds"])+"""</p><p>فقط داده‌های محلی ثبت‌شده و مجوزهای تنظیمی؛ سلامت شبکه تأیید نشده است. شماره حساب‌ها به ترتیب فایل تنظیمات هستند. هیچ اطلاعات ورود یا IP نمایش داده نمی‌شود.</p><a href="/">تازه‌سازی دستی</a> · <a href="/status.json">JSON فقط وضعیت</a></section><div class="scroll"><table>
<caption>حساب‌ها، حجم و مجوزهای مسیر</caption><thead><tr>"""+ "".join("<th>"+x+"</th>" for x in
("حساب","وضعیت","سهمیه","مصرف","باقی‌مانده","منبع مصرف","روزهای اعتبار","نشست","دستگاه","جریان","پیش‌فرض بریج","مسیرهای مجاز","DNS هوشمند","گروه‌های سرویس","پیش‌فرض سرویس"))+"""</tr></thead><tbody>"""+ "".join(rows)+"""</tbody></table></div><p><small>اتصال HTTP فقط روی حلقه محلی؛ امکان مدیریت، تغییر تنظیمات یا اجرای فرمان وجود ندارد.</small></p></body></html>"""


def create_dashboard(config_path,*,port=0,data_dir=None,password=None):
    """Explicit operator launch; exact IPv4 loopback only, no externally supplied bind flag."""
    if type(port) is not int or not (port==0 or 1024<=port<=65535):
        raise DashboardError("invalid local dashboard port")
    password=secrets.token_urlsafe(24) if password is None else password
    if not isinstance(password,str) or len(password)<20 or not password.isascii():
        raise DashboardError("strong local capability required")
    expected=hashlib.sha256(("Basic "+base64.b64encode(("local:"+password).encode()).decode()).encode()).digest()

    class Handler(BaseHTTPRequestHandler):
        server_version="TapikLocal"
        sys_version=""
        def log_message(self,*args):pass
        def setup(self):
            super().setup()
            self.connection.settimeout(3)
        def _send(self,status,body=b"",content_type="text/plain; charset=utf-8",challenge=False):
            self.send_response(status)
            self.send_header("Content-Type",content_type)
            self.send_header("Content-Length",str(len(body)))
            self.send_header("Cache-Control","no-store, max-age=0")
            self.send_header("Pragma","no-cache")
            self.send_header("X-Content-Type-Options","nosniff")
            self.send_header("X-Frame-Options","DENY")
            self.send_header("Referrer-Policy","no-referrer")
            self.send_header("Content-Security-Policy","default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
            self.send_header("Connection","close")
            if challenge:self.send_header("WWW-Authenticate",'Basic realm="Tapik local read-only", charset="UTF-8"')
            self.end_headers()
            if body:self.wfile.write(body)
            self.close_connection=True
        def _authorized(self):
            target=f"127.0.0.1:{self.server.server_port}"
            if self.client_address[0]!="127.0.0.1" or self.headers.get_all("Host")!=[target]:
                self._send(403,b"Local access only");return False
            origins=self.headers.get_all("Origin") or []
            if (origins and origins!=["http://"+target]) or self.headers.get("Sec-Fetch-Site")=="cross-site":
                self._send(403,b"Cross-site requests denied");return False
            vals=self.headers.get_all("Authorization") or []
            if len(vals)!=1 or len(vals[0])>256 or not hmac.compare_digest(hashlib.sha256(vals[0].encode()).digest(),expected):
                self._send(401,b"Local operator authentication required",challenge=True);return False
            return True
        def do_GET(self):
            if not self._authorized():return
            if self.path not in ("/","/status.json"):
                self._send(404,b"Not found");return
            try:
                data=snapshot(config_path,data_dir=data_dir)
                if self.path=="/status.json":
                    self._send(200,json.dumps(data,ensure_ascii=False,separators=(",",":")).encode(),"application/json; charset=utf-8")
                else:
                    self._send(200,render(data).encode("utf-8"),"text/html; charset=utf-8")
            except (DashboardError,ValueError,TypeError,OverflowError,RecursionError):
                self._send(503,b"Local snapshot unavailable or invalid")
        def _not_allowed(self):
            self._send(405,b"Read-only")
        do_POST=do_PUT=do_PATCH=do_DELETE=do_OPTIONS=do_CONNECT=do_TRACE=do_HEAD=_not_allowed
        def send_error(self,code,message=None,explain=None):
            self._send(code,b"Request rejected")
    # Single local worker, socket inactivity timeout; no unbounded task/thread
    # creation. This is not a production HTTP server or remote admin endpoint.
    return HTTPServer(("127.0.0.1",port),Handler),password


def main(argv=None):
    p=argparse.ArgumentParser(description="Explicit local read-only Bridge dashboard")
    p.add_argument("--config",required=True)
    p.add_argument("--data-dir",help="explicit data directory, if necessary")
    p.add_argument("--port",type=int,default=0,help="0=random local port")
    a=p.parse_args(argv)
    try:
        snapshot(a.config,data_dir=a.data_dir) # refuse a broken config before opening a listener
        server,password=create_dashboard(a.config,port=a.port,data_dir=a.data_dir)
    except (DashboardError,OSError):
        print("Cannot start local status dashboard; check local configuration and port.")
        return 2
    print(f"Open http://127.0.0.1:{server.server_port}/ on this computer only.")
    print("Username: local")
    print(f"Temporary dashboard password: {password}")
    print("Read-only. Do not expose/reverse-proxy this listener; Ctrl+C closes it.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__=="__main__":
    raise SystemExit(main())
