"""Offline authorized subscription intake. Metadata only; no download, runtime or route grants.

Provider credentials remain in the operator-selected input file / transient memory.
Never use this module as a trusted endpoint directory or connection approval.
"""
from __future__ import annotations

import argparse
import base64
import binascii
from dataclasses import dataclass
import hashlib
import ipaddress
import json
import os
import re
import stat
import sys
import time
import urllib.parse
import uuid

from .links import link_to_outbound

MAX_INPUT = 256 * 1024
MAX_ITEMS = 128
MAX_LINE = 8192
MAX_VALIDITY = 31 * 86400
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
DNS = re.compile(r"(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?\Z",re.ASCII)
BASE64 = re.compile(r"[A-Za-z0-9+/_-]+={0,2}\Z",re.ASCII)
TYPES = {"vless","vmess","trojan","shadowsocks"}
AEAD = {"aes-128-gcm","aes-256-gcm","chacha20-ietf-poly1305"}
BASIS = {"operator-owned","provider-account","provider-published-authorized"}


class IntakeError(ValueError):
    """Safe static diagnostic; never holds original input, endpoint or secret."""


def _fail(message):
    raise IntakeError(message)


@dataclass(frozen=True)
class Provenance:
    source_id: str
    authorization_basis: str
    terms_ref: str
    expires_at: int
    authorized: bool

    def valid(self, now):
        if (not isinstance(self.source_id,str) or not ID.fullmatch(self.source_id)
                or type(self.authorization_basis) is not str or self.authorization_basis not in BASIS
                or not isinstance(self.terms_ref,str) or not ID.fullmatch(self.terms_ref)
                or self.authorized is not True or type(now) is not int
                or type(self.expires_at) is not int or not now < self.expires_at <= now + MAX_VALIDITY):
            _fail("explicit authorization, source/terms references and unexpired validity required")
        return {"source_id":self.source_id,"authorization_basis":self.authorization_basis,
                "terms_ref":self.terms_ref,"expires_at":self.expires_at}


def _pairs(items):
    result={}
    for k,v in items:
        if k in result:
            _fail("duplicate JSON field")
        result[k]=v
    return result


def _json(text):
    try:
        return json.loads(text,object_pairs_hook=_pairs,parse_constant=lambda _: _fail("invalid JSON value"))
    except (ValueError,TypeError,RecursionError):
        _fail("invalid bounded JSON")


def _decode_base64(text):
    if len(text)>MAX_INPUT or not BASE64.fullmatch(text):
        _fail("invalid bounded base64")
    try:
        raw=base64.b64decode(text+"="*(-len(text)%4),altchars=b"-_",validate=True)
        if (not raw or len(raw)>MAX_INPUT or base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
                != text.replace("+","-").replace("/","_").rstrip("=")):
            _fail("decoded subscription too large or empty")
        return raw.decode("utf-8","strict")
    except (ValueError,UnicodeError,binascii.Error):
        _fail("invalid bounded base64")


def _hostname(value):
    if type(value) is not str or not value.isascii() or "%" in value or len(value)>253:
        _fail("invalid endpoint address")
    try:
        address=ipaddress.ip_address(value)
    except ValueError:
        host=value.lower()
        if (not DNS.fullmatch(host) or host.endswith((".local",".localhost",".internal",".lan",".home.arpa",".onion",".invalid",".test"))
                or any(part.startswith("xn--") for part in host.split("."))):
            _fail("endpoint requires ordinary public DNS name")
        return host
    if (not address.is_global or address.is_multicast or address.is_reserved or address.is_loopback
            or address.is_link_local or address.is_unspecified
            or (address.version==6 and (address.ipv4_mapped or address.sixtofour or address.teredo
                                        or address not in ipaddress.ip_network("2000::/3")))):
        _fail("non-public or special literal endpoint")
    return str(address)


def _text(value, limit=1024):
    if type(value) is not str or not 1<=len(value)<=limit or any(ord(c)<32 or ord(c)==127 for c in value):
        _fail("invalid credential or field")
    return value


def _port(value):
    if type(value) is not int or not 1<=value<=65535 or value in (53,853):
        _fail("invalid TCP endpoint port")
    return value


def _tls(value, host):
    if type(value) is not dict or set(value)-{"enabled","server_name","insecure","alpn"}:
        _fail("only normal verified TLS is accepted")
    if value.get("enabled") is not True or value.get("insecure",False) is not False:
        _fail("verified TLS required")
    server_name=_hostname(value.get("server_name",host))
    alpn=value.get("alpn",[])
    if not isinstance(alpn,list) or any(x not in ("h2","http/1.1") for x in alpn) or len(alpn)!=len(set(alpn)):
        _fail("unsupported TLS protocol")
    result={"enabled":True,"server_name":server_name}
    if alpn:
        result["alpn"]=alpn
    return result


def _outbound(raw):
    if type(raw) is not dict or raw.get("type") not in TYPES:
        _fail("unsupported outbound type")
    kind=raw["type"]
    common={"type","tag","server","server_port","network"}
    specific={"vless":{"uuid","tls","packet_encoding"},"vmess":{"uuid","tls","packet_encoding","alter_id","security"},
              "trojan":{"password","tls"},"shadowsocks":{"password","method"}}[kind]
    if set(raw)-common-specific or raw.get("network","tcp")!="tcp":
        _fail("unsupported outbound fields, transport or policy")
    host=_hostname(raw.get("server")); port=_port(raw.get("server_port"))
    out={"type":kind,"server":host,"server_port":port,"network":"tcp"}
    if "tag" in raw:
        _text(raw["tag"],128)  # discarded, not rendered
    if kind in ("vless","vmess"):
        try:
            uid=uuid.UUID(_text(raw.get("uuid"),36))
            if uid.int==0:
                _fail("zero account UUID")
            out["uuid"]=str(uid)
        except (TypeError,ValueError,AttributeError):
            _fail("invalid account UUID")
        if kind=="vmess":
            aid=raw.get("alter_id",0)
            if type(aid) is not int or aid!=0 or raw.get("security","auto") not in ("auto","aes-128-gcm","chacha20-poly1305"):
                _fail("legacy VMess or unsupported cipher")
            out.update(alter_id=0,security=raw.get("security","auto"))
        if raw.get("packet_encoding","xudp") not in ("xudp","packetaddr"):
            _fail("invalid packet type")
    else:
        out["password"]=_text(raw.get("password"))
    if kind=="shadowsocks":
        if raw.get("method") not in AEAD:
            _fail("only standard AEAD Shadowsocks accepted")
        out["method"]=raw["method"]
    else:
        out["tls"]=_tls(raw.get("tls"),host)
    return out


def _uri(line):
    if len(line)>MAX_LINE or any(ord(c)<33 or ord(c)>126 for c in line):
        _fail("invalid bounded share link")
    scheme=line.partition("://")[0]
    if scheme not in {"vless","vmess","trojan","ss"}:
        _fail("supported: VLESS, VMess, Trojan, Shadowsocks; no source URL")
    # Strict prevalidation avoids a permissive legacy parser silently ignoring
    # unknown security/transport or control fields from a subscription.
    if scheme=="vmess":
        data=_json(_decode_base64(line[8:]))
        if not isinstance(data,dict) or set(data)-{"v","ps","add","port","id","aid","scy","net","type","tls","sni","alpn","host","path"}:
            _fail("unsupported VMess share link fields")
        pv=data.get("port")
        if type(pv) is not int and (type(pv) is not str or not re.fullmatch(r"[0-9]{1,5}",pv)):
            _fail("invalid explicit VMess port")
        _port(int(pv))
        if data.get("net","tcp")!="tcp" or data.get("type","none") not in ("none","") or data.get("host") or data.get("path") or data.get("tls")!="tls":
            _fail("only standard TCP with verified TLS is accepted")
    else:
        try:
            p=urllib.parse.urlsplit(line)
            q=urllib.parse.parse_qs(p.query,keep_blank_values=True,strict_parsing=True,max_num_fields=16)
        except ValueError:
            _fail("invalid share link syntax")
        if (any(len(v)!=1 for v in q.values()) or set(q)-{"security","sni","type","encryption","alpn"}
                or p.path not in ("","/") or p.password is not None):
            if scheme!="ss" or p.query or p.path not in ("","/"):
                _fail("unsupported share link fields")
        if scheme=="ss":
            if p.query:
                _fail("plugin or additional share link parameters unsupported")
        else:
            try:
                _port(p.port)
            except ValueError:
                _fail("explicit valid share link port required")
            if (q.get("type",["tcp"])!=["tcp"] or q.get("security",["tls" if scheme=="trojan" else "none"])!=["tls"]
                    or q.get("encryption",["none"])!=["none"]):
                _fail("only standard TCP with verified TLS is accepted")
    try:
        return _outbound(link_to_outbound(line,"private"))
    except (ValueError,TypeError,KeyError,AttributeError,OverflowError,UnicodeError,IndexError):
        _fail("share link failed strict validation")


def _parse(raw, fmt="auto"):
    if type(raw) is not bytes or not 0<len(raw)<=MAX_INPUT:
        _fail("empty or oversized subscription")
    try:
        text=raw.decode("utf-8","strict").strip()
    except UnicodeError:
        _fail("subscription must be UTF-8")
    if fmt not in ("auto","links","base64","sing-box"):
        _fail("unknown local subscription format")
    if fmt=="sing-box" or (fmt=="auto" and text.startswith("{")):
        obj=_json(text)
        if not isinstance(obj,dict) or set(obj)!={"outbounds"} or type(obj["outbounds"]) is not list:
            _fail("only an outbounds-only sing-box JSON export is accepted")
        items=obj["outbounds"]
        parse_item=_outbound
    else:
        if fmt=="base64" or (fmt=="auto" and "://" not in text):
            text=_decode_base64(text)
        items=[line.strip() for line in text.splitlines() if line.strip()]
        parse_item=_uri
    if not 1<=len(items)<=MAX_ITEMS:
        _fail("invalid number of subscription items")
    result=[]
    seen=set()
    for i,item in enumerate(items,1):
        try:
            normalized=parse_item(item)
            key=json.dumps(normalized,sort_keys=True,separators=(",",":"))
            if key in seen:
                _fail("duplicate normalized outbound")
            seen.add(key);result.append(normalized)
        except (IntakeError,TypeError,ValueError):
            _fail(f"subscription item {i} rejected; inspect original export privately")
    return result


def _read_local(path):
    # POSIX regular file/no symlink; unsupported platforms fail closed rather
    # than silently using unsafe filesystem semantics for credential-bearing input.
    if os.name!="posix" or not hasattr(os,"O_NOFOLLOW"):
        _fail("secure local file import unavailable on this platform")
    try:
        fd=os.open(path,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW)
        with os.fdopen(fd,"rb") as f:
            st=os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_size>MAX_INPUT:
                _fail("invalid local input file")
            return f.read(MAX_INPUT+1)
    except OSError:
        _fail("cannot read selected local input")


def preview(raw,provenance,*,now,fmt="auto"):
    record=provenance.valid(now)
    normalized=_parse(raw,fmt)
    digest=hashlib.sha256(b"TapikVPN-offline-subscription-v1\0"+fmt.encode()+b"\0"+
                          json.dumps(record,sort_keys=True).encode()+b"\0"+raw).hexdigest()
    return {"version":1,"source":record,"confirmation_sha256":digest,"status":"syntax-validated-only",
            "items":[{"id":f"item-{i:03d}","protocol":out["type"],"health":"unknown",
                      "authorization":"operator-attested-not-verified"} for i,out in enumerate(normalized,1)],
            "connects":False,"routes_registered":False,"credentials_exported":False}


def approve(raw,provenance,*,now,confirmation,fmt="auto"):
    result=preview(raw,provenance,now=now,fmt=fmt)
    if type(confirmation) is not str or confirmation!=result["confirmation_sha256"]:
        _fail("exact reviewed subscription confirmation required")
    result["status"]="operator-approved-metadata-only"
    return result


def _public_pin(value):
    address=_hostname(value)
    try:
        return str(ipaddress.ip_address(address))
    except ValueError:
        _fail("explicit independently verified public literal IP required")


def _stage_details(raw,provenance,*,now,fmt,subscription_confirmation,item_id,route_id,
                   listen_port,pinned_ip,isolated):
    reviewed=approve(raw,provenance,now=now,confirmation=subscription_confirmation,fmt=fmt)
    selected=next((i for i,item in enumerate(reviewed["items"]) if item["id"]==item_id),None)
    if selected is None or isolated is not True:
        _fail("select one reviewed item and confirm administrator-managed isolation")
    try:
        from .route_access import register
        registration=register({},route_id,"socks5",_port(listen_port),isolated=True)["upstreams"][0]
    except (ValueError,KeyError,TypeError):
        _fail("invalid isolated route registration candidate")
    pin=_public_pin(pinned_ip)
    outbound=dict(_parse(raw,fmt)[selected])
    # A literal supplied by the provider cannot be silently redirected.
    try:
        original_ip=str(ipaddress.ip_address(outbound["server"]))
    except ValueError:
        original_ip=None
    if original_ip is not None and original_ip!=pin:
        _fail("selected literal endpoint conflicts with independently verified pin")
    outbound.update(server=pin,network="tcp",tag="approved-provider")
    config={"log":{"disabled":True},
            "inbounds":[{"type":"socks","tag":"local-only","listen":"127.0.0.1","listen_port":listen_port}],
            "outbounds":[outbound],
            "route":{"rules":[{"network":"udp","action":"reject"},{"ip_is_private":True,"action":"reject"},
                              {"port":[53,853],"action":"reject"}],"final":"approved-provider"}}
    binding={"subscription_confirmation":subscription_confirmation,"item_id":item_id,
             "route_id":route_id,"listen_port":listen_port,"pinned_ip":pin,"isolated":True}
    digest=hashlib.sha256(b"TapikVPN-offline-sidecar-v1\0"+json.dumps(binding,sort_keys=True,separators=(",",":")).encode()).hexdigest()
    summary={"version":1,"status":"private-sidecar-config-preview","item_id":item_id,
             "protocol":outbound["type"],"source":reviewed["source"],"health":"unknown",
             "confirmation_sha256":digest,"registration_candidate":registration,
             "connects":False,"routes_registered":False,"runtime_verified":False}
    return config,summary


def stage_preview(raw,provenance,**kwargs):
    """Only redacted metadata; a different pinned IP/port/item/source changes confirmation."""
    _,summary=_stage_details(raw,provenance,**kwargs)
    return summary


def _write_private(directory,filename,config):
    if os.name!="posix" or not hasattr(os,"O_NOFOLLOW") or not hasattr(os,"O_DIRECTORY"):
        _fail("secure private sidecar config staging unavailable on this platform")
    dfd=None
    created=False
    try:
        dfd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        st=os.fstat(dfd)
        if st.st_uid!=os.geteuid() or stat.S_IMODE(st.st_mode)&0o077:
            _fail("output directory must be operator-owned and private (0700)")
        fd=os.open(filename,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=dfd)
        created=True
        with os.fdopen(fd,"w",encoding="utf-8") as f:
            os.fchmod(f.fileno(),0o600)
            json.dump(config,f,indent=2)
            f.write("\n");f.flush();os.fsync(f.fileno())
    except OSError:
        # Delete only the new file from a failed write, never replace an existing file.
        if created and dfd is not None:
            try:os.unlink(filename,dir_fd=dfd)
            except OSError:pass
        _fail("cannot create unique private sidecar configuration")
    finally:
        if dfd is not None:os.close(dfd)


def stage(raw,provenance,*,confirmation,out_dir,**kwargs):
    """Write a private administrator-owned candidate, not a running or granted upstream."""
    config,summary=_stage_details(raw,provenance,**kwargs)
    if type(confirmation) is not str or confirmation!=summary["confirmation_sha256"]:
        _fail("exact private sidecar preview confirmation required")
    filename="tapik-sidecar-"+summary["registration_candidate"]["name"]+".json"
    _write_private(out_dir,filename,config)
    summary.update(status="private-sidecar-config-staged",private_config_name=filename, contains_private_credentials=True)
    return summary


MAX_HEALTH_AGE=300


def recommend(approved,health,*,now):
    """Read-only deterministic recommendation; no implicit connection or fallback.

    Health is explicitly measured by the authorized operator elsewhere. Unknown,
    stale, expired, mismatching and failed records cannot win. Recommendation is
    advisory and must still be manually verified and explicitly connected.
    """
    if (not isinstance(approved,dict) or approved.get("status")!="operator-approved-metadata-only"
            or type(now) is not int or type(health) is not list or len(health)>MAX_ITEMS):
        _fail("approved current metadata and bounded measurements required")
    source=approved.get("source")
    if not isinstance(source,dict) or type(source.get("expires_at")) is not int or source["expires_at"]<=now:
        return None
    digest=approved.get("confirmation_sha256")
    if type(digest) is not str or re.fullmatch(r"[0-9a-f]{64}",digest) is None:
        _fail("exact approved subscription review required")
    items=approved.get("items")
    if type(items) is not list or len(items)>MAX_ITEMS:
        _fail("invalid approved item list")
    ids={x.get("id") for x in items if isinstance(x,dict) and isinstance(x.get("id"),str)}
    candidates=[]
    seen=set()
    for rec in health:
        if not isinstance(rec,dict) or rec.get("source_confirmation")!=digest:
            continue
        rid=rec.get("id")
        if type(rid) is not str or rid not in ids or rid in seen:
            _fail("duplicate or unknown measured item")
        seen.add(rid)
        t=rec.get("measured_at"); latency=rec.get("latency_ms"); good=rec.get("successes"); total=rec.get("attempts")
        if (rec.get("operator_measured") is not True or rec.get("state")!="healthy"
                or any(type(v) is not int for v in (t,latency,good,total))
                or not 0<=now-t<=MAX_HEALTH_AGE or not 1<=total<=1000 or good!=total
                or not 1<=latency<=60000):
            continue
        candidates.append((latency,-t,rid))
    if not candidates:return None
    return {"item_id":min(candidates)[2],"status":"recommendation-only","connects":False,
            "automatic_fallback":False,"health_source":"operator-measured-not-independently-verified"}


def main(argv=None):
    p=argparse.ArgumentParser(description="Offline authorized subscription intake (metadata only)")
    p.add_argument("action",choices=["preview","approve","stage-preview","stage"])
    p.add_argument("--file",required=True,help="operator-selected local export; no subscription URL")
    p.add_argument("--format",default="auto",choices=["auto","links","base64","sing-box"])
    p.add_argument("--source-id",required=True)
    p.add_argument("--basis",required=True,choices=sorted(BASIS))
    p.add_argument("--terms-ref",required=True,help="nonsecret local authorization record ID")
    p.add_argument("--valid-until",required=True,type=int,help="UTC Unix timestamp (max 31 days)")
    p.add_argument("--authorized",action="store_true")
    p.add_argument("--confirm")
    p.add_argument("--subscription-confirmation")
    p.add_argument("--item-id")
    p.add_argument("--route-id")
    p.add_argument("--listen-port",type=int)
    p.add_argument("--pinned-ip",help="independently verified public literal endpoint (kept local)")
    p.add_argument("--isolated",action="store_true")
    p.add_argument("--out-dir")
    args=p.parse_args(argv)
    try:
        origin=Provenance(args.source_id,args.basis,args.terms_ref,args.valid_until,args.authorized)
        raw=_read_local(args.file)
        kw={"now":int(time.time()),"fmt":args.format}
        if args.action in ("stage-preview","stage"):
            stagekw=dict(kw,subscription_confirmation=args.subscription_confirmation,item_id=args.item_id,
                         route_id=args.route_id,listen_port=args.listen_port,pinned_ip=args.pinned_ip,
                         isolated=args.isolated)
            if args.action=="stage":
                if not args.out_dir:
                    _fail("operator-owned private output directory required")
                data=stage(raw,origin,confirmation=args.confirm,out_dir=args.out_dir,**stagekw)
            else:
                data=stage_preview(raw,origin,**stagekw)
        else:
            data=(approve(raw,origin,confirmation=args.confirm,**kw) if args.action=="approve" else preview(raw,origin,**kw))
        print(json.dumps(data,indent=2,ensure_ascii=False))
        return 0
    except IntakeError as exc:
        print(str(exc),file=sys.stderr)
        return 2


if __name__=="__main__":
    raise SystemExit(main())
