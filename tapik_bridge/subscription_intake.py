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
                or self.authorization_basis not in BASIS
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
    if type(value) is not str or not value.isascii() or len(value)>253:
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
            out["uuid"]=str(uuid.UUID(_text(raw.get("uuid"),36)))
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


def main(argv=None):
    p=argparse.ArgumentParser(description="Offline authorized subscription intake (metadata only)")
    p.add_argument("action",choices=["preview","approve"])
    p.add_argument("--file",required=True,help="operator-selected local export; no subscription URL")
    p.add_argument("--format",default="auto",choices=["auto","links","base64","sing-box"])
    p.add_argument("--source-id",required=True)
    p.add_argument("--basis",required=True,choices=sorted(BASIS))
    p.add_argument("--terms-ref",required=True,help="nonsecret local authorization record ID")
    p.add_argument("--valid-until",required=True,type=int,help="UTC Unix timestamp (max 31 days)")
    p.add_argument("--authorized",action="store_true")
    p.add_argument("--confirm")
    args=p.parse_args(argv)
    try:
        origin=Provenance(args.source_id,args.basis,args.terms_ref,args.valid_until,args.authorized)
        raw=_read_local(args.file)
        kw={"now":int(time.time()),"fmt":args.format}
        data=(approve(raw,origin,confirmation=args.confirm,**kw) if args.action=="approve" else preview(raw,origin,**kw))
        print(json.dumps(data,indent=2,ensure_ascii=False))
        return 0
    except IntakeError as exc:
        print(str(exc),file=sys.stderr)
        return 2


if __name__=="__main__":
    raise SystemExit(main())
