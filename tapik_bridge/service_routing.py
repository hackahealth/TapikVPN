"""Explicit per-session service route selection, using only operator-owned groups and ACLs."""
from dataclasses import dataclass
from types import MappingProxyType
import ipaddress
import re

from .egress_policy import EgressDenied, DIRECT, BLOCK
from .smartdns import SmartDNS, _domain

SMARTDNS = "smartdns"
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")

def _id(value):
    if not isinstance(value,str) or not _ID.fullmatch(value):
        raise EgressDenied("invalid service routing identifier")
    return value

def _suffix_matches(host, suffix):
    return host == suffix or host.endswith("." + suffix)

@dataclass(frozen=True)
class Selection:
    groups: object
    default: str

    def ack(self):
        return {"version":1,"accepted":True,"groups":dict(self.groups),"default":self.default}

class ServiceRouting:
    def __init__(self, groups, users, udp_direct=False):
        self.groups = MappingProxyType(groups)
        self.users = MappingProxyType(users)
        self.udp_direct = udp_direct

    @classmethod
    def from_config(cls, config, registry):
        cfg=config.get("service_routing")
        if cfg is None or cfg == {"enabled":False}:
            return None
        if (not isinstance(cfg,dict) or not {"enabled","groups","users"} <= set(cfg)
                or set(cfg)-{"enabled","groups","users","udp_direct"} or cfg["enabled"] is not True
                or type(cfg.get("udp_direct",False)) is not bool):
            raise EgressDenied("invalid service routing policy")
        groups={}
        domains=[]
        entries=cfg["groups"]
        if not isinstance(entries,list) or not 1 <= len(entries)<=32:
            raise EgressDenied("service routing requires 1–32 managed groups")
        for item in entries:
            if not isinstance(item,dict) or set(item)!={"id","label","domains"}:
                raise EgressDenied("invalid managed group")
            gid=_id(item["id"]); label=item["label"]; suffixes=item["domains"]
            if gid in groups or not isinstance(label,str) or not 1<=len(label)<=120 or any(ord(c)<32 or ord(c)==127 for c in label):
                raise EgressDenied("duplicate group or invalid label")
            if not isinstance(suffixes,list) or not 1<=len(suffixes)<=128:
                raise EgressDenied("invalid managed domain list")
            normalized=[]
            for suffix in suffixes:
                try:
                    canonical=_domain(suffix)
                except (ValueError,UnicodeError):
                    raise EgressDenied("invalid managed domain") from None
                if any(_suffix_matches(canonical,d) or _suffix_matches(d,canonical) for d in domains):
                    raise EgressDenied("overlapping or duplicate managed domains")
                domains.append(canonical); normalized.append(canonical)
            groups[gid]=(label,tuple(normalized))
        if not isinstance(cfg["users"],dict) or len(cfg["users"])>10000 or registry is None:
            raise EgressDenied("service routing requires named egress policy")
        if SMARTDNS in registry.endpoints:
            raise EgressDenied("smartdns route ID is reserved")
        entries_by_name={u["name"]:u for u in config.get("users",[]) if isinstance(u,dict) and "name" in u}
        dns=SmartDNS.from_config(config)
        users={}
        for username, item in cfg["users"].items():
            grant=registry.policy.grants.get(username)
            entry=entries_by_name.get(username)
            if grant is None or entry is None or not isinstance(item,dict) or set(item)!={"groups","default_routes"}:
                raise EgressDenied("managed service user requires named egress grant")
            def choices(values, gid=None):
                if not isinstance(values,list) or not 1<=len(values)<=128:
                    raise EgressDenied("invalid service route choices")
                routes=tuple(_id(x) for x in values)
                if len(set(routes)) != len(routes):
                    raise EgressDenied("duplicate service route choices")
                for route in routes:
                    if route == BLOCK:
                        continue
                    if route == SMARTDNS:
                        if (gid is None or DIRECT not in grant.allowed or dns is None or
                                entry.get("smart_dns_client_choice") is not True or
                                not all(dns.matches(s) for s in groups[gid][1])):
                            raise EgressDenied("Smart DNS requires direct grant and scoped approved domains")
                    elif route not in grant.allowed:
                        raise EgressDenied("service route outside account grant")
                if BLOCK not in routes:
                    if len(routes) == 128:
                        raise EgressDenied("service route choices must include block within limit")
                    routes += (BLOCK,)
                return routes
            if not isinstance(item["groups"],dict) or not set(item["groups"]) <= set(groups):
                raise EgressDenied("unknown managed group")
            users[username]=(MappingProxyType({gid:choices(v,gid) for gid,v in item["groups"].items()}),choices(item["default_routes"]))
        return cls(groups,users,cfg.get('udp_direct',False))

    def catalog(self, username):
        item=self.users.get(username)
        result={"version":1,"enabled":item is not None,"groups":[],"default_routes":[]}
        if item is not None:
            grants, defaults=item
            result["default_routes"]=list(defaults)
            result["groups"]=[{"id":gid,"label":self.groups[gid][0],"routes":list(routes)} for gid,routes in grants.items()]
        return result

    def transport_capabilities(self, username, registry):
        """Authorization/capability description, not a live upstream health probe."""
        account = self.users.get(username)
        routes = set()
        if account is not None:
            groups,defaults = account
            routes.update(defaults)
            for values in groups.values():
                routes.update(values)
        direct = self.udp_direct and DIRECT in routes
        result = {}
        for route in sorted(routes):
            ep = registry.endpoints.get(route)
            tcp = route != BLOCK and (not ep or ep.kind != "tor" or registry.domain_capable(route))
            udp = direct and route == DIRECT
            result[route] = {"tcp":tcp,"udp":udp,"quic":udp}
        return {"version":1,"udp":{"mode":"named-direct-only","enabled":direct,"requires_hostname":True},
                "routes":result}

    def allows_udp(self, selection):
        return self.udp_direct and DIRECT in (*selection.groups.values(), selection.default)

    def negotiate(self, username, request):
        if not isinstance(request,dict) or set(request)!={"version","groups","default"} or type(request["version"]) is not int or request["version"]!=1:
            raise EgressDenied("invalid service selection")
        account=self.users.get(username)
        if account is None:
            raise EgressDenied("service routing not granted")
        groups,defaults=account
        selected=request["groups"]; default=request["default"]
        if not isinstance(selected,dict) or set(selected)!=set(groups) or not isinstance(default,str) or default not in defaults:
            raise EgressDenied("complete authorized service selection required")
        if any(not isinstance(route,str) or route not in groups[gid] for gid,route in selected.items()):
            raise EgressDenied("unauthorized service selection")
        return Selection(MappingProxyType(dict(selected)),default)

    def classify(self,selection,host):
        try:
            ipaddress.ip_address(host)
        except ValueError:
            try:
                host=_domain(host)
            except (ValueError,UnicodeError):
                raise EgressDenied("invalid service destination") from None
            for gid,(_,domains) in self.groups.items():
                if any(_suffix_matches(host,s) for s in domains):
                    return selection.groups.get(gid,BLOCK),host
            return selection.default,host
        # Numeric addresses cannot attest to any managed DNS name.
        raise EgressDenied("service routing requires original destination name")
