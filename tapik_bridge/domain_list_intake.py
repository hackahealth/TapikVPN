"""Bounded, offline importer for operator-authorized domain-list-community categories.

Subdomain/suffix rules only. Never fetch, expand includes, reinterpret exact or
regex rules, mutate service policy, or grant an account. Independent adaptation of
the documented file format (domain-list-community, MIT, V2Ray 2018–2019).
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
import re
import sys

from .smartdns import _domain
from .smartdns_setup import MAX_LIST_BYTES
from .service_routing_setup import groups_from_text
from .subscription_intake import _read_local, IntakeError

SOURCE_REPO="https://github.com/patterniha/domain-list-community"
SOURCE_DOC_COMMIT="8f2ef5bc93f281f1d22c57dbeac7d90d8a2f9e3a"
MAX_DOMAINS=128
MAX_GROUPS=32
MAX_LINES=4096
MAX_CONFLICTS=128
ID=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
HEX40=re.compile(r"[0-9a-f]{40}\Z")
UNSUPPORTED={"full","regexp","keyword","include"}


class DomainListError(ValueError):
    """Static diagnostic; includes no source line or raw private content."""


def _fail(message):
    raise DomainListError(message)


def _id(value):
    if type(value) is not str or ID.fullmatch(value) is None:
        _fail("invalid category, group or local authorization reference")
    return value


def _label(value):
    if (type(value) is not str or not 1<=len(value)<=120 or value!=value.strip()
            or any(not c.isprintable() and c not in "\u200c\u200d" for c in value) or "|" in value or "#" in value):
        _fail("invalid group label")
    return value


@dataclass(frozen=True)
class Source:
    category: str
    terms_ref: str
    authorized: bool
    export_commit: str | None = None

    def record(self):
        if self.authorized is not True:
            _fail("explicit authorization for the local category export is required")
        if self.export_commit is not None and (type(self.export_commit) is not str or HEX40.fullmatch(self.export_commit) is None):
            _fail("source revision must be a full operator-attested SHA")
        return {"repository":SOURCE_REPO,"documentation_commit":SOURCE_DOC_COMMIT,
                "license":"MIT; Copyright (c) 2018-2019 V2Ray",
                "category":_id(self.category),"authorization_ref":_id(self.terms_ref),
                "operator_authorized":True,"operator_attested_export_revision":self.export_commit,
                "export_revision_independently_verified":False}


def _text(raw):
    if type(raw) is not bytes or not 0<len(raw)<=MAX_LIST_BYTES:
        _fail("local category file must be nonempty and at most 32 KiB")
    try:
        return raw.decode("utf-8-sig","strict")
    except UnicodeError:
        raise DomainListError("category input must be UTF-8") from None


def _canonical(value):
    # Reuse the exact routing validator (IDNA, lowercase, label bounds, no IP).
    # Avoid numeric terminal labels, which are not DNS suffix categories.
    if not isinstance(value,str) or len(value)>1024 or any(c.isspace() or ord(c)<32 for c in value):
        _fail("invalid suffix")
    try:
        name=_domain(value)
    except (ValueError,UnicodeError):
        raise DomainListError("invalid suffix") from None
    if name.rsplit(".",1)[1].isdigit():
        _fail("invalid numeric terminal label")
    return name


def _overlaps(a,b):
    return a==b or a.endswith("."+b) or b.endswith("."+a)


def _rows(raw):
    entries=[]
    accepted={}
    for line_number,line in enumerate(_text(raw).splitlines(),1):
        if line_number>MAX_LINES:
            _fail("too many input lines")
        body=line.split("#",1)[0].strip()
        if not body:
            continue
        row={"line":line_number}
        if "@" in body:
            row["status"]="unsupported-attributes"
        else:
            prefix,sep,value=body.partition(":")
            if sep and prefix in UNSUPPORTED:
                row["status"]="unsupported-"+prefix
            elif sep and prefix!="domain":
                row["status"]="unsupported-rule"
            else:
                value=value if sep else prefix
                try:
                    name=_canonical(value)
                except DomainListError:
                    row["status"]="invalid-domain"
                else:
                    row["domain"]=name
                    if name in accepted:
                        row.update(status="duplicate",related_line=accepted[name]["line"])
                    else:
                        row["status"]="accepted"
                        accepted[name]=row
        entries.append(row)
    if not entries:
        _fail("category contains no domain rules")
    # Redundant child of an included parent is not a broadened scope: the
    # original list already selected the parent. Show the omission explicitly.
    for value,row in accepted.items():
        labels=value.split(".")
        ancestors=[".".join(labels[i:]) for i in range(1,len(labels)-1)]
        ancestor=next((p for p in reversed(ancestors) if p in accepted),None)
        if ancestor:
            row.update(status="redundant-overlap",covered_by=ancestor)
    selected=sorted(row["domain"] for row in entries if row["status"]=="accepted")
    return entries,selected


def _existing(raw):
    if raw is None:
        return ()
    try:
        groups=groups_from_text(_text(raw))
    except (ValueError,TypeError,UnicodeError):
        raise DomainListError("existing group review file is invalid") from None
    if len(groups)>MAX_GROUPS:
        _fail("existing group file has too many groups")
    result=[];seen_ids=set();seen_domains=set()
    for g in groups:
        gid=_id(g["id"]);_label(g["label"])
        if gid in seen_ids or not 1<=len(g["domains"])<=MAX_DOMAINS:
            _fail("duplicate or oversized existing group")
        seen_ids.add(gid)
        for raw_domain in g["domains"]:
            name=_canonical(raw_domain)
            if name in seen_domains:
                _fail("existing group file has duplicate or overlapping domains")
            seen_domains.add(name)
            result.append((gid,name))
    for name in seen_domains:
        labels=name.split(".")
        if any(".".join(labels[i:]) in seen_domains for i in range(1,len(labels)-1)):
            _fail("existing group file has duplicate or overlapping domains")
    return tuple(result)


def preview(raw,source,*,group_id,label,allow_partial=False,existing_groups=None):
    if not isinstance(source,Source) or type(allow_partial) is not bool:
        _fail("explicit import provenance and partial-review mode required")
    source_record=source.record()
    gid=_id(group_id);label=_label(label)
    entries,domains=_rows(raw)
    existing=_existing(existing_groups)
    counts={}
    for row in entries:
        status=row["status"];counts[status]=counts.get(status,0)+1
    conflicts=[]
    if any(other_id==gid for other_id,_ in existing):
        conflicts.append({"kind":"group-id-already-exists","group":gid})
    elif len({other_id for other_id,_ in existing})>=MAX_GROUPS:
        conflicts.append({"kind":"group-capacity-exceeded"})
    capacity_exceeded=len(domains)>MAX_DOMAINS
    conflict_count=len(conflicts)
    if not capacity_exceeded:
        for value in domains:
            for other_id,other in existing:
                if _overlaps(value,other):
                    conflict_count+=1
                    if len(conflicts)<MAX_CONFLICTS:
                        conflicts.append({"kind":"existing-group-overlap","domain":value,"existing_group":other_id,"existing_domain":other})
    omitted=len(entries)-len(domains)
    can_emit=bool(domains) and not conflicts and not capacity_exceeded and (allow_partial or omitted==0)
    draft={"id":gid,"label":label,"domains":domains}
    row=gid+" | "+label+" | "+", ".join(domains)
    # Existing group editor remains the final authority. Ensure this single
    # reviewed row round-trips through its actual parser without semantic drift.
    if can_emit:
        try:
            if groups_from_text(row)!=[draft]:
                raise ValueError
        except ValueError:
            can_emit=False
            conflicts.append({"kind":"group-row-not-representable"})
            conflict_count+=1
    bind={"source":source_record,"group_id":gid,"label":label,"allow_partial":allow_partial,
          "existing_file_sha256":hashlib.sha256(existing_groups).hexdigest() if existing_groups is not None else None}
    digest=hashlib.sha256(b"TapikVPN-domain-list-community-v1\0"+json.dumps(bind,sort_keys=True,separators=(",",":")).encode()+b"\0"+raw).hexdigest()
    return {"version":1,"status":"offline-review","source":source_record,"review_sha256":digest,
            "counts":counts,"entries":entries,"domain_count":len(domains),"omitted":omitted,
            "explicit_partial_review":allow_partial,"existing_groups_checked":existing_groups is not None,
            "conflicts":conflicts,"conflict_count":conflict_count,"capacity_exceeded":capacity_exceeded,"can_emit":can_emit,
            "draft_group":draft,"policy_written":False,"account_granted":False,
            "network_accessed":False,"health_verified":False}


def reviewed_group(raw,source,*,confirmation,group_id,label,allow_partial=False,existing_groups=None):
    doc=preview(raw,source,group_id=group_id,label=label,allow_partial=allow_partial,existing_groups=existing_groups)
    if not doc["can_emit"]:
        _fail("review is blocked; resolve exclusions, overlap or group capacity before emitting")
    if type(confirmation) is not str or confirmation!=doc["review_sha256"]:
        _fail("exact reviewed category confirmation required")
    group=doc["draft_group"]
    return {"status":"reviewed-group-row-only","source":doc["source"],"review_sha256":doc["review_sha256"],
            "group":group,"group_row":group["id"]+" | "+group["label"]+" | "+", ".join(group["domains"]),
            "omitted":doc["omitted"],"policy_written":False,"account_granted":False,"network_accessed":False}


def main(argv=None):
    p=argparse.ArgumentParser(description="Offline domain-list-community suffix group review")
    p.add_argument("action",choices=["preview","emit"])
    p.add_argument("--file",required=True,help="operator-selected local category file")
    p.add_argument("--category",required=True,help="nonsecret category ID")
    p.add_argument("--terms-ref",required=True,help="nonsecret local authorization record")
    p.add_argument("--authorized",action="store_true")
    p.add_argument("--export-commit",help="optional operator-attested source revision")
    p.add_argument("--group-id",required=True)
    p.add_argument("--label",required=True)
    p.add_argument("--existing-groups-file",help="optional local group rows to check for overlap; no config edits")
    p.add_argument("--allow-partial",action="store_true",help="explicitly permit excluding reported unsupported/invalid/redundant rows")
    p.add_argument("--confirm")
    args=p.parse_args(argv)
    try:
        raw=_read_local(args.file)
        existing=_read_local(args.existing_groups_file) if args.existing_groups_file else None
        source=Source(args.category,args.terms_ref,args.authorized,args.export_commit)
        kwargs={"group_id":args.group_id,"label":args.label,"allow_partial":args.allow_partial,"existing_groups":existing}
        result=(preview(raw,source,**kwargs) if args.action=="preview"
                else reviewed_group(raw,source,confirmation=args.confirm,**kwargs))
        print(json.dumps(result,ensure_ascii=False,indent=2))
        return 0
    except (DomainListError,IntakeError) as err:
        print(str(err),file=sys.stderr)
        return 2


if __name__=="__main__":
    raise SystemExit(main())
