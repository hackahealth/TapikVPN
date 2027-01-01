"""Patterniha community export review (offline, explicit operator authorization).

Independently written adapter for the documented MIT repository's mixed feed format.
No feed retrieval, remote endpoint scanning, obfuscation, provider configuration discovery,
network execution, automatic route changes or activation.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import time
from dataclasses import dataclass

from . import subscription_intake as intake

SOURCE_ID="patterniha-free-configs"
SOURCE_REPO="https://github.com/patterniha/Free-Configs"
DOCUMENTATION_COMMIT="5ef75c327c8816bfaa0779517d78eea715251d33"
SUPPORTED_SCHEMES={"vless":"vless","vmess":"vmess","trojan":"trojan","ss":"shadowsocks"}
HEX40=re.compile(r"[0-9a-f]{40}\Z")


class CommunityError(ValueError):
    """Safe summary, never raw source text or operator/provider credentials."""


def _error(message):
    raise CommunityError(message)


@dataclass(frozen=True)
class Source:
    terms_ref: str
    expires_at: int
    authorized: bool
    export_commit: str | None = None

    def provenance(self):
        return intake.Provenance(SOURCE_ID,"provider-published-authorized",self.terms_ref,self.expires_at,self.authorized)

    def valid(self,now):
        record=self.provenance().valid(now)
        if self.export_commit is not None and (type(self.export_commit) is not str or not HEX40.fullmatch(self.export_commit)):
            _error("invalid operator-attested source revision")
        return {"operator_attestation":record,"repository":SOURCE_REPO,
                "operator_attested_export_revision":self.export_commit,
                "source_revision_verified":False,"documentation_commit":DOCUMENTATION_COMMIT,
                "source_license":"MIT repository; provider permission separately required"}


def _lines(raw,fmt):
    if type(raw) is not bytes or not 0<len(raw)<=intake.MAX_INPUT:
        _error("empty or oversized community export")
    try:
        text=raw.decode("utf-8","strict").strip()
    except UnicodeError:
        _error("community export must be UTF-8")
    if fmt not in ("auto","links","base64"):
        _error("unsupported local export format")
    if fmt=="base64":
        try:
            text=intake._decode_base64(text)
        except intake.IntakeError:
            _error("invalid bounded base64 community export")
    elif fmt=="auto" and "://" not in text and not text.startswith("#"):
        try:
            decoded=intake._decode_base64(text)
        except intake.IntakeError:
            decoded=None
        if decoded is not None and "://" in decoded:
            text=decoded
    lines=[line.strip() for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    if not lines or len(lines)>intake.MAX_ITEMS:
        _error("invalid count of community entries")
    return lines


def _classify(raw,source,*,now,fmt):
    if not isinstance(source,Source):
        _error("explicit community source authorization required")
    try:
        provenance=source.valid(now)
    except (intake.IntakeError,TypeError,ValueError):
        _error("source/terms authorization and current validity required")
    lines=_lines(raw,fmt)
    review_id=hashlib.sha256(b"TapikVPN-patterniha-community-v1\0"+fmt.encode()+b"\0"+
                             json.dumps(provenance,sort_keys=True,separators=(",",":")).encode()+b"\0"+raw).hexdigest()
    candidates={}
    items=[]
    seen={}
    counts={"validated":0,"unsupported":0,"malformed":0,"duplicate":0}
    for pos,line in enumerate(lines,1):
        candidate_id=f"item-{pos:03d}"
        scheme,sep,_=line.partition("://")
        proto=SUPPORTED_SCHEMES.get(scheme)
        item={"id":candidate_id,"protocol":proto or "other","health":"unknown","provider_authorization":"operator-attested-not-verified"}
        if not sep or not re.fullmatch("[a-z][a-z0-9+.-]{0,20}",scheme):
            status="malformed"
        elif proto is None:
            status="unsupported"
        else:
            try:
                parsed=intake._uri(line)
            except intake.IntakeError as exc:
                # Strict parser's own known static diagnostics only; never
                # include the exception or raw text in the published summary.
                reason=str(exc)
                unsupported=("unsupported" in reason or "only standard" in reason or "only normal" in reason
                             or "verified TLS required" in reason or "plugin" in reason)
                status="unsupported" if unsupported else "malformed"
            except (ValueError,TypeError,OverflowError,UnicodeError,AttributeError):
                status="malformed"
            else:
                key=json.dumps(parsed,sort_keys=True,separators=(",",":"))
                if key in seen:
                    status="duplicate"
                    item["duplicate_of"]=seen[key]
                else:
                    seen[key]=candidate_id
                    candidates[candidate_id]=parsed
                    status="validated"
        counts[status]+=1
        item["status"]=status
        item["selectable"]=status=="validated"
        items.append(item)
    summary={"version":1,"source":provenance,"review_sha256":review_id,
             "status":"mixed-local-syntax-review" if candidates else "no-eligible-candidates",
             "counts":counts,"items":items,"connects":False,"scans":False,"fetches":False,
             "provider_health_verified":False,"routes_registered":False}
    return summary,candidates


def preview(raw,source,*,now,fmt="auto"):
    summary,_=_classify(raw,source,now=now,fmt=fmt)
    return summary


def _selection(raw,source,*,now,fmt,feed_confirmation,candidate_id):
    summary,candidates=_classify(raw,source,now=now,fmt=fmt)
    if type(feed_confirmation) is not str or feed_confirmation!=summary["review_sha256"]:
        _error("exact mixed-export review confirmation required")
    if type(candidate_id) is not str or candidate_id not in candidates:
        _error("select one validated unique candidate")
    normalized=candidates[candidate_id]
    # Export only this exact normalized item, not original URI/labels or
    # other community entries. Existing intake re-validates the private
    # one-outbound file, preserves normal TLS identity, and does not connect.
    private={"outbounds":[normalized]}
    wire=json.dumps(private,indent=2).encode()+b"\n"
    try:
        single=intake.preview(wire,source.provenance(),now=now,fmt="sing-box")
    except intake.IntakeError:
        _error("selected strict candidate cannot be revalidated")
    binding={"feed_review":feed_confirmation,"candidate_id":candidate_id,
             "single_review":single["confirmation_sha256"]}
    selected_digest=hashlib.sha256(b"TapikVPN-patterniha-selection-v1\0"+
                                   json.dumps(binding,sort_keys=True,separators=(",",":")).encode()).hexdigest()
    detail={"version":1,"source":summary["source"],"status":"private-handoff-preview",
            "id":candidate_id,"protocol":normalized["type"],"selection_sha256":selected_digest,
            "single_review_sha256":single["confirmation_sha256"],"health":"unknown","connects":False,
            "routes_registered":False,"contains_private_credentials":True}
    return private,detail


def selection_preview(raw,source,*,now,fmt="auto",feed_confirmation,candidate_id):
    _,review=_selection(raw,source,now=now,fmt=fmt,feed_confirmation=feed_confirmation,candidate_id=candidate_id)
    return review


def select(raw,source,*,now,fmt="auto",feed_confirmation,candidate_id,confirmation,out_dir):
    private,review=_selection(raw,source,now=now,fmt=fmt,feed_confirmation=feed_confirmation,candidate_id=candidate_id)
    if type(confirmation) is not str or confirmation!=review["selection_sha256"]:
        _error("exact private candidate handoff confirmation required")
    filename="tapik-patterniha-"+candidate_id+".json"
    try:
        intake._write_private(out_dir,filename,private)
    except (OSError,TypeError,ValueError):
        _error("cannot write unique owner-only private candidate")
    review.update(status="private-single-candidate-written",private_export_name=filename)
    return review


def main(argv=None):
    p=argparse.ArgumentParser(description="Patterniha offline authorized community subscription adapter")
    p.add_argument("action",choices=["preview","selection-preview","select"])
    p.add_argument("--file",required=True,help="operator-selected local export; never a URL")
    p.add_argument("--format",choices=["auto","links","base64"],default="auto")
    p.add_argument("--terms-ref",required=True,help="nonsecret local record of actual provider permission")
    p.add_argument("--valid-until",type=int,required=True,help="UTC Unix timestamp; maximum 31 days")
    p.add_argument("--authorized",action="store_true",help="operator attests authorization for use of selected provider account")
    p.add_argument("--export-commit",help="optional operator-attested 40-character source revision (not independently verified)")
    p.add_argument("--feed-confirm")
    p.add_argument("--candidate")
    p.add_argument("--confirm")
    p.add_argument("--out-dir",help="existing owner-only output directory")
    a=p.parse_args(argv)
    try:
        raw=intake._read_local(a.file)
        source=Source(a.terms_ref,a.valid_until,a.authorized,a.export_commit)
        kw={"now":int(time.time()),"fmt":a.format}
        if a.action=="preview":
            result=preview(raw,source,**kw)
        else:
            kw.update(feed_confirmation=a.feed_confirm,candidate_id=a.candidate)
            if a.action=="selection-preview":
                result=selection_preview(raw,source,**kw)
            else:
                if not a.out_dir:
                    _error("owner-only output directory required")
                result=select(raw,source,confirmation=a.confirm,out_dir=a.out_dir,**kw)
        print(json.dumps(result,indent=2,ensure_ascii=False))
        return 0
    except (CommunityError,intake.IntakeError) as err:
        print(str(err),file=sys.stderr)
        return 2


if __name__=="__main__":
    raise SystemExit(main())
