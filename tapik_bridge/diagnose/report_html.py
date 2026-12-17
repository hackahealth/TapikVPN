"""One self-contained HTML file for a doctor report: works offline, switches Persian/English, prints
to PDF, and carries the JSON and its SHA-256. Layout idea from FilterNet's html_report.go (MIT)."""

import datetime
import hashlib
import html
import json

from .text import TITLES

STATUS = {"ok": ("OK", "سالم"), "warn": ("Warning", "هشدار"), "fail": ("Problem", "مشکل"), "skip": ("Skipped", "اجرا نشد")}
SEVERITY_FA = {"LOW": "کم", "MODERATE": "متوسط", "HIGH": "زیاد", "EXTREME": "شدید"}
TIER_NAMES = {"tier_gateway": ("Router / modem", "مودم / روتر"), "tier_domestic": ("Domestic", "داخلی"),
              "tier_foreign": ("International", "بین‌الملل")}
CSS = """
:root{--ok:#1b7f3b;--warn:#a86500;--fail:#b3261e;--skip:#666;--ink:#1d2433;--muted:#5d6475;--line:#e3e6ee;--bg:#f6f7fb}
*{box-sizing:border-box}body{margin:0;font:15px/1.6 Tahoma,Vazirmatn,system-ui,sans-serif;color:var(--ink);background:var(--bg)}
main{max-width:1000px;margin:0 auto;padding:24px}header{display:flex;justify-content:space-between;align-items:center;gap:12px}
h1{font-size:22px;margin:0}h2{font-size:17px;margin:28px 0 8px}.muted{color:var(--muted);font-size:13px}
.card{background:#fff;border:1px solid var(--line);border-radius:14px;padding:16px 18px;margin-top:14px}
.score{display:flex;gap:18px;align-items:center}.ring{width:92px;height:92px;border-radius:50%;display:grid;place-items:center;
font-size:28px;font-weight:700;color:#fff}.tiers{display:grid;grid-template-columns:repeat(3,1fr);gap:10px}
.tier{border:1px solid var(--line);border-radius:12px;padding:10px 12px;background:#fff}
table{width:100%;border-collapse:collapse;background:#fff;border:1px solid var(--line);border-radius:12px;overflow:hidden}
td,th{padding:7px 10px;border-bottom:1px solid var(--line);text-align:start;vertical-align:top}th{background:#fafbfe;font-size:13px}
.st{font-weight:700;white-space:nowrap}.ok{color:var(--ok)}.warn{color:var(--warn)}.fail{color:var(--fail)}.skip{color:var(--skip)}
.hint{color:var(--muted);font-size:13px}code{font-family:Consolas,monospace;font-size:12px;word-break:break-all}
button{border:1px solid var(--line);background:#fff;border-radius:10px;padding:6px 12px;cursor:pointer;font:inherit}
[data-l]{display:none}html[lang=fa] [data-l=fa],html[lang=en] [data-l=en]{display:revert}
@media print{button{display:none}body{background:#fff}.card,table{break-inside:avoid}}
"""
SCRIPT = """
function setLang(l){document.documentElement.lang=l;document.documentElement.dir=l==='fa'?'rtl':'ltr';}
"""


def _e(value):
    return html.escape(str(value), quote=True)


def _both(en, fa, tag="span"):
    return f'<{tag} data-l="en">{_e(en)}</{tag}><{tag} data-l="fa">{_e(fa)}</{tag}>'


def canonical_json(report):
    return json.dumps(report, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def digest(report):
    return hashlib.sha256(canonical_json(report).encode("utf-8")).hexdigest()


def render(report, lang="fa"):
    v = report.get("verdict") or {}
    score = v.get("health_score", 0)
    color = "var(--ok)" if score >= 85 else ("var(--warn)" if score >= 60 else "var(--fail)")
    sha = digest(report)
    when = datetime.datetime.fromtimestamp(report.get("started", 0), datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    out = [f'<!DOCTYPE html><html lang="{_e(lang)}" dir="{"rtl" if lang == "fa" else "ltr"}"><head><meta charset="utf-8">',
           '<meta name="viewport" content="width=device-width,initial-scale=1"><title>TapikVPN doctor report</title>',
           f"<style>{CSS}</style><script>{SCRIPT}</script></head><body><main>",
           "<header><div><h1>" + _both("TapikVPN network diagnostics", "گزارش عیب‌یابی شبکهٔ TapikVPN") + "</h1>",
           f'<div class="muted">{_e(when)} · {_e(report.get("system", ""))} · {_e(report.get("path", ""))}'
           + (" · " + _both("redacted", "اطلاعات شخصی حذف شده") if report.get("redacted") else "") + "</div></div>",
           '<div><button onclick="setLang(\'fa\')">فارسی</button> <button onclick="setLang(\'en\')">English</button> '
           '<button onclick="print()">' + _both("Print / PDF", "چاپ / PDF") + "</button></div></header>"]
    sev = v.get("severity", "")
    out.append(f'<section class="card score"><div class="ring" style="background:{color}">{_e(score)}</div><div>'
               f'<div style="font-size:18px;font-weight:700">{_both(v.get("headline_en", ""), v.get("headline_fa", ""))}</div>'
               f'<div class="muted">{_both("Severity: " + sev, "شدت اختلال: " + SEVERITY_FA.get(sev, sev))} · '
               f'<code>{_e(v.get("root_cause", ""))}</code></div></div></section>')
    if v.get("findings_en"):
        items = "".join(f"<li>{_both(en, fa)}</li>" for en, fa in zip(v["findings_en"], v["findings_fa"]))
        out.append(f'<section class="card"><h2 style="margin-top:0">{_both("Findings and advice", "یافته‌ها و راه‌حل")}</h2><ul>{items}</ul></section>')
    tiers = [c for c in report.get("checks", ()) if c["group"] == "tiers"]
    if tiers:
        out.append(f"<h2>{_both('Where is the problem? (three-tier check)', 'مشکل کجاست؟ (سنجش سه‌لایه)')}</h2><div class=\"tiers\">")
        for c in tiers:
            en, fa = TIER_NAMES.get(c["id"], (c["id"], c["id"]))
            d = c["data"]
            out.append(f'<div class="tier"><div class="st {c["status"]}">{_both(en, fa)}</div>'
                       f'<div>{_both("loss", "گم‌شدن بسته")}: {_e(d.get("loss_pct", "-"))}%</div>'
                       f'<div>p50: {_e(d.get("p50_ms", "-"))} ms · jitter: {_e(d.get("jitter_ms", "-"))} ms</div></div>')
        out.append("</div>")
    for group in report.get("groups", ()):
        rows = [c for c in report.get("checks", ()) if c["group"] == group and group != "tiers"]
        if not rows:
            continue
        out.append(f"<h2>{_e(TITLES.get(group, group))}</h2><table><tr><th>{_both('Result', 'نتیجه')}</th>"
                   f"<th>{_both('Details', 'جزئیات')}</th></tr>")
        for c in rows:
            en, fa = STATUS[c["status"]]
            hint = ""
            if c["status"] in ("warn", "fail") and (c.get("hint_en") or c.get("hint_fa")):
                hint = f'<div class="hint">{_both(c.get("hint_en", ""), c.get("hint_fa", ""))}</div>'
            out.append(f'<tr><td class="st {c["status"]}">{_both(en, fa)}</td><td><code>{_e(c["summary"])}</code>{hint}</td></tr>')
        out.append("</table>")
    data = canonical_json(report).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    out.append(f'<p class="muted" style="margin-top:24px">SHA-256: <code>{sha}</code><br>'
               + _both("Generated by TapikVPN doctor. Method adapted from FilterNet (MIT, Aiden Azad).",
                       "ساخته‌شده با عیب‌یاب TapikVPN. روش برگرفته از FilterNet (MIT، Aiden Azad).") + "</p>")
    out.append(f'<script type="application/json" id="report">{data}</script></main></body></html>')
    return "".join(out)
