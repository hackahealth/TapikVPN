"""Destination lists for the "selected services" connection mode and the update bypass.

Shared by the Windows client (sing-box rules) and kept in step with the Android client
(app/src/main/java/.../Services.kt). Domain entries match the name and every subdomain.
"""

import ipaddress
import re

SERVICE_GROUPS = {
    "ai": {
        "title": "AI: ChatGPT, Claude, Gemini, Copilot, Grok, Perplexity...",
        "domains": [
            # Anthropic / Claude
            "anthropic.com", "claude.ai", "claude.com", "claudeusercontent.com", "clau.de",
            # OpenAI / ChatGPT
            "openai.com", "chatgpt.com", "chat.com", "oaistatic.com", "oaiusercontent.com", "sora.com",
            "openaiapi-site.azureedge.net", "openaicom.imgix.net", "openaicomproductionae4b.blob.core.windows.net",
            # Google Gemini / AI Studio / NotebookLM
            "gemini.google.com", "gemini.google", "bard.google.com", "aistudio.google.com", "ai.google.dev",
            "generativelanguage.googleapis.com", "alkalimakersuite-pa.clients6.google.com",
            "makersuite.google.com", "notebooklm.google.com", "notebooklm.google", "labs.google",
            "deepmind.google", "deepmind.com", "proactivebackend-pa.googleapis.com",
            "geminiweb-pa.googleapis.com", "robinfrontend-pa.googleapis.com",
            # Microsoft Copilot, GitHub Copilot
            "copilot.microsoft.com", "githubcopilot.com", "copilot-proxy.githubusercontent.com",
            "sydney.bing.com",
            # Others
            "x.ai", "grok.com", "perplexity.ai", "pplx.ai", "mistral.ai", "meta.ai", "cursor.sh",
            "cursor.com", "cursorapi.com", "deepseek.com", "poe.com", "character.ai", "huggingface.co",
            "midjourney.com", "elevenlabs.io", "suno.com", "runwayml.com", "cohere.com", "together.ai",
            "groq.com", "openrouter.ai", "v0.dev", "lovable.dev", "bolt.new", "windsurf.com", "codeium.com",
            # Services these sites need to load and to check the visitor's country
            "challenges.cloudflare.com", "statsig.com", "statsigapi.net", "featuregates.org",
            "intercom.io", "intercomcdn.com", "stripe.com", "stripe.network", "js.stripe.com",
            "auth0.com", "sentry.io", "segment.io", "segment.com", "launchdarkly.com", "arkoselabs.com",
            "recaptcha.net", "hcaptcha.com",
        ],
        "ip_cidr": [],
    },
    "telegram": {
        "title": "Telegram",
        "domains": ["telegram.org", "telegram.me", "t.me", "telegra.ph", "telegram.dog", "tdesktop.com",
                    "telesco.pe", "graph.org", "fragment.com", "cdn-telegram.org", "telegram-cdn.org"],
        "ip_cidr": ["91.105.192.0/23", "91.108.4.0/22", "91.108.8.0/22", "91.108.12.0/22",
                    "91.108.16.0/22", "91.108.20.0/22", "91.108.56.0/22", "95.161.64.0/20",
                    "149.154.160.0/20", "185.76.151.0/24",
                    "2001:67c:4e8::/48", "2001:b28:f23c::/47", "2001:b28:f23f::/48", "2a0a:f280::/32"],
    },
    "meta": {
        "title": "WhatsApp, Instagram (and Facebook)",
        "domains": ["whatsapp.com", "whatsapp.net", "wa.me", "instagram.com", "cdninstagram.com", "ig.me",
                    "facebook.com", "facebook.net", "fbcdn.net", "fbsbx.com", "fb.com", "fb.me", "m.me",
                    "messenger.com", "threads.net", "threads.com", "meta.com"],
        "ip_cidr": ["31.13.24.0/21", "31.13.64.0/18", "45.64.40.0/22", "57.144.0.0/14", "66.220.144.0/20",
                    "69.63.176.0/20", "69.171.224.0/19", "74.119.76.0/22", "102.132.96.0/20",
                    "129.134.0.0/16", "157.240.0.0/16", "163.70.128.0/17", "173.252.64.0/18",
                    "179.60.192.0/22", "185.60.216.0/22", "204.15.20.0/22",
                    "2a03:2880::/32", "2620:0:1c00::/40"],
    },
    "youtube": {
        "title": "YouTube",
        "domains": ["youtube.com", "youtu.be", "googlevideo.com", "ytimg.com", "ggpht.com",
                    "youtube-nocookie.com", "youtubei.googleapis.com", "youtube.googleapis.com",
                    "yt.be", "youtubekids.com", "withyoutube.com", "wide-youtube.l.google.com",
                    "jnn-pa.googleapis.com"],
        "ip_cidr": [],
    },
    "x": {
        "title": "X (Twitter)",
        "domains": ["x.com", "twitter.com", "twimg.com", "t.co", "twitpic.com", "pscp.tv", "periscope.tv"],
        "ip_cidr": [],
    },
}

DEFAULT_SERVICES = ["ai", "telegram", "meta", "youtube"]

# Large downloads that do not need to leave from the bridge (they would otherwise use
# the bridge account's traffic): Windows Update, Microsoft Store, Office/Defender updates,
# OneDrive, browser and game-launcher downloads.
UPDATE_DOMAINS = [
    "windowsupdate.com", "update.microsoft.com", "windowsupdate.microsoft.com", "delivery.mp.microsoft.com",
    "dsp.mp.microsoft.com", "prod.do.dsp.mp.microsoft.com", "wustat.windows.com", "ntservicepack.microsoft.com",
    "storeedgefd.dsx.mp.microsoft.com", "displaycatalog.mp.microsoft.com", "officecdn.microsoft.com",
    "officecdn.microsoft.com.edgesuite.net", "definitionupdates.microsoft.com",
    "onedrive.live.com", "storage.live.com", "onedrive.com", "msedge.net", "dl.google.com",
    "edgedl.me.gvt1.com", "steamcontent.com", "steamserver.net", "epicgamescdn.com", "download.nvidia.com",
    "nvidia.com.edgesuite.net", "download.amd.com",
]


_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$")


def normalize_service_entry(text):
    """A domain, IP or CIDR from what the user typed (URLs, ports and paths are stripped), or None if invalid."""
    item = (text or "").strip().lower()
    if "://" in item:
        item = item.split("://", 1)[1]
    head, _, tail = item.partition("/")
    if tail.strip("/") and not tail.isdigit():   # a path: keep only the host
        item = head
    item = item.rstrip("/").lstrip("*.").rstrip(".")
    if item.startswith("["):                     # [ipv6]:port
        item = item[1:].split("]", 1)[0]
    elif item.count(":") == 1:                   # host:port
        item = item.split(":", 1)[0]
    try:
        return str(ipaddress.ip_network(item, strict=False)) if "/" in item else str(ipaddress.ip_address(item))
    except ValueError:
        pass
    return item if _DOMAIN_RE.match(item) else None


def services_match(selected, custom_domains=()):
    """sing-box rule fields (domain_suffix / ip_cidr) for the chosen groups and extra domains."""
    domains, cidrs = [], []
    for key in selected:
        group = SERVICE_GROUPS.get(key)
        if group:
            domains += group["domains"]
            cidrs += group["ip_cidr"]
    for item in custom_domains:
        item = normalize_service_entry(item)
        if not item:
            continue
        if "/" in item or item.replace(".", "").isdigit() or ":" in item:
            cidrs.append(item if "/" in item else item + ("/128" if ":" in item else "/32"))
        else:
            domains.append(item)
    match = {}
    if domains:
        match["domain_suffix"] = sorted(set(domains))
    if cidrs:
        match["ip_cidr"] = sorted(set(cidrs))
    return match
