

from __future__ import annotations
from .deps import re
from .checks_admin import FL
from .checks_domain import _wild_ports
from .model import Deployment
from .rules import finding

# ═══════════════════════════════════════════════════════════════
# CHECKS — LOGGING & CLIENT IP
# ═══════════════════════════════════════════════════════════════

def check_logging(d: Deployment) -> FL:
    ff: FL = []
    if not d.flag("EXTENDED_LOGGING"):
        ff.append(d.f("OWX-045", "EXTENDED_LOGGING", d.kv("EXTENDED_LOGGING")))
    lvl = str(d.get("LOG_LEVEL") or "info").strip().lower()
    if re.search(r"\b(debug|trace)\b", lvl):
        ff.append(d.f("OWX-046", "LOG_LEVEL", "LOG_LEVEL=" + lvl))
    if not d.is_set("LOG_FILE") and not d.flag("USE_SYSLOG"):
        ff.append(d.f("OWX-047", "LOG_FILE", "LOG_FILE unset, USE_SYSLOG false"))
    iph = str(d.get("IP_HEADER") or "X-Real-IP").strip()
    vwp = [p for p in d.proxies if p["proxies"]]
    if vwp:
        if iph.lower() == "none":
            ff.append(d.f("OWX-048", "IP_HEADER", "IP_HEADER=none behind " + vwp[0]["kind"] +
                          " — every client appears as the proxy"))
        else:
            for p in vwp:
                if iph.lower() not in p["headers"]:
                    ff.append(finding("OWX-048", file=p["file"], line=p["line"],
                                      evidence=p["kind"] + " does not set " + iph + " (" + d.kv("IP_HEADER") + ")"))
    elif not d.proxy_present() and iph.lower() != "none" and (_wild_ports(d) or not d.services):
        ff.append(d.f("OWX-049", "IP_HEADER", d.kv("IP_HEADER") + ", no reverse proxy found"))
    if not d.flag("ORG_EVENTS_ENABLED"):
        ff.append(d.f("OWX-050", "ORG_EVENTS_ENABLED", d.kv("ORG_EVENTS_ENABLED")))
    return ff
