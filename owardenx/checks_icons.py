

from __future__ import annotations
from .checks_admin import FL
from .knowledge import _EXTERNAL_ICON_SERVICES
from .model import Deployment

# ═══════════════════════════════════════════════════════════════
# CHECKS — ICONS / OUTBOUND REQUESTS (SSRF)
# ═══════════════════════════════════════════════════════════════

def check_ssrf(d: Deployment) -> FL:
    ff: FL = []
    svc = str(d.get("ICON_SERVICE") or "internal").strip()
    sl = svc.lower()
    no_dl = d.flag("DISABLE_ICON_DOWNLOAD")
    bad = False
    if sl == "internal" and not no_dl:
        if d.is_set("ICON_BLACKLIST_NON_GLOBAL_IPS") and not d.flag("ICON_BLACKLIST_NON_GLOBAL_IPS"):
            ff.append(d.f("OWX-056", "ICON_BLACKLIST_NON_GLOBAL_IPS", d.kv("ICON_BLACKLIST_NON_GLOBAL_IPS")))
            bad = True
        if not d.is_set("ICON_BLACKLIST_REGEX") and not d.is_set("HTTP_REQUEST_BLOCK_REGEX"):
            ff.append(d.f("OWX-058", "HTTP_REQUEST_BLOCK_REGEX",
                          "ICON_BLACKLIST_REGEX and HTTP_REQUEST_BLOCK_REGEX unset"))
    elif sl in _EXTERNAL_ICON_SERVICES:
        ff.append(d.f("OWX-059", "ICON_SERVICE", "ICON_SERVICE=" + svc))
    elif sl.startswith("http://"):
        ff.append(d.f("OWX-060", "ICON_SERVICE", "ICON_SERVICE=" + svc))
    elif "://" in sl:
        ff.append(d.f("OWX-059", "ICON_SERVICE", "ICON_SERVICE=" + svc + " (custom provider)", severity="info"))
    if d.is_set("HTTP_REQUEST_BLOCK_NON_GLOBAL_IPS") and not d.flag("HTTP_REQUEST_BLOCK_NON_GLOBAL_IPS"):
        ff.append(d.f("OWX-057", "HTTP_REQUEST_BLOCK_NON_GLOBAL_IPS", d.kv("HTTP_REQUEST_BLOCK_NON_GLOBAL_IPS")))
        bad = True
    if not bad:
        ff.append(d.f("OWX-061", "HTTP_REQUEST_BLOCK_NON_GLOBAL_IPS",
                      "non-global IP blocking on (icons: " + ("disabled" if no_dl else sl) + ")"))
    return ff
