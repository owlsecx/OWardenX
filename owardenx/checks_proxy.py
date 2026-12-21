

from __future__ import annotations
from .checks_admin import FL
from .config import CONFIG
from .model import Deployment
from .rules import finding

# ═══════════════════════════════════════════════════════════════
# CHECKS — REVERSE PROXY
# ═══════════════════════════════════════════════════════════════

def check_proxy(d: Deployment) -> FL:
    ff: FL = []
    if not CONFIG.get("check_proxy", True):
        return ff
    admin = d.admin_enabled()
    for p in d.proxies:
        loc = {"file": p["file"], "line": p["line"]}
        if p["plaintext"]:
            ff.append(finding("OWX-073", evidence=p["kind"] + " block proxies over HTTP without https redirect",
                              **loc))
        if not p["proxies"]:
            continue
        if p["legacy_tls"]:
            ff.append(finding("OWX-075", evidence=p["kind"] + ": " + p["legacy_tls"], **loc))
        if p["tls"] and not p["hsts"]:
            ff.append(finding("OWX-076", evidence=p["kind"] + ": no Strict-Transport-Security", **loc))
        if p["insecure_upstream"]:
            ff.append(finding("OWX-077", evidence=p["kind"] + ": upstream TLS verification disabled", **loc))
        if p["kind"] == "nginx" and not p["ws"]:
            ff.append(finding("OWX-074", evidence="no proxy_set_header Upgrade $http_upgrade", **loc))
        if admin:
            if p["admin_restricted"]:
                ff.append(finding("OWX-078", evidence=p["kind"] + ": /admin guarded", **loc))
            else:
                ff.append(finding("OWX-072", evidence=p["kind"] + " forwards /admin unrestricted (admin panel "
                                  "enabled)", **loc))
    return ff
