

from __future__ import annotations
from .checks_admin import FL
from .knowledge import _FREEMAIL
from .model import Deployment

# ═══════════════════════════════════════════════════════════════
# CHECKS — SIGNUPS, INVITATIONS, HINTS, ORGS
# ═══════════════════════════════════════════════════════════════

def check_signups(d: Deployment) -> FL:
    ff: FL = []
    allowed = d.flag("SIGNUPS_ALLOWED")
    verify = d.flag("SIGNUPS_VERIFY")
    wl = [x.strip().lower() for x in str(d.get("SIGNUPS_DOMAINS_WHITELIST", "") or "").split(",") if x.strip()]
    if wl:
        pub = [x for x in wl if x in _FREEMAIL]
        if pub:
            ff.append(d.f("OWX-015", "SIGNUPS_DOMAINS_WHITELIST", "public domains: " + ", ".join(pub)))
        if not verify:
            ff.append(d.f("OWX-016", "SIGNUPS_VERIFY", d.kv("SIGNUPS_VERIFY") + ", whitelist " + ",".join(wl[:4])))
    elif allowed:
        ff.append(d.f("OWX-013", "SIGNUPS_ALLOWED", d.kv("SIGNUPS_ALLOWED")))
        if not verify:
            ff.append(d.f("OWX-014", "SIGNUPS_VERIFY", d.kv("SIGNUPS_VERIFY")))
    if not allowed and not wl:
        ff.append(d.f("OWX-021", "SIGNUPS_ALLOWED", d.kv("SIGNUPS_ALLOWED")))
    if d.flag("INVITATIONS_ALLOWED") and not allowed:
        ff.append(d.f("OWX-017", "INVITATIONS_ALLOWED", d.kv("INVITATIONS_ALLOWED")))
    ocu = str(d.get("ORG_CREATION_USERS", "") or "").strip().lower()
    if ocu in ("", "all"):
        ff.append(d.f("OWX-018", "ORG_CREATION_USERS", d.kv("ORG_CREATION_USERS")))
    if d.flag("SHOW_PASSWORD_HINT"):
        ff.append(d.f("OWX-019", "SHOW_PASSWORD_HINT", d.kv("SHOW_PASSWORD_HINT")))
    elif d.flag("PASSWORD_HINTS_ALLOWED"):
        ff.append(d.f("OWX-020", "PASSWORD_HINTS_ALLOWED", d.kv("PASSWORD_HINTS_ALLOWED")))
    on = [k for k in ("SENDS_ALLOWED", "EMERGENCY_ACCESS_ALLOWED") if d.flag(k)]
    if on:
        explicit = any(d.is_set(k) for k in on)
        ff.append(d.f("OWX-022", on[0], ", ".join(d.kv(k) for k in on),
                      severity="low" if explicit and not d.is_set("USER_SEND_LIMIT") else "info"))
    return ff
