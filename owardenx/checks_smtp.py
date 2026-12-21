

from __future__ import annotations
from .deps import Optional
from .checks_admin import FL
from .model import Deployment
from .parsers import is_reference, mask_secret, tb

# ═══════════════════════════════════════════════════════════════
# CHECKS — SMTP
# ═══════════════════════════════════════════════════════════════

def _plain_secret(d: Deployment, key: str) -> Optional[str]:
    e = d.raw(key)
    if not e or e["value"] is None:
        return None
    v = str(e["value"]).strip()
    if not v or e["file_ref"] or v.startswith("<file:") or is_reference(e.get("raw", v)):
        return None
    return v

def check_smtp(d: Deployment) -> FL:
    ff: FL = []
    host = str(d.get("SMTP_HOST", "") or "").strip()
    if d.flag("SMTP_DEBUG"):
        ff.append(d.f("OWX-038", "SMTP_DEBUG", d.kv("SMTP_DEBUG")))
    if not host and not d.flag("USE_SENDMAIL"):
        ff.append(d.f("OWX-037", "SMTP_HOST", "SMTP_HOST unset" + (" but SIGNUPS_VERIFY=true"
                                                                  if d.flag("SIGNUPS_VERIFY") else "")))
        return ff
    sec = str(d.get("SMTP_SECURITY") or "starttls").strip().lower()
    legacy = [k for k in ("SMTP_SSL", "SMTP_EXPLICIT_TLS") if d.is_set(k)]
    if legacy:
        ff.append(d.f("OWX-036", legacy[0], ", ".join(d.kv(k) for k in legacy)))
        if not d.is_set("SMTP_SECURITY") and d.is_set("SMTP_SSL") and tb(d.get("SMTP_SSL")) is False:
            sec = "off"
    if sec == "off":
        ff.append(d.f("OWX-032", "SMTP_SECURITY", "SMTP_SECURITY=off → " + host + ":" +
                      str(d.get("SMTP_PORT", "25") or "25")))
    pw = _plain_secret(d, "SMTP_PASSWORD")
    if pw:
        ff.append(d.f("OWX-033", "SMTP_PASSWORD", "SMTP_PASSWORD=" + mask_secret(pw)))
    if d.flag("SMTP_ACCEPT_INVALID_CERTS"):
        ff.append(d.f("OWX-034", "SMTP_ACCEPT_INVALID_CERTS", d.kv("SMTP_ACCEPT_INVALID_CERTS")))
    if d.flag("SMTP_ACCEPT_INVALID_HOSTNAMES"):
        ff.append(d.f("OWX-035", "SMTP_ACCEPT_INVALID_HOSTNAMES", d.kv("SMTP_ACCEPT_INVALID_HOSTNAMES")))
    return ff
