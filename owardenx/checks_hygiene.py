

from __future__ import annotations
from .deps import Any, Dict, Path
from .checks_admin import FL
from .model import Deployment
from .rules import finding

# ═══════════════════════════════════════════════════════════════
# CHECKS — HYGIENE & SUMMARY
# ═══════════════════════════════════════════════════════════════

def check_hygiene(d: Deployment) -> FL:
    ff: FL = []
    for ev, disp, ln in d.unknown_keys:
        ff.append(finding("OWX-093", file=disp, line=ln, evidence=ev))
    for k, lst in d.defs.items():
        vals = {str(e["value"]) for e in lst}
        if len(lst) > 1 and len(vals) > 1:
            win = d.settings[k]
            ev = k + " set in " + str(len(lst)) + " places; effective from " + win["source"] + " (" + \
                win["file"] + ")"
            ff.append(finding("OWX-094", file=win["file"], line=win["line"], evidence=ev))
    return ff

def summarize(d: Deployment) -> Dict[str, Any]:
    tok = str(d.get("ADMIN_TOKEN", "") or "")
    admin = ("NO AUTH (DISABLE_ADMIN_TOKEN)" if d.flag("DISABLE_ADMIN_TOKEN") else
             "disabled" if not tok else "argon2 PHC" if tok.startswith("$argon2") else
             "file reference" if tok.startswith("<file:") else "plaintext token")
    db = str(d.get("DATABASE_URL", "") or "")
    dbk = db.split(":", 1)[0] if "://" in db else ("sqlite" if not db else "sqlite (" + Path(db).name + ")")
    return {
        "role": "Vaultwarden" + (" (docker compose)" if d.services else ""),
        "domain": str(d.get("DOMAIN", "") or "unset"),
        "admin": admin,
        "signups": ("allowed" if d.flag("SIGNUPS_ALLOWED") else "disabled") +
                   (" + whitelist" if d.is_set("SIGNUPS_DOMAINS_WHITELIST") else ""),
        "smtp": (str(d.get("SMTP_HOST")) + " / " + str(d.get("SMTP_SECURITY") or "starttls"))
                if d.is_set("SMTP_HOST") else "none",
        "database": dbk,
        "tls": "ROCKET_TLS" if d.is_set("ROCKET_TLS") else
               (", ".join(sorted({p["kind"] for p in d.proxies} | set(d.proxy_services))) or
                ("traefik labels" if d.proxy_present() else "none found")),
        "data_dir": ", ".join(d.disp(x) for x in d.data_dirs) or "not found",
        "sources": str(len(d.env_files)) + " env, " + str(len(d.compose_files)) + " compose, " +
                   str(len(d.config_jsons)) + " config.json, " + str(len(d.proxy_files)) + " proxy",
    }
