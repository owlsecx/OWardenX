

from __future__ import annotations
from .deps import Any, Dict, List
from .config import CONFIG
from .knowledge import _PLACEHOLDER_RE, _PLACEHOLDER_TOKENS
from .model import Deployment
from .parsers import as_int, mask_secret, parse_phc, phc_weak, weak_secret
from .rules import finding

# ═══════════════════════════════════════════════════════════════
# CHECKS — ADMIN PANEL
# ═══════════════════════════════════════════════════════════════

FL = List[Dict[str, Any]]

def check_admin(d: Deployment) -> FL:
    ff: FL = []
    e = d.raw("ADMIN_TOKEN")
    tok = str(e["value"]).strip() if e and e["value"] is not None else ""
    if d.flag("DISABLE_ADMIN_TOKEN"):
        ff.append(d.f("OWX-001", "DISABLE_ADMIN_TOKEN", d.kv("DISABLE_ADMIN_TOKEN")))
    if not tok:
        if not d.flag("DISABLE_ADMIN_TOKEN"):
            ff.append(d.f("OWX-011", evidence="ADMIN_TOKEN unset — /admin disabled"))
        return ff + check_admin_session(d)
    if e and e.get("mangled") is not None:
        ff.append(d.f("OWX-008", "ADMIN_TOKEN", "compose turns it into " +
                      repr(mask_secret(e["mangled"]) if e["mangled"] else "")))
    if tok.startswith("<file:"):
        ff.append(d.f("OWX-096", "ADMIN_TOKEN", "ADMIN_TOKEN_FILE " + tok[6:-1] + " (not readable offline)"))
        return ff + check_admin_session(d)
    if tok.startswith("$argon2"):
        ph = parse_phc(tok)
        if ph is None:
            ff.append(d.f("OWX-005", "ADMIN_TOKEN", "malformed PHC string " + mask_secret(tok),
                          title="Malformed Argon2 PHC ADMIN_TOKEN"))
        else:
            ev = ph["variant"] + " m=" + str(ph["m"]) + ",t=" + str(ph["t"]) + ",p=" + str(ph["p"])
            if ph["variant"] != "argon2id":
                ff.append(d.f("OWX-007", "ADMIN_TOKEN", ev))
            if phc_weak(ph):
                ff.append(d.f("OWX-005", "ADMIN_TOKEN", ev))
            elif ph["variant"] == "argon2id" and not (e and e.get("mangled") is not None):
                ff.append(d.f("OWX-006", "ADMIN_TOKEN", ev))
    else:
        low = tok.lower()
        ff.append(d.f("OWX-002", "ADMIN_TOKEN", "ADMIN_TOKEN=" + mask_secret(tok) + " (" + str(len(tok)) +
                      " chars, plaintext)"))
        if low in _PLACEHOLDER_TOKENS or _PLACEHOLDER_RE.search(tok):
            ff.append(d.f("OWX-004", "ADMIN_TOKEN", "ADMIN_TOKEN=" + mask_secret(tok)))
        elif weak_secret(tok, int(CONFIG.get("min_token_length", 32))):
            ff.append(d.f("OWX-003", "ADMIN_TOKEN", str(len(tok)) + " chars, " + str(len(set(tok))) +
                          " distinct (min " + str(CONFIG.get("min_token_length", 32)) + ")"))
    return ff + check_admin_session(d)

def check_admin_session(d: Deployment) -> FL:
    ff: FL = []
    if not d.admin_enabled():
        return ff
    secs = as_int(d.get("ADMIN_RATELIMIT_SECONDS"))
    burst = as_int(d.get("ADMIN_RATELIMIT_MAX_BURST"))
    bad = []
    if secs is not None and secs < 60:
        bad.append(d.kv("ADMIN_RATELIMIT_SECONDS"))
    if burst is not None and burst > 10:
        bad.append(d.kv("ADMIN_RATELIMIT_MAX_BURST"))
    if bad:
        ff.append(d.f("OWX-009", "ADMIN_RATELIMIT_SECONDS" if secs is not None and secs < 60
                      else "ADMIN_RATELIMIT_MAX_BURST", ", ".join(bad)))
    life = as_int(d.get("ADMIN_SESSION_LIFETIME"))
    if life is not None and life > int(CONFIG.get("max_admin_session_m", 60)):
        ff.append(d.f("OWX-010", "ADMIN_SESSION_LIFETIME", d.kv("ADMIN_SESSION_LIFETIME") + " min"))
    if d.config_jsons:
        keys = [k for k, v in d.settings.items() if v["source"] == "config.json"]
        if keys:
            ff.append(finding("OWX-012", file=d.disp(d.config_jsons[0]),
                              evidence=str(len(keys)) + " key(s) override env: " + ", ".join(sorted(keys)[:6])))
    return ff
