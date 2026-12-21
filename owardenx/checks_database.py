

from __future__ import annotations
from .deps import parse_qs, unquote, urlsplit
from .checks_admin import FL
from .checks_smtp import _plain_secret
from .knowledge import _SUPERUSERS, _WEAK_DB_PASSWORDS
from .model import Deployment
from .parsers import host_scope, mask_secret, mask_url

# ═══════════════════════════════════════════════════════════════
# CHECKS — DATABASE
# ═══════════════════════════════════════════════════════════════

def check_database(d: Deployment) -> FL:
    ff: FL = []
    if d.is_set("ENABLE_DB_WAL") and not d.flag("ENABLE_DB_WAL"):
        ff.append(d.f("OWX-055", "ENABLE_DB_WAL", d.kv("ENABLE_DB_WAL")))
    url = _plain_secret(d, "DATABASE_URL")
    if not url or "://" not in url:
        return ff
    try:
        sp = urlsplit(url)
        user, pw, host = unquote(sp.username or ""), unquote(sp.password or ""), sp.hostname or ""
    except ValueError:
        return ff
    scheme = sp.scheme.lower()
    if scheme not in ("mysql", "postgres", "postgresql", "mariadb"):
        return ff
    ev = mask_url(url)
    if pw:
        ff.append(d.f("OWX-051", "DATABASE_URL", ev))
        if len(pw) < 12 or pw.lower() in _WEAK_DB_PASSWORDS:
            ff.append(d.f("OWX-052", "DATABASE_URL", "password " + mask_secret(pw) + " (" + str(len(pw)) +
                          " chars)"))
    q = {k.lower(): v[0].lower() for k, v in parse_qs(sp.query).items() if v}
    tls_ok = q.get("sslmode") in ("require", "verify-ca", "verify-full") or \
        q.get("ssl-mode") in ("required", "verify_ca", "verify_identity") or q.get("ssl") in ("true", "1")
    svc_names = {s["name"] for s in d.stack_services}
    local = host_scope(host) == "loopback" or host in svc_names or host.startswith("/") or not host
    if not local and not tls_ok:
        ff.append(d.f("OWX-053", "DATABASE_URL", scheme + "://" + host + " without sslmode / ssl-mode"))
    if user.lower() in _SUPERUSERS:
        ff.append(d.f("OWX-054", "DATABASE_URL", "user '" + user + "'"))
    return ff
