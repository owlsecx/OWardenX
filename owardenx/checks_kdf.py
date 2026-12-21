

from __future__ import annotations
from .checks_admin import FL
from .checks_smtp import _plain_secret
from .config import CONFIG
from .model import Deployment
from .parsers import as_int, mask_secret

# ═══════════════════════════════════════════════════════════════
# CHECKS — KDF, 2FA, RATE LIMITS
# ═══════════════════════════════════════════════════════════════

def check_auth(d: Deployment) -> FL:
    ff: FL = []
    it = as_int(d.get("PASSWORD_ITERATIONS"))
    floor = int(CONFIG.get("min_kdf_iterations", 600000))
    if it is not None and it < floor:
        ff.append(d.f("OWX-039", "PASSWORD_ITERATIONS", d.kv("PASSWORD_ITERATIONS") + " (< " + str(floor) + ")",
                      severity="high" if it < 100000 else None))
    secs = as_int(d.get("LOGIN_RATELIMIT_SECONDS"))
    burst = as_int(d.get("LOGIN_RATELIMIT_MAX_BURST"))
    bad = []
    if secs is not None and secs < 30:
        bad.append(d.kv("LOGIN_RATELIMIT_SECONDS"))
    if burst is not None and burst > 20:
        bad.append(d.kv("LOGIN_RATELIMIT_MAX_BURST"))
    if bad:
        ff.append(d.f("OWX-040", "LOGIN_RATELIMIT_SECONDS" if secs is not None and secs < 30
                      else "LOGIN_RATELIMIT_MAX_BURST", ", ".join(bad)))
    if not d.flag("DISABLE_2FA_REMEMBER"):
        ff.append(d.f("OWX-041", "DISABLE_2FA_REMEMBER", d.kv("DISABLE_2FA_REMEMBER")))
    for k in ("DUO_SKEY", "YUBICO_SECRET_KEY"):
        v = _plain_secret(d, k)
        if v:
            ff.append(d.f("OWX-042", k, k + "=" + mask_secret(v)))
    if not d.flag("AUTHENTICATOR_DISABLE_TIME_DRIFT"):
        ff.append(d.f("OWX-043", "AUTHENTICATOR_DISABLE_TIME_DRIFT", d.kv("AUTHENTICATOR_DISABLE_TIME_DRIFT")))
    v = _plain_secret(d, "PUSH_INSTALLATION_KEY")
    if v:
        ff.append(d.f("OWX-044", "PUSH_INSTALLATION_KEY", "PUSH_INSTALLATION_KEY=" + mask_secret(v)))
    return ff
