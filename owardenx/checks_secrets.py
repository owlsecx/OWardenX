

from __future__ import annotations
from .checks_admin import FL
from .checks_smtp import _plain_secret
from .model import Deployment
from .parsers import mask_secret

# ═══════════════════════════════════════════════════════════════
# CHECKS — SECRETS (misc)
# ═══════════════════════════════════════════════════════════════

def check_secrets(d: Deployment) -> FL:
    ff: FL = []
    for k in ("HIBP_API_KEY", "SSO_CLIENT_SECRET"):
        v = _plain_secret(d, k)
        if v:
            ff.append(d.f("OWX-063", k, k + "=" + mask_secret(v)))
    return ff
