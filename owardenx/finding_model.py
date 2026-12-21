

from __future__ import annotations
from .deps import Dict, List
from .ui import C, color

# ═══════════════════════════════════════════════════════════════
# FINDING MODEL
# ═══════════════════════════════════════════════════════════════

SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info", "pass"]

_SEV_PENALTY: Dict[str, int] = {
    "critical": 40, "high": 20, "medium": 8, "low": 3, "info": 0, "pass": 0,
}

_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE, "pass": C.GREEN,
}

_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]",
    "low": "[~]", "info": "[i]", "pass": "[✔]",
}

_SEV_RANK: Dict[str, int] = {s: i for i, s in enumerate(reversed(SEVERITIES))}  # pass=0 … critical=5

_SARIF_LEVEL: Dict[str, str] = {
    "critical": "error", "high": "error", "medium": "warning",
    "low": "note", "info": "note", "pass": "none",
}

CATEGORIES: Dict[str, str] = {
    "admin":     "Admin Panel & ADMIN_TOKEN",
    "signup":    "Signups, Invitations, Hints & Orgs",
    "transport": "DOMAIN, TLS & Listeners",
    "smtp":      "SMTP / Mail Delivery",
    "auth":      "KDF, 2FA & Rate Limits",
    "logging":   "Logging, Events & Client IP",
    "database":  "Database Connection",
    "ssrf":      "Icons & Outbound Requests (SSRF)",
    "secrets":   "Secrets in Configuration",
    "container": "Docker Compose Service",
    "proxy":     "Reverse Proxy (nginx / Caddy)",
    "perms":     "Data Dir & File Permissions",
    "backup":    "Backups",
    "parser":    "Configuration Hygiene",
}

def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))

def sev_at_least(sev: str, floor: str) -> bool:
    return _SEV_RANK.get(sev, 0) >= _SEV_RANK.get(floor, 0)
