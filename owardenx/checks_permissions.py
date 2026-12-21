

from __future__ import annotations
from .deps import Path
from .checks_admin import FL
from .config import CONFIG
from .knowledge import SECRET_KEYS
from .model import Deployment
from .paths import is_group_readable, is_group_writable, is_world_readable, is_world_writable, mode_str
from .rules import finding

# ═══════════════════════════════════════════════════════════════
# CHECKS — DATA DIR & FILE PERMISSIONS
# ═══════════════════════════════════════════════════════════════

def _env_has_secret(d: Deployment, p: Path) -> bool:
    disp = d.disp(p)
    return any(e["file"] == disp and k in SECRET_KEYS and str(e["value"] or "").strip()
               for k, lst in d.defs.items() for e in lst)

def check_perms(d: Deployment) -> FL:
    ff: FL = []
    if not CONFIG.get("check_perms", True):
        return ff
    for p in d.env_files:
        if is_world_readable(p) and _env_has_secret(d, p):
            ff.append(finding("OWX-084", file=d.disp(p), evidence="mode " + mode_str(p)))
    for p in d.env_files + d.compose_files + d.config_jsons + d.proxy_files:
        if is_world_writable(p) or is_group_writable(p):
            ff.append(finding("OWX-086", file=d.disp(p), evidence="mode " + mode_str(p),
                              severity="high" if is_world_writable(p) else None))
    for p in d.config_jsons:
        if is_world_readable(p):
            ff.append(finding("OWX-083", file=d.disp(p), evidence="mode " + mode_str(p)))
    rsa = Path(str(d.get("RSA_KEY_FILENAME") or "rsa_key")).name
    for dd in d.data_dirs:
        if is_world_writable(dd):
            ff.append(finding("OWX-079", file=d.disp(dd), evidence="mode " + mode_str(dd) + " (world-writable)"))
        elif is_world_readable(dd):
            ff.append(finding("OWX-079", file=d.disp(dd), evidence="mode " + mode_str(dd), severity="medium"))
        keys = [dd / (rsa + ext) for ext in (".pem", ".der")] + [dd / "rsa_key.pem"]
        found_key = False
        for k in dict.fromkeys(keys):
            if not k.is_file():
                continue
            found_key = True
            if is_world_readable(k):
                ff.append(finding("OWX-080", file=d.disp(k), evidence="mode " + mode_str(k)))
            elif is_group_readable(k):
                ff.append(finding("OWX-082", file=d.disp(k), evidence="mode " + mode_str(k)))
        if not found_key:
            ff.append(finding("OWX-087", file=d.disp(dd), evidence="no " + rsa + ".pem / .der"))
        for name in ("db.sqlite3", "db.sqlite3-wal", "db.sqlite3-shm"):
            db = dd / name
            if not db.is_file():
                continue
            if is_world_readable(db):
                ff.append(finding("OWX-081", file=d.disp(db), evidence="mode " + mode_str(db)))
            elif is_group_readable(db):
                ff.append(finding("OWX-082", file=d.disp(db), evidence="mode " + mode_str(db)))
        for sub in ("attachments", "sends"):
            sd = dd / sub
            if sd.is_dir() and is_world_readable(sd):
                ff.append(finding("OWX-085", file=d.disp(sd), evidence="mode " + mode_str(sd)))
    return ff
