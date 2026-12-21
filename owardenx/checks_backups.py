

from __future__ import annotations
from .deps import List, Path, os, re
from .checks_admin import FL
from .config import CONFIG
from .discovery import _SKIP_DIRS
from .knowledge import _BACKUP_RE, _ENCRYPTED_RE
from .model import Deployment
from .paths import is_world_readable, mode_str
from .rules import finding

# ═══════════════════════════════════════════════════════════════
# CHECKS — BACKUPS
# ═══════════════════════════════════════════════════════════════

def find_backups(d: Deployment) -> List[Path]:
    roots: List[Path] = [d.base] + [x for x in d.data_dirs if d.base not in x.parents and x != d.base]
    out: List[Path] = []
    max_depth = int(CONFIG.get("max_depth", 8))
    for r in roots:
        if not r.is_dir():
            continue
        base_depth = len(r.parts)
        for dirpath, dirnames, filenames in os.walk(r):
            dp = Path(dirpath)
            if len(dp.parts) - base_depth >= max_depth:
                dirnames[:] = []
            dirnames[:] = [x for x in dirnames if x not in _SKIP_DIRS and x not in ("icon_cache",)]
            in_bdir = any(re.search(r"(?i)backup", part) for part in dp.parts[base_depth:])
            for fn in filenames:
                if fn in ("db.sqlite3", "db.sqlite3-wal", "db.sqlite3-shm"):
                    continue
                if _BACKUP_RE.search(fn) or (in_bdir and re.search(
                        r"(?i)\.(sqlite3?|db|tar|tgz|gz|zip|zst|xz|bz2|7z|sql|gpg|age|enc|aes)$", fn)):
                    out.append(dp / fn)
            if len(out) > 500:
                break
    return sorted(set(out))

def check_backups(d: Deployment) -> FL:
    ff: FL = []
    if not CONFIG.get("check_backups", True):
        return ff
    bk = find_backups(d)
    if not bk and not d.backup_sidecar:
        ff.append(finding("OWX-088", file=d.display, evidence="no backup files / backup container found"))
        return ff
    ff.append(finding("OWX-092", file=d.display, evidence=(str(len(bk)) + " backup file(s)") +
                      (", sidecar '" + d.backup_sidecar + "'" if d.backup_sidecar else "")))
    if not bk:
        return ff
    for b in [x for x in bk if is_world_readable(x)][:5]:
        ff.append(finding("OWX-089", file=d.disp(b), evidence="mode " + mode_str(b)))
    if d.data_dirs and all(any(dd == b.parent or dd in b.parents for dd in d.data_dirs) for b in bk):
        ff.append(finding("OWX-090", file=d.disp(d.data_dirs[0]), evidence=str(len(bk)) +
                          " backup(s), all inside the data directory"))
    plain = [b for b in bk if not _ENCRYPTED_RE.search(b.name)]
    if plain:
        ff.append(finding("OWX-091", file=d.disp(plain[0]), evidence=str(len(plain)) + " of " + str(len(bk)) +
                          " backup(s) unencrypted, e.g. " + plain[0].name))
    return ff
