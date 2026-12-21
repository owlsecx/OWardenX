

from __future__ import annotations
from .deps import Dict, List, Optional, Path, Set, Tuple, os, re
from .config import CONFIG
from .knowledge import _VW_ENV_HINT, _VW_HINT_RE, _VW_IMAGE_RE
from .model import Deployment, load_compose, load_config_json, load_env_file, load_proxy, read_text
from .paths import Ctx

# ═══════════════════════════════════════════════════════════════
# DISCOVERY
# ═══════════════════════════════════════════════════════════════

_WALK_DIRS: Tuple[str, ...] = ("etc", "opt", "srv", "home", "root", "data", "docker", "var/lib/vaultwarden",
                               "var/lib/bitwarden_rs", "var/lib/docker/volumes", "usr/local/etc")
_SKIP_DIRS: Set[str] = {"proc", "sys", "dev", "run", "node_modules", ".git", "__pycache__", ".cache",
                        "web-vault", "icon_cache", "overlay2", "containers", "image", "snap", "tmp"}

def classify_path(p: Path) -> Optional[str]:
    n = p.name.lower()
    if re.fullmatch(r"(docker-)?compose(\.[\w-]+)?\.ya?ml", n):
        return "compose"
    if n == "config.json":
        return "config"
    if n.startswith("caddyfile") or n.endswith((".caddy", ".caddyfile")):
        return "proxy"
    if n.endswith(".conf") and ("nginx" in str(p).lower() or "sites-" in str(p).lower() or "conf.d" in str(p)):
        return "proxy"
    if n in ("nginx.conf", "default"):
        return "proxy" if "nginx" in str(p).lower() else None
    if n == ".env" or n.endswith(".env") or n in ("vaultwarden.conf", "env", "vaultwarden"):
        return "env"
    return None

def _relevant(kind: str, p: Path) -> bool:
    try:
        if p.stat().st_size > 2_000_000:
            return False
        text = read_text(p, 400_000)
    except OSError:
        return False
    if kind == "compose":
        return bool(_VW_IMAGE_RE.search(text))
    if kind == "env":
        return len(_VW_ENV_HINT.findall(text)) >= 2
    if kind == "config":
        return bool(re.search(r'"(admin_token|signups_allowed|domain|smtp_host|disable_admin_token|'
                              r'invitations_allowed|password_iterations)"\s*:', text)) or \
            (p.parent / "db.sqlite3").exists() or (p.parent / "rsa_key.pem").exists()
    if kind == "proxy":
        return ("proxy_pass" in text or "reverse_proxy" in text) and bool(_VW_HINT_RE.search(text))
    return False

def discover(root: Path, limit: Optional[int] = None, host_scan: bool = False) -> Dict[str, List[Path]]:
    found: Dict[str, List[Path]] = {"compose": [], "env": [], "config": [], "proxy": [], "data": []}
    lim = limit or int(CONFIG.get("max_files", 600))
    max_depth = int(CONFIG.get("max_depth", 8))
    starts = [root / s for s in _WALK_DIRS] if host_scan else [root]
    seen = 0
    for st in starts:
        if not st.is_dir():
            continue
        base_depth = len(st.parts)
        for dirpath, dirnames, filenames in os.walk(st):
            dp = Path(dirpath)
            if len(dp.parts) - base_depth >= max_depth:
                dirnames[:] = []
            dirnames[:] = sorted(x for x in dirnames if x not in _SKIP_DIRS)
            if "db.sqlite3" in filenames or "rsa_key.pem" in filenames or "rsa_key.der" in filenames:
                found["data"].append(dp)
            for fn in sorted(filenames):
                p = dp / fn
                kind = classify_path(p)
                if kind and _relevant(kind, p):
                    found[kind].append(p)
                    seen += 1
                if seen >= lim:
                    return found
    return found

def build_deployment(base: Path, ctx: Ctx, display: str, found: Dict[str, List[Path]]) -> Deployment:
    d = Deployment(base, ctx, display)
    for p in found.get("env", []):
        load_env_file(d, p)
    for p in found.get("compose", []):
        load_compose(d, p)
    for dd in found.get("data", []):
        if dd not in d.data_dirs:
            d.data_dirs.append(dd)
    dfold = str(d.get("DATA_FOLDER") or "/data")
    hp = d.host_path(dfold) if (d.services or not dfold.startswith("/data")) else None
    if hp is not None and hp.is_dir() and hp not in d.data_dirs:
        d.data_dirs.append(hp)
    cfgs = list(found.get("config", [])) + [x / "config.json" for x in d.data_dirs if (x / "config.json").is_file()]
    for p in cfgs:
        load_config_json(d, p)
    for p in found.get("proxy", []):
        load_proxy(d, p)
    return d
