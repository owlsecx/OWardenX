

from __future__ import annotations
from .deps import Any, Dict, Path, json, os
from .ui import err

# ═══════════════════════════════════════════════════════════════
# CONFIGURATION
# ═══════════════════════════════════════════════════════════════

_APP_DIR      = Path.home() / "OWardenX"
_CONFIG_FILE  = _APP_DIR / "config.json"

_DEFAULT_CONFIG: Dict[str, Any] = {
    "min_severity":        "info",
    "fail_on":             "none",
    "max_depth":           8,
    "max_files":           600,
    "check_perms":         True,
    "check_backups":       True,
    "check_proxy":         True,
    "min_token_length":    32,
    "min_kdf_iterations":  600000,
    "max_admin_session_m": 60,
    "show_secrets":        False,
    "save_dir":            str(_APP_DIR),
}

def load_config() -> Dict[str, Any]:
    """Read settings; never creates the settings directory."""
    cfg = dict(_DEFAULT_CONFIG)
    try:
        if _CONFIG_FILE.exists():
            with open(_CONFIG_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                for k, v in data.items():
                    if k in cfg and isinstance(v, type(cfg[k])):
                        cfg[k] = v
                    elif k in cfg and isinstance(cfg[k], float) and isinstance(v, int):
                        cfg[k] = float(v)
    except (OSError, ValueError):
        pass
    return cfg

def save_config(cfg: Dict[str, Any]) -> bool:
    try:
        _APP_DIR.mkdir(parents=True, exist_ok=True)
        with open(_CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
        try:
            os.chmod(_CONFIG_FILE, 0o600)
        except OSError:
            pass
        return True
    except OSError as e:
        err(f"Could not save config: {e}")
        return False

CONFIG: Dict[str, Any] = load_config()
