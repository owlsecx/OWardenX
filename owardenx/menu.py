

from __future__ import annotations
from .deps import time
from .constants import __website__
from .interactive import _module_single, module_about, module_audit_dir, module_audit_root, module_category_view, module_demo, module_explain, module_hardening_template, module_rules, module_scan_local, module_settings
from .ui import C, _NO_COLOR, banner, clear, color, err, pause, terminal_width, warn

# ═══════════════════════════════════════════════════════════════
# MENU
# ═══════════════════════════════════════════════════════════════

_MENU_ITEMS = [
    ("1", C.GREEN,   "Audit Deployment Dir", "compose project / install dir"),
    ("2", C.GREEN,   "Audit Env File",       ".env / vaultwarden.env"),
    ("3", C.GREEN,   "Audit Compose File",   "docker-compose.yml"),
    ("4", C.GREEN,   "Audit config.json",    "data-dir overrides"),
    ("5", C.GREEN,   "Audit Offline Root",   "discover in a mounted tree"),
    ("6", C.GREEN,   "Scan This Host",       "find deployments locally"),
    ("7", C.CYAN,    "Category View",        "re-show last findings by category"),
    ("8", C.MAGENTA, "Hardened Templates",   "env / compose / nginx / Caddy"),
    ("R", C.MAGENTA, "Rule Catalogue",       "IDs, severity, CWE, ATT&CK"),
    ("E", C.MAGENTA, "Explain Rule",         "details & remediation for one rule"),
    ("D", C.BLUE,    "Self-Test Demo",       "weak vs hardened trees"),
    ("S", C.YELLOW,  "Settings",             "thresholds, filters, masking ..."),
    ("A", C.YELLOW,  "About",                "version & scoring model"),
    ("X", C.RED,     "Exit",                 ""),
]

_DISPATCH = {
    "1": module_audit_dir,
    "2": lambda: _module_single("env", "Audit an environment file", ".env, vaultwarden.env or /etc/vaultwarden.env"),
    "3": lambda: _module_single("compose", "Audit a docker-compose file",
                                "env_file and ./ data volumes are followed relative to the file."),
    "4": lambda: _module_single("config", "Audit config.json", "The data-dir config.json written by /admin."),
    "5": module_audit_root,
    "6": module_scan_local,
    "7": module_category_view,
    "8": module_hardening_template,
    "R": module_rules,
    "E": module_explain,
    "D": module_demo,
    "S": module_settings,
    "A": module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if _NO_COLOR else 23}}{color(f'{label:<22}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            return
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            return
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
                return
            pause()
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
