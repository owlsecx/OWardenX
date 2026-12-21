

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Path
from .audit import audit_explicit, audit_tree, filter_min, wrap_result
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .constants import __author__, __version__, __website__
from .demo import run_demo
from .finding_model import CATEGORIES, SEVERITIES, _SEV_PENALTY, sev_label
from .paths import Ctx
from .render import render_findings, render_result, top_actions
from .rules import RULES
from .save import _safe_name, offer_export, offer_save
from .templates import HARDENED_TEMPLATES, explain_rule
from .ui import C, ask, color, confirm, err, hint, info, menu_choice, ok, print_header, section, spinner_run, table, warn

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════

_LAST: Dict[str, Any] = {}

def _ask_path(prompt: str, must_dir: bool = False, allow_dir: bool = False) -> Optional[Path]:
    raw = ask(prompt).strip().strip("'\"")
    if not raw:
        err("No path entered.")
        return None
    p = Path(raw).expanduser()
    if must_dir and not p.is_dir():
        err("Not a directory: " + str(p))
        return None
    if not must_dir and not (p.is_file() or (allow_dir and p.is_dir())):
        err("Not found: " + str(p))
        return None
    return p

def _show_result(res: Dict[str, Any], label: str) -> None:
    res = filter_min(res, CONFIG.get("min_severity", "info"))
    _LAST["result"] = res
    render_result(res, verbose=True)
    acts = top_actions(res)
    if acts:
        section("Top priority fixes")
        for i, f in enumerate(acts, 1):
            print("  │ " + str(i) + ". " + sev_label(f["severity"]) + " " + f["title"])
    offer_export(res, label)

def _run_tree(base: Path, ctx: Ctx, label: str, host_scan: bool = False) -> None:
    info("Discovering Vaultwarden configuration under " + str(base) + " (read-only) ...")
    rep = spinner_run(lambda: audit_tree(base, ctx, host_scan=host_scan), "auditing")
    if not (rep.get("summary")):
        warn("No Vaultwarden env / compose / config.json / data dir found under " + str(base))
    _show_result(wrap_result([rep], ctx), label)

def module_audit_dir() -> None:
    print_header("Audit a deployment directory")
    hint("A compose project dir, /opt/vaultwarden, /etc + data dir ... everything below is discovered.")
    p = _ask_path("Deployment directory", must_dir=True)
    if p:
        _run_tree(p.resolve(), Ctx(None), _safe_name(str(p)))

def module_audit_root() -> None:
    print_header("Audit an offline filesystem tree (--root)")
    hint("A mounted image, container export or backup — absolute paths (DATA_FOLDER, ROCKET_TLS, *_FILE)")
    hint("resolve inside the root.")
    p = _ask_path("Root directory", must_dir=True)
    if p:
        ctx = Ctx(str(p))
        _run_tree(ctx.root or p, ctx, _safe_name(str(p)), host_scan=confirm("Limit to standard dirs (etc, opt, srv, ...)?", False))

def _module_single(kind: str, title: str, hint_txt: str) -> None:
    print_header(title)
    hint(hint_txt)
    p = _ask_path("Path", allow_dir=(kind == "data"))
    if not p:
        return
    files: Dict[str, List[Path]] = {kind: [p.resolve()]}
    res = spinner_run(lambda: audit_explicit(files, Ctx(None)), "auditing")
    _show_result(wrap_result([res], Ctx(None)), _safe_name(str(p)))

def module_scan_local() -> None:
    print_header("Scan this host")
    hint("Searches /etc, /opt, /srv, /home, /root, /data, /var/lib/vaultwarden ... Read-only, no network.")
    _run_tree(Path("/"), Ctx(None), "localhost", host_scan=True)

def module_category_view() -> None:
    res = _LAST.get("result")
    if not res:
        warn("Run an audit first.")
        return
    print_header("Findings by category")
    keys = list(CATEGORIES)
    opts = {str(i): CATEGORIES[k] for i, k in enumerate(keys, 1)}
    ch = menu_choice(opts, "Category")
    if not ch:
        return
    cat = keys[int(ch) - 1]
    for r in res["reports"]:
        print_header(r["target"])
        render_findings(r, verbose=True, categories=[cat])

def module_rules() -> None:
    print_header("Rule catalogue")
    rows = []
    for rid, r in sorted(RULES.items()):
        rows.append([rid, sev_label(r["severity"]), r["category"], r["title"], r["cwe"], r["mitre"]])
    table(["ID", "Severity", "Category", "Title", "CWE", "ATT&CK"], rows, max_col=56)
    print()
    info(str(len(RULES)) + " rules.")

def module_explain() -> None:
    print_header("Explain a rule")
    rid = ask("Rule ID (e.g. OWX-008 or 8)")
    txt = explain_rule(rid) if rid else None
    if not txt:
        err("Unknown rule: " + rid)
        return
    print(color(txt, C.WHITE))

def module_demo() -> None:
    print_header("Self-test demo")
    rc = run_demo(verbose=confirm("Show the full demo reports?", False))
    if rc == 0:
        ok("Demo exit code 0")
    else:
        err("Demo exit code " + str(rc))

def module_hardening_template() -> None:
    print_header("Hardened configuration templates")
    opts = {"1": "vaultwarden.env", "2": "docker-compose.yml", "3": "nginx site", "4": "Caddyfile"}
    ch = menu_choice(opts, "Template")
    if not ch:
        return
    key = {"1": "env", "2": "compose", "3": "nginx", "4": "caddy"}[ch]
    fname, text = HARDENED_TEMPLATES[key]
    print(color(text, C.GREEN))
    offer_save(text, fname)

def module_settings() -> None:
    while True:
        print_header("Settings  (" + str(_CONFIG_FILE) + ")")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<20} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
            if k == "show_secrets" and CONFIG[k]:
                warn("Secrets will be printed in clear text in reports.")
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, int):
                    nv: Any = int(v)
                    if not 1 <= nv <= 100000000:
                        raise ValueError("value must be 1–100000000")
                elif k == "min_severity":
                    if v not in SEVERITIES:
                        raise ValueError("one of " + ", ".join(SEVERITIES))
                    nv = v
                elif k == "fail_on":
                    if v not in SEVERITIES + ["none"]:
                        raise ValueError("one of none, " + ", ".join(SEVERITIES[:5]))
                    nv = v
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")

def module_about() -> None:
    print_header("About OWardenX")
    print()
    info(f"Version : {__version__} — Professional Edition")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Rules   : {len(RULES)}")
    print()
    section("Scoring model")
    for s in SEVERITIES[:4]:
        print(f"  │ {sev_label(s)} penalty {_SEV_PENALTY[s]}")
    print("  │ any critical caps the grade at E; three or more highs cap it at D")
    print()
    hint("Offline by design: files are only read — never modified; no commands, no network connections.")
    hint("Precedence modelled: data-dir config.json > compose environment > env_file / .env.")
    hint("Secrets (admin token, SMTP / DB passwords, 2FA keys) are masked unless show_secrets is enabled.")
    hint("Audit only systems you own or are authorised to assess.")
