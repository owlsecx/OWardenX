

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Path, argparse, csv, io, json, sys
from .audit import audit_explicit, audit_tree, filter_min, worst_severity, wrap_result
from .baseline import compare_baseline, render_drift, save_baseline
from .config import CONFIG
from .constants import __version__, __website__
from .demo import run_demo
from .discovery import classify_path
from .export import EXPORTERS, _md_esc
from .finding_model import SEVERITIES, sev_at_least
from .paths import Ctx
from .render import render_result
from .rules import RULES
from .templates import explain_rule, template_text

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════

_EPILOG = """examples:
  OWardenX /opt/vaultwarden                              audit a deployment dir (auto-discovery)
  OWardenX --env /etc/vaultwarden.env --data-dir /var/lib/vaultwarden
  OWardenX --compose docker-compose.yml --proxy /etc/nginx/sites-enabled/vault.conf
  OWardenX --root /mnt/image                             discover & audit an offline tree
  OWardenX --scan                                        discover deployments on this host
  OWardenX /srv/vw --sarif -o owardenx.sarif --min-severity medium --fail-on high
  OWardenX --list-rules --format md
  OWardenX --explain OWX-008
  OWardenX --template compose > docker-compose.yml
  OWardenX --demo                                        self-test (exit 3 if a detection is missed)

exit codes: 0 ok · 1 error · 2 --fail-on threshold reached · 3 demo self-test failed
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def _list_rules_text(fmt: str) -> str:
    rules = [RULES[k] for k in sorted(RULES)]
    if fmt in ("json", "sarif"):
        return json.dumps(rules, indent=2)
    if fmt == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["id", "severity", "category", "title", "cwe", "mitre", "remediation"])
        for r in rules:
            w.writerow([r["id"], r["severity"], r["category"], r["title"], r["cwe"], r["mitre"], r["remediation"]])
        return buf.getvalue()
    if fmt == "md":
        L = ["| ID | Severity | Category | Title | CWE | ATT&CK |", "|---|---|---|---|---|---|"]
        for r in rules:
            L.append("| " + " | ".join([r["id"], r["severity"], r["category"], _md_esc(r["title"]),
                                        r["cwe"], r["mitre"]]) + " |")
        return "\n".join(L)
    L = []
    for r in rules:
        L.append(r["id"].ljust(9) + r["severity"].upper().ljust(10) + r["category"].ljust(11) + r["title"] +
                 "  [" + " ".join(x for x in (r["cwe"], r["mitre"]) if x) + "]")
    return "\n".join(L)

def _resolve_input(ctx: Ctx, c: str) -> Optional[Path]:
    p = ctx.real(c) if (ctx.root and c.startswith("/") and
                        not Path(c).expanduser().exists()) else Path(c).expanduser()
    return p.resolve() if (p.is_file() or p.is_dir()) else None

def cli_main(argv: Optional[List[str]] = None) -> int:
    global _NO_COLOR
    parser = argparse.ArgumentParser(
        prog="OWardenX", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OWardenX — offline, read-only Vaultwarden deployment hardening auditor")
    parser.add_argument("paths", nargs="*", metavar="DIR", help="deployment directories to discover & audit")
    parser.add_argument("--env", metavar="FILE", action="append", help=".env / vaultwarden.env (repeatable)")
    parser.add_argument("--compose", metavar="FILE", action="append", help="docker-compose file (repeatable)")
    parser.add_argument("--config-json", metavar="FILE", action="append", help="data-dir config.json")
    parser.add_argument("--data-dir", metavar="DIR", action="append", help="Vaultwarden data folder")
    parser.add_argument("--proxy", metavar="FILE", action="append", help="nginx site / Caddyfile (repeatable)")
    parser.add_argument("-r", "--root", metavar="DIR",
                        help="offline filesystem root; discover configs & resolve absolute paths inside it")
    parser.add_argument("--scan", action="store_true", help="discover deployments on this host (or under --root)")
    parser.add_argument("--min-severity", choices=SEVERITIES, help="hide findings below this level")
    parser.add_argument("--fail-on", choices=["none"] + SEVERITIES[:5],
                        help="exit 2 if any finding is at/above this severity")
    parser.add_argument("-f", "--format", choices=list(EXPORTERS), help="report format")
    parser.add_argument("--json", action="store_true", help="shortcut for --format json")
    parser.add_argument("--sarif", action="store_true", help="shortcut for --format sarif")
    parser.add_argument("--md", action="store_true", help="shortcut for --format md")
    parser.add_argument("--csv", action="store_true", help="shortcut for --format csv")
    parser.add_argument("--txt", action="store_true", help="shortcut for --format txt")
    parser.add_argument("-o", "--output", help="write report to file")
    parser.add_argument("--no-perms", action="store_true", help="skip file / data-dir permission checks")
    parser.add_argument("--no-backups", action="store_true", help="skip backup checks")
    parser.add_argument("--show-secrets", action="store_true", help="do not mask secrets in output")
    parser.add_argument("--baseline-save", metavar="FILE", help="save current findings as a baseline for drift detection")
    parser.add_argument("--baseline", metavar="FILE", help="compare current findings against a saved baseline (drift)")
    parser.add_argument("--fail-on-new", action="store_true", help="exit 2 if new findings appear vs --baseline")
    parser.add_argument("--list-rules", action="store_true", help="print the rule catalogue")
    parser.add_argument("--explain", metavar="RULE", help="explain one rule (e.g. OWX-008)")
    parser.add_argument("--template", nargs="?", const="all", choices=["all", "env", "compose", "nginx", "caddy"],
                        help="print a hardened configuration template")
    parser.add_argument("--demo", action="store_true", help="run the built-in self-test")
    parser.add_argument("-q", "--quiet", action="store_true", help="compact output (no refs / fixes)")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("--version", action="version",
                        version=f"OWardenX {__version__} — Professional Edition ({__website__})")
    args = parser.parse_args(argv)

    if args.no_color:
        _NO_COLOR = True
    if args.no_perms:
        CONFIG["check_perms"] = False
    if args.no_backups:
        CONFIG["check_backups"] = False
    if args.show_secrets:
        CONFIG["show_secrets"] = True
    fmt = ("json" if args.json else "sarif" if args.sarif else "md" if args.md else
           "csv" if args.csv else "txt" if args.txt else (args.format or "txt"))

    if args.list_rules:
        return _emit(_list_rules_text(fmt), args.output)
    if args.explain:
        txt = explain_rule(args.explain)
        if not txt:
            print(f"[ERROR] unknown rule: {args.explain}", file=sys.stderr)
            return 1
        return _emit(txt, args.output)
    if args.template:
        return _emit(template_text(args.template), args.output)
    if args.demo:
        return run_demo(verbose=not args.quiet)

    if args.root and not Path(args.root).expanduser().is_dir():
        print(f"[ERROR] --root is not a directory: {args.root}", file=sys.stderr)
        return 1
    ctx = Ctx(args.root)
    explicit: Dict[str, List[Path]] = {"env": [], "compose": [], "config": [], "data": [], "proxy": []}
    for key, vals in (("env", args.env), ("compose", args.compose), ("config", args.config_json),
                      ("data", args.data_dir), ("proxy", args.proxy)):
        for c in vals or []:
            p = _resolve_input(ctx, c)
            if p is None:
                print(f"[ERROR] not found: {c}", file=sys.stderr)
                return 1
            explicit[key].append(p)
    reports: List[Dict[str, Any]] = []
    for c in args.paths:
        p = _resolve_input(ctx, c)
        if p is None or not p.is_dir():
            kind = classify_path(Path(c)) if p is not None else None
            if p is not None and kind:
                explicit[kind].append(p)
                continue
            print(f"[ERROR] not a deployment directory: {c}", file=sys.stderr)
            return 1
        reports.append(audit_tree(p, ctx))
    if any(explicit.values()):
        reports.append(audit_explicit(explicit, ctx))
    if args.root or args.scan:
        base = ctx.root if ctx.root else Path("/")
        reports.append(audit_tree(base, ctx, display=str(args.root or "localhost"), host_scan=bool(args.scan)))
    if not reports:
        parser.print_help()
        return 0

    result = wrap_result(reports, ctx)

    # ── baseline save / drift compare ──
    if args.baseline_save:
        try:
            n = save_baseline(result, args.baseline_save)
        except OSError as e:
            print(f"[ERROR] cannot write baseline: {e}", file=sys.stderr)
            return 1
        print(f"[+] baseline saved: {n} finding(s) → {args.baseline_save}", file=sys.stderr)
        return 0
    if args.baseline:
        try:
            drift = compare_baseline(result, args.baseline)
        except (OSError, ValueError, TypeError, KeyError, AttributeError,
                json.JSONDecodeError) as e:
            print(f"[ERROR] cannot read baseline: {e}", file=sys.stderr)
            return 1
        if fmt == "json" or args.output:
            rc2 = _emit(json.dumps(drift, indent=2, ensure_ascii=False, default=str), args.output)
        else:
            render_drift(drift)
            rc2 = 0
        if args.fail_on_new and drift["new"]:
            print(f"[FAIL] {len(drift['new'])} new finding(s) vs baseline", file=sys.stderr)
            return 2
        return rc2

    min_sev = args.min_severity or CONFIG.get("min_severity", "info")
    shown = filter_min(result, min_sev)

    rc = 0
    if fmt != "txt" or args.output:
        rc = _emit(EXPORTERS[fmt][0](shown), args.output)
    else:
        render_result(shown, verbose=not args.quiet)
    fail_on = args.fail_on or CONFIG.get("fail_on", "none")
    if fail_on and fail_on != "none":
        ws = worst_severity(result)
        if sev_at_least(ws, fail_on) and ws != "pass":
            print(f"[FAIL] worst severity '{ws}' ≥ --fail-on '{fail_on}'", file=sys.stderr)
            return 2
    return rc
