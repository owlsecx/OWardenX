

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Path, Set, Tuple, time
from .checks_admin import check_admin
from .checks_backups import check_backups
from .checks_compose import check_container
from .checks_database import check_database
from .checks_domain import check_transport
from .checks_hygiene import check_hygiene, summarize
from .checks_icons import check_ssrf
from .checks_kdf import check_auth
from .checks_logging import check_logging
from .checks_permissions import check_perms
from .checks_proxy import check_proxy
from .checks_secrets import check_secrets
from .checks_signups import check_signups
from .checks_smtp import check_smtp
from .constants import __version__
from .discovery import build_deployment, discover
from .finding_model import SEVERITIES, _SEV_PENALTY, _SEV_RANK, sev_at_least
from .model import Deployment
from .paths import Ctx
from .rules import finding
from .ui import C, stamp

# ═══════════════════════════════════════════════════════════════
# AUDIT ORCHESTRATION & SCORING
# ═══════════════════════════════════════════════════════════════

def _letter(score: int) -> str:
    for th, g in ((95, "A+"), (85, "A"), (75, "B"), (60, "C"), (45, "D"), (30, "E")):
        if score >= th:
            return g
    return "F"

_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
                "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}

def grade_color(g: str) -> str:
    return _GRADE_COLOR.get(g, C.WHITE)

def compute_score(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    pen = 0
    per_rule: Dict[str, int] = {}
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        p = _SEV_PENALTY.get(f["severity"], 0)
        # diminishing returns for repeats of the same rule
        n = per_rule.get(f["rule"], 0)
        per_rule[f["rule"]] = n + 1
        pen += int(p / (1 + n))
    score = max(0, 100 - pen)
    g = _letter(score)
    if counts["critical"] and g not in ("E", "F"):
        g = "E"
    elif counts["high"] >= 3 and g in ("A+", "A", "B", "C"):
        g = "D"
    return {"score": score, "grade": g, "counts": counts}

def dedupe(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen: Set[Tuple[str, str, str, int]] = set()
    out = []
    for f in findings:
        k = (f["rule"], f["evidence"], f["file"], f["line"])
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    return out

def sort_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(findings, key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["rule"],
                                           f["file"], f["line"]))

def _safe_run(ff: List[Dict[str, Any]], fn: Any, display: str) -> None:
    try:
        ff.extend(fn())
    except Exception as e:  # never let one check kill the audit
        ff.append(finding("OWX-097", title="Internal check error", file=display, severity="info",
                          evidence=type(e).__name__ + ": " + str(e)))

_CHECKS: List[Any] = [check_admin, check_signups, check_transport, check_smtp, check_auth, check_logging,
                      check_database, check_ssrf, check_secrets, check_container, check_proxy, check_perms,
                      check_backups, check_hygiene]

def audit_deployment(d: Deployment) -> Dict[str, Any]:
    t0 = time.time()
    ff: List[Dict[str, Any]] = list(d.pre)
    nsrc = len(d.env_files) + len(d.compose_files) + len(d.config_jsons)
    summary: Dict[str, Any] = {}
    if nsrc or d.data_dirs:
        for fn in _CHECKS:
            _safe_run(ff, lambda fn=fn: fn(d), d.display)
        try:
            summary = summarize(d)
        except Exception as e:
            ff.append(finding("OWX-097", file=d.display, evidence=type(e).__name__ + ": " + str(e)))
        ff.append(finding("OWX-096", file=d.display, evidence=str(len(d.settings)) + " effective settings from " +
                          summary.get("sources", "?")))
    else:
        ff.append(finding("OWX-096", file=d.display, evidence="no Vaultwarden configuration found"))
    ff = sort_findings(dedupe(ff))
    sc = compute_score(ff)
    if not summary:
        sc["grade"] = "N/A"
    return {
        "target": d.display, "path": str(d.base), "kind": "vaultwarden",
        "role": summary.get("role", "Vaultwarden"), "summary": summary, "findings": ff,
        "score": sc, "elapsed": round(time.time() - t0, 3),
        "timestamp": stamp(utc=True) + "Z",
    }

def wrap_result(reports: List[Dict[str, Any]], ctx: Ctx) -> Dict[str, Any]:
    allf = [f for r in reports for f in r["findings"]]
    ov = compute_score(allf)
    if not any(r.get("summary") for r in reports):
        ov["grade"] = "N/A"
    return {"tool": "OWardenX", "version": __version__, "generated": stamp(utc=True) + "Z",
            "root": str(ctx.root) if ctx.root else None, "reports": reports, "overall": ov}

def audit_tree(base: Path, ctx: Ctx, display: str = "", host_scan: bool = False,
               extra: Optional[Dict[str, List[Path]]] = None) -> Dict[str, Any]:
    found = discover(base, host_scan=host_scan)
    for k, v in (extra or {}).items():
        for p in v:
            if p not in found.setdefault(k, []):
                found[k].append(p)
    d = build_deployment(base, ctx, display or ctx.display(base), found)
    return audit_deployment(d)

def audit_explicit(files: Dict[str, List[Path]], ctx: Ctx) -> Dict[str, Any]:
    """Audit an explicit set of files (one deployment)."""
    allp = [p for v in files.values() for p in v]
    base = allp[0].parent if allp else Path.cwd()
    if allp and allp[0].is_dir():
        base = allp[0]
    d = build_deployment(base, ctx, ctx.display(base), files)
    return audit_deployment(d)

def filter_min(result: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    if min_sev in ("info", "pass", ""):
        return result
    out = dict(result)
    out["reports"] = []
    for r in result["reports"]:
        r2 = dict(r)
        r2["findings"] = [f for f in r["findings"] if sev_at_least(f["severity"], min_sev)]
        out["reports"].append(r2)
    return out

def worst_severity(result: Dict[str, Any]) -> str:
    best = "pass"
    for r in result["reports"]:
        for f in r["findings"]:
            if _SEV_RANK.get(f["severity"], 0) > _SEV_RANK.get(best, 0):
                best = f["severity"]
    return best
