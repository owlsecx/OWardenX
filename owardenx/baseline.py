from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

from .constants import __version__
from .finding_model import sev_label
from .ui import C, color, ok, print_header, section, stamp, warn

# ═══════════════════════════════════════════════════════════════
# Baseline / drift detection (v2.0)
# ═══════════════════════════════════════════════════════════════

def finding_fingerprints(result: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    """Map a stable fingerprint -> finding across all reports (info/pass excluded)."""
    out: Dict[str, Dict[str, Any]] = {}
    for r in result.get("reports", []):
        for f in r["findings"]:
            if f["severity"] in ("info", "pass"):
                continue
            fp = "|".join([f.get("rule", ""), f.get("file", ""), (f.get("detail", "") or "")[:120]])
            out[fp] = f
    return out


def save_baseline(result: Dict[str, Any], path: str) -> int:
    fps = finding_fingerprints(result)
    payload = {
        "tool": "OWardenX", "version": __version__, "generated": stamp(utc=True) + "Z",
        "count": len(fps),
        "baseline": [
            {"fp": fp, "rule": f["rule"], "severity": f["severity"],
             "title": f["title"], "file": f["file"]}
            for fp, f in fps.items()
        ],
    }
    Path(path).expanduser().write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return len(fps)


def compare_baseline(result: Dict[str, Any], path: str) -> Dict[str, Any]:
    data = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("baseline"), list):
        raise ValueError("not an OWardenX baseline file (missing 'baseline' list)")
    base_meta = {b["fp"]: b for b in data["baseline"]
                 if isinstance(b, dict) and "fp" in b}
    if not base_meta:
        raise ValueError("baseline file has no valid finding fingerprints")
    base_fps = set(base_meta)
    cur = finding_fingerprints(result)
    return {
        "new":       [cur[fp] for fp in cur if fp not in base_fps],
        "fixed":     [base_meta[fp] for fp in base_fps if fp not in cur],
        "unchanged": [cur[fp] for fp in cur if fp in base_fps],
        "baseline_generated": data.get("generated", "?"),
        "baseline_count": len(base_fps),
    }


def render_drift(d: Dict[str, Any]) -> None:
    print_header("Configuration Drift vs Baseline")
    print(f"  Baseline from {d['baseline_generated']} — {d['baseline_count']} finding(s)")
    print()
    section(f"NEW findings (regressions): {len(d['new'])}")
    for f in d["new"]:
        print(f"  {color('+', C.RED + C.BOLD)} {sev_label(f['severity'])}  "
              f"{f['rule']}  {f['title']}  {color('['+f['file']+']', C.DIM)}")
    section(f"FIXED since baseline: {len(d['fixed'])}")
    for f in d["fixed"]:
        print(f"  {color('-', C.GREEN + C.BOLD)} {f.get('severity','')}  "
              f"{f['rule']}  {f.get('title','')}  {color('['+f.get('file','')+']', C.DIM)}")
    section(f"Unchanged: {len(d['unchanged'])}")
    print()
    if not d["new"]:
        ok("No new findings — no security regression vs baseline.")
    else:
        warn(f"{len(d['new'])} new finding(s) since baseline.")
