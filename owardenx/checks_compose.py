

from __future__ import annotations
from .deps import Tuple, re
from .checks_admin import FL
from .knowledge import _DANGEROUS_CAPS
from .model import Deployment
from .rules import finding

# ═══════════════════════════════════════════════════════════════
# CHECKS — DOCKER COMPOSE SERVICE
# ═══════════════════════════════════════════════════════════════

def image_tag(image: str) -> Tuple[str, str]:
    if "@sha256:" in image:
        return image.split("@")[0], "@digest"
    last = image.rsplit("/", 1)[-1]
    if ":" in last:
        return image.rsplit(":", 1)[0], image.rsplit(":", 1)[1]
    return image, ""

def check_container(d: Deployment) -> FL:
    ff: FL = []
    for s in d.services:
        loc = {"file": s["file"], "line": s["line"]}
        img, tag = image_tag(s["image"])
        if s["image"] and tag != "@digest" and not re.search(r"\d", tag):
            ff.append(finding("OWX-064", evidence=s["name"] + ": " + s["image"] + (" (no tag)" if not tag else ""),
                              **loc))
        if re.search(r"bitwarden_?rs", img, re.I):
            ff.append(finding("OWX-065", evidence=s["name"] + ": " + s["image"], **loc))
        if s["privileged"]:
            ff.append(finding("OWX-066", evidence=s["name"] + ": privileged: true", **loc))
        if s["user"] in (None, "", "root", "0", "0:0"):
            ff.append(finding("OWX-068", evidence=s["name"] + ": user " + (str(s["user"]) if s["user"] else
                                                                            "unset"), **loc))
        nnp = any("no-new-privileges" in x and "false" not in x for x in s["security_opt"])
        if not nnp and not s["read_only"]:
            ff.append(finding("OWX-069", evidence=s["name"] + ": no security_opt no-new-privileges, read_only unset",
                              **loc))
        if s["network_mode"] == "host":
            ff.append(finding("OWX-070", evidence=s["name"] + ": network_mode: host", **loc))
        caps = sorted(set(s["cap_add"]) & _DANGEROUS_CAPS)
        if caps:
            ff.append(finding("OWX-071", evidence=s["name"] + ": cap_add " + ", ".join(caps), **loc))
    for s in d.stack_services:
        for src, _dst, ro in s["volumes"]:
            if src.endswith("docker.sock"):
                ff.append(finding("OWX-067", file=s["file"], line=s["line"], severity="high" if ro else None,
                                  evidence=s["name"] + ": " + src + (" (ro)" if ro else "")))
    return ff
