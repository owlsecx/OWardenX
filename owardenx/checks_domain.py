

from __future__ import annotations
from .deps import Any, Dict, List, Tuple, urlsplit
from .checks_admin import FL
from .model import Deployment
from .parsers import host_scope, is_ip, rocket_tls_paths
from .paths import is_group_readable, is_world_readable, mode_str
from .rules import finding

# ═══════════════════════════════════════════════════════════════
# CHECKS — DOMAIN / TLS / LISTENERS
# ═══════════════════════════════════════════════════════════════

def _wild_ports(d: Deployment) -> List[Tuple[Dict[str, Any], Tuple[str, str, str]]]:
    out = []
    for s in d.services:
        for p in s["ports"]:
            if host_scope(p[0]) == "wildcard" and p[2] and not p[2].startswith("3012"):
                out.append((s, p))
    return out

def check_transport(d: Deployment) -> FL:
    ff: FL = []
    dom = str(d.get("DOMAIN", "") or "").strip()
    scheme, host = "", ""
    if not dom:
        ff.append(d.f("OWX-023", "DOMAIN", "DOMAIN unset"))
    else:
        sp = urlsplit(dom if "://" in dom else "http://" + dom)
        scheme, host = sp.scheme.lower(), (sp.hostname or "")
        if scheme != "https":
            ff.append(d.f("OWX-024", "DOMAIN", "DOMAIN=" + dom))
        if host_scope(host) == "loopback" or is_ip(host):
            ff.append(d.f("OWX-025", "DOMAIN", "host " + host))
    tlsv = str(d.get("ROCKET_TLS", "") or "").strip()
    proxy = d.proxy_present()
    if not tlsv and not proxy:
        sev = "medium" if scheme == "https" else "high"
        ev = "no ROCKET_TLS, no nginx / Caddy / Traefik found" + (" (DOMAIN is https — TLS may terminate"
                                                                 " outside the audited tree)" if sev == "medium" else "")
        ff.append(d.f("OWX-026", "ROCKET_TLS", ev, severity=sev))
        wild = _wild_ports(d)
        addr = str(d.get("ROCKET_ADDRESS", "") or "")
        if wild or (addr and host_scope(addr) in ("wildcard", "public", "private")):
            ev2 = ("ports " + ", ".join(":".join(x for x in p if x) for _s, p in wild)) if wild else d.kv(
                "ROCKET_ADDRESS")
            ff.append(d.f("OWX-031", "ROCKET_ADDRESS", ev2, file=wild[0][0]["file"] if wild else "",
                          line=wild[0][0]["line"] if wild else 0))
    if tlsv:
        paths = rocket_tls_paths(tlsv)
        for k in ("certs", "key"):
            cp = paths.get(k)
            if not cp:
                ff.append(d.f("OWX-028", "ROCKET_TLS", k + " missing in ROCKET_TLS"))
                continue
            hp = d.host_path(cp)
            if hp is None or not hp.exists():
                ff.append(d.f("OWX-028", "ROCKET_TLS", k + "=" + cp + " not found"))
            elif k == "key" and (is_world_readable(hp) or is_group_readable(hp)):
                ff.append(d.f("OWX-027", "ROCKET_TLS", d.disp(hp) + " mode " + mode_str(hp)))
    if proxy:
        for s, p in _wild_ports(d):
            ff.append(finding("OWX-029", file=s["file"], line=s["line"],
                              evidence=s["name"] + " publishes " + ":".join(x for x in p if x) + " on all interfaces"))
    legacy = [s for s in d.services if any(p[2].startswith("3012") for p in s["ports"])]
    if d.flag("WEBSOCKET_ENABLED") or legacy:
        ff.append(d.f("OWX-030", "WEBSOCKET_ENABLED", d.kv("WEBSOCKET_ENABLED") +
                      (", port 3012 published" if legacy else "")))
    return ff
