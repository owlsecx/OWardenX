

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Path, Set, Tuple, difflib, json, re, urlsplit
from .knowledge import SECRET_KEYS, VW_DEFAULTS, VW_KEYS, _BACKUP_IMAGE_RE, _BENIGN_KEYS, _PRIO, _PROXY_IMAGE_RE, _VW_HINT_RE, _VW_IMAGE_RE
from .parsers import ParseError, brace_blocks, compose_interpolate, find_line, is_reference, json_key_line, mask_secret, mask_url, parse_env_text, parse_port_spec, parse_volume_spec, parse_yaml_lite, strip_hash_comments, tb, top_level_blocks
from .paths import Ctx
from .rules import finding

# ═══════════════════════════════════════════════════════════════
# DEPLOYMENT MODEL  (merged effective configuration + artefacts)
# ═══════════════════════════════════════════════════════════════

def read_text(p: Path, limit: int = 2_000_000) -> str:
    with open(p, "r", encoding="utf-8", errors="replace") as f:
        return f.read(limit)

class Deployment:
    """Everything known about one Vaultwarden deployment (one directory tree)."""

    def __init__(self, base: Path, ctx: Ctx, display: str) -> None:
        self.base = base
        self.ctx = ctx
        self.display = display
        self.settings: Dict[str, Dict[str, Any]] = {}
        self.defs: Dict[str, List[Dict[str, Any]]] = {}
        self.env_files: List[Path] = []
        self.compose_files: List[Path] = []
        self.config_jsons: List[Path] = []
        self.proxy_files: List[Path] = []
        self.data_dirs: List[Path] = []
        self.services: List[Dict[str, Any]] = []
        self.stack_services: List[Dict[str, Any]] = []
        self.proxy_services: List[str] = []
        self.proxies: List[Dict[str, Any]] = []
        self.compose_vars: Dict[str, str] = {}
        self.backup_sidecar: str = ""
        self.pre: List[Dict[str, Any]] = []
        self.unknown_keys: List[Tuple[str, str, int]] = []
        self.loaded: Set[str] = set()

    # ── settings ──
    def disp(self, p: Path) -> str:
        return self.ctx.display(p)

    def put(self, key: str, value: Any, path: Path, line: int, source: str, **extra: Any) -> None:
        k = key.upper()
        file_ref = False
        if k.endswith("_FILE") and k[:-5] in VW_KEYS:
            k = k[:-5]
            file_ref = True
            value = self._read_secret_file(str(value)) or "<file:" + str(value) + ">"
        if k not in VW_KEYS and k not in _BENIGN_KEYS:
            close = difflib.get_close_matches(k, list(VW_KEYS), n=1, cutoff=0.82)
            if close:
                self.unknown_keys.append((k + " → " + close[0] + "?", self.disp(path), line))
        ent = {"key": k, "value": value, "file": self.disp(path), "line": line, "source": source,
               "file_ref": file_ref}
        ent.update(extra)
        self.defs.setdefault(k, []).append(ent)
        cur = self.settings.get(k)
        if cur is None or _PRIO[source] >= _PRIO[cur["source"]]:
            self.settings[k] = ent

    def _read_secret_file(self, cpath: str) -> str:
        hp = self.host_path(cpath)
        try:
            if hp and hp.is_file() and hp.stat().st_size < 8192:
                return read_text(hp).strip()
        except OSError:
            pass
        return ""

    def get(self, key: str, default: Any = None) -> Any:
        e = self.settings.get(key)
        if e is None or e["value"] is None or str(e["value"]).strip() == "":
            return VW_DEFAULTS.get(key, default) if default is None else default
        return e["value"]

    def raw(self, key: str) -> Optional[Dict[str, Any]]:
        return self.settings.get(key)

    def is_set(self, key: str) -> bool:
        e = self.settings.get(key)
        return e is not None and str(e["value"]).strip() != ""

    def flag(self, key: str) -> bool:
        v = tb(self.get(key))
        return bool(v) if v is not None else bool(VW_DEFAULTS.get(key, False))

    def where(self, key: str) -> Tuple[str, int]:
        e = self.settings.get(key)
        if e:
            return e["file"], e["line"]
        main = (self.env_files or self.compose_files or self.config_jsons or [self.base])[0]
        return self.disp(main), 0

    def f(self, rid: str, key: Optional[str] = None, evidence: str = "", severity: Optional[str] = None,
          file: str = "", line: int = 0, title: Optional[str] = None) -> Dict[str, Any]:
        if key and not file:
            file, line = self.where(key)
        return finding(rid, evidence=evidence, file=file or self.display, line=line, severity=severity,
                       title=title)

    def kv(self, key: str) -> str:
        """Evidence string KEY=value (secrets masked, defaults labelled)."""
        e = self.settings.get(key)
        if e is None or str(e["value"]).strip() == "":
            dv = VW_DEFAULTS.get(key, "none")
            return key + " unset (default " + (str(dv).lower() if isinstance(dv, bool) else str(dv)) + ")"
        v = e["value"]
        if isinstance(v, bool):
            v = str(v).lower()
        if key in SECRET_KEYS:
            v = mask_url(str(v)) if key == "DATABASE_URL" else mask_secret(v)
        return key + "=" + str(v)

    # ── container ↔ host paths ──
    def host_path(self, cpath: str) -> Optional[Path]:
        cpath = (cpath or "").strip()
        if not cpath:
            return None
        for svc in self.services:
            for src, dst, _ro in svc["volumes"]:
                if not src or not dst or not src.startswith(("/", ".", "~")):
                    continue
                dst = dst.rstrip("/") or "/"
                if cpath == dst or cpath.startswith(dst + "/"):
                    rel = cpath[len(dst):].lstrip("/")
                    hp = self._resolve_src(src, svc["dir"])
                    return hp / rel if rel else hp
        if cpath.startswith("/"):
            return self.ctx.real(cpath)
        return (self.data_dirs[0] / cpath) if self.data_dirs else self.base / cpath

    def _resolve_src(self, src: str, base: Path) -> Path:
        if src.startswith("~"):
            return Path(src).expanduser()
        if src.startswith("/"):
            return self.ctx.real(src)
        return (base / src).resolve()

    def proxy_present(self) -> bool:
        return bool(self.proxies or self.proxy_services or any(s.get("traefik") for s in self.services))

    def admin_enabled(self) -> bool:
        return self.is_set("ADMIN_TOKEN") or self.flag("DISABLE_ADMIN_TOKEN")

# ── loaders ────────────────────────────────────────────────────

def _once(dep: Deployment, p: Path) -> bool:
    k = str(p.resolve())
    if k in dep.loaded:
        return False
    dep.loaded.add(k)
    return True

def load_env_file(dep: Deployment, p: Path) -> None:
    if not _once(dep, p):
        return
    try:
        text = read_text(p)
    except OSError as e:
        dep.pre.append(finding("OWX-098", file=dep.disp(p), evidence=str(e)))
        return
    dep.env_files.append(p)
    items, errs = parse_env_text(text)
    for ln, e in errs[:5]:
        dep.pre.append(finding("OWX-098", file=dep.disp(p), line=ln, evidence=e))
    for k, v, ln, _q in items:
        dep.compose_vars.setdefault(k, v)
        dep.put(k, v, p, ln, "env")

def load_config_json(dep: Deployment, p: Path) -> None:
    if not _once(dep, p):
        return
    try:
        text = read_text(p)
        data = json.loads(text) if text.strip() else {}
    except OSError as e:
        dep.pre.append(finding("OWX-098", file=dep.disp(p), evidence=str(e)))
        return
    except ValueError as e:
        dep.config_jsons.append(p)
        dep.pre.append(finding("OWX-095", file=dep.disp(p), evidence=str(e)[:80]))
        return
    dep.config_jsons.append(p)
    if p.parent not in dep.data_dirs:
        dep.data_dirs.append(p.parent)
    if not isinstance(data, dict):
        dep.pre.append(finding("OWX-095", file=dep.disp(p), evidence="top level is not an object"))
        return
    for k, v in data.items():
        dep.put(str(k), v, p, json_key_line(text, str(k)), "config.json")

def _svc_list(v: Any) -> List[Any]:
    if v is None:
        return []
    if isinstance(v, list):
        return v
    if isinstance(v, dict):
        return [k + ":" + str(x) if x is not None else k for k, x in v.items()]
    return [v]

def load_compose(dep: Deployment, p: Path) -> None:
    if not _once(dep, p):
        return
    try:
        text = read_text(p)
        data, lines, _dups = parse_yaml_lite(text)
    except OSError as e:
        dep.pre.append(finding("OWX-098", file=dep.disp(p), evidence=str(e)))
        return
    except ParseError as e:
        dep.pre.append(finding("OWX-098", file=dep.disp(p), line=e.line, evidence="YAML: " + e.msg))
        return
    dep.compose_files.append(p)
    cdir = p.parent
    dot_env = cdir / ".env"
    if dot_env.is_file():
        try:
            for k, v, _ln, _q in parse_env_text(read_text(dot_env))[0]:
                dep.compose_vars.setdefault(k, v)
        except OSError:
            pass
    services = data.get("services") if isinstance(data.get("services"), dict) else {}
    disp = dep.disp(p)
    for name, svc in services.items():
        if not isinstance(svc, dict):
            continue
        image = str(svc.get("image") or "")
        ident = image + " " + name + " " + str(svc.get("container_name") or "")
        sline = lines.get("services." + name, 0)
        vols = [parse_volume_spec(v) for v in _svc_list(svc.get("volumes"))]
        rec: Dict[str, Any] = {
            "name": name, "file": disp, "line": sline, "dir": cdir, "image": image,
            "ports": [parse_port_spec(x) for x in _svc_list(svc.get("ports"))],
            "volumes": vols, "user": svc.get("user"), "privileged": tb(svc.get("privileged")),
            "cap_add": [str(c).upper().replace("CAP_", "") for c in _svc_list(svc.get("cap_add"))],
            "security_opt": [str(x) for x in _svc_list(svc.get("security_opt"))],
            "read_only": tb(svc.get("read_only")), "network_mode": str(svc.get("network_mode") or ""),
            "labels": " ".join(str(x) for x in _svc_list(svc.get("labels"))),
        }
        rec["traefik"] = "traefik.http.routers" in rec["labels"] or "traefik.enable" in rec["labels"]
        dep.stack_services.append(rec)
        if _BACKUP_IMAGE_RE.search(ident):
            dep.backup_sidecar = name
            continue
        if _PROXY_IMAGE_RE.search(image) and not _VW_IMAGE_RE.search(image):
            dep.proxy_services.append(name)
            continue
        if not _VW_IMAGE_RE.search(ident):
            continue
        dep.services.append(rec)
        for ef in _svc_list(svc.get("env_file")):
            efp = ef.get("path") if isinstance(ef, dict) else ef
            if efp:
                cand = dep._resolve_src(str(efp), cdir) if not str(efp).startswith("/") else dep.ctx.real(str(efp))
                if cand.is_file():
                    load_env_file(dep, cand)
                else:
                    dep.pre.append(finding("OWX-098", file=disp, line=sline, evidence="env_file not found: " +
                                           str(efp)))
        env = svc.get("environment")
        pairs: List[Tuple[str, str]] = []
        if isinstance(env, dict):
            pairs = [(k, "" if v is None else str(v)) for k, v in env.items()]
        elif isinstance(env, list):
            for item in env:
                s = str(item)
                if "=" in s:
                    k, v = s.split("=", 1)
                    pairs.append((k.strip(), v))
        for k, v in pairs:
            ln = lines.get("services." + name + ".environment." + k, 0) or find_line(text, k + "=") or \
                find_line(text, k + ":")
            eff, changed = compose_interpolate(v, dep.compose_vars)
            extra: Dict[str, Any] = {"raw": v}
            if changed and re.search(r"(?<!\$)\$argon2", v):
                extra["mangled"] = eff
                eff = v.replace("$$", "$")
            dep.put(k, eff, p, ln, "compose", **extra)
            ku = k.upper()
            if ku in SECRET_KEYS and v and not is_reference(v) and not str(eff).startswith("$argon2"):
                if ku != "DATABASE_URL" or re.search(r"://[^:/@]+:[^@]+@", str(eff)):
                    dep.pre.append(finding("OWX-062", file=disp, line=ln,
                                           evidence=ku + "=" + (mask_url(eff) if ku == "DATABASE_URL"
                                                                else mask_secret(eff))))
        for src, dst, _ro in vols:
            dfold = str(dep.get("DATA_FOLDER") or "/data").rstrip("/")
            if dst.rstrip("/") == dfold and src.startswith(("/", ".", "~")):
                hp = dep._resolve_src(src, cdir)
                if hp.is_dir() and hp not in dep.data_dirs:
                    dep.data_dirs.append(hp)

# ── reverse proxies ────────────────────────────────────────────

def _nginx_proxy_blocks(text: str, disp: str) -> List[Dict[str, Any]]:
    t = strip_hash_comments(text)
    out: List[Dict[str, Any]] = []
    for _hdr, body, line in brace_blocks(t, r"\bserver\s*\{"):
        if "proxy_pass" not in body and "return" not in body:
            continue
        listens = re.findall(r"^\s*listen\s+([^;]+);", body, re.M)
        tls = any(re.search(r"\bssl\b|443|quic|http2", x) for x in listens) or "ssl_certificate" in body
        redirect = bool(re.search(r"return\s+30[1278]\s+https://|rewrite\s+\S+\s+https://", body))
        if "proxy_pass" not in body and not redirect:
            continue
        locs = brace_blocks(body, r"\blocation\s+[^{;]*\{")
        admin_locs = [b for h, b, _ in locs if "admin" in h]
        guard_re = r"\bdeny\s+all\b|\ballow\s+\S+|\bauth_basic\s+(?!off)|\bauth_request\b|return\s+4\d\d"
        server_level = re.sub(r"\blocation\s+[^{;]*\{[^{}]*\}", "", body)
        restricted = any(re.search(guard_re, b) for b in admin_locs) or bool(re.search(guard_re.replace(
            r"|return\s+4\d\d", ""), server_level))
        headers = {h.lower() for h in re.findall(r"proxy_set_header\s+(\S+)\s", body)}
        protos = re.search(r"ssl_protocols\s+([^;]+);", body)
        out.append({
            "kind": "nginx", "file": disp, "line": line, "tls": tls,
            "plaintext": (not tls) and "proxy_pass" in body and not redirect, "redirect": redirect,
            "proxies": "proxy_pass" in body, "admin_restricted": restricted,
            "headers": headers, "ws": "upgrade" in headers or "$http_upgrade" in body,
            "hsts": "strict-transport-security" in body.lower(),
            "legacy_tls": " ".join(x for x in (protos.group(1).split() if protos else [])
                                   if x in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2")),
            "insecure_upstream": bool(re.search(r"proxy_ssl_verify\s+off", body)) and "proxy_pass https" in body,
            "text": body,
        })
    return out

def _caddy_proxy_blocks(text: str, disp: str) -> List[Dict[str, Any]]:
    t = strip_hash_comments(text)
    out: List[Dict[str, Any]] = []
    for hdr, body, line in top_level_blocks(t):
        if not hdr or hdr.startswith("(") or "reverse_proxy" not in body and "redir" not in body:
            continue
        addrs = [a for a in re.split(r"[\s,]+", hdr) if a]
        plain = any(a.startswith("http://") or a.endswith(":80") or a == ":80" for a in addrs)
        redirect = bool(re.search(r"\bredir\s+https://", body))
        restricted = bool(re.search(r"path\s+/admin", body) and re.search(
            r"remote_ip|client_ip|respond\s+[^\n]*40[34]|\babort\b|basic_?auth|forward_auth", body)) or \
            bool(re.search(r"basic_?auth\s+/admin", body))
        headers = {"x-forwarded-for", "x-forwarded-proto", "x-forwarded-host"}
        headers |= {h.lower().lstrip("+-") for h in re.findall(r"header_up\s+(\S+)", body)}
        out.append({
            "kind": "caddy", "file": disp, "line": line, "tls": not plain,
            "plaintext": plain and "reverse_proxy" in body and not redirect, "redirect": redirect,
            "proxies": "reverse_proxy" in body, "admin_restricted": restricted, "headers": headers, "ws": True,
            "hsts": "strict-transport-security" in body.lower(),
            "legacy_tls": " ".join(re.findall(r"protocols\s+(tls1\.[01])", body)),
            "insecure_upstream": "tls_insecure_skip_verify" in body, "text": body,
        })
    return out

def load_proxy(dep: Deployment, p: Path) -> None:
    if not _once(dep, p):
        return
    try:
        text = read_text(p)
    except OSError as e:
        dep.pre.append(finding("OWX-098", file=dep.disp(p), evidence=str(e)))
        return
    domain_host = urlsplit(str(dep.get("DOMAIN") or "")).hostname or ""
    if not (_VW_HINT_RE.search(text) or (domain_host and domain_host in text)):
        return
    dep.proxy_files.append(p)
    caddy = p.name.lower().startswith("caddyfile") or p.suffix.lower() in (".caddy", ".caddyfile") or \
        ("reverse_proxy" in text and "proxy_pass" not in text)
    blocks = _caddy_proxy_blocks(text, dep.disp(p)) if caddy else _nginx_proxy_blocks(text, dep.disp(p))
    dep.proxies.extend(blocks)
