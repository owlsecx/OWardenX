

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Tuple, ipaddress, re, unquote
from .config import CONFIG

# ═══════════════════════════════════════════════════════════════
# PARSERS  (env files, YAML-lite for compose, JSON, nginx, Caddy)
# ═══════════════════════════════════════════════════════════════

class ParseError(Exception):
    def __init__(self, msg: str, line: int = 0) -> None:
        super().__init__(msg)
        self.msg = msg
        self.line = line

def yaml_scalar(v: str) -> Any:
    v = v.strip()
    if not v:
        return None
    if (v[0] == v[-1]) and v[0] in "'\"" and len(v) >= 2:
        return v[1:-1]
    if v.startswith("[") and v.endswith("]"):
        return [yaml_scalar(x) for x in v[1:-1].split(",") if x.strip()]
    low = v.lower()
    if low in ("true", "yes", "on"):
        return True
    if low in ("false", "no", "off"):
        return False
    if low in ("null", "~"):
        return None
    if re.fullmatch(r"-?\d+", v):
        try:
            return int(v)
        except ValueError:
            return v
    if re.fullmatch(r"-?\d+\.\d+", v):
        return float(v)
    return v

def _yaml_strip_comment(s: str) -> str:
    out, q = [], ""
    for i, ch in enumerate(s):
        if q:
            if ch == q:
                q = ""
        elif ch in "'\"":
            q = ch
        elif ch == "#" and (i == 0 or s[i - 1] in " \t"):
            break
        out.append(ch)
    return "".join(out).rstrip()

def parse_yaml_lite(text: str) -> Tuple[Dict[str, Any], Dict[str, int], List[Tuple[str, int]]]:
    """Block-style YAML subset: nested maps, '- ' lists, flow lists, quoted scalars."""
    root: Dict[str, Any] = {}
    lines: Dict[str, int] = {}
    dups: List[Tuple[str, int]] = []
    # stack entries: [indent, container, path, parent, key]
    stack: List[List[Any]] = [[-1, root, [], None, None]]
    for ln, raw in enumerate(text.splitlines(), 1):
        s = _yaml_strip_comment(raw.replace("\t", "  "))
        if not s.strip() or s.strip() in ("---", "..."):
            continue
        indent = len(s) - len(s.lstrip(" "))
        body = s.strip()
        while len(stack) > 1 and indent <= stack[-1][0]:
            stack.pop()
        top = stack[-1]
        cont = top[1]
        if body.startswith("- ") or body == "-":
            item = body[1:].strip()
            if cont is None or (isinstance(cont, dict) and not cont):
                cont = []
                if top[3] is not None:
                    top[3][top[4]] = cont
                top[1] = cont
            if isinstance(cont, list):
                if ":" in item and not item.startswith(("'", '"')) and re.match(r"^[^:]+:\s", item + " "):
                    k, v = item.split(":", 1)
                    d: Dict[str, Any] = {k.strip(): yaml_scalar(v)}
                    cont.append(d)
                    stack.append([indent + 1, d, top[2], None, None])
                else:
                    cont.append(yaml_scalar(item))
            continue
        m = re.match(r"^(\"[^\"]*\"|'[^']*'|[^:]+?)\s*:(\s+(.*))?$", body)
        if not m:
            raise ParseError("cannot parse YAML line: " + body[:40], ln)
        key = m.group(1).strip().strip("'\"")
        val = m.group(3)
        if cont is None:
            cont = {}
            if top[3] is not None:
                top[3][top[4]] = cont
            top[1] = cont
        if not isinstance(cont, dict):
            raise ParseError("mapping key inside a list", ln)
        path = top[2] + [key]
        if key in cont:
            dups.append((".".join(path), ln))
        lines[".".join(path)] = ln
        if val is None or val.strip() in ("", "|", ">"):
            cont[key] = None
            stack.append([indent, None, path, cont, key])
        else:
            cont[key] = yaml_scalar(val)
    return root, lines, dups

_ENV_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.]*)\s*=\s*(.*)$")

def parse_env_text(text: str) -> Tuple[List[Tuple[str, str, int, str]], List[Tuple[int, str]]]:
    """KEY=VALUE env-file parser → [(key, value, line, quote-char)], [(line, error)]."""
    out: List[Tuple[str, str, int, str]] = []
    errs: List[Tuple[int, str]] = []
    for ln, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        m = _ENV_RE.match(raw)
        if not m:
            errs.append((ln, "not KEY=VALUE: " + s[:40]))
            continue
        k, v = m.group(1), m.group(2).strip()
        q = ""
        if len(v) >= 2 and v[0] in "'\"" and v[-1] == v[0]:
            q, v = v[0], v[1:-1]
        else:
            v = re.split(r"\s+#", v, maxsplit=1)[0].strip()
        out.append((k, v, ln, q))
    return out, errs

def find_line(text: str, needle: str) -> int:
    """1-based line of the first occurrence of needle (0 when absent)."""
    i = text.find(needle)
    return text.count("\n", 0, i) + 1 if i >= 0 else 0

def json_key_line(text: str, key: str) -> int:
    m = re.search(r'"' + re.escape(key) + r'"\s*:', text)
    return text.count("\n", 0, m.start()) + 1 if m else 0

def strip_hash_comments(text: str) -> str:
    """Remove # comments (outside quotes) while preserving line numbers."""
    return "\n".join(_yaml_strip_comment(ln) for ln in text.splitlines())

def brace_blocks(text: str, head_re: str) -> List[Tuple[str, str, int]]:
    """Return (header, body, line) for every `head {...}` block matching head_re (any depth)."""
    out: List[Tuple[str, str, int]] = []
    for m in re.finditer(head_re, text):
        start = m.end()
        depth, i = 1, start
        while i < len(text) and depth:
            ch = text[i]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            i += 1
        out.append((m.group(0), text[start:i - 1], text.count("\n", 0, m.start()) + 1))
    return out

def top_level_blocks(text: str) -> List[Tuple[str, str, int]]:
    """Caddyfile: (site-address header, body, line) for each depth-0 block."""
    out: List[Tuple[str, str, int]] = []
    depth, hdr, line0, pending = 0, "", 0, ""
    body: List[str] = []
    for ln, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if depth == 0:
            if not s:
                continue
            if s.endswith("{"):
                hdr = (pending + " " + s[:-1]).strip()
                pending, line0, body = "", ln, []
                depth = 1 + s[:-1].count("{") - s[:-1].count("}")
            elif s.endswith(","):
                pending += " " + s
            else:
                pending = ""
            continue
        depth += s.count("{") - s.count("}")
        if depth <= 0:
            out.append((hdr, "\n".join(body), line0))
            depth = 0
        else:
            body.append(raw)
    return out

# ── value helpers ──────────────────────────────────────────────

def tb(v: Any) -> Optional[bool]:
    """Tri-state boolean: None when unset / unparsable."""
    if v is None:
        return None
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return v != 0
    s = str(v).strip().lower()
    if s in ("true", "1", "yes", "on", "enabled"):
        return True
    if s in ("false", "0", "no", "off", "disabled", ""):
        return False
    return None

def as_int(v: Any) -> Optional[int]:
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return None

def host_scope(h: str) -> str:
    h = (h or "").strip().strip("[]")
    if not h or h in ("0.0.0.0", "::", "*", "0:0:0:0:0:0:0:0"):
        return "wildcard"
    if h.lower() in ("localhost", "localhost.localdomain"):
        return "loopback"
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return "hostname"
    if ip.is_loopback:
        return "loopback"
    if ip.is_private or ip.is_link_local:
        return "private"
    return "public"

def is_ip(h: str) -> bool:
    try:
        ipaddress.ip_address((h or "").strip("[]"))
        return True
    except ValueError:
        return False

def mask_secret(s: Any) -> str:
    s = "" if s is None else str(s)
    if CONFIG.get("show_secrets"):
        return s
    if not s:
        return "''"
    if "\n" in s or "BEGIN" in s:
        return "<" + str(len(s)) + " bytes, masked>"
    if s.startswith("$argon2"):
        head = s.split("$")
        return "$".join(head[:4]) + "$<salt+hash masked>" if len(head) >= 4 else "$argon2<masked>"
    if len(s) <= 6:
        return "*" * len(s)
    return s[:2] + "*" * min(10, max(4, len(s) - 4)) + s[-2:]

def mask_url(u: str) -> str:
    """Mask the password component of a connection URL."""
    if CONFIG.get("show_secrets"):
        return u
    return re.sub(r"(://[^:/@\s]*:)([^@\s]*)(@)", lambda m: m.group(1) + mask_secret(unquote(m.group(2))) +
                  m.group(3), u)

def is_reference(v: Any) -> bool:
    s = str(v or "").strip()
    return bool(re.match(r"^(\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*)$", s)) or s.startswith("<file:")

def weak_secret(s: str, min_len: int) -> bool:
    if len(s) < min_len:
        return True
    if len(set(s)) < 10:
        return True
    return bool(re.fullmatch(r"[a-z]+|[A-Z]+|\d+", s))

def parse_phc(tok: str) -> Optional[Dict[str, Any]]:
    """Parse an Argon2 PHC string: $argon2id$v=19$m=65540,t=3,p=4$salt$hash."""
    parts = tok.split("$")
    if len(parts) < 5 or parts[0] != "" or not parts[1].startswith("argon2"):
        return None
    out: Dict[str, Any] = {"variant": parts[1], "m": 0, "t": 0, "p": 0}
    params = parts[3] if parts[2].startswith("v=") else parts[2]
    for kv in params.split(","):
        if "=" in kv:
            k, v = kv.split("=", 1)
            n = as_int(v)
            if k in ("m", "t", "p") and n is not None:
                out[k] = n
    if not out["m"] or not out["t"]:
        return None
    return out

def phc_weak(info_: Dict[str, Any]) -> bool:
    m, t = info_["m"], info_["t"]
    # OWASP Argon2id equivalents: m=47104/t=1, m=19456/t=2, m=12288/t=3, m=9216/t=4, m=7168/t=5
    return m * t < 38912 or m < 7168

_COMPOSE_VAR_RE = re.compile(r"\$(\{[^}]*\}|[A-Za-z_][A-Za-z0-9_]*)")

def compose_interpolate(v: str, env: Dict[str, str]) -> Tuple[str, bool]:
    """Emulate docker compose interpolation → (value Vaultwarden receives, changed?)."""
    marker = "\x00DOLLAR\x00"
    s = v.replace("$$", marker)

    def rep(m: "re.Match[str]") -> str:
        name = m.group(1)
        if name.startswith("{"):
            name = name[1:-1]
            for sep in (":-", "-", ":?", "?"):
                if sep in name:
                    base, dflt = name.split(sep, 1)
                    val = env.get(base)
                    return val if val else (dflt if "-" in sep else "")
        return env.get(name, "")
    out = _COMPOSE_VAR_RE.sub(rep, s).replace(marker, "$")
    return out, out != v.replace("$$", "$")

def parse_port_spec(p: Any) -> Tuple[str, str, str]:
    """docker compose port → (host_ip, host_port, container_port)."""
    if isinstance(p, dict):
        return (str(p.get("host_ip") or ""), str(p.get("published") or ""), str(p.get("target") or ""))
    s = str(p).split("/")[0].strip()
    if s.startswith("["):
        m = re.match(r"^\[([^\]]+)\]:(\d*):(\d+)$", s)
        return (m.group(1), m.group(2), m.group(3)) if m else ("", "", s)
    parts = s.split(":")
    if len(parts) >= 3:
        return (":".join(parts[:-2]), parts[-2], parts[-1])
    if len(parts) == 2:
        return ("", parts[0], parts[1])
    return ("", "", parts[0])

def parse_volume_spec(v: Any) -> Tuple[str, str, bool]:
    """docker compose volume → (source, target, read_only)."""
    if isinstance(v, dict):
        return (str(v.get("source") or ""), str(v.get("target") or ""), bool(tb(v.get("read_only"))))
    parts = str(v).split(":")
    if len(parts) == 1:
        return ("", parts[0], False)
    ro = len(parts) >= 3 and "ro" in parts[2].split(",")
    return (parts[0], parts[1], ro)

def rocket_tls_paths(v: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for k in ("certs", "key"):
        m = re.search(k + r'\s*=\s*["\']([^"\']+)["\']', v or "")
        if m:
            out[k] = m.group(1)
    return out
