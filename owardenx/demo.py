

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Path, Tuple, json, os, shutil, tempfile
from .audit import audit_tree, wrap_result
from .config import CONFIG
from .export import EXPORTERS
from .parsers import mask_secret
from .paths import Ctx
from .render import render_result
from .rules import RULES
from .templates import HARDENED_TEMPLATES
from .ui import err, info, ok, print_header, section

# ═══════════════════════════════════════════════════════════════
# DEMO / SELF-TEST
# ═══════════════════════════════════════════════════════════════

_DEMO_SECRETS: List[str] = [
    "Sup3rSecretMail!2026", "DUOSKEYdemo0123456789abcdefghij", "PUSHKEYdemo9876543210xyz",
    "hibpdemokey0123456789abcdef", "c2FsdHNhbHRzYWx0c2FsdA", "aGFzaGhhc2hoYXNoaGFzaGhhc2g",
    "pgW3akP4ss", "changeme-admin",
]

_DEMO_PHC = "$argon2id$v=19$m=65540,t=3,p=4$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2g"

_DEMO_W1_COMPOSE = """# OWardenX demo — deliberately insecure docker compose stack
services:
  vaultwarden:
    image: vaultwarden/server:latest
    container_name: vaultwarden
    restart: unless-stopped
    privileged: true
    cap_add:
      - SYS_ADMIN
    env_file:
      - vaultwarden.env
    environment:
      - ADMIN_TOKEN=$argon2id$v=19$m=65540,t=3,p=4$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2g
      - SIGNUPS_ALLOWED=true
      - DOMAIN=http://vault.example.com
      - SMTP_PASSWORD=Sup3rSecretMail!2026
    ports:
      - "80:80"
      - "3012:3012"
    volumes:
      - ./vw-data:/data
      - /var/run/docker.sock:/var/run/docker.sock
"""

_DEMO_W1_ENV = """# OWardenX demo — vaultwarden.env (world-readable, full of secrets)
SIGNUPS_ALLOWED=false
SIGNUPS_VERIFY=false
SIGNUP_ALLOWED=true
SHOW_PASSWORD_HINT=true
PASSWORD_ITERATIONS=50000
LOGIN_RATELIMIT_SECONDS=1
LOGIN_RATELIMIT_MAX_BURST=100
ADMIN_RATELIMIT_SECONDS=5
ADMIN_RATELIMIT_MAX_BURST=50
ADMIN_SESSION_LIFETIME=1440
LOG_LEVEL=debug
EXTENDED_LOGGING=false
SMTP_HOST=mail.example.com
SMTP_PORT=25
SMTP_SECURITY=off
SMTP_SSL=false
SMTP_ACCEPT_INVALID_CERTS=true
SMTP_ACCEPT_INVALID_HOSTNAMES=true
SMTP_DEBUG=true
DATABASE_URL=postgresql://postgres:pgW3akP4ss@db.example.net:5432/vaultwarden
ENABLE_DB_WAL=false
ICON_BLACKLIST_NON_GLOBAL_IPS=false
HTTP_REQUEST_BLOCK_NON_GLOBAL_IPS=false
DUO_IKEY=DIXXXXXXXXXXXXXXXXXX
DUO_SKEY=DUOSKEYdemo0123456789abcdefghij
PUSH_ENABLED=true
PUSH_INSTALLATION_KEY=PUSHKEYdemo9876543210xyz
HIBP_API_KEY=hibpdemokey0123456789abcdef
WEBSOCKET_ENABLED=true
"""

_DEMO_W2_ENV = """# OWardenX demo — bare-metal /etc/vaultwarden.env
ADMIN_TOKEN=changeme-admin
DOMAIN=https://vault.example.com
SIGNUPS_ALLOWED=false
SIGNUPS_DOMAINS_WHITELIST=example.com,gmail.com
SIGNUPS_VERIFY=false
ORG_CREATION_USERS=all
DATA_FOLDER=/var/lib/vaultwarden
ROCKET_ADDRESS=127.0.0.1
ROCKET_PORT=8000
IP_HEADER=X-Real-IP
ICON_SERVICE=google
SMTP_HOST=smtp.example.com
SMTP_SECURITY=starttls
"""

_DEMO_W2_CONFIG = """{
  "disable_admin_token": true,
  "show_password_hint": false,
  "signups_verify": false
}
"""

_DEMO_W2_NGINX = """# OWardenX demo — nginx site for vaultwarden
server {
    listen 80;
    server_name vault.example.com;
    location / {
        proxy_pass http://127.0.0.1:8000;
    }
}
server {
    listen 443 ssl http2;
    server_name vault.example.com;
    ssl_certificate     /etc/ssl/vault.crt;
    ssl_certificate_key /etc/ssl/vault.key;
    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }
}
"""

_DEMO_W2_CADDY = """# OWardenX demo — secondary Caddy site (vaultwarden)
vault2.example.com {
    reverse_proxy https://127.0.0.1:8443 {
        transport http {
            tls_insecure_skip_verify
        }
    }
}
"""

_DEMO_EXPECT: Dict[str, List[Tuple[str, str]]] = {
    'weak-compose': [
        ('OWX-008', 'unescaped $ in compose ADMIN_TOKEN'), ('OWX-013', 'open registration'),
        ('OWX-014', 'no SIGNUPS_VERIFY'), ('OWX-019', 'SHOW_PASSWORD_HINT'), ('OWX-039', '50k iterations'),
        ('OWX-040', 'login rate limit'), ('OWX-009', 'admin rate limit'), ('OWX-010', 'admin session 24h'),
        ('OWX-046', 'LOG_LEVEL=debug'), ('OWX-045', 'EXTENDED_LOGGING=false'), ('OWX-032', 'SMTP_SECURITY=off'),
        ('OWX-033', 'SMTP_PASSWORD plaintext'), ('OWX-034', 'invalid certs'), ('OWX-035', 'invalid hostnames'),
        ('OWX-036', 'SMTP_SSL legacy'), ('OWX-038', 'SMTP_DEBUG'), ('OWX-051', 'DB password in URL'),
        ('OWX-052', 'weak DB password'), ('OWX-053', 'remote DB without TLS'), ('OWX-054', 'postgres superuser'),
        ('OWX-055', 'WAL off'), ('OWX-056', 'icon SSRF'), ('OWX-057', 'outbound SSRF'),
        ('OWX-042', 'DUO_SKEY plaintext'), ('OWX-044', 'push key'), ('OWX-063', 'HIBP key'),
        ('OWX-030', 'legacy websocket'), ('OWX-024', 'http DOMAIN'), ('OWX-026', 'no TLS anywhere'),
        ('OWX-031', 'wildcard listener'), ('OWX-049', 'spoofable IP_HEADER'), ('OWX-062', 'secret in compose'),
        ('OWX-064', ':latest'), ('OWX-066', 'privileged'), ('OWX-067', 'docker.sock'), ('OWX-068', 'root user'),
        ('OWX-069', 'no no-new-privileges'), ('OWX-071', 'SYS_ADMIN'), ('OWX-079', 'data dir 0777'),
        ('OWX-080', 'rsa_key 0644'), ('OWX-081', 'db.sqlite3 0644'), ('OWX-085', 'attachments 0755'),
        ('OWX-084', 'env file 0644 with secrets'), ('OWX-086', 'writable env file'), ('OWX-088', 'no backups'),
        ('OWX-093', 'SIGNUP_ALLOWED typo'), ('OWX-094', 'SIGNUPS_ALLOWED conflict'),
    ],
    'weak-baremetal': [
        ('OWX-001', 'DISABLE_ADMIN_TOKEN via config.json'), ('OWX-002', 'plaintext token'),
        ('OWX-004', 'placeholder token'), ('OWX-012', 'config.json overrides'), ('OWX-015', 'gmail.com whitelisted'),
        ('OWX-016', 'whitelist without verify'), ('OWX-018', 'ORG_CREATION_USERS=all'),
        ('OWX-059', 'google icon service'), ('OWX-083', 'config.json 0644'), ('OWX-082', 'db group-readable'),
        ('OWX-089', 'backup 0644'), ('OWX-090', 'backup inside data dir'), ('OWX-091', 'unencrypted backup'),
        ('OWX-073', 'nginx :80 proxy'), ('OWX-075', 'TLSv1'), ('OWX-076', 'no HSTS'), ('OWX-074', 'no Upgrade'),
        ('OWX-048', 'X-Real-IP not set'), ('OWX-072', '/admin open'), ('OWX-077', 'tls_insecure_skip_verify'),
        ('OWX-047', 'no LOG_FILE'),
    ],
}

_DEMO_EXPECT_PASS: List[str] = ["OWX-006", "OWX-021", "OWX-061", "OWX-078", "OWX-092"]

def _demo_write(p: Path, text: str, mode: int) -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    os.chmod(p, mode)
    return p

def _demo_datadir(p: Path, mode: int, files: Dict[str, int]) -> None:
    p.mkdir(parents=True, exist_ok=True)
    for rel, fm in files.items():
        _demo_write(p / rel, "DEMO-DATA\n", fm)
    for dp, _dn, _fn in os.walk(p):
        os.chmod(dp, mode)

def _demo_build(tmp: Path) -> Dict[str, Path]:
    w1, w2, h = tmp / "weak-compose", tmp / "weak-baremetal", tmp / "hardened"
    # weak docker compose stack
    _demo_write(w1 / "docker-compose.yml", _DEMO_W1_COMPOSE, 0o664)
    _demo_write(w1 / "vaultwarden.env", _DEMO_W1_ENV, 0o666)
    _demo_datadir(w1 / "vw-data", 0o777, {"db.sqlite3": 0o644, "rsa_key.pem": 0o644,
                                          "attachments/x/blob": 0o644})
    os.chmod(w1 / "vw-data" / "attachments", 0o755)
    # weak bare-metal install behind nginx + caddy
    _demo_write(w2 / "etc" / "vaultwarden.env", _DEMO_W2_ENV, 0o644)
    dd = w2 / "var" / "lib" / "vaultwarden"
    _demo_datadir(dd, 0o755, {"db.sqlite3": 0o640, "rsa_key.pem": 0o600, "backups/db_20261001.sqlite3": 0o644})
    _demo_write(dd / "config.json", _DEMO_W2_CONFIG, 0o644)
    _demo_write(w2 / "etc" / "nginx" / "sites-enabled" / "vaultwarden.conf", _DEMO_W2_NGINX, 0o644)
    _demo_write(w2 / "etc" / "caddy" / "Caddyfile", _DEMO_W2_CADDY, 0o644)
    # hardened stack = the shipped templates (proves the templates themselves audit clean)
    _demo_write(h / "docker-compose.yml", HARDENED_TEMPLATES["compose"][1], 0o640)
    _demo_write(h / "vaultwarden.env", HARDENED_TEMPLATES["env"][1], 0o600)
    _demo_write(h / "Caddyfile", HARDENED_TEMPLATES["caddy"][1], 0o640)
    _demo_write(h / "run" / "secrets" / "vw_admin_token", _DEMO_PHC + "\n", 0o600)
    _demo_datadir(h / "vw-data", 0o700, {"db.sqlite3": 0o600, "rsa_key.pem": 0o600, "attachments/x/blob": 0o600})
    _demo_datadir(h / "srv" / "backups" / "vaultwarden", 0o700, {"vaultwarden-backup-20261001.tar.age": 0o600})
    os.chmod(h, 0o750)
    return {"weak-compose": w1, "weak-baremetal": w2, "hardened": h}

def _demo_check(rep: Optional[Dict[str, Any]], expect: List[Tuple[str, str]], missed: List[str]) -> None:
    if rep is None:
        err("report missing"); missed.append("report")
        return
    got = {f["rule"] for f in rep["findings"]}
    for rid, why in expect:
        if rid in got:
            ok(rid + "  detected — " + why)
        else:
            err(rid + "  MISSED   — " + why)
            missed.append(rid)

def run_demo(verbose: bool = True) -> int:
    tmp = Path(tempfile.mkdtemp(prefix="owardenx-demo-"))
    rc = 0
    try:
        os.chmod(tmp, 0o700)
        trees = _demo_build(tmp)
        reps: Dict[str, Dict[str, Any]] = {}
        for name, path in trees.items():
            ctx = Ctx(str(path))
            reps[name] = audit_tree(ctx.root or path, ctx, display=name)
        res_w = wrap_result([reps["weak-compose"], reps["weak-baremetal"]], Ctx(None))
        res_h = wrap_result([reps["hardened"]], Ctx(None))
        if verbose:
            render_result(res_w, verbose=False)
            render_result(res_h, verbose=False)
        print_header("Self-test verdict")
        missed: List[str] = []
        for key, exp in _DEMO_EXPECT.items():
            section("weak tree: " + key)
            _demo_check(reps.get(key), exp, missed)
            g = reps[key]["score"]["grade"]
            if g not in ("E", "F"):
                err(key + " graded " + g + " (expected E/F)")
                missed.append("grade-" + key)
            else:
                ok(key + " graded " + g + " (score " + str(reps[key]["score"]["score"]) + ")")
        section("hardened tree")
        r = reps["hardened"]
        bad = [f for f in r["findings"] if f["severity"] in ("critical", "high", "medium")]
        if bad:
            for f in bad:
                err("hardened false positive: " + f["rule"] + " " + f["title"] + " [" + f["evidence"] + "]")
            missed.append("hardened-fp")
        else:
            ok("hardened: no medium/high/critical findings (grade " + r["score"]["grade"] + ", score " +
               str(r["score"]["score"]) + ")")
        if r["score"]["grade"] not in ("A+", "A"):
            err("hardened graded " + r["score"]["grade"] + " (expected A/A+)")
            missed.append("grade-hardened")
        got = {f["rule"] for f in r["findings"]}
        for rid in _DEMO_EXPECT_PASS:
            if rid in got:
                ok(rid + "  recognised — " + RULES[rid]["title"])
            else:
                err(rid + "  not recognised — " + RULES[rid]["title"]); missed.append(rid + "-pass")
        section("exports & secret masking")
        for fmt, (fn, _ext) in EXPORTERS.items():
            for label, res in (("weak", res_w), ("hard", res_h)):
                try:
                    txt = fn(res)
                    if fmt in ("json", "sarif"):
                        json.loads(txt)
                    if not CONFIG.get("show_secrets"):
                        leaked = [s for s in _DEMO_SECRETS if s in txt]
                        if leaked:
                            raise ValueError("secret leaked into export: " + mask_secret(leaked[0]))
                except Exception as e:
                    err("export " + fmt + "/" + label + " failed: " + str(e))
                    missed.append("export-" + fmt + "-" + label)
                    break
            else:
                ok("export " + fmt.upper().ljust(5) + " valid, no secret leakage")
        print()
        if missed:
            err("Self-test FAILED: " + ", ".join(missed))
            rc = 3
        else:
            total = sum(len(v) for v in _DEMO_EXPECT.values())
            ok("Self-test passed — " + str(total) + " expected detections present, hardened tree clean.")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        info("Temporary demo files removed: " + str(tmp))
    return rc
