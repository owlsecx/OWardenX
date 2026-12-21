

from __future__ import annotations
from .deps import Dict, Optional, Tuple, re, textwrap
from .finding_model import CATEGORIES
from .rules import RULES

# ═══════════════════════════════════════════════════════════════
# HARDENED TEMPLATES
# ═══════════════════════════════════════════════════════════════

HARDENED_TEMPLATES: Dict[str, Tuple[str, str]] = {
    "env": ("vaultwarden.env", """# ── OWardenX hardened vaultwarden.env (chmod 600) ─────────────────
DOMAIN=https://vault.example.com
# Admin panel: Argon2id PHC from `vaultwarden hash` — or leave unset to disable /admin
ADMIN_TOKEN_FILE=/run/secrets/vw_admin_token
ADMIN_SESSION_LIFETIME=20
ADMIN_RATELIMIT_SECONDS=300
ADMIN_RATELIMIT_MAX_BURST=3
# Registration
SIGNUPS_ALLOWED=false
SIGNUPS_VERIFY=true
INVITATIONS_ALLOWED=false
ORG_CREATION_USERS=admin@example.com
SHOW_PASSWORD_HINT=false
PASSWORD_HINTS_ALLOWED=false
SENDS_ALLOWED=false
EMERGENCY_ACCESS_ALLOWED=false
# Authentication
PASSWORD_ITERATIONS=600000
LOGIN_RATELIMIT_SECONDS=60
LOGIN_RATELIMIT_MAX_BURST=10
DISABLE_2FA_REMEMBER=true
AUTHENTICATOR_DISABLE_TIME_DRIFT=true
# Logging & client IP (must match the proxy)
EXTENDED_LOGGING=true
LOG_LEVEL=warn
LOG_FILE=/data/vaultwarden.log
IP_HEADER=X-Real-IP
ORG_EVENTS_ENABLED=true
EVENTS_DAYS_RETAIN=365
# Outbound requests / SSRF
ICON_SERVICE=internal
ICON_BLACKLIST_NON_GLOBAL_IPS=true
ICON_BLACKLIST_REGEX=^(.*\\.)?(internal|local|lan|corp)$
HTTP_REQUEST_BLOCK_NON_GLOBAL_IPS=true
HTTP_REQUEST_BLOCK_REGEX=^(.*\\.)?(internal|local|lan|corp)$
# Mail
SMTP_HOST=smtp.example.com
SMTP_PORT=587
SMTP_SECURITY=starttls
SMTP_FROM=vault@example.com
SMTP_USERNAME=vault@example.com
SMTP_PASSWORD_FILE=/run/secrets/vw_smtp_password
# Database (only for MySQL / PostgreSQL)
# DATABASE_URL_FILE=/run/secrets/vw_database_url   # postgresql://vw:<pw>@db/vw?sslmode=verify-full
ENABLE_DB_WAL=true
"""),
    "compose": ("docker-compose.yml", """# ── OWardenX hardened docker-compose.yml ──────────────────────────
services:
  vaultwarden:
    image: vaultwarden/server:1.32.7        # pin a release (or @sha256 digest)
    restart: unless-stopped
    user: "1000:1000"
    read_only: true
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
    env_file:
      - vaultwarden.env                     # chmod 600
    secrets:
      - vw_admin_token
      - vw_smtp_password
    ports:
      - "127.0.0.1:8080:80"                 # only the reverse proxy reaches it
    volumes:
      - ./vw-data:/data                     # chmod 700, files 600
    tmpfs:
      - /tmp
  backup:
    image: ttionya/vaultwarden-backup:1.24.1
    restart: unless-stopped
    volumes:
      - ./vw-data:/bitwarden/data:ro
      - /srv/backups/vaultwarden:/backups   # separate disk; encrypt (ZIP_PASSWORD / age)
secrets:
  vw_admin_token:
    file: ./secrets/admin_token.phc         # $argon2id$... (no $$ escaping needed here)
  vw_smtp_password:
    file: ./secrets/smtp_password
"""),
    "nginx": ("vaultwarden-nginx.conf", """# ── OWardenX hardened nginx site for Vaultwarden ──────────────────
map $http_upgrade $connection_upgrade { default upgrade; '' ""; }
upstream vaultwarden { server 127.0.0.1:8080; keepalive 2; }
server {
    listen 80;
    server_name vault.example.com;
    return 301 https://$host$request_uri;
}
server {
    listen 443 ssl http2;
    server_name vault.example.com;
    ssl_certificate     /etc/letsencrypt/live/vault.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/vault.example.com/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    client_max_body_size 525M;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection $connection_upgrade;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    location / { proxy_pass http://vaultwarden; }
    location /admin {
        allow 10.0.0.0/8;
        deny all;
        proxy_pass http://vaultwarden;
    }
}
"""),
    "caddy": ("Caddyfile", """# ── OWardenX hardened Caddyfile for Vaultwarden ───────────────────
vault.example.com {
    encode zstd gzip
    header Strict-Transport-Security "max-age=31536000; includeSubDomains"
    @admin {
        path /admin*
        not remote_ip 10.0.0.0/8 192.168.0.0/16
    }
    respond @admin 403
    reverse_proxy 127.0.0.1:8080 {
        header_up X-Real-IP {remote_host}
    }
}
"""),
}

def template_text(which: str) -> str:
    if which in HARDENED_TEMPLATES:
        return HARDENED_TEMPLATES[which][1]
    return "\n".join(HARDENED_TEMPLATES[k][1] for k in ("env", "compose", "nginx", "caddy"))

def explain_rule(rid: str) -> Optional[str]:
    rid = rid.strip().upper()
    if re.fullmatch(r"\d+", rid):
        rid = "OWX-" + rid.zfill(3)
    r = RULES.get(rid)
    if not r:
        return None
    L = [r["id"] + " — " + r["title"],
         "  severity    : " + r["severity"],
         "  category    : " + CATEGORIES.get(r["category"], r["category"]),
         "  CWE         : " + (r["cwe"] or "-"),
         "  ATT&CK      : " + (r["mitre"] or "-"), ""]
    L += ["  " + x for x in textwrap.wrap("Why: " + r["description"], 90)]
    L.append("")
    L += ["  " + x for x in textwrap.wrap("Fix: " + r["remediation"], 90)]
    return "\n".join(L)
