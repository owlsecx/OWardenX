

from __future__ import annotations
from .deps import Any, Dict, Set, re

# ═══════════════════════════════════════════════════════════════
# KNOWLEDGE BASE
# ═══════════════════════════════════════════════════════════════

VW_KEYS: Set[str] = set("""
DOMAIN DATA_FOLDER DATABASE_URL DATABASE_MAX_CONNS DATABASE_MIN_CONNS DATABASE_TIMEOUT DATABASE_IDLE_TIMEOUT
DATABASE_CONN_INIT ENABLE_DB_WAL DB_CONNECTION_RETRIES RSA_KEY_FILENAME ICON_CACHE_FOLDER ATTACHMENTS_FOLDER
SENDS_FOLDER TMP_FOLDER TEMPLATES_FOLDER RELOAD_TEMPLATES WEB_VAULT_FOLDER WEB_VAULT_ENABLED WEBSOCKET_ENABLED
WEBSOCKET_ADDRESS WEBSOCKET_PORT ROCKET_ADDRESS ROCKET_PORT ROCKET_TLS ROCKET_WORKERS ROCKET_LIMITS ROCKET_PROFILE
ADMIN_TOKEN DISABLE_ADMIN_TOKEN ADMIN_SESSION_LIFETIME ADMIN_RATELIMIT_SECONDS ADMIN_RATELIMIT_MAX_BURST
LOGIN_RATELIMIT_SECONDS LOGIN_RATELIMIT_MAX_BURST SIGNUPS_ALLOWED SIGNUPS_VERIFY SIGNUPS_VERIFY_RESEND_TIME
SIGNUPS_VERIFY_RESEND_LIMIT SIGNUPS_DOMAINS_WHITELIST INVITATIONS_ALLOWED INVITATION_ORG_NAME
INVITATION_EXPIRATION_HOURS ORG_CREATION_USERS EMERGENCY_ACCESS_ALLOWED SENDS_ALLOWED ORG_EVENTS_ENABLED
EVENTS_DAYS_RETAIN ORG_GROUPS_ENABLED PASSWORD_ITERATIONS PASSWORD_HINTS_ALLOWED SHOW_PASSWORD_HINT IP_HEADER
ICON_SERVICE ICON_REDIRECT_CODE ICON_CACHE_TTL ICON_CACHE_NEGTTL ICON_DOWNLOAD_TIMEOUT ICON_BLACKLIST_REGEX
ICON_BLACKLIST_NON_GLOBAL_IPS DISABLE_ICON_DOWNLOAD HTTP_REQUEST_BLOCK_REGEX HTTP_REQUEST_BLOCK_NON_GLOBAL_IPS
EXTENDED_LOGGING LOG_TIMESTAMP_FORMAT LOG_LEVEL LOG_FILE USE_SYSLOG SMTP_HOST SMTP_PORT SMTP_SECURITY SMTP_FROM
SMTP_FROM_NAME SMTP_USERNAME SMTP_PASSWORD SMTP_AUTH_MECHANISM SMTP_TIMEOUT SMTP_HELO_NAME
SMTP_ACCEPT_INVALID_CERTS SMTP_ACCEPT_INVALID_HOSTNAMES SMTP_EMBED_IMAGES SMTP_DEBUG SMTP_SSL SMTP_EXPLICIT_TLS
USE_SENDMAIL SENDMAIL_COMMAND REQUIRE_DEVICE_EMAIL DISABLE_2FA_REMEMBER AUTHENTICATOR_DISABLE_TIME_DRIFT
INCOMPLETE_2FA_TIME_LIMIT YUBICO_CLIENT_ID YUBICO_SECRET_KEY YUBICO_SERVER DUO_IKEY DUO_SKEY DUO_HOST
DUO_USE_IFRAME _ENABLE_DUO _ENABLE_YUBICO _ENABLE_SMTP _ENABLE_EMAIL_2FA EMAIL_TOKEN_SIZE EMAIL_EXPIRATION_TIME
EMAIL_ATTEMPTS_LIMIT EMAIL_CHANGE_ALLOWED PUSH_ENABLED PUSH_INSTALLATION_ID PUSH_INSTALLATION_KEY PUSH_RELAY_URI
PUSH_IDENTITY_URI USER_ATTACHMENT_LIMIT ORG_ATTACHMENT_LIMIT USER_SEND_LIMIT TRASH_AUTO_DELETE_DAYS
JOB_POLL_INTERVAL_MS HIBP_API_KEY ENV_FILE SEND_PURGE_SCHEDULE TRASH_PURGE_SCHEDULE
INCOMPLETE_2FA_SCHEDULE EMERGENCY_NOTIFICATION_REMINDER_SCHEDULE EMERGENCY_REQUEST_TIMEOUT_SCHEDULE
EVENT_CLEANUP_SCHEDULE AUTH_REQUEST_PURGE_SCHEDULE DUO_CONTEXT_PURGE_SCHEDULE ALLOWED_IFRAME_ANCESTORS
ALLOWED_CONNECT_SRC LOGIN_RATELIMIT ADMIN_RATELIMIT EXPERIMENTAL_CLIENT_FEATURE_FLAGS
SSO_ENABLED SSO_ONLY SSO_AUTHORITY SSO_CLIENT_ID SSO_CLIENT_SECRET SSO_SCOPES SSO_PKCE
""".split())

# Non-Vaultwarden variables commonly found in the same env files (never typo-flagged).
_BENIGN_KEYS: Set[str] = {"TZ", "PUID", "PGID", "UID", "GID", "UMASK", "LANG", "LC_ALL", "PATH", "HOME",
                          "COMPOSE_PROJECT_NAME", "WATCHTOWER_SCHEDULE", "BACKUP_SCHEDULE"}

# keys whose values are credentials (mask & plaintext checks)
SECRET_KEYS: Set[str] = {"ADMIN_TOKEN", "SMTP_PASSWORD", "DATABASE_URL", "DUO_SKEY", "YUBICO_SECRET_KEY",
                         "PUSH_INSTALLATION_KEY", "HIBP_API_KEY", "SSO_CLIENT_SECRET"}

_PLACEHOLDER_TOKENS: Set[str] = {
    "changeme", "change_me", "admin", "password", "secret", "token", "admintoken", "admin_token",
    "adminpassword", "vaultwarden", "bitwarden", "123456", "12345678", "qwerty", "letmein",
    "some_random_token_as_per_above_explanation", "yourtoken", "your_token", "mysecrettoken",
}

_PLACEHOLDER_RE = re.compile(r"(change[_-]?me|your[_-]?(admin[_-]?)?token|example|placeholder|replace[_-]?me|"
                             r"insert[_-]?here|some_random|xxxxx)", re.I)

_FREEMAIL: Set[str] = {
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com", "yahoo.com",
    "icloud.com", "me.com", "aol.com", "proton.me", "protonmail.com", "gmx.com", "gmx.de", "gmx.net",
    "mail.com", "yandex.com", "yandex.ru", "zoho.com", "tutanota.com", "web.de", "mail.ru", "qq.com",
    "163.com", "fastmail.com", "hey.com",
}

_WEAK_DB_PASSWORDS: Set[str] = {"password", "vaultwarden", "bitwarden", "postgres", "root", "mysql", "admin",
                                "changeme", "secret", "123456", "toor", "pass", "vw", "example"}

_SUPERUSERS: Set[str] = {"root", "postgres", "sa", "admin", "mysql"}

_DANGEROUS_CAPS: Set[str] = {"ALL", "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "NET_ADMIN", "DAC_READ_SEARCH",
                             "SYS_RAWIO", "SYS_BOOT", "BPF", "PERFMON", "SYS_TIME", "MAC_ADMIN", "DAC_OVERRIDE"}

_EXTERNAL_ICON_SERVICES: Set[str] = {"duckduckgo", "google", "bitwarden"}

_VW_IMAGE_RE = re.compile(r"(vaultwarden|bitwarden_rs|bitwardenrs)", re.I)
_PROXY_IMAGE_RE = re.compile(r"(nginx|caddy|traefik|haproxy|swag|nginx-proxy-manager|envoy|cloudflared)", re.I)
_BACKUP_IMAGE_RE = re.compile(r"backup|restic|borg|duplicati|kopia", re.I)

_BACKUP_RE = re.compile(
    r"(?i)(^db[-_.].+\.sqlite3?$|\.sqlite3?[-_.](bak|backup|old|\d{6,}.*)$|\.(bak|backup)$|"
    r"(vaultwarden|bitwarden|bw|vw)[-_.].*\.(tar|tgz|zip|gz|zst|xz|bz2|7z|sql|sqlite3|gpg|age|enc|aes)$|"
    r"backup.*\.(tar|tgz|gz|zip|zst|xz|bz2|7z|sql|sqlite3|gpg|age|enc|aes)$)")
_ENCRYPTED_RE = re.compile(r"(?i)\.(gpg|pgp|age|enc|aes|asc|kdbx)$")

_VW_ENV_HINT = re.compile(
    r"^\s*(?:export\s+)?(ADMIN_TOKEN|DISABLE_ADMIN_TOKEN|SIGNUPS_[A-Z_]+|INVITATIONS_ALLOWED|ROCKET_[A-Z_]+|"
    r"WEBSOCKET_[A-Z_]+|SMTP_[A-Z_]+|DATABASE_URL|PASSWORD_ITERATIONS|IP_HEADER|ICON_[A-Z_]+|"
    r"LOGIN_RATELIMIT_[A-Z_]+|ADMIN_RATELIMIT_[A-Z_]+|SHOW_PASSWORD_HINT|ORG_CREATION_USERS|DOMAIN|"
    r"EXTENDED_LOGGING|HTTP_REQUEST_BLOCK_[A-Z_]+|DATA_FOLDER)(_FILE)?\s*=", re.M)

_VW_HINT_RE = re.compile(r"vaultwarden|bitwarden|/notifications/hub|\bvw\b|/identity/|/admin\b", re.I)

# Defaults of the settings evaluated (Vaultwarden 1.30+ semantics).
VW_DEFAULTS: Dict[str, Any] = {
    "SIGNUPS_ALLOWED": True, "SIGNUPS_VERIFY": False, "INVITATIONS_ALLOWED": True, "SHOW_PASSWORD_HINT": False,
    "PASSWORD_HINTS_ALLOWED": True, "PASSWORD_ITERATIONS": 600000, "LOGIN_RATELIMIT_SECONDS": 60,
    "LOGIN_RATELIMIT_MAX_BURST": 10, "ADMIN_RATELIMIT_SECONDS": 300, "ADMIN_RATELIMIT_MAX_BURST": 3,
    "ADMIN_SESSION_LIFETIME": 20, "EXTENDED_LOGGING": True, "LOG_LEVEL": "info", "IP_HEADER": "X-Real-IP",
    "ICON_SERVICE": "internal", "ICON_BLACKLIST_NON_GLOBAL_IPS": True, "HTTP_REQUEST_BLOCK_NON_GLOBAL_IPS": True,
    "SMTP_SECURITY": "starttls", "ENABLE_DB_WAL": True, "ORG_EVENTS_ENABLED": False,
    "DISABLE_2FA_REMEMBER": False, "AUTHENTICATOR_DISABLE_TIME_DRIFT": False, "DATA_FOLDER": "/data",
    "RSA_KEY_FILENAME": "rsa_key", "ORG_CREATION_USERS": "all", "EMERGENCY_ACCESS_ALLOWED": True, "SENDS_ALLOWED": True,
    "WEBSOCKET_ENABLED": False, "ROCKET_PORT": 80,
}

# Precedence of configuration sources (higher wins) — mirrors Vaultwarden + docker compose.
_PRIO: Dict[str, int] = {"env": 1, "compose": 2, "config.json": 3}
