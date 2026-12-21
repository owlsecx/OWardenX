

from __future__ import annotations
from .deps import Any, Dict, Optional, Tuple
from .finding_model import _SEV_PENALTY

# ═══════════════════════════════════════════════════════════════
# RULE CATALOGUE  (id → metadata; CWE + MITRE ATT&CK mapping)
# ═══════════════════════════════════════════════════════════════

def _rule(rid: str, cat: str, sev: str, title: str, cwe: str, mitre: str,
          desc: str, fix: str) -> Tuple[str, Dict[str, str]]:
    return rid, {"id": rid, "category": cat, "severity": sev, "title": title,
                 "cwe": cwe, "mitre": mitre, "description": desc, "remediation": fix}

RULES: Dict[str, Dict[str, str]] = dict([
    # ── Admin panel ────────────────────────────────────────────
    _rule('OWX-001', 'admin', 'critical', 'Admin panel enabled without authentication (DISABLE_ADMIN_TOKEN)',
          'CWE-306', 'T1190', 'DISABLE_ADMIN_TOKEN=true exposes /admin with no token at all. Anyone who reaches '
          'the site can change every setting, delete or impersonate users, disable 2FA and read the full '
          'configuration including SMTP and database credentials.', 'Remove DISABLE_ADMIN_TOKEN (or set it to '
          'false) and set ADMIN_TOKEN to an Argon2id PHC string; only use DISABLE_ADMIN_TOKEN when an '
          'authenticating reverse proxy guards /admin.'),
    _rule('OWX-002', 'admin', 'high', 'ADMIN_TOKEN stored in plaintext', 'CWE-256', 'T1552.001', 'The admin token '
          'is a plaintext string. Anyone who reads the env file, compose file, config.json, `docker inspect` '
          'output or a backup obtains full administrative access. Vaultwarden 1.28+ also logs a warning at every '
          'start for plaintext tokens.', 'Generate a PHC hash with `vaultwarden hash` (or `argon2`) and store the '
          '$argon2id$... string instead; prefer ADMIN_TOKEN_FILE / Docker secrets.'),
    _rule('OWX-003', 'admin', 'critical', 'Weak plaintext ADMIN_TOKEN', 'CWE-521', 'T1110.001', 'The plaintext '
          'admin token is short or low-entropy and can be brute-forced or guessed against /admin.', 'Use a random '
          'token of at least 32 characters (e.g. `openssl rand -base64 48`) and store only its Argon2id hash.'),
    _rule('OWX-004', 'admin', 'critical', 'ADMIN_TOKEN is a well-known placeholder / example value', 'CWE-798',
          'T1078.001', 'The admin token matches a value from documentation, templates or common defaults.',
          'Generate a new random admin token, hash it with `vaultwarden hash` and rotate immediately.'),
    _rule('OWX-005', 'admin', 'medium', 'Argon2 ADMIN_TOKEN uses weak cost parameters', 'CWE-916', 'T1110.002',
          'The Argon2 PHC string uses memory / iteration costs below the OWASP minimum (m=19456 KiB, t=2), making '
          'offline cracking of a leaked hash cheap.', 'Re-hash with `vaultwarden hash` (Bitwarden preset '
          'm=65540,t=3,p=4 or OWASP preset m=19456,t=2,p=1).'),
    _rule('OWX-006', 'admin', 'pass', 'ADMIN_TOKEN is an Argon2id PHC hash', 'CWE-256', 'T1552.001', 'The admin '
          'token is stored as an Argon2id hash with adequate cost.', '—'),
    _rule('OWX-007', 'admin', 'low', 'ADMIN_TOKEN uses Argon2i / Argon2d instead of Argon2id', 'CWE-916',
          'T1110.002', 'Argon2id is the recommended hybrid variant resisting both side-channel and GPU attacks.',
          'Re-hash the admin token with `vaultwarden hash` (Argon2id).'),
    _rule('OWX-008', 'admin', 'high', 'Argon2 PHC "$" not escaped in docker-compose', 'CWE-138', 'T1078', 'docker '
          'compose interpolates "$name" in environment values. An unescaped $argon2id$v=19$m=... string is '
          'silently mangled into a short, predictable plaintext token (e.g. "=19=65540,t=3,p=4") — the admin panel '
          'then accepts that guessable string.', 'Double every "$" ("$$argon2id$$v=19$$m=...") in compose files, '
          'or put the token in an env_file / ADMIN_TOKEN_FILE where no interpolation happens.'),
    _rule('OWX-009', 'admin', 'medium', 'Admin login rate limit relaxed (ADMIN_RATELIMIT_*)', 'CWE-307', 'T1110.001',
          'ADMIN_RATELIMIT_SECONDS / ADMIN_RATELIMIT_MAX_BURST allow many guesses against the admin token '
          '(defaults: 300 s, burst 3).', 'Keep ADMIN_RATELIMIT_SECONDS >= 300 and ADMIN_RATELIMIT_MAX_BURST <= 3.'),
    _rule('OWX-010', 'admin', 'low', 'Long admin session lifetime (ADMIN_SESSION_LIFETIME)', 'CWE-613', 'T1550.004',
          'Admin cookies remain valid for a long time, widening the window for session theft (default 20 min).',
          'Set ADMIN_SESSION_LIFETIME to 20–60 minutes.'),
    _rule('OWX-011', 'admin', 'pass', 'Admin panel disabled (no ADMIN_TOKEN)', 'CWE-306', 'T1190', 'No admin token '
          'is configured, so /admin is disabled.', '—'),
    _rule('OWX-012', 'admin', 'low', 'Admin panel enabled and settings persisted to config.json', 'CWE-15', 'T1098',
          'config.json in the data folder overrides environment variables. Settings saved via /admin silently take '
          'precedence over the hardened values in your env / compose files.', 'Review config.json after every '
          'admin change, or disable the admin panel once configured and delete stale config.json keys.'),
    # ── Signups / invitations / hints ─────────────────────────
    _rule('OWX-013', 'signup', 'high', 'Open user registration (SIGNUPS_ALLOWED)', 'CWE-284', 'T1136',
          'SIGNUPS_ALLOWED is true (also the default when unset) and no domain whitelist restricts it: anybody on '
          'the Internet can create an account, store data, abuse Sends / attachments and probe the server.', 'Set '
          'SIGNUPS_ALLOWED=false and onboard users via invitations or the admin panel.'),
    _rule('OWX-014', 'signup', 'medium', 'Signups without email verification (SIGNUPS_VERIFY)', 'CWE-287', 'T1136',
          'Accounts can be created and used without proving ownership of the email address.', 'Set '
          'SIGNUPS_VERIFY=true (requires working SMTP).'),
    _rule('OWX-015', 'signup', 'high', 'Signup whitelist contains public mail providers', 'CWE-284', 'T1136',
          'SIGNUPS_DOMAINS_WHITELIST includes a free-mail domain (gmail.com, outlook.com, ...), which is '
          'effectively open registration.', 'Whitelist only domains your organisation controls.'),
    _rule('OWX-016', 'signup', 'medium', 'Domain-restricted signups without SIGNUPS_VERIFY', 'CWE-287', 'T1136',
          'SIGNUPS_DOMAINS_WHITELIST is only enforced on the typed address; without verification anyone can '
          'register alice@yourdomain.com without owning the mailbox.', 'Enable SIGNUPS_VERIFY=true whenever '
          'SIGNUPS_DOMAINS_WHITELIST is used.'),
    _rule('OWX-017', 'signup', 'low', 'Organization admins may invite arbitrary users (INVITATIONS_ALLOWED)',
          'CWE-284', 'T1136', 'INVITATIONS_ALLOWED defaults to true even when signups are disabled, letting any '
          'org owner/admin create accounts for any address.', 'Set INVITATIONS_ALLOWED=false if only server '
          'admins should onboard users.'),
    _rule('OWX-018', 'signup', 'low', 'Every user may create organizations (ORG_CREATION_USERS)', 'CWE-269', 'T1098',
          'ORG_CREATION_USERS is unset or "all", so any account can create organizations and invite users.', 'Set '
          'ORG_CREATION_USERS to a comma-separated list of admin emails (or "none").'),
    _rule('OWX-019', 'signup', 'medium', 'Password hints shown on the login page (SHOW_PASSWORD_HINT)', 'CWE-640',
          'T1589.001', 'With SHOW_PASSWORD_HINT=true the master-password hint of any account is displayed to '
          'whoever requests it, without email delivery.', 'Set SHOW_PASSWORD_HINT=false (and preferably '
          'PASSWORD_HINTS_ALLOWED=false).'),
    _rule('OWX-020', 'signup', 'low', 'Master-password hints allowed (PASSWORD_HINTS_ALLOWED)', 'CWE-640',
          'T1589.001', 'Users can store hints that frequently reveal the master password.', 'Set '
          'PASSWORD_HINTS_ALLOWED=false.'),
    _rule('OWX-021', 'signup', 'pass', 'Public registration disabled', 'CWE-284', 'T1136', 'SIGNUPS_ALLOWED=false.',
          '—'),
    _rule('OWX-022', 'signup', 'low', 'Emergency access / Sends enabled for all users', 'CWE-284', 'T1567', 'Sends '
          '(EMERGENCY_ACCESS_ALLOWED / SENDS_ALLOWED default true) let users share data via public links, a '
          'possible exfiltration channel.', 'Disable SENDS_ALLOWED / EMERGENCY_ACCESS_ALLOWED if not needed, or '
          'set USER_SEND_LIMIT.'),
    # ── Transport ─────────────────────────────────────────────
    _rule('OWX-023', 'transport', 'medium', 'DOMAIN not set', 'CWE-16', 'T1557', 'Without DOMAIN, Vaultwarden '
          'falls back to http://localhost: links in emails, WebAuthn/U2F origin checks and admin-panel redirects '
          'are wrong and WebAuthn 2FA is unusable.', 'Set DOMAIN=https://vault.example.com (full public HTTPS '
          'URL, including any sub-path).'),
    _rule('OWX-024', 'transport', 'high', 'DOMAIN uses plain http://', 'CWE-319', 'T1557', 'The public URL is '
          'HTTP: the web vault crypto (Web Crypto API) requires a secure context, and session tokens / encrypted '
          'vault blobs travel unencrypted.', 'Serve Vaultwarden only over HTTPS and set DOMAIN=https://...'),
    _rule('OWX-025', 'transport', 'low', 'DOMAIN points to localhost or a bare IP address', 'CWE-295', 'T1557',
          'Certificates cannot be validated properly for bare IPs; localhost breaks clients and email links.',
          'Use a DNS name with a publicly trusted (or internal-CA) certificate.'),
    _rule('OWX-026', 'transport', 'high', 'No TLS: ROCKET_TLS unset and no reverse proxy found', 'CWE-319', 'T1040',
          'Vaultwarden itself serves plain HTTP unless ROCKET_TLS is configured, and no TLS-terminating proxy '
          '(nginx / Caddy / Traefik) was found in the audited tree.', 'Put Vaultwarden behind an HTTPS reverse '
          'proxy or set ROCKET_TLS={certs="...",key="..."}.'),
    _rule('OWX-027', 'transport', 'high', 'ROCKET_TLS private key readable by group/others', 'CWE-732', 'T1552.004',
          'The TLS private key file grants impersonation of the vault if read.', 'chmod 600 the key and make it '
          'owned by the container user.'),
    _rule('OWX-028', 'transport', 'medium', 'ROCKET_TLS certificate or key file missing', 'CWE-16', 'T1557', 'A '
          'path referenced in ROCKET_TLS does not exist; Vaultwarden will fail to start or fall back.', 'Fix the '
          'paths (they are paths inside the container) or mount the files.'),
    _rule('OWX-029', 'transport', 'medium', 'Backend port published on all interfaces despite reverse proxy',
          'CWE-668', 'T1190', 'The Vaultwarden container port is published on 0.0.0.0 while a reverse proxy '
          'exists: clients can bypass the proxy (and its TLS, /admin restriction and IP headers) by talking to the '
          'backend directly.', 'Publish as "127.0.0.1:8080:80" or use an internal Docker network without "ports:".'),
    _rule('OWX-030', 'transport', 'low', 'Legacy WebSocket server enabled (WEBSOCKET_ENABLED / port 3012)',
          'CWE-1104', 'T1190', 'Since 1.29 notifications use the main port; the separate legacy WebSocket listener '
          'only adds attack surface and is removed in later versions.', 'Remove WEBSOCKET_ENABLED / '
          'WEBSOCKET_ADDRESS / WEBSOCKET_PORT and port 3012 mappings.'),
    _rule('OWX-031', 'transport', 'medium', 'Vaultwarden listens on a wildcard address without TLS and no proxy',
          'CWE-668', 'T1190', 'ROCKET_ADDRESS is 0.0.0.0/:: (container default) and the HTTP port is reachable '
          'from the network with no TLS layer in front of it.', 'Bind to 127.0.0.1 or a private interface and '
          'front it with an HTTPS proxy.'),
    # ── SMTP ──────────────────────────────────────────────────
    _rule('OWX-032', 'smtp', 'high', 'SMTP without transport security (SMTP_SECURITY=off)', 'CWE-319', 'T1040',
          'Mail (verification links, 2FA codes, invitations, password hints) and the SMTP password are sent in '
          'clear text.', 'Set SMTP_SECURITY=starttls (port 587) or force_tls (port 465).'),
    _rule('OWX-033', 'smtp', 'medium', 'SMTP_PASSWORD stored in plaintext configuration', 'CWE-256', 'T1552.001',
          'The mail relay credential is stored inline; a leak allows sending phishing mail as the vault.', 'Use '
          'SMTP_PASSWORD_FILE / Docker secrets and a dedicated, send-only SMTP account.'),
    _rule('OWX-034', 'smtp', 'high', 'SMTP certificate validation disabled (SMTP_ACCEPT_INVALID_CERTS)', 'CWE-295',
          'T1557', 'Any man-in-the-middle can impersonate the mail server and capture credentials and 2FA mails.',
          'Remove SMTP_ACCEPT_INVALID_CERTS or set it false; install the relay CA instead.'),
    _rule('OWX-035', 'smtp', 'medium', 'SMTP hostname validation disabled (SMTP_ACCEPT_INVALID_HOSTNAMES)',
          'CWE-297', 'T1557', 'Certificates for other hostnames are accepted, enabling MITM with any valid '
          'certificate.', 'Set SMTP_ACCEPT_INVALID_HOSTNAMES=false.'),
    _rule('OWX-036', 'smtp', 'low', 'Deprecated SMTP_SSL / SMTP_EXPLICIT_TLS keys', 'CWE-1104', 'T1562', 'These '
          'keys were replaced by SMTP_SECURITY and may be ignored or mis-mapped.', 'Replace with '
          'SMTP_SECURITY=starttls|force_tls.'),
    _rule('OWX-037', 'smtp', 'low', 'No SMTP configured', 'CWE-16', 'T1562', 'Without SMTP, email verification, '
          'email 2FA, invitations, new-device and failed-login alerts are unavailable.', 'Configure SMTP_HOST / '
          'SMTP_FROM / SMTP_SECURITY.'),
    _rule('OWX-038', 'smtp', 'medium', 'SMTP_DEBUG enabled', 'CWE-532', 'T1552', 'SMTP_DEBUG logs full SMTP '
          'sessions including message bodies and possibly credentials.', 'Set SMTP_DEBUG=false.'),
    # ── Auth: KDF / 2FA / rate limits ─────────────────────────
    _rule('OWX-039', 'auth', 'medium', 'Low server-side PASSWORD_ITERATIONS', 'CWE-916', 'T1110.002',
          'PASSWORD_ITERATIONS controls the server-side PBKDF2 rounds applied to the client hash; values below '
          '600000 (OWASP 2023, Vaultwarden default) make offline cracking of a stolen database cheaper.', 'Set '
          'PASSWORD_ITERATIONS=600000 or higher (only affects new/changed passwords).'),
    _rule('OWX-040', 'auth', 'medium', 'Login rate limit relaxed (LOGIN_RATELIMIT_*)', 'CWE-307', 'T1110.001',
          'LOGIN_RATELIMIT_SECONDS / LOGIN_RATELIMIT_MAX_BURST allow fast online password guessing (defaults 60 s, '
          'burst 10).', 'Keep LOGIN_RATELIMIT_SECONDS >= 60 and LOGIN_RATELIMIT_MAX_BURST <= 10; add fail2ban.'),
    _rule('OWX-041', 'auth', 'low', '"Remember 2FA" allowed (DISABLE_2FA_REMEMBER=false)', 'CWE-308', 'T1550',
          'Users can skip 2FA for 30 days per device; a stolen device token bypasses the second factor.', 'Set '
          'DISABLE_2FA_REMEMBER=true for high-assurance deployments.'),
    _rule('OWX-042', 'auth', 'medium', '2FA secret (Duo / YubiKey) stored in plaintext', 'CWE-256', 'T1552.001',
          'DUO_SKEY / YUBICO_SECRET_KEY are inline; with them an attacker can forge or bypass 2FA verification.',
          'Use *_FILE variables / Docker secrets and restrict file permissions.'),
    _rule('OWX-043', 'auth', 'low', 'TOTP time-drift tolerance enabled', 'CWE-287', 'T1111',
          'AUTHENTICATOR_DISABLE_TIME_DRIFT=false accepts codes from adjacent time steps.', 'Set '
          'AUTHENTICATOR_DISABLE_TIME_DRIFT=true when server clocks are NTP-synced.'),
    _rule('OWX-044', 'auth', 'low', 'Push relay installation key stored in plaintext', 'CWE-256', 'T1552.001',
          'PUSH_INSTALLATION_KEY authenticates your instance to the Bitwarden push relay.', 'Move it to '
          'PUSH_INSTALLATION_KEY_FILE / secrets.'),
    # ── Logging / IP ──────────────────────────────────────────
    _rule('OWX-045', 'logging', 'low', 'Extended logging disabled (EXTENDED_LOGGING=false)', 'CWE-778', 'T1562.002',
          'Without extended logging, failed logins lack client IP / username detail required by fail2ban.', 'Set '
          'EXTENDED_LOGGING=true and LOG_FILE=/data/vaultwarden.log.'),
    _rule('OWX-046', 'logging', 'medium', 'Verbose LOG_LEVEL (debug / trace)', 'CWE-532', 'T1552', 'Debug and '
          'trace logging write request details, tokens and personal data to logs.', 'Use LOG_LEVEL=warn or info '
          'in production.'),
    _rule('OWX-047', 'logging', 'low', 'No LOG_FILE or syslog configured', 'CWE-778', 'T1070', 'Logs only go to '
          'container stdout and are lost on recreate; fail2ban cannot watch them.', 'Set '
          'LOG_FILE=/data/vaultwarden.log (with rotation) or USE_SYSLOG=true.'),
    _rule('OWX-048', 'logging', 'medium', 'IP_HEADER does not match the header the proxy sets', 'CWE-348', 'T1110',
          'Vaultwarden reads the client IP from IP_HEADER (default X-Real-IP). If the proxy does not set it, all '
          'requests appear to come from the proxy: per-IP rate limiting, fail2ban and audit logs break.', 'Make '
          'the proxy set the header (nginx: proxy_set_header X-Real-IP $remote_addr; Caddy: header_up X-Real-IP '
          '{remote_host}) or set IP_HEADER accordingly.'),
    _rule('OWX-049', 'logging', 'medium', 'IP_HEADER trusted with no proxy in front (spoofable)', 'CWE-348', 'T1036',
          'When clients reach Vaultwarden directly, they can send their own X-Real-IP header and forge the IP used '
          'for rate limiting and logs.', 'Set IP_HEADER=none when no proxy is used, or only expose Vaultwarden '
          'via the proxy.'),
    _rule('OWX-050', 'logging', 'low', 'Organization event logging disabled (ORG_EVENTS_ENABLED)', 'CWE-778',
          'T1562.002', 'Organization event logs (item access, policy changes, member changes) are not recorded.',
          'Set ORG_EVENTS_ENABLED=true and EVENTS_DAYS_RETAIN as required.'),
    # ── Database ──────────────────────────────────────────────
    _rule('OWX-051', 'database', 'high', 'DATABASE_URL embeds a plaintext password', 'CWE-256', 'T1552.001', 'The '
          'database connection string contains the password; it is visible in env files, `docker inspect` and '
          'process environments.', 'Use DATABASE_URL_FILE / Docker secrets and restrict file permissions.'),
    _rule('OWX-052', 'database', 'high', 'Weak database password in DATABASE_URL', 'CWE-521', 'T1110.001', 'The '
          'database password is short or a common default.', 'Rotate to a random password of 24+ characters.'),
    _rule('OWX-053', 'database', 'medium', 'Remote database connection without TLS', 'CWE-319', 'T1040', 'MySQL / '
          'PostgreSQL connection to a non-local host without sslmode=require / ssl-mode=REQUIRED.', 'Append '
          '?sslmode=verify-full (PostgreSQL) or ?ssl-mode=VERIFY_IDENTITY (MySQL).'),
    _rule('OWX-054', 'database', 'low', 'Database accessed as a superuser account', 'CWE-250', 'T1078.003',
          'Connecting as root / postgres / sa grants far more privileges than Vaultwarden needs.', 'Create a '
          'dedicated database user limited to the vaultwarden schema.'),
    _rule('OWX-055', 'database', 'low', 'SQLite WAL disabled (ENABLE_DB_WAL=false)', 'CWE-404', 'T1485',
          'Disabling WAL increases lock contention and corruption risk on crashes.', 'Keep ENABLE_DB_WAL=true '
          'unless the data dir is on a network filesystem.'),
    # ── SSRF ──────────────────────────────────────────────────
    _rule('OWX-056', 'ssrf', 'high', 'Icon fetching allowed to non-global IPs (ICON_BLACKLIST_NON_GLOBAL_IPS)',
          'CWE-918', 'T1090', 'With the internal icon service, any user can make the server fetch '
          'http://<host>/favicon from private / loopback / link-local addresses (e.g. cloud metadata '
          '169.254.169.254, admin UIs).', 'Keep ICON_BLACKLIST_NON_GLOBAL_IPS=true (default) and add '
          'ICON_BLACKLIST_REGEX for internal names.'),
    _rule('OWX-057', 'ssrf', 'high',
          'Outbound requests allowed to non-global IPs (HTTP_REQUEST_BLOCK_NON_GLOBAL_IPS)', 'CWE-918', 'T1090',
          'All server-side HTTP requests (icons, HIBP, push, Duo) may target internal networks.', 'Keep '
          'HTTP_REQUEST_BLOCK_NON_GLOBAL_IPS=true.'),
    _rule('OWX-058', 'ssrf', 'low', 'No HTTP_REQUEST_BLOCK_REGEX / ICON_BLACKLIST_REGEX for internal names',
          'CWE-918', 'T1090', 'Hostnames that resolve internally (split DNS, *.internal, *.local) are not blocked '
          'by IP checks done before DNS rebinding.', 'Set HTTP_REQUEST_BLOCK_REGEX (e.g. '
          '"^(.*\\.)?(internal|local|lan|corp)$") and ICON_BLACKLIST_REGEX.'),
    _rule('OWX-059', 'ssrf', 'info', 'Third-party icon service leaks visited domains', 'CWE-359', 'T1590',
          'ICON_SERVICE is an external provider (duckduckgo / google / bitwarden): the domains of every vault item '
          'are sent to that third party.', 'Use ICON_SERVICE=internal with SSRF guards, or '
          'DISABLE_ICON_DOWNLOAD=true.'),
    _rule('OWX-060', 'ssrf', 'medium', 'Custom ICON_SERVICE template over plain HTTP', 'CWE-319', 'T1557', 'Icon '
          'lookups are fetched over HTTP and can be tampered with or observed.', 'Use an https:// icon service '
          'template.'),
    _rule('OWX-061', 'ssrf', 'pass', 'SSRF guards active for icon and outbound requests', 'CWE-918', 'T1090',
          'Non-global IP blocking is enabled.', '—'),
    # ── Secrets ───────────────────────────────────────────────
    _rule('OWX-062', 'secrets', 'medium', 'Secret placed inline in docker-compose environment', 'CWE-256',
          'T1552.001', 'Secrets in compose files end up in VCS, CI logs and `docker inspect`.', 'Use env_file '
          'with 0600 permissions, Docker secrets or the *_FILE variants.'),
    _rule('OWX-063', 'secrets', 'low', 'HIBP_API_KEY / other API key stored in plaintext', 'CWE-256', 'T1552.001',
          'Third-party API keys are stored inline.', 'Use *_FILE variants / Docker secrets.'),
    # ── Container ─────────────────────────────────────────────
    _rule('OWX-064', 'container', 'low', 'Vaultwarden image tag not pinned (latest / no tag)', 'CWE-1104',
          'T1195.002', 'Unpinned images update unpredictably and cannot be audited or rolled back reliably.',
          'Pin a release tag or digest (vaultwarden/server:1.32.x or @sha256:...) and update deliberately.'),
    _rule('OWX-065', 'container', 'medium', 'Deprecated bitwarden_rs image', 'CWE-1104', 'T1195.002',
          'bitwardenrs/server stopped receiving security fixes in 2021.', 'Migrate to vaultwarden/server.'),
    _rule('OWX-066', 'container', 'high', 'Privileged container', 'CWE-250', 'T1611', 'privileged: true gives the '
          'container full access to the host kernel and devices.', 'Remove privileged: true; Vaultwarden needs no '
          'extra privileges.'),
    _rule('OWX-067', 'container', 'critical', 'Docker socket mounted into a Vaultwarden-stack container', 'CWE-250',
          'T1611', 'Access to /var/run/docker.sock is equivalent to root on the host.', 'Remove the docker.sock '
          'mount (or use a read-only socket proxy for Traefik / watchtower).'),
    _rule('OWX-068', 'container', 'low', 'Container runs as root (no user:)', 'CWE-250', 'T1611', 'The process '
          'runs as uid 0 inside the container.', 'Set user: "1000:1000" (and chown the data dir) and ROCKET_PORT '
          '>= 1024.'),
    _rule('OWX-069', 'container', 'low', 'No no-new-privileges / read_only hardening', 'CWE-250', 'T1611',
          'security_opt no-new-privileges and a read-only root filesystem are not configured.', 'Add '
          'security_opt: ["no-new-privileges:true"], read_only: true and a tmpfs for /tmp.'),
    _rule('OWX-070', 'container', 'medium', 'Host network mode', 'CWE-668', 'T1190', 'network_mode: host bypasses '
          'Docker network isolation and publishes every listener.', 'Use a bridge network and publish only the '
          'needed port on 127.0.0.1.'),
    _rule('OWX-071', 'container', 'high', 'Dangerous Linux capabilities added', 'CWE-250', 'T1611', 'cap_add '
          'grants capabilities such as SYS_ADMIN / NET_ADMIN / ALL.', 'Remove cap_add; add cap_drop: [ALL] if '
          'possible.'),
    # ── Reverse proxy ─────────────────────────────────────────
    _rule('OWX-072', 'proxy', 'medium', '/admin reachable through the reverse proxy without restriction', 'CWE-284',
          'T1190', 'The admin panel is enabled and the proxy forwards /admin from anywhere; it is then protected '
          'only by the token and rate limit.', 'Restrict /admin (nginx: location /admin { allow 10.0.0.0/8; deny '
          'all; } — Caddy: @admin path /admin* + not remote_ip ... → respond 403) or add proxy authentication.'),
    _rule('OWX-073', 'proxy', 'high', 'Reverse proxy serves Vaultwarden over plain HTTP', 'CWE-319', 'T1040', 'A '
          'server/site block proxies to Vaultwarden on HTTP without redirecting to HTTPS.', 'Serve only on 443 '
          'with TLS and redirect port 80 (return 301 https://$host$request_uri;).'),
    _rule('OWX-074', 'proxy', 'low', 'WebSocket upgrade not forwarded (nginx)', 'CWE-16', 'T1562', 'Without '
          'Upgrade/Connection headers, live sync notifications (/notifications/hub) do not work.', 'Add '
          'proxy_http_version 1.1; proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection '
          '$connection_upgrade;'),
    _rule('OWX-075', 'proxy', 'medium', 'Legacy TLS protocols enabled at the proxy', 'CWE-326', 'T1557',
          'ssl_protocols / tls protocols include TLSv1 or TLSv1.1.', 'Use ssl_protocols TLSv1.2 TLSv1.3;'),
    _rule('OWX-076', 'proxy', 'low', 'No HSTS header at the proxy', 'CWE-319', 'T1557', 'Strict-Transport-Security '
          'is not added, allowing SSL-stripping on first visit.', 'nginx: add_header Strict-Transport-Security '
          '"max-age=31536000; includeSubDomains" always; — Caddy: header Strict-Transport-Security '
          '"max-age=31536000;"'),
    _rule('OWX-077', 'proxy', 'medium', 'Proxy disables upstream certificate verification', 'CWE-295', 'T1557',
          'tls_insecure_skip_verify / proxy_ssl_verify off to an HTTPS upstream.', 'Verify the upstream '
          'certificate or use a private network to the backend.'),
    _rule('OWX-078', 'proxy', 'pass', '/admin restricted at the reverse proxy', 'CWE-284', 'T1190', 'An '
          'allow/deny, remote_ip matcher or proxy authentication guards /admin.', '—'),
    # ── Permissions ───────────────────────────────────────────
    _rule('OWX-079', 'perms', 'high', 'Data directory accessible by other users', 'CWE-732', 'T1083', 'The '
          'Vaultwarden data folder is world-readable or writable.', 'chmod 700 the data dir and chown it to the '
          'container uid.'),
    _rule('OWX-080', 'perms', 'critical', 'rsa_key private key readable by other users', 'CWE-732', 'T1552.004',
          'rsa_key.pem signs every login JWT; with it an attacker can mint access tokens for any user.', 'chmod '
          '600 rsa_key.pem (and rsa_key.der) owned by the container user; rotate if exposed.'),
    _rule('OWX-081', 'perms', 'critical', 'db.sqlite3 readable by other users', 'CWE-732', 'T1005', 'The vault '
          'database (encrypted items, KDF hashes, 2FA secrets, org keys, Sends) can be copied for offline cracking.',
          'chmod 600 db.sqlite3* and chmod 700 the data dir.'),
    _rule('OWX-082', 'perms', 'medium', 'db.sqlite3 / rsa_key group-readable', 'CWE-732', 'T1005', 'Group members '
          'can read the database or signing key.', 'Remove group read (chmod 600).'),
    _rule('OWX-083', 'perms', 'high', 'config.json readable by other users', 'CWE-732', 'T1552.001', 'config.json '
          'stores the admin token, SMTP and other secrets set via /admin.', 'chmod 600 config.json.'),
    _rule('OWX-084', 'perms', 'high', 'Environment file with secrets readable by other users', 'CWE-732',
          'T1552.001', 'The .env / vaultwarden.env file contains secrets and is world-readable.', 'chmod 600 the '
          'env file (owned by root or the deploy user).'),
    _rule('OWX-085', 'perms', 'medium', 'Attachments / Sends folder readable by other users', 'CWE-732', 'T1005',
          'Encrypted attachments and Sends can be copied by local users.', 'chmod -R go-rwx attachments/ sends/.'),
    _rule('OWX-086', 'perms', 'medium', 'Configuration file writable by other users', 'CWE-732', 'T1098', 'A '
          'world/group-writable env, compose, config.json or proxy file lets local users re-configure the vault '
          '(e.g. set DISABLE_ADMIN_TOKEN).', 'chmod 640 / 600 and fix ownership.'),
    _rule('OWX-087', 'perms', 'info', 'rsa_key not found in data directory', 'CWE-16', 'T1083', 'No rsa_key.pem '
          'was found; it is generated on first start (fresh install or relocated RSA_KEY_FILENAME).', 'Confirm '
          'the data dir path and that rsa_key is included in backups.'),
    # ── Backups ───────────────────────────────────────────────
    _rule('OWX-088', 'backup', 'low', 'No Vaultwarden backups found', 'CWE-693', 'T1490', 'No database / data-dir '
          'backups or backup sidecar container were found in the audited tree.', 'Back up db.sqlite3 (sqlite3 '
          '.backup / VACUUM INTO), rsa_key*, attachments/, sends/ and config.json regularly, encrypted and '
          'off-host.'),
    _rule('OWX-089', 'backup', 'high', 'Backup file readable by other users', 'CWE-530', 'T1005', 'Backups contain '
          'the full vault database and signing key.', 'chmod 600 backups and store them encrypted.'),
    _rule('OWX-090', 'backup', 'low', 'Backups stored only inside the data directory', 'CWE-693', 'T1490', 'A '
          'backup on the same volume is lost together with the original (disk failure, ransomware).', 'Copy '
          'backups to separate, preferably off-site and immutable storage.'),
    _rule('OWX-091', 'backup', 'low', 'Backups not encrypted', 'CWE-311', 'T1005', 'Backup archives are plain '
          '.sqlite3 / .tar / .gz files.', 'Encrypt backups (age, gpg, restic, borg) before they leave the host.'),
    _rule('OWX-092', 'backup', 'pass', 'Backups present', 'CWE-693', 'T1490', 'Backup files or a backup sidecar '
          'were found.', '—'),
    # ── Hygiene ───────────────────────────────────────────────
    _rule('OWX-093', 'parser', 'low', 'Unknown / misspelled Vaultwarden setting', 'CWE-16', 'T1562', 'A key '
          'resembles a Vaultwarden setting but is misspelled, so the intended hardening is silently not applied.',
          'Fix the spelling.'),
    _rule('OWX-094', 'parser', 'low', 'Setting defined more than once with different values', 'CWE-16', 'T1562',
          'The same key is set in several places; the effective value may differ from what you expect (precedence: '
          'config.json > compose environment > env_file / .env).', 'Keep each setting in exactly one place.'),
    _rule('OWX-095', 'parser', 'medium', 'config.json is not valid JSON', 'CWE-16', 'T1562', 'Vaultwarden refuses '
          'to start or ignores the file.', 'Fix or remove config.json.'),
    _rule('OWX-096', 'parser', 'info', 'Configuration summary', 'CWE-16', 'T1082', 'Parsed configuration overview.',
          '—'),
    _rule('OWX-097', 'parser', 'info', 'Internal check error', 'CWE-16', 'T1082', 'A check raised an unexpected '
          'exception.', 'Report this to owlsec.org.'),
    _rule('OWX-098', 'parser', 'info', 'File could not be read or parsed', 'CWE-16', 'T1082', 'I/O or parse error '
          'reading a configuration file.', 'Check path, syntax and permissions.'),
])

def finding(rule_id: str, detail: str = "", evidence: str = "", file: str = "",
            line: int = 0, severity: Optional[str] = None, title: Optional[str] = None
            ) -> Dict[str, Any]:
    r = RULES.get(rule_id, {"category": "parser", "severity": "info", "title": rule_id,
                            "cwe": "", "mitre": "", "remediation": "", "description": ""})
    sev = severity or r["severity"]
    if sev not in _SEV_PENALTY:
        sev = "info"
    return {
        "rule": rule_id, "category": r["category"], "severity": sev,
        "title": title or r["title"], "detail": detail or r["description"],
        "fix": r["remediation"], "cwe": r["cwe"], "mitre": r["mitre"],
        "evidence": evidence, "file": file, "line": int(line or 0),
    }
