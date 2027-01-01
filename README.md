<h1 align="center">🦉 OWardenX</h1>

<p align="center"><b>Vaultwarden Deployment Hardening Auditor</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OPass-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OPass"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 2.0.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OWardenX/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

## 📌 Overview

OWardenX is an offline, read-only hardening auditor for Vaultwarden deployments. Point it at a deployment directory, let it discover deployments on the host, or audit an offline image with `--root`. It reads the `.env` / `vaultwarden.env` files, docker-compose services, the data-dir `config.json` and the nginx or Caddy reverse-proxy configuration, then checks them against a catalogue of 98 rules covering the admin panel, signups, transport security, SMTP, authentication, logging, the database, SSRF protection, containers, file permissions and backups. Every finding carries a severity, a CWE and a MITRE ATT&CK mapping.

---

## ✨ Features

- Auto-discovery of Vaultwarden deployments in a directory, on this host (`--scan`) or inside an offline image (`--root`)
- Reads `.env` files, docker-compose, the data-dir `config.json` and nginx / Caddy reverse-proxy configs
- Admin-panel checks: missing or plaintext `ADMIN_TOKEN`, placeholder tokens, weak Argon2 parameters and `$` escaping in compose
- Signup, invitation, TLS / `DOMAIN`, SMTP, 2FA, logging, database and SSRF rules, plus file-permission and backup checks
- 98 rules with severity, CWE and ATT&CK mapping; secrets are masked unless `--show-secrets` is given
- `--list-rules`, `--explain RULE` and hardened `--template` output for env, compose, nginx and Caddy
- **Baseline & drift** — save a baseline of findings (`--baseline-save`), diff a later audit against it (`--baseline`), and fail CI when new findings appear (`--fail-on-new`)
- TXT / MD / JSON / CSV / SARIF reports, `--fail-on` exit codes for CI and a built-in `--demo` self-test

---

## ⚙️ Requirements

- **Linux**
- **Python 3.8+**, standard library only

## 📥 Install

```bash
git clone https://github.com/owlsecx/OWardenX.git
cd OWardenX
pip install .          # installs the `OWardenX` command
# or run it without installing:
python3 -m owardenx
```

## 🚀 Usage

```bash
OWardenX /opt/vaultwarden
OWardenX --env /etc/vaultwarden.env --data-dir /var/lib/vaultwarden
OWardenX --compose docker-compose.yml --proxy /etc/nginx/sites-enabled/vault.conf
OWardenX --root /mnt/image --sarif -o owardenx.sarif --fail-on high
OWardenX /opt/vaultwarden --baseline-save baseline.json              # save a baseline
OWardenX /opt/vaultwarden --baseline baseline.json --fail-on-new     # diff & gate CI
OWardenX --list-rules
OWardenX --demo
OWardenX --help

# without installing:
python3 -m owardenx --help
```

## 🗂️ Project layout

A Python package (`owardenx/`): `audit`, `checks_admin`, `checks_backups`, `checks_compose`, `checks_database`, `checks_domain`, `checks_hygiene`, `checks_icons`, `checks_kdf`, `checks_logging`, `checks_permissions`, `checks_proxy`, `checks_secrets`, `checks_signups`, `checks_smtp`, `cli`, `config`, `constants`, `demo`, `deps`, `discovery`, `entry_point`, `export`, `finding_model`, `interactive`, `knowledge`, `menu`, `model`, `parsers`, `paths`, `render`, `rules`, `save`, `templates`, `ui`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OWardenX/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
