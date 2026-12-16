# 🦉 OWardenX

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0c10?style=flat-square"/>
  <img src="https://img.shields.io/badge/Category-OPass-blue?style=flat-square"/>
  <img src="https://img.shields.io/badge/License-Source_by_2027-red?style=flat-square"/>
  <img src="https://img.shields.io/badge/Part%20of-OwlSec%20Toolkit-7b5ea7?style=flat-square"/>
  <img src="https://img.shields.io/badge/Version-1.0-cyan?style=flat-square"/>
</p>

> **OWardenX** — Vaultwarden Deployment Hardening Auditor

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

---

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
- TXT / MD / JSON / CSV / SARIF reports, `--fail-on` exit codes for CI and a built-in `--demo` self-test

---

## ⚙️ Requirements

- **Linux**
- **No Python installation needed** — runs as a standalone executable

---

## 🚀 Usage

```bash
./OWardenX /opt/vaultwarden
./OWardenX --env /etc/vaultwarden.env --data-dir /var/lib/vaultwarden
./OWardenX --compose docker-compose.yml --proxy /etc/nginx/sites-enabled/vault.conf
./OWardenX --root /mnt/image --sarif -o owardenx.sarif --fail-on high
./OWardenX --list-rules
./OWardenX --demo
./OWardenX --help
```

---

## 📦 Part of OwlSec Toolkit

This tool is part of the **OwlSec** suite — a collection of 275+ security and privacy tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Owlsec LLC. All rights reserved — source will be published by 1 January 2027.

*Tools are distributed as pre-built executables until their source is published, by 1 January 2027 at the latest.*

---

## 🔍 Verification & Transparency

This tool is a pre-built executable until its source is published. These files let you see exactly what is inside it,
without the source:

- [`SBOM.cdx.json`](SBOM.cdx.json) — CycloneDX inventory: SHA-256 of this
  binary, bundled CPython version, and every bundled library with its exact
  version and license. Feed it to Grype, Trivy or Dependency-Track to audit
  our dependencies for CVEs yourself.
- [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md) — the full license text
  of every third-party component, extracted from this binary.

**No telemetry, no analytics, no licence check-in.** This tool does not phone
home. Verify that claim yourself:

```bash
sudo strace -f -e trace=network ./OWardenX --help   # watch every network call
firejail --net=none ./OWardenX --help               # deny the network entirely
```

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)
