

#!/usr/bin/env python3
# ============================================================
#     OWardenX — Vaultwarden Deployment Hardening Auditor
#   Admin Token | Signups | TLS | SMTP | KDF | Rate Limits
#  Icons/SSRF | Compose | Reverse Proxy | Perms | Backups
#
#   Author  : khaled.s.haddad
#   Website : owlsec.org
#   Version : 2.0.0  — Professional Edition
#   License : GPL-3.0
#   Python  : 3.8+
#
#   Changelog v1.0
#   ─────────────────────────────────────────────────────────
#   [NEW]  Parsers: .env, docker-compose, data-dir config.json
#   [NEW]  Admin token (plaintext / Argon2 PHC / "$$" trap),
#          signups, TLS, SMTP, KDF, rate limits, IP_HEADER,
#          DATABASE_URL, icon / outbound SSRF guards
#   [NEW]  nginx / Caddy hints, data-dir perms, backups
#   [NEW]  Score + grade A+…F, CWE + MITRE ATT&CK per rule
#   [NEW]  TXT / MD / JSON / CSV / SARIF, --demo, --fail-on
#
#   Safety: never executes commands, never opens network
#   connections, never modifies audited files.
# ============================================================

from __future__ import annotations

import argparse
import concurrent.futures as cf
import csv
import difflib
import io
import ipaddress
import json
import os
import re
import shutil
import stat
import sys
import tempfile
import textwrap
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import parse_qs, unquote, urlsplit
