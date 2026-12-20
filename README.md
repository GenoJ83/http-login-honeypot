# HTTP Web-Admin & API Login Honeypot

[![CI](https://github.com/GenoJ83/http-login-honeypot/actions/workflows/ci.yml/badge.svg)](https://github.com/GenoJ83/http-login-honeypot/actions)
[![Release](https://img.shields.io/badge/release-v1.0.0-brightgreen)](https://github.com/GenoJ83/http-login-honeypot/releases/tag/v1.0.0)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%20|%203.11%20|%203.12-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

A **zero-dependency HTTP web-admin & API deception honeypot** that exposes realistic decoy traps (`/admin`, `/wp-login.php`, `/.env`, `/api/v1/auth`) on an isolated listener (`127.0.0.1` default), classifies **SQLi**, **XSS**, **path traversal**, **sensitive file harvesting**, and **automated scanners**, and outputs SIEM-ready **JSONL** and **CEF** telemetry.

---

## Table of Contents

- [Architecture](#architecture)
- [Installation](#installation)
- [CLI Reference & Quickstart](#cli-reference--quickstart)
- [Captured Threat Report Output](#captured-threat-report-output)
- [Attack Signature Matrix](#attack-signature-matrix)
- [Project Structure](#project-structure)
- [Testing & CI Quality Gates](#testing--ci-quality-gates)
- [Contributing & Security](#contributing--security)

---

## Architecture

```mermaid
flowchart LR
    Scanner["Web Scanner / Exploit Probe"] -->|"GET/POST /admin, /.env, /api/v1/auth"| Server["HttpDecoyServer (127.0.0.1:8088)"]
    Server -->|"Decoy HTML / 401 JSON / Canary .env"| Scanner
    Server --> Classifier["classify_http_probe() (SQLi, XSS, LFI, Scanner)"]
    Classifier --> JSONL["JSONL Log & CEF Feed"]
    JSONL --> Analyzer["HttpProbeAnalyzer (Per-IP Risk Ranking)"]
```

---

## Installation

```bash
git clone https://github.com/GenoJ83/http-login-honeypot.git
cd http-login-honeypot

python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

---

## CLI Reference & Quickstart

```bash
# Analyze captured HTTP honeypot JSONL telemetry
python -m src.cli analyze --input examples/sample_http_probes.jsonl

# Export Common Event Format (CEF) lines for SIEM ingestion
python -m src.cli analyze --input examples/sample_http_probes.jsonl --format cef

# Run self-contained localhost simulation against live decoy server
python -m src.cli simulate

# Run localhost decoy server for 60 seconds
python -m src.cli serve --host 127.0.0.1 --port 8088 --log http_probes.jsonl --duration 60
```

---

## Captured Threat Report Output

```text
HTTP Decoy Threat Report (examples/sample_http_probes.jsonl — 3 probes, 2 IPs)
  [CRITICAL] 198.51.100.88   max_risk= 90 reqs= 2 -> AUTOMATED_WEB_SCANNER (T1595), CREDENTIAL_TRAP_HIT (T1110), SENSITIVE_FILE_HARVEST (T1552), SQLI_PROBE (T1190)
  [HIGH    ] 203.0.113.19    max_risk= 55 reqs= 1 -> CREDENTIAL_TRAP_HIT (T1110), XSS_PROBE (T1059.007)
```

---

## Attack Signature Matrix

| Tag | MITRE ATT&CK | Detection Pattern |
|---|---|---|
| `SQLI_PROBE` | `T1190` | `UNION SELECT`, `OR 1=1`, SQL comment injection, `DROP TABLE` |
| `XSS_PROBE` | `T1059.007` | `<script>`, `javascript:`, `onerror=`, `onload=` |
| `PATH_TRAVERSAL` | `T1083` | `../`, `..\`, `/etc/passwd`, `/proc/self`, `win.ini` |
| `SENSITIVE_FILE_HARVEST` | `T1552` | `/.env`, `/.git/config`, `/wp-config.php`, `/actuator/env` |
| `AUTOMATED_WEB_SCANNER` | `T1595` | `sqlmap`, `nikto`, `nuclei`, `gobuster`, `ffuf`, `wpscan` |
| `CREDENTIAL_TRAP_HIT` | `T1110` | Requests targeting `/wp-login`, `/admin`, `/login`, `/api/v1/auth` |

---

## Project Structure

```text
http-login-honeypot/
├── .github/workflows/ci.yml              # Python 3.10–3.12 matrix (Ruff, Mypy strict, Pytest >=85%)
├── examples/sample_http_probes.jsonl     # Sanitized HTTP probe telemetry fixture
├── src/
│   ├── cli.py                            # `http-decoy` CLI (`serve`, `analyze`, `simulate`)
│   ├── core/classifier.py                # HttpProbeEvent, CEF export & attack classifier
│   ├── decoy/server.py                   # Threaded localhost-safe HTTP decoy server
│   └── engine/analyzer.py                # Per-IP risk scoring & attack tag rollup
├── tests/test_http_decoy.py              # Classifier, live HTTP server & CLI E2E tests
└── pyproject.toml
```

---

## Testing & CI Quality Gates

```bash
ruff check src/ tests/
mypy src/
PYTHONPATH=. pytest --cov=src --cov-report=term-missing --cov-fail-under=85 tests/
```

---

## Contributing & Security

- Contribution guide: [CONTRIBUTING.md](CONTRIBUTING.md)
- Security policy: [SECURITY.md](SECURITY.md)
- License: [MIT License](LICENSE)

---

## Enterprise SIEM, ATT&CK & Policy Governance Modules

In addition to the core CLI, `http-login-honeypot` ships composable defensive modules under `src/`:

- **`src/siem/`**: Elastic Common Schema (`ECS 8.11`), RFC 5424 structured syslog (`format_rfc5424`), and sliding-window `AlertDeduplicator` to suppress scan storms.
- **`src/threat_intel/`**: IPv4/IPv6 `CidrAllowlist`, `classify_ip_scope()`, **MITRE ATT&CK Navigator v4.5** layer JSON generator (`build_attack_layer`), and `CompositeRiskScorer` (`P1`–`P4` SLA routing).
- **`src/policy/`**: Time-bounded auditable `WaiverRegistry` and SHA-256 `BaselineDiffGate` for failing CI only on net-new regressions.
- **`src/remediation/`**: Domain incident-response playbooks (`lookup_playbook`, `render_markdown_brief`).
- **`docs/`**: [STRIDE Threat Model](docs/THREAT_MODEL.md), [ADRs](docs/adr/ADR-001-zero-dependency-architecture.md), and [CHANGELOG.md](CHANGELOG.md).
