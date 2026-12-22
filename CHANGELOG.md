# Changelog

All notable changes to `http-login-honeypot` are documented here.

## [1.0.0] - 2026-12-22

### Added
- Core domain models, zero-dependency parsers, and defensive detection/deception engine.
- Production CLI (`http-decoy`) with table, JSON, and SIEM/SARIF output formats plus CI exit-code gating.
- Elastic Common Schema (ECS 8.x), RFC 5424 Syslog, and sliding-window alert deduplication (`src/siem/`).
- IPv4/IPv6 CIDR allowlist, MITRE ATT&CK Navigator v4.5 layer exporter, and composite risk scorer (`src/threat_intel/`).
- Time-bounded security waivers and SHA-256 baseline regression gate (`src/policy/`).
- Domain incident-response playbooks (`src/remediation/`), throughput micro-benchmarks, STRIDE threat model, and ADRs (`docs/`).
- Python 3.10–3.12 GitHub Actions CI matrix enforcing `ruff`, strict `mypy`, and `pytest --cov >= 85%`.
