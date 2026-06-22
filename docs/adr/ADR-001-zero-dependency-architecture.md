# ADR-001: Zero-Dependency Python Standard Library Runtime

## Status
Accepted

## Context
Security tools and deception sensors frequently run inside stripped-down incident-response containers, bastion hosts, or air-gapped CI runners where compiling third-party C extensions or pulling large dependency trees introduces supply-chain risk.

## Decision
Implement `http-login-honeypot` strictly using the Python 3.10+ standard library with zero required third-party runtime dependencies. Development quality gates (`ruff`, `mypy`, `pytest`, `pytest-cov`) remain isolated under `[project.optional-dependencies].dev`.

## Consequences
- Instant installation via `pip install -e .` in air-gapped environments.
- Minimal CVE surface area for the security tool itself.
