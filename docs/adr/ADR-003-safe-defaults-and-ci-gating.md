# ADR-003: Safe Defaults, Waiver Governance, and CI Exit Gating

## Status
Accepted

## Context
Unchecked false positives cause alert fatigue while overly permissive defaults risk exposing sensors or silently passing security regressions.

## Decision
1. Bind any network listeners strictly to `127.0.0.1` by default.
2. Provide time-bounded, auditable waivers (`src/policy/waivers.py`) and SHA-256 baseline diffing (`src/policy/baseline_gate.py`) so teams gate CI on net-new regressions cleanly.
3. Enforce `ruff`, strict `mypy --disallow-untyped-defs`, and `pytest --cov-fail-under=85` across Python 3.10–3.12 in GitHub Actions.
