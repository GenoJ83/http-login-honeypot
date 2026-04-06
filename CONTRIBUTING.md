# Contributing

Contributions that strengthen defensive detection coverage, parser accuracy, or honeypot telemetry fidelity are welcome.

## Development Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Required Quality Checks

Run all checks locally before opening a pull request:

```bash
ruff check src/ tests/
mypy src/
PYTHONPATH=. pytest --cov=src --cov-report=term-missing --cov-fail-under=85 tests/
```

## Guidelines

- Keep runtime dependencies at zero (Python standard library) unless discussed in an issue first.
- Every new detection rule, parser branch, or decoy handler must include unit and CLI integration tests.
- Never commit live credentials, offensive payloads targeting real hosts, or non-localhost default bindings.
- Follow Conventional Commits (`feat:`, `fix:`, `test:`, `docs:`, `ci:`).
