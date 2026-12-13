"""Unit tests for domain playbooks and benchmark smoke verification."""
from __future__ import annotations

from benchmarks.bench_engine import run_benchmark
from src.remediation.playbooks import lookup_playbook, render_markdown_brief


def test_playbook_lookup_and_markdown_brief() -> None:
    step = lookup_playbook('T1190')
    assert step.technique_id == 'T1190'
    fallback = lookup_playbook("T9999")
    assert fallback.title == "Standard SOC Triage"
    md = render_markdown_brief("Lab Exercise", ['T1190', "T9999"])
    assert "# Incident Response Brief:" in md
    assert 'T1190' in md


def test_benchmark_runs_within_budget() -> None:
    metrics = run_benchmark(iterations=15)
    assert metrics["iterations"] == 15.0
    assert metrics["ops_per_sec"] > 10.0
