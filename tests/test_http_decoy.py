"""Comprehensive unit, live localhost HTTP server, and CLI tests for http-login-honeypot."""
from __future__ import annotations

import json
import subprocess
import sys
import urllib.error
import urllib.request

from src.core.classifier import HttpProbeEvent, classify_http_probe
from src.decoy.server import HttpDecoyServer
from src.engine.analyzer import HttpProbeAnalyzer


def test_classifier_flags_sqli_xss_traversal_and_secret_paths():
    tags, sev, score = classify_http_probe("/.env", "q=../../etc/passwd", "id=1 OR 1=1", "sqlmap/1.8")
    assert sev == "CRITICAL" and score >= 90
    assert "SQLI_PROBE (T1190)" in tags
    assert "PATH_TRAVERSAL (T1083)" in tags
    assert "SENSITIVE_FILE_HARVEST (T1552)" in tags

    ev = HttpProbeEvent("2026-12-20T00:00:00Z", "198.51.100.5", "GET", "/.env", "", "nuclei", "", tags, sev, score)
    assert ev.to_cef().startswith("CEF:0|RoadwiseSec|HttpLoginHoneypot|1.0.0|")


def test_live_http_decoy_server_captures_and_persists_probes(tmp_path):
    log_path = tmp_path / "http.jsonl"
    srv = HttpDecoyServer(host="127.0.0.1", port=0, log_path=log_path)
    port = srv.start_background()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/.env", timeout=3) as r:
            assert b"CANARY_TRAP_ID" in r.read()
        req = urllib.request.Request(f"http://127.0.0.1:{port}/api/v1/auth", data=b"u=admin' OR 1=1--", method="POST")
        try:
            urllib.request.urlopen(req, timeout=3)
        except urllib.error.HTTPError as e:
            assert e.code == 401
    finally:
        srv.stop()

    assert len(srv.captured_events) == 2
    loaded = HttpProbeAnalyzer.load_jsonl(log_path)
    rep = HttpProbeAnalyzer.analyze(loaded)
    assert rep["total_requests"] == 2
    assert "SQLI_PROBE (T1190)" in rep["attack_tag_counts"]


def test_http_decoy_cli_analyze_and_simulate():
    p_json = subprocess.run(
        [sys.executable, "-m", "src.cli", "analyze", "--input", "examples/sample_http_probes.jsonl", "--json"],
        capture_output=True, text=True, check=True,
    )
    assert json.loads(p_json.stdout)["unique_ips"] == 2

    p_cef = subprocess.run(
        [sys.executable, "-m", "src.cli", "analyze", "--input", "examples/sample_http_probes.jsonl", "--format", "cef"],
        capture_output=True, text=True, check=True,
    )
    assert p_cef.stdout.count("CEF:0|") == 3

    p_sim = subprocess.run(
        [sys.executable, "-m", "src.cli", "simulate", "--json"],
        capture_output=True, text=True, check=True,
    )
    assert json.loads(p_sim.stdout)["captured_count"] == 3


def test_http_cli_inprocess_coverage(tmp_path):
    from src.cli import main as cli_main

    assert cli_main(["analyze", "--input", "examples/sample_http_probes.jsonl"]) == 0
    assert cli_main(["analyze", "--input", "examples/sample_http_probes.jsonl", "--json"]) == 0
    assert cli_main(["analyze", "--input", "examples/sample_http_probes.jsonl", "--format", "cef"]) == 0
    assert cli_main(["simulate"]) == 0
    assert cli_main(["simulate", "--json"]) == 0
    assert cli_main(["serve", "--host", "127.0.0.1", "--port", "0", "--log", str(tmp_path / "h.jsonl"), "--duration", "0.05"]) == 0
