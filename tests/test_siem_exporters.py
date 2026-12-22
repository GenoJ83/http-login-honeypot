"""Unit tests for ECS 8.x and RFC 5424 syslog exporters."""
from __future__ import annotations

import json

from src.siem.ecs_formatter import render_ecs_ndjson, to_ecs_event
from src.siem.syslog_rfc5424 import format_rfc5424


def test_ecs_event_and_ndjson_rendering() -> None:
    ev = to_ecs_event("RULE-01", "CRITICAL", "Suspicious activity detected", "198.51.100.10")
    assert ev["ecs"]["version"] == "8.11.0"
    assert ev["event"]["module"] == "http-login-honeypot"
    assert ev["event"]["severity"] == 95
    ndjson = render_ecs_ndjson([ev])
    assert json.loads(ndjson.strip())["rule"]["id"] == "RULE-01"
    assert render_ecs_ndjson([]) == ""


def test_rfc5424_syslog_frame_formatting() -> None:
    frame = format_rfc5424("RULE-02", "HIGH", "Alert line\nwith newline", hostname="sec-node-01")
    assert frame.startswith("<83>1 ")
    assert "sec-node-01 http-login-honeypot" in frame
    assert 'rule="RULE-02"' in frame
    assert "\n" not in frame
