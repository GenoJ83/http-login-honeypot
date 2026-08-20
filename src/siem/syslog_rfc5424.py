"""RFC 5424 structured syslog frame builder for http-login-honeypot."""
from __future__ import annotations

import datetime

SYSLOG_SEV_MAP = {"CRITICAL": 2, "HIGH": 3, "MEDIUM": 4, "LOW": 6}


def format_rfc5424(
    rule_id: str,
    severity: str,
    message: str,
    hostname: str = "sensor-local",
    facility: int = 10,
    timestamp: str | None = None,
) -> str:
    """Formats a security finding as an RFC 5424 syslog message with structured data."""
    sev_num = SYSLOG_SEV_MAP.get(severity.upper(), 5)
    pri = facility * 8 + sev_num
    ts = timestamp or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    safe_msg = message.replace("\n", " ").strip()
    sd = f'[sec@32473 rule="{rule_id}" severity="{severity.upper()}" category="honeypot_http"]'
    return f"<{pri}>1 {ts} {hostname} http-login-honeypot - {rule_id} {sd} {safe_msg}"
