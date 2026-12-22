"""Unit tests for CIDR allowlist and IP scope classification."""
from __future__ import annotations

from src.threat_intel.cidr_filter import CidrAllowlist, classify_ip_scope


def test_ip_scope_classification_and_cidr_allowlist() -> None:
    assert classify_ip_scope("127.0.0.1") == "LOOPBACK"
    assert classify_ip_scope("10.20.30.40") == "PRIVATE"
    assert classify_ip_scope("198.51.100.25") == "DOCUMENTATION"
    assert classify_ip_scope("93.184.216.34") == "PUBLIC"
    assert classify_ip_scope("not-an-ip") == "INVALID"

    allow = CidrAllowlist(["10.0.0.0/8", "198.51.100.0/24"])
    assert allow.is_allowed("10.5.6.7") is True
    assert allow.is_allowed("198.51.100.99") is True
    assert allow.is_allowed("203.0.113.1") is False
    assert allow.is_allowed("bad-ip") is False
