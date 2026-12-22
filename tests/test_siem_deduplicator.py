"""Unit tests for sliding-window AlertDeduplicator."""
from __future__ import annotations

import pytest

from src.siem.deduplicator import AlertDeduplicator


def test_deduplicator_suppresses_within_window_and_resets_after() -> None:
    dedup = AlertDeduplicator(window_seconds=60.0)
    d1 = dedup.evaluate("R1", "198.51.100.5", 1000.0)
    assert d1.emit is True and d1.suppressed_since_last_emit == 0

    d2 = dedup.evaluate("R1", "198.51.100.5", 1020.0)
    d3 = dedup.evaluate("R1", "198.51.100.5", 1045.0)
    assert d2.emit is False and d3.emit is False
    assert dedup.total_suppressed() == 2

    d4 = dedup.evaluate("R1", "198.51.100.5", 1065.0)
    assert d4.emit is True and d4.suppressed_since_last_emit == 2

    with pytest.raises(ValueError):
        AlertDeduplicator(window_seconds=0.0)
