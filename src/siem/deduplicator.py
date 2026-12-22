"""Sliding-window security alert deduplicator and storm suppressor."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class DedupeDecision:
    emit: bool
    key: str
    suppressed_since_last_emit: int


class AlertDeduplicator:
    """Suppresses repeated alerts for the same (rule_id, entity) within window_seconds."""

    def __init__(self, window_seconds: float = 300.0) -> None:
        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive")
        self.window_seconds = window_seconds
        self._last_emitted: dict[str, float] = {}
        self._suppressed: dict[str, int] = {}

    def evaluate(self, rule_id: str, entity: str, now_epoch_s: float) -> DedupeDecision:
        key = f"{rule_id}::{entity}"
        prev = self._last_emitted.get(key)
        if prev is not None and (now_epoch_s - prev) < self.window_seconds:
            self._suppressed[key] = self._suppressed.get(key, 0) + 1
            return DedupeDecision(False, key, self._suppressed[key])
        suppressed = self._suppressed.get(key, 0)
        self._last_emitted[key] = now_epoch_s
        self._suppressed[key] = 0
        return DedupeDecision(True, key, suppressed)

    def total_suppressed(self) -> int:
        return sum(self._suppressed.values())
