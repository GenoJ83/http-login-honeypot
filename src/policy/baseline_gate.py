"""SHA-256 finding fingerprint baseline comparator for CI regression gating."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass


def finding_fingerprint(rule_id: str, entity: str, detail: str) -> str:
    raw = f"{rule_id}|{entity}|{detail}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:16]


@dataclass(frozen=True)
class BaselineDiff:
    new_findings: list[str]
    resolved_findings: list[str]
    persisting_findings: list[str]

    @property
    def has_regressions(self) -> bool:
        return len(self.new_findings) > 0


def compare_against_baseline(baseline_fps: set[str], current_fps: set[str]) -> BaselineDiff:
    return BaselineDiff(
        new_findings=sorted(current_fps - baseline_fps),
        resolved_findings=sorted(baseline_fps - current_fps),
        persisting_findings=sorted(current_fps & baseline_fps),
    )
