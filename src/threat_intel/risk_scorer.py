"""Asset-criticality and recency-aware composite security risk scorer."""
from __future__ import annotations

import math
from dataclasses import dataclass

BASE_SEVERITY = {"LOW": 20.0, "MEDIUM": 45.0, "HIGH": 72.0, "CRITICAL": 92.0}
ASSET_MULT = {"DEV": 0.75, "STAGING": 0.9, "PROD": 1.15, "CROWN_JEWEL": 1.3}


@dataclass(frozen=True)
class RiskVerdict:
    score: int
    priority: str  # P1, P2, P3, P4
    sla_minutes: int


class CompositeRiskScorer:
    """Computes priority score (0-100) and SOC response SLA from severity, asset tier, and age."""

    def score(self, severity: str, asset_tier: str = "PROD", age_hours: float = 0.0, repeat_count: int = 1) -> RiskVerdict:
        if age_hours < 0 or repeat_count < 1:
            raise ValueError("age_hours must be >= 0 and repeat_count >= 1")
        base = BASE_SEVERITY.get(severity.upper(), 40.0)
        mult = ASSET_MULT.get(asset_tier.upper(), 1.0)
        decay = math.exp(-0.02 * age_hours)
        repeat_bonus = min(15.0, math.log2(repeat_count) * 5.0)
        raw = min(100.0, max(1.0, (base * mult * decay) + repeat_bonus))
        val = int(round(raw))
        if val >= 85:
            return RiskVerdict(val, "P1", 15)
        if val >= 65:
            return RiskVerdict(val, "P2", 60)
        if val >= 40:
            return RiskVerdict(val, "P3", 240)
        return RiskVerdict(val, "P4", 1440)
