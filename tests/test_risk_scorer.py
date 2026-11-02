"""Unit tests for CompositeRiskScorer."""
from __future__ import annotations

import pytest

from src.threat_intel.risk_scorer import CompositeRiskScorer


def test_risk_scorer_prioritizes_fresh_crown_jewel_criticals() -> None:
    scorer = CompositeRiskScorer()
    p1 = scorer.score("CRITICAL", asset_tier="CROWN_JEWEL", age_hours=0.5, repeat_count=4)
    p4 = scorer.score("LOW", asset_tier="DEV", age_hours=48.0, repeat_count=1)
    assert p1.priority == "P1" and p1.sla_minutes == 15
    assert p4.priority == "P4" and p4.score < p1.score
    assert scorer.score("HIGH", asset_tier="STAGING").priority in ("P2", "P3")
    with pytest.raises(ValueError):
        scorer.score("HIGH", age_hours=-1.0)
