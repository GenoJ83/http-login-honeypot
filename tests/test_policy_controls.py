"""Unit tests for expiring security waivers and baseline regression gating."""
from __future__ import annotations

import datetime

from src.policy.baseline_gate import compare_against_baseline, finding_fingerprint
from src.policy.waivers import SecurityWaiver, WaiverRegistry


def test_waiver_expiry_and_baseline_diff_gate() -> None:
    fp1 = finding_fingerprint("R1", "svc-a", "msg-1")
    fp2 = finding_fingerprint("R2", "svc-b", "msg-2")
    fp3 = finding_fingerprint("R3", "svc-c", "msg-3")

    reg = WaiverRegistry([
        SecurityWaiver(fp1, "Legacy exception", "sec-lead", "2027-06-01"),
        SecurityWaiver(fp2, "Expired exception", "sec-lead", "2026-01-01"),
    ])
    res = reg.partition([fp1, fp2, fp3], today=datetime.date(2026, 12, 22))
    assert res["waived"] == [fp1]
    assert res["expired_waivers"] == [fp2]
    assert set(res["active"]) == {fp2, fp3}

    diff = compare_against_baseline({fp1, fp2}, {fp2, fp3})
    assert diff.has_regressions is True
    assert diff.new_findings == [fp3]
    assert diff.resolved_findings == [fp1]
    assert diff.persisting_findings == [fp2]
