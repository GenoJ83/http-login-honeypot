"""Time-bounded, auditable security finding waiver registry."""
from __future__ import annotations

import datetime
from dataclasses import dataclass


@dataclass(frozen=True)
class SecurityWaiver:
    fingerprint: str
    reason: str
    approved_by: str
    expires_on: str  # YYYY-MM-DD

    def is_active(self, today: datetime.date | None = None) -> bool:
        ref = today or datetime.date.today()
        return datetime.date.fromisoformat(self.expires_on) >= ref


class WaiverRegistry:
    def __init__(self, waivers: list[SecurityWaiver]) -> None:
        self._by_fp = {w.fingerprint: w for w in waivers}

    def partition(
        self,
        fingerprints: list[str],
        today: datetime.date | None = None,
    ) -> dict[str, list[str]]:
        active: list[str] = []
        waived: list[str] = []
        expired: list[str] = []
        for fp in fingerprints:
            w = self._by_fp.get(fp)
            if w is None:
                active.append(fp)
            elif w.is_active(today=today):
                waived.append(fp)
            else:
                expired.append(fp)
                active.append(fp)
        return {"active": active, "waived": waived, "expired_waivers": expired}
