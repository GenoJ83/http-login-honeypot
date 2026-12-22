"""HTTP honeypot telemetry analyzer summarizing attack categories and high-risk actors."""
from __future__ import annotations

import json
import pathlib
from collections import Counter, defaultdict
from typing import Any

from src.core.classifier import HttpProbeEvent


class HttpProbeAnalyzer:
    @staticmethod
    def load_jsonl(path: str | pathlib.Path) -> list[HttpProbeEvent]:
        out: list[HttpProbeEvent] = []
        for line in pathlib.Path(path).read_text(encoding="utf-8").splitlines():
            s = line.strip()
            if s:
                out.append(HttpProbeEvent.from_dict(json.loads(s)))
        return out

    @staticmethod
    def analyze(events: list[HttpProbeEvent]) -> dict[str, Any]:
        by_ip: dict[str, list[HttpProbeEvent]] = defaultdict(list)
        tag_counts: Counter[str] = Counter()
        path_counts: Counter[str] = Counter()
        for ev in events:
            by_ip[ev.source_ip].append(ev)
            path_counts[ev.path] += 1
            for t in ev.tags:
                tag_counts[t] += 1

        actors: list[dict[str, Any]] = []
        for ip, evs in sorted(by_ip.items(), key=lambda kv: max(e.risk_score for e in kv[1]), reverse=True):
            max_score = max(e.risk_score for e in evs)
            all_tags = sorted({t for e in evs for t in e.tags})
            sev = "CRITICAL" if max_score >= 75 else ("HIGH" if max_score >= 50 else ("MEDIUM" if max_score >= 25 else "LOW"))
            actors.append({
                "source_ip": ip,
                "request_count": len(evs),
                "max_risk_score": max_score,
                "severity": sev,
                "observed_tags": all_tags,
            })

        return {
            "total_requests": len(events),
            "unique_ips": len(by_ip),
            "top_paths": path_counts.most_common(5),
            "attack_tag_counts": dict(tag_counts.most_common()),
            "actors": actors,
        }
