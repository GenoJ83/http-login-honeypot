"""Domain-specific incident response playbook lookup and Markdown brief renderer for http-login-honeypot."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class PlaybookStep:
    technique_id: str
    title: str
    action: str


PLAYBOOKS: dict[str, PlaybookStep] = {
    'T1190': PlaybookStep('T1190', 'Block SQLi Probing Actor', 'Push WAF rule blocking SQLi payloads from offending CIDR and review upstream DB logs.'),
    'T1552': PlaybookStep('T1552', 'Investigate Sensitive File Harvesting', 'Verify production servers deny access to /.env, /.git, and backup archives.'),
    'T1083': PlaybookStep('T1083', 'Contain Path Traversal Probes', 'Inspect reverse-proxy path normalization and enforce strict static root confinement.'),
}


def lookup_playbook(technique_id: str) -> PlaybookStep:
    tid = technique_id.upper()
    if tid in PLAYBOOKS:
        return PLAYBOOKS[tid]
    return PlaybookStep(tid, "Standard SOC Triage", "Verify source context, collect logs, and escalate to incident response team.")


def render_markdown_brief(title: str, techniques: list[str]) -> str:
    lines = [f"# Incident Response Brief: {title}", "", "## Recommended Containment & Remediation", ""]
    for tid in sorted(set(techniques)):
        step = lookup_playbook(tid)
        lines.append(f"- **{step.technique_id} — {step.title}**: {step.action}")
    return "\n".join(lines) + "\n"
