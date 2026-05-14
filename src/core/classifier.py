"""HTTP honeypot probe models and defensive attack-pattern classifier."""
from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from typing import Any

SQLI_RE = re.compile(r"(\bunion\s+select\b|\bor\s+1\s*=\s*1\b|--|;\s*drop\s+table\b|'\s*or\s*')", re.IGNORECASE)
XSS_RE = re.compile(r"(<script\b|javascript:|onerror\s*=|onload\s*=)", re.IGNORECASE)
TRAVERSAL_RE = re.compile(r"(\.\./|\.\.\\|/etc/passwd|/proc/self|win\.ini)", re.IGNORECASE)
SECRET_PATH_RE = re.compile(r"(/\.env|/\.git/config|/wp-config\.php|/phpmyadmin|/actuator/env)", re.IGNORECASE)
SCANNER_UA_RE = re.compile(r"(sqlmap|nikto|nuclei|gobuster|ffuf|zgrab|wpscan|dirbuster)", re.IGNORECASE)


def classify_http_probe(path: str, query: str, body: str, user_agent: str) -> tuple[list[str], str, int]:
    """Classifies an HTTP probe into defensive tags, severity, and risk points."""
    blob = f"{path} {query} {body}"
    tags: list[str] = []
    score = 10

    if SQLI_RE.search(blob):
        tags.append("SQLI_PROBE (T1190)")
        score += 40
    if XSS_RE.search(blob):
        tags.append("XSS_PROBE (T1059.007)")
        score += 30
    if TRAVERSAL_RE.search(blob):
        tags.append("PATH_TRAVERSAL (T1083)")
        score += 35
    if SECRET_PATH_RE.search(path):
        tags.append("SENSITIVE_FILE_HARVEST (T1552)")
        score += 35
    if SCANNER_UA_RE.search(user_agent):
        tags.append("AUTOMATED_WEB_SCANNER (T1595)")
        score += 25
    if any(p in path.lower() for p in ("/wp-login", "/admin", "/login", "/api/v1/auth")):
        tags.append("CREDENTIAL_TRAP_HIT (T1110)")
        score += 15

    score = min(100, score)
    severity = "CRITICAL" if score >= 75 else ("HIGH" if score >= 50 else ("MEDIUM" if score >= 25 else "LOW"))
    return (tags or ["GENERIC_HTTP_PROBE"]), severity, score


@dataclass(frozen=True)
class HttpProbeEvent:
    timestamp: str
    source_ip: str
    method: str
    path: str
    query: str
    user_agent: str
    body_preview: str
    tags: list[str]
    severity: str
    risk_score: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_jsonl(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True)

    def to_cef(self) -> str:
        sev_num = {"LOW": 3, "MEDIUM": 5, "HIGH": 8, "CRITICAL": 10}.get(self.severity, 5)
        ua_clean = self.user_agent.replace("|", "_")[:80]
        return (
            f"CEF:0|RoadwiseSec|HttpLoginHoneypot|1.0.0|{self.tags[0]}|"
            f"HTTP Decoy Trap Triggered|{sev_num}|src={self.source_ip} "
            f"requestMethod={self.method} request={self.path} requestClientApplication={ua_clean}"
        )

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> HttpProbeEvent:
        return cls(
            timestamp=str(d["timestamp"]),
            source_ip=str(d["source_ip"]),
            method=str(d["method"]),
            path=str(d["path"]),
            query=str(d.get("query", "")),
            user_agent=str(d.get("user_agent", "")),
            body_preview=str(d.get("body_preview", "")),
            tags=[str(t) for t in d.get("tags", [])],
            severity=str(d.get("severity", "LOW")),
            risk_score=int(d.get("risk_score", 10)),
        )
