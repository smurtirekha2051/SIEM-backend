import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Optional
from urllib.parse import unquote

from app.models import Indicator, LogEvent


@dataclass
class Finding:
    rule_id: str
    key: str  # identifies "the same problem", so repeats merge into one open alert
    title: str
    description: str
    severity: str
    mitre_tactic: str
    mitre_technique: str
    event_ids: list[str]
    seen_at: datetime
    source_ip: Optional[str] = None
    hostname: Optional[str] = None
    username: Optional[str] = None


def origin(e: LogEvent) -> str:
    for v in (e.sourceIp, e.hostname, e.username):  # JS `??`: only null/undefined fall through
        if v is not None:
            return v
    return "unknown"


def _base(e: LogEvent) -> dict[str, Any]:
    return {"source_ip": e.sourceIp, "hostname": e.hostname, "username": e.username,
            "event_ids": [e.id], "seen_at": e.timestamp}


def _meta(e: LogEvent) -> dict:
    return e.metadata_ if isinstance(e.metadata_, dict) else {}


def _meta_string(e: LogEvent, key: str) -> str:
    value = _meta(e).get(key)
    return value if isinstance(value, str) else ""


def _safe_decode(value: str) -> str:
    """decodeURIComponent semantics: any malformed escape leaves the whole value untouched."""
    text = value.replace("+", " ")
    if re.search(r"%(?![0-9a-fA-F]{2})", text):
        return value
    try:
        return unquote(text, errors="strict")
    except UnicodeDecodeError:
        return value


_NL = r"[^\n\r\u2028\u2029]"  # JavaScript's `.` does not match line terminators

# Patterns use bounded repetition only: log content is attacker-controlled (ReDoS).
SIGNATURES = [
    {
        "ruleId": "SQL_INJECTION", "title": "SQL injection attempt", "technique": "T1190",
        "pattern": re.compile(
            rf"\bunion\b{_NL}{{0,40}}\bselect\b|'\s{{0,5}}or\s{{1,5}}'?[0-9]{{1,5}}'?\s{{0,5}}=\s{{0,5}}'?[0-9]"
            r"|;\s{0,5}drop\s{1,5}table\b|\b(sleep|pg_sleep|benchmark)\s{0,3}\(", re.I),
    },
    {
        "ruleId": "XSS", "title": "Cross-site scripting attempt", "technique": "T1190",
        "pattern": re.compile(r"<script\b|javascript:|<[a-z]{1,10}\b[^>]{0,100}\bon(error|load|mouseover)\s{0,3}=", re.I),
    },
    {
        "ruleId": "PATH_TRAVERSAL", "title": "Path traversal attempt", "technique": "T1190",
        "pattern": re.compile(r"(\.\.[/\\]){2}|/etc/(passwd|shadow)\b", re.I),
    },
    {
        "ruleId": "COMMAND_INJECTION", "title": "Command injection or reverse shell pattern", "technique": "T1059",
        "pattern": re.compile(
            rf"[;|&]\s{{0,5}}(cat|wget|curl|nc|bash|sh)\s{{1,5}}[-/]|/dev/tcp/|\bpowershell\b{_NL}{{0,60}}\s-enc", re.I),
    },
]


def signature_findings(event: LogEvent) -> list[Finding]:
    """Rules that need only the event itself."""
    findings: list[Finding] = []
    text = _safe_decode(
        " ".join([event.message, *(_meta_string(event, k) for k in ("url", "query", "command", "userAgent"))])[:8000]
    )

    for s in SIGNATURES:
        if not s["pattern"].search(text):
            continue
        findings.append(Finding(
            **_base(event),
            rule_id=s["ruleId"],
            key=f"{s['ruleId']}:{origin(event)}",
            title=f"{s['title']} from {origin(event)}",
            description=event.message[:500],
            severity="CRITICAL" if event.outcome == "success" else "HIGH",
            mitre_tactic="Execution" if s["technique"] == "T1059" else "Initial Access",
            mitre_technique=s["technique"],
        ))

    def simple(rule_id: str, title: str, severity: str, tactic: str, technique: str) -> None:
        where = event.hostname if event.hostname is not None else origin(event)
        findings.append(Finding(
            **_base(event), rule_id=rule_id, key=f"{rule_id}:{where}", title=f"{title} on {where}",
            description=event.message[:500], severity=severity, mitre_tactic=tactic, mitre_technique=technique,
        ))

    if event.eventType == "malware_detected":
        simple("MALWARE", "Malware detected", "MEDIUM" if event.outcome == "blocked" else "CRITICAL", "Execution", "T1204")
    if event.eventType == "privilege_escalation":
        simple("PRIVILEGE_ESCALATION", "Privilege escalation", "HIGH", "Privilege Escalation", "T1068")
    return findings


def observables(event: LogEvent) -> list[str]:
    """Values in an event that can be compared with threat intelligence."""
    values = [
        event.sourceIp,
        event.destinationIp,
        _meta_string(event, "domain").lower(),
        _meta_string(event, "url"),
        _meta_string(event, "fileHash").lower(),
        _meta_string(event, "email").lower(),
    ]
    return [v for v in values if v]


def intel_findings(event: LogEvent, indicators: list[Indicator]) -> list[Finding]:
    values = set(observables(event))
    out = []
    for i in indicators:
        if i.value not in values:
            continue
        where = event.hostname if event.hostname is not None else origin(event)
        out.append(Finding(
            **_base(event),
            rule_id="THREAT_INTEL_MATCH",
            key=f"THREAT_INTEL_MATCH:{i.id}:{where}",
            title=f"Known malicious {i.type.lower()} observed: {i.value[:100]}",
            description=i.description if i.description is not None else f"Matched indicator from {i.source} (confidence {i.confidence})",
            severity=i.severity,
            mitre_tactic="Command and Control",
            mitre_technique="T1071",
        ))
    return out
