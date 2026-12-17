import math
from datetime import datetime, timedelta
from typing import Callable

from sqlalchemy import and_, func, select

from app.config import settings
from app.db import SessionLocal
from app.models import LogEvent
from app.modules.detection.rules import (
    Finding, _base, intel_findings, observables, signature_findings,
)
from app.modules.threat_intel.indicators import find_indicators


def _window_start(end: datetime) -> datetime:
    return end - timedelta(minutes=settings.DETECTION_WINDOW_MINUTES)


def _latest_by_ip(events: list[LogEvent], predicate: Callable[[LogEvent], bool]) -> list[tuple[str, LogEvent]]:
    """The latest event per source IP among those matching the predicate."""
    latest: dict[str, LogEvent] = {}
    for e in events:
        if not e.sourceIp or not predicate(e):
            continue
        current = latest.get(e.sourceIp)
        if current is None or e.timestamp > current.timestamp:
            latest[e.sourceIp] = e
    return list(latest.items())


def _is_auth(e: LogEvent, outcome: str) -> bool:
    return e.eventType == "authentication" and e.outcome == outcome


def _failed_logins(ip: str, end: datetime):
    return and_(
        LogEvent.sourceIp == ip, LogEvent.eventType == "authentication", LogEvent.outcome == "failure",
        LogEvent.timestamp >= _window_start(end), LogEvent.timestamp <= end,
    )


def _round_half_up(x: float) -> int:
    return math.floor(x + 0.5)


async def _correlation_findings(events: list[LogEvent]) -> list[Finding]:
    """Rules that correlate several events over a time window."""
    findings: list[Finding] = []
    window = settings.DETECTION_WINDOW_MINUTES

    async with SessionLocal() as session:
        for ip, event in _latest_by_ip(events, lambda e: _is_auth(e, "failure")):
            matches = (await session.execute(
                select(LogEvent.id, LogEvent.username).where(_failed_logins(ip, event.timestamp)).limit(500)
            )).all()
            if len(matches) < settings.BRUTE_FORCE_THRESHOLD:
                continue
            accounts = len({m.username for m in matches if m.username})
            findings.append(Finding(
                **{**_base(event), "event_ids": [m.id for m in matches]},
                rule_id="BRUTE_FORCE",
                key=f"BRUTE_FORCE:{ip}",
                title=f"{'Password spraying' if accounts > 3 else 'Brute-force login attempts'} from {ip}",
                description=f"{len(matches)}{'+' if len(matches) == 500 else ''} failed logins against {accounts} account(s) within {window} minutes",
                severity="HIGH",
                mitre_tactic="Credential Access",
                mitre_technique="T1110",
            ))

        # Every account that logged in matters here, not only the latest login per address.
        logins: dict[str, LogEvent] = {}
        for e in events:
            if e.sourceIp and _is_auth(e, "success"):
                logins[f"{e.sourceIp}|{e.username if e.username is not None else ''}"] = e
        for event in logins.values():
            ip = event.sourceIp
            failures = (await session.execute(
                select(func.count()).select_from(LogEvent).where(_failed_logins(ip, event.timestamp))
            )).scalar_one()
            if failures < settings.BRUTE_FORCE_THRESHOLD:
                continue
            user = event.username if event.username is not None else ""
            findings.append(Finding(
                **_base(event),
                rule_id="BRUTE_FORCE_SUCCESS",
                key=f"BRUTE_FORCE_SUCCESS:{ip}:{user}",
                title=f"Successful login after brute force: {event.username if event.username is not None else 'unknown user'} from {ip}",
                description=f"Login succeeded after {failures} failures. Treat the account as compromised until verified.",
                severity="CRITICAL",
                mitre_tactic="Initial Access",
                mitre_technique="T1078",
            ))

        def probes(e: LogEvent) -> bool:
            return e.eventType in ("network_connection", "firewall") and e.destinationPort is not None

        for ip, event in _latest_by_ip(events, probes):
            ports = (await session.execute(
                select(LogEvent.id).distinct(LogEvent.destinationPort).where(
                    LogEvent.sourceIp == ip,
                    LogEvent.eventType.in_(["network_connection", "firewall"]),
                    LogEvent.destinationPort.is_not(None),
                    LogEvent.timestamp >= _window_start(event.timestamp),
                    LogEvent.timestamp <= event.timestamp,
                ).limit(1000)
            )).scalars().all()
            if len(ports) < settings.PORT_SCAN_THRESHOLD:
                continue
            findings.append(Finding(
                **{**_base(event), "event_ids": list(ports)},
                rule_id="PORT_SCAN",
                key=f"PORT_SCAN:{ip}",
                title=f"Port scan from {ip}",
                description=f"{len(ports)} distinct destination ports within {window} minutes",
                severity="MEDIUM",
                mitre_tactic="Discovery",
                mitre_technique="T1046",
            ))

        # Exfiltration: total outbound volume per host or source over the window.
        origins: dict[str, LogEvent] = {}
        for e in events:
            ident = e.hostname if e.hostname is not None else e.sourceIp
            if ident and e.bytesOut is not None and (ident not in origins or e.timestamp > origins[ident].timestamp):
                origins[ident] = e
        for ident, event in origins.items():
            who = LogEvent.hostname == event.hostname if event.hostname else LogEvent.sourceIp == event.sourceIp
            total = int((await session.execute(
                select(func.coalesce(func.sum(LogEvent.bytesOut), 0)).where(
                    who, LogEvent.timestamp >= _window_start(event.timestamp), LogEvent.timestamp <= event.timestamp)
            )).scalar_one() or 0)
            if total < settings.EXFIL_BYTES_THRESHOLD:
                continue
            findings.append(Finding(
                **_base(event),
                rule_id="DATA_EXFILTRATION",
                key=f"DATA_EXFILTRATION:{ident}",
                title=f"Unusually large outbound transfer from {ident}",
                description=f"{_round_half_up(total / 1e6)} MB sent within {window} minutes",
                severity="HIGH",
                mitre_tactic="Exfiltration",
                mitre_technique="T1048",
            ))
    return findings


async def detect(events: list[LogEvent]) -> list[Finding]:
    observed = list(dict.fromkeys(v for e in events for v in observables(e)))
    indicators = await find_indicators(observed)
    findings: list[Finding] = []
    for e in events:
        findings.extend(signature_findings(e))
        findings.extend(intel_findings(e, indicators))
    findings.extend(await _correlation_findings(events))
    return findings
