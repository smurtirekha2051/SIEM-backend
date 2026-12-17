from typing import Optional

from sqlalchemy import select

from app.common.errors import not_found
from app.config import settings
from app.db import SessionLocal, session_scope
from app.models import AiAnalysis, Alert, AlertEvent, Incident, LogEvent
from app.modules.ai.gemini import analyse
from app.realtime.socket import emit


def evidence_event(e: LogEvent) -> dict:
    d = e.to_dict()
    for k in ("id", "sourceId", "receivedAt"):
        d.pop(k)
    return d


async def _save(evidence, link: dict, requested_by: Optional[str]) -> AiAnalysis:
    result = await analyse(evidence)
    async with session_scope() as session:
        record = AiAnalysis(**link, requestedById=requested_by, model=settings.GEMINI_MODEL, result=result)
        session.add(record)
        await session.flush()
    await emit("ai:analysis", record)
    return record


async def _alert_events(session, alert_id: str, limit: int) -> list[LogEvent]:
    return list((await session.execute(
        select(LogEvent).join(AlertEvent, AlertEvent.c.B == LogEvent.id).where(AlertEvent.c.A == alert_id)
        .order_by(LogEvent.timestamp.desc()).limit(limit))).scalars().all())


async def analyse_alert(alert_id: str, user_id: Optional[str] = None) -> AiAnalysis:
    async with SessionLocal() as session:
        alert = await session.get(Alert, alert_id)
        if alert is None:
            raise not_found("Alert")
        events = await _alert_events(session, alert_id, 30)
    details = {k: v for k, v in alert.to_dict().items() if k not in ("activeDedupKey", "assigneeId", "incidentId")}
    return await _save({"alert": details, "events": [evidence_event(e) for e in events]}, {"alertId": alert_id}, user_id)


async def analyse_incident(incident_id: str, user_id: Optional[str] = None) -> AiAnalysis:
    async with SessionLocal() as session:
        incident = await session.get(Incident, incident_id)
        if incident is None:
            raise not_found("Incident")
        alerts = (await session.execute(select(Alert).where(Alert.incidentId == incident_id).limit(15))).scalars().all()
        evidence_alerts = []
        for a in alerts:
            events = await _alert_events(session, a.id, 8)
            evidence_alerts.append({"rule": a.ruleId, "title": a.title, "severity": a.severity,
                                    "events": [evidence_event(e) for e in events]})
    evidence = {"incident": {"title": incident.title, "description": incident.description, "severity": incident.severity},
                "alerts": evidence_alerts}
    return await _save(evidence, {"incidentId": incident_id}, user_id)


async def analyse_events(log_ids: list[str], user_id: Optional[str] = None) -> AiAnalysis:
    async with SessionLocal() as session:
        events = (await session.execute(select(LogEvent).where(LogEvent.id.in_(log_ids)))).scalars().all()
    if not events:
        raise not_found("Log events")
    return await _save({"events": [evidence_event(e) for e in events]}, {}, user_id)
