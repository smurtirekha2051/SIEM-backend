from typing import Optional

from sqlalchemy import func, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import IntegrityError

from app.common.errors import conflict, not_found
from app.common.serialize import user_summary
from app.common.severity import max_severity
from app.db import SessionLocal, session_scope, utcnow
from app.models import AiAnalysis, Alert, AlertEvent, LogEvent, User
from app.modules.ai.auto_analyze import queue_auto_analysis
from app.modules.detection.rules import Finding
from app.realtime.socket import emit

CLOSED = ["RESOLVED", "FALSE_POSITIVE"]


def merge_findings(findings: list[Finding]) -> list[Finding]:
    """Findings with the same key are one alert: merge them before touching the database."""
    merged: dict[str, Finding] = {}
    for f in findings:
        existing = merged.get(f.key)
        if existing is None:
            merged[f.key] = f
            continue
        existing.severity = max_severity(existing.severity, f.severity)
        existing.event_ids = list(dict.fromkeys([*existing.event_ids, *f.event_ids]))
        existing.seen_at = max(existing.seen_at, f.seen_at)
    return list(merged.values())


async def _connect_events(session, alert_id: str, event_ids: list[str]) -> None:
    for i in range(0, len(event_ids), 5000):
        chunk = event_ids[i:i + 5000]
        await session.execute(
            pg_insert(AlertEvent).values([{"A": alert_id, "B": e} for e in chunk]).on_conflict_do_nothing()
        )


async def _upsert(f: Finding) -> tuple[Alert, bool]:
    async with session_scope() as session:
        existing = (await session.execute(select(Alert).where(Alert.activeDedupKey == f.key))).scalar_one_or_none()
        if existing is not None:
            alert = (await session.execute(
                update(Alert).where(Alert.id == existing.id).values(
                    severity=max_severity(existing.severity, f.severity),
                    description=f.description,
                    lastSeenAt=max(f.seen_at, existing.lastSeenAt),
                ).returning(Alert)
            )).scalar_one()
            await _connect_events(session, alert.id, f.event_ids)
            return alert, False
        alert = Alert(
            ruleId=f.rule_id, title=f.title, description=f.description, severity=f.severity,
            sourceIp=f.source_ip, hostname=f.hostname, username=f.username,
            mitreTactic=f.mitre_tactic, mitreTechnique=f.mitre_technique,
            activeDedupKey=f.key, firstSeenAt=f.seen_at, lastSeenAt=f.seen_at,
        )
        session.add(alert)
        await session.flush()
        await _connect_events(session, alert.id, f.event_ids)
        return alert, True


def _is_unique_violation(err: IntegrityError) -> bool:
    orig = getattr(err, "orig", None)
    return (getattr(orig, "sqlstate", None) or getattr(getattr(orig, "__cause__", None), "sqlstate", None)) == "23505"


async def raise_alerts(findings: list[Finding]) -> list[str]:
    ids: list[str] = []
    for finding in merge_findings(findings):
        try:
            alert, is_new = await _upsert(finding)
        except IntegrityError as err:
            # A concurrent ingest created the same alert first; the retry merges into it.
            if not _is_unique_violation(err):
                raise
            alert, is_new = await _upsert(finding)
        ids.append(alert.id)
        await emit("alert:new" if is_new else "alert:updated", alert)
        if is_new and alert.severity == "CRITICAL":
            queue_auto_analysis(alert.id)
    return ids


async def get_alert(alert_id: str) -> dict:
    async with SessionLocal() as session:
        alert = await session.get(Alert, alert_id)
        if alert is None:
            raise not_found("Alert")
        assignee = await session.get(User, alert.assigneeId) if alert.assigneeId else None
        events = (await session.execute(
            select(LogEvent).join(AlertEvent, AlertEvent.c.B == LogEvent.id)
            .where(AlertEvent.c.A == alert_id).order_by(LogEvent.timestamp.desc()).limit(100)
        )).scalars().all()
        analyses = (await session.execute(
            select(AiAnalysis).where(AiAnalysis.alertId == alert_id).order_by(AiAnalysis.createdAt.desc()).limit(5)
        )).scalars().all()
        count = (await session.execute(
            select(func.count()).select_from(AlertEvent).where(AlertEvent.c.A == alert_id)
        )).scalar_one()
    return {**alert.to_dict(), "assignee": user_summary(assignee), "events": events,
            "analyses": analyses, "_count": {"events": count}}


async def update_alert(alert_id: str, changes: dict) -> Alert:
    async with SessionLocal() as session:
        current = await session.get(Alert, alert_id)
    if current is None:
        raise not_found("Alert")
    if current.status in CLOSED:
        from app.common.errors import conflict as _c
        raise _c("Closed alerts cannot be modified")

    status: Optional[str] = changes.get("status")
    now = utcnow()
    values = dict(changes)
    if status and status != "OPEN" and not current.acknowledgedAt:
        values["acknowledgedAt"] = now
    if status in CLOSED:
        values.update(resolvedAt=now, activeDedupKey=None)
    async with session_scope() as session:
        # Conditional on still being open, so two analysts cannot both close it.
        alert = (await session.execute(
            update(Alert).where(Alert.id == alert_id, Alert.status.notin_(CLOSED)).values(**values).returning(Alert)
        )).scalar_one_or_none()
    if alert is None:
        raise conflict("Alert was closed by someone else")
    await emit("alert:updated", alert)
    return alert
