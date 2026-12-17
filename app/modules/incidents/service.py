from datetime import datetime, timedelta
from typing import Optional

from sqlalchemy import func, select, update

from app.common.auth import AuthUser
from app.common.errors import bad_request, conflict, forbidden, not_found
from app.common.permissions import can
from app.common.serialize import user_summary
from app.db import SessionLocal, session_scope, utcnow
from app.models import AiAnalysis, Alert, Incident, IncidentEvent, User
from app.realtime.socket import emit

SLA_HOURS = {"CRITICAL": 4, "HIGH": 24, "MEDIUM": 72, "LOW": 168, "INFO": 168}
TRANSITIONS = {
    "OPEN": ["INVESTIGATING", "RESOLVED"],
    "INVESTIGATING": ["CONTAINED", "RESOLVED"],
    "CONTAINED": ["INVESTIGATING", "RESOLVED"],
    "RESOLVED": ["INVESTIGATING", "CLOSED"],
    "CLOSED": [],
}


def due_at(severity: str, start: datetime) -> datetime:
    return start + timedelta(hours=SLA_HOURS[severity])


async def get_incident(incident_id: str) -> dict:
    async with SessionLocal() as session:
        incident = await session.get(Incident, incident_id)
        if incident is None:
            raise not_found("Incident")
        assignee = await session.get(User, incident.assigneeId) if incident.assigneeId else None
        creator = await session.get(User, incident.createdById)
        alerts = (await session.execute(
            select(Alert).where(Alert.incidentId == incident_id).order_by(Alert.createdAt.asc()))).scalars().all()
        timeline = (await session.execute(
            select(IncidentEvent, User).join(User, User.id == IncidentEvent.authorId)
            .where(IncidentEvent.incidentId == incident_id).order_by(IncidentEvent.createdAt.asc()))).all()
        analyses = (await session.execute(
            select(AiAnalysis).where(AiAnalysis.incidentId == incident_id)
            .order_by(AiAnalysis.createdAt.desc()).limit(5))).scalars().all()
    return {
        **incident.to_dict(),
        "assignee": user_summary(assignee),
        "createdBy": user_summary(creator),
        "alerts": alerts,
        "timeline": [{**ev.to_dict(), "author": user_summary(author)} for ev, author in timeline],
        "analyses": analyses,
    }


async def _editable(session, incident_id: str) -> Incident:
    # Row lock: serialises concurrent changes to the same incident.
    incident = (await session.execute(
        select(Incident).where(Incident.id == incident_id).with_for_update())).scalar_one_or_none()
    if incident is None:
        raise not_found("Incident")
    if incident.status == "CLOSED":
        raise conflict("Closed incidents cannot be modified")
    return incident


async def _attach_alerts(session, incident_id: str, alert_ids: list[str]) -> None:
    unique = list(dict.fromkeys(alert_ids))
    result = await session.execute(
        update(Alert).where(Alert.id.in_(unique), Alert.incidentId.is_(None)).values(incidentId=incident_id))
    if result.rowcount != len(unique):
        raise conflict("Some alerts do not exist or already belong to an incident")


async def create_incident(user: AuthUser, data: dict, alert_ids: list[str]) -> dict:
    async with session_scope() as session:
        incident = Incident(**data, createdById=user.id, dueAt=due_at(data["severity"], utcnow()))
        session.add(incident)
        await session.flush()
        session.add(IncidentEvent(incidentId=incident.id, authorId=user.id, type="created", message="Incident created"))
        if alert_ids:
            await _attach_alerts(session, incident.id, alert_ids)
    await emit("incident:new", incident)
    return await get_incident(incident.id)


async def update_incident(user: AuthUser, incident_id: str, changes: dict) -> Incident:
    async with session_scope() as session:
        current = await _editable(session, incident_id)
        for key, value in changes.items():
            setattr(current, key, value)
        if changes.get("severity"):
            current.dueAt = due_at(changes["severity"], current.createdAt)
        session.add(IncidentEvent(incidentId=incident_id, authorId=user.id, type="updated",
                                  message=f"Updated: {', '.join(changes)}"))
        await session.flush()
    await emit("incident:updated", current)
    return current


async def change_status(user: AuthUser, incident_id: str, status: str, resolution: Optional[str]) -> Incident:
    if status == "CLOSED" and not can(user.role, "incidents:close"):
        raise forbidden("Only a SOC manager can close")
    async with session_scope() as session:
        current = await _editable(session, incident_id)
        previous = current.status
        if status not in TRANSITIONS[previous]:
            raise conflict(f"Cannot move from {previous} to {status}")
        if status == "RESOLVED" and not resolution:
            raise bad_request("resolution is required to resolve an incident")
        now = utcnow()
        current.status = status
        if status == "RESOLVED":
            current.resolution = resolution
            current.resolvedAt = now
        if status == "CONTAINED":
            current.containedAt = now
        if status == "INVESTIGATING":
            current.resolvedAt = None
        session.add(IncidentEvent(incidentId=incident_id, authorId=user.id, type="status_changed",
                                  message=f"{previous} -> {status}{f': {resolution}' if resolution else ''}"))
        await session.flush()
    await emit("incident:updated", current)
    return current


async def add_comment(user: AuthUser, incident_id: str, message: str) -> dict:
    async with session_scope() as session:
        await _editable(session, incident_id)
        event = IncidentEvent(incidentId=incident_id, authorId=user.id, type="comment", message=message)
        session.add(event)
        await session.flush()
        author = await session.get(User, user.id)
    return {**event.to_dict(), "author": user_summary(author)}


async def link_alerts(user: AuthUser, incident_id: str, alert_ids: list[str]) -> dict:
    async with session_scope() as session:
        await _editable(session, incident_id)
        await _attach_alerts(session, incident_id, alert_ids)
        session.add(IncidentEvent(incidentId=incident_id, authorId=user.id, type="alerts_linked",
                                  message=f"Linked {len(alert_ids)} alert(s)"))
    incident = await get_incident(incident_id)
    await emit("incident:updated", {"id": incident_id, "status": incident["status"], "alertCount": len(incident["alerts"])})
    return incident
