from typing import Annotated, Literal, Optional

from fastapi import Path, Query, Request
from pydantic import Field, model_validator
from sqlalchemy import func, select

from app.common.crud import assert_assignable
from app.common.route import Module
from app.common.schemas import ApiModel, Pagination, Severity, Trimmed, Uuid, page_out, provided
from app.common.serialize import user_summary
from app.db import SessionLocal, utcnow
from app.models import Alert, Incident, User
from app.modules.audit.service import audit
from app.modules.incidents import service

module = Module("/incidents", "Incidents")
IncidentStatus = Literal["OPEN", "INVESTIGATING", "CONTAINED", "RESOLVED", "CLOSED"]
Title = Annotated[str, Trimmed, Field(min_length=5, max_length=200)]
Description = Annotated[str, Trimmed, Field(min_length=1, max_length=5000)]
AlertIds = Annotated[list[Uuid], Field(max_length=100)]


class IncidentsQuery(Pagination):
    status: Optional[IncidentStatus] = None
    severity: Optional[Severity] = None
    assigneeId: Optional[Uuid] = None
    overdue: Optional[Literal["true"]] = None


class CreateIncident(ApiModel):
    title: Title
    description: Description
    severity: Severity
    assigneeId: Optional[Uuid] = None
    alertIds: AlertIds = Field(default_factory=list)


class UpdateIncident(ApiModel):
    title: Title = None  # type: ignore[assignment]
    description: Description = None  # type: ignore[assignment]
    severity: Severity = None  # type: ignore[assignment]
    assigneeId: Optional[Uuid] = None

    @model_validator(mode="after")
    def _something(self):
        if not self.model_fields_set:
            raise ValueError("Nothing to update")
        return self


class StatusBody(ApiModel):
    status: IncidentStatus
    resolution: Optional[Annotated[str, Trimmed, Field(min_length=1, max_length=2000)]] = None


class CommentBody(ApiModel):
    message: Annotated[str, Trimmed, Field(min_length=1, max_length=5000)]


class LinkBody(ApiModel):
    alertIds: Annotated[list[Uuid], Field(min_length=1, max_length=100)]


@module.get("/", summary="List incidents", permission="incidents:read")
async def list_incidents(q: Annotated[IncidentsQuery, Query()]):
    conds = [getattr(Incident, f) == getattr(q, f) for f in ("status", "severity", "assigneeId") if getattr(q, f) is not None]
    if q.overdue:
        conds += [Incident.dueAt < utcnow(), Incident.status.notin_(["RESOLVED", "CLOSED"])]
    async with SessionLocal() as session:
        rows = (await session.execute(
            select(Incident).where(*conds).order_by(Incident.createdAt.desc()).offset(q.offset).limit(q.pageSize)
        )).scalars().all()
        total = (await session.execute(select(func.count()).select_from(Incident).where(*conds))).scalar_one()
        ids = [i.id for i in rows]
        counts = dict((await session.execute(
            select(Alert.incidentId, func.count()).where(Alert.incidentId.in_(ids)).group_by(Alert.incidentId)
        )).all()) if ids else {}
        uids = {i.assigneeId for i in rows if i.assigneeId}
        users = {u.id: u for u in (await session.execute(select(User).where(User.id.in_(uids)))).scalars()} if uids else {}
    data = [{**i.to_dict(), "assignee": user_summary(users.get(i.assigneeId)), "_count": {"alerts": counts.get(i.id, 0)}}
            for i in rows]
    return page_out(data, total, q)


@module.post("/", summary="Open an incident, optionally from alerts", permission="incidents:write", status=201)
async def create_incident(request: Request, body: CreateIncident):
    if body.assigneeId:
        await assert_assignable(body.assigneeId, "incidents:write")
    data = {"title": body.title, "description": body.description, "severity": body.severity,
            "assigneeId": body.assigneeId}
    incident = await service.create_incident(request.state.user, data, body.alertIds)
    await audit(request, action="incident.created", entity="incident", entity_id=incident["id"])
    return incident


@module.get("/{id}", summary="Incident with alerts, timeline and AI analyses", permission="incidents:read")
async def read_incident(id: Annotated[Uuid, Path()]):
    return await service.get_incident(id)


@module.patch("/{id}", summary="Edit details, severity or assignee", permission="incidents:write")
async def patch_incident(request: Request, id: Annotated[Uuid, Path()], body: UpdateIncident):
    changes = provided(body)
    if changes.get("assigneeId"):
        await assert_assignable(changes["assigneeId"], "incidents:write")
    incident = await service.update_incident(request.state.user, id, changes)
    await audit(request, action="incident.updated", entity="incident", entity_id=id, metadata=changes)
    return incident


@module.post("/{id}/status", summary="Move through OPEN, INVESTIGATING, CONTAINED, RESOLVED, CLOSED",
             permission="incidents:write")
async def set_status(request: Request, id: Annotated[Uuid, Path()], body: StatusBody):
    incident = await service.change_status(request.state.user, id, body.status, body.resolution)
    await audit(request, action="incident.status_changed", entity="incident", entity_id=id, metadata=provided(body))
    return incident


@module.post("/{id}/comments", summary="Add a timeline note", permission="incidents:write", status=201)
async def comment(request: Request, id: Annotated[Uuid, Path()], body: CommentBody):
    result = await service.add_comment(request.state.user, id, body.message)
    await audit(request, action="incident.commented", entity="incident", entity_id=id)
    return result


@module.post("/{id}/alerts", summary="Link alerts to an incident", permission="incidents:write")
async def link(request: Request, id: Annotated[Uuid, Path()], body: LinkBody):
    incident = await service.link_alerts(request.state.user, id, body.alertIds)
    await audit(request, action="incident.alerts_linked", entity="incident", entity_id=id, metadata={"alertIds": body.alertIds})
    return incident
