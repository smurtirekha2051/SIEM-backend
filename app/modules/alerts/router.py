from typing import Annotated, Literal, Optional

from fastapi import Path, Query, Request
from pydantic import Field, model_validator
from sqlalchemy import func, select

from app.common.crud import assert_assignable
from app.common.route import Module
from app.common.schemas import ApiModel, DateCoerce, Pagination, Severity, Uuid, page_out, provided
from app.common.serialize import user_summary
from app.db import SessionLocal
from app.models import Alert, AlertEvent, User
from app.modules.alerts.service import get_alert, update_alert
from app.modules.audit.service import audit

module = Module("/alerts", "Alerts")
AlertStatus = Literal["OPEN", "ACKNOWLEDGED", "RESOLVED", "FALSE_POSITIVE"]


class AlertsQuery(Pagination):
    status: Optional[AlertStatus] = None
    severity: Optional[Severity] = None
    ruleId: Optional[str] = Field(None, max_length=50)
    sourceIp: Optional[str] = Field(None, max_length=45)
    assigneeId: Optional[Uuid] = None
    from_: Optional[DateCoerce] = Field(None, alias="from")
    to: Optional[DateCoerce] = None


class UpdateAlert(ApiModel):
    status: AlertStatus = None  # type: ignore[assignment]
    assigneeId: Optional[Uuid] = None

    @model_validator(mode="after")
    def _something(self):
        if "status" not in self.model_fields_set and "assigneeId" not in self.model_fields_set:
            raise ValueError("Nothing to update")
        return self


@module.get("/", summary="List alerts", permission="alerts:read")
async def list_alerts(q: Annotated[AlertsQuery, Query()]):
    conds = []
    for field in ("status", "severity", "ruleId", "sourceIp", "assigneeId"):
        if getattr(q, field) is not None:
            conds.append(getattr(Alert, field) == getattr(q, field))
    if q.from_ is not None:
        conds.append(Alert.createdAt >= q.from_)
    if q.to is not None:
        conds.append(Alert.createdAt <= q.to)
    async with SessionLocal() as session:
        alerts = (await session.execute(
            select(Alert).where(*conds).order_by(Alert.lastSeenAt.desc()).offset(q.offset).limit(q.pageSize)
        )).scalars().all()
        total = (await session.execute(select(func.count()).select_from(Alert).where(*conds))).scalar_one()
        ids = [a.id for a in alerts]
        counts = dict((await session.execute(
            select(AlertEvent.c.A, func.count()).where(AlertEvent.c.A.in_(ids)).group_by(AlertEvent.c.A)
        )).all()) if ids else {}
        user_ids = {a.assigneeId for a in alerts if a.assigneeId}
        users = {u.id: u for u in (await session.execute(select(User).where(User.id.in_(user_ids)))).scalars()} if user_ids else {}
    data = [{**a.to_dict(), "assignee": user_summary(users.get(a.assigneeId)), "_count": {"events": counts.get(a.id, 0)}}
            for a in alerts]
    return page_out(data, total, q)


@module.get("/{id}", summary="Alert with evidence events and AI analyses", permission="alerts:read")
async def read_alert(id: Annotated[Uuid, Path()]):
    return await get_alert(id)


@module.patch("/{id}", summary="Acknowledge, assign, resolve or mark as false positive", permission="alerts:write")
async def patch_alert(request: Request, id: Annotated[Uuid, Path()], body: UpdateAlert):
    changes = provided(body)
    if changes.get("assigneeId"):
        await assert_assignable(changes["assigneeId"], "alerts:write")
    alert = await update_alert(id, changes)
    await audit(request, action="alert.updated", entity="alert", entity_id=alert.id, metadata=changes)
    return alert
