from typing import Annotated, Optional

from fastapi import Query
from pydantic import Field
from sqlalchemy import func, select

from app.common.route import Module
from app.common.schemas import DateCoerce, Pagination, Uuid, page_out
from app.db import SessionLocal
from app.models import AuditLog

module = Module("/audit-logs", "Audit")


class AuditQuery(Pagination):
    actorId: Optional[Uuid] = None
    action: Optional[str] = Field(None, max_length=100)
    entity: Optional[str] = Field(None, max_length=100)
    entityId: Optional[str] = Field(None, max_length=100)
    from_: Optional[DateCoerce] = Field(None, alias="from")
    to: Optional[DateCoerce] = None


@module.get("/", summary="Search the append-only audit trail", permission="audit:read")
async def search(q: Annotated[AuditQuery, Query()]):
    conds = [getattr(AuditLog, f) == getattr(q, f) for f in ("actorId", "action", "entity", "entityId")
             if getattr(q, f) is not None]
    if q.from_ is not None:
        conds.append(AuditLog.createdAt >= q.from_)
    if q.to is not None:
        conds.append(AuditLog.createdAt <= q.to)
    async with SessionLocal() as session:
        rows = (await session.execute(
            select(AuditLog).where(*conds).order_by(AuditLog.createdAt.desc()).offset(q.offset).limit(q.pageSize)
        )).scalars().all()
        total = (await session.execute(select(func.count()).select_from(AuditLog).where(*conds))).scalar_one()
    return page_out(rows, total, q)
