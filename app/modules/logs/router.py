from typing import Annotated, Literal, Optional

from fastapi import Path, Query, Request
from pydantic import Field
from sqlalchemy import func, select

from app.common.errors import not_found
from app.common.rate_limit import limits
from app.common.route import Module
from app.common.schemas import DateCoerce, Pagination, Severity, Uuid, page_out
from app.db import SessionLocal
from app.models import LogEvent
from app.modules.audit.service import audit
from app.modules.logs.service import EVENT_TYPES, IngestBody, ingest

ingest_module = Module("/ingest", "Ingestion")
module = Module("/logs", "Logs")


@ingest_module.post("/", summary="Machine ingestion: up to 500 events per request, authenticated by source API key",
                    security="apiKey", before=[limits.ingest], status=202)
async def machine_ingest(request: Request, body: IngestBody):
    return await ingest(body.events, request.state.log_source["id"])


@module.post("/", summary="Manual ingestion by an analyst", permission="logs:write", status=202)
async def manual_ingest(request: Request, body: IngestBody):
    result = await ingest(body.events)
    await audit(request, action="logs.manual_ingest", entity="log_event", metadata={"count": result["accepted"]})
    return result


class LogsQuery(Pagination):
    eventType: Optional[Literal[EVENT_TYPES]] = None  # type: ignore[valid-type]
    severity: Optional[Severity] = None
    sourceIp: Optional[str] = Field(None, max_length=45)
    destinationIp: Optional[str] = Field(None, max_length=45)
    username: Optional[str] = Field(None, max_length=256)
    hostname: Optional[str] = Field(None, max_length=256)
    sourceId: Optional[Uuid] = None
    q: Optional[str] = Field(None, max_length=200)
    from_: Optional[DateCoerce] = Field(None, alias="from")
    to: Optional[DateCoerce] = None


@module.get("/", summary="Search security events", permission="logs:read")
async def search_logs(q: Annotated[LogsQuery, Query()]):
    conds = [getattr(LogEvent, f) == getattr(q, f)
             for f in ("eventType", "severity", "sourceIp", "destinationIp", "username", "hostname", "sourceId")
             if getattr(q, f) is not None]
    if q.q:
        conds.append(LogEvent.message.icontains(q.q, autoescape=True))
    if q.from_ is not None:
        conds.append(LogEvent.timestamp >= q.from_)
    if q.to is not None:
        conds.append(LogEvent.timestamp <= q.to)
    async with SessionLocal() as session:
        rows = (await session.execute(
            select(LogEvent).where(*conds).order_by(LogEvent.timestamp.desc()).offset(q.offset).limit(q.pageSize)
        )).scalars().all()
        total = (await session.execute(select(func.count()).select_from(LogEvent).where(*conds))).scalar_one()
    return page_out(rows, total, q)


@module.get("/{id}", summary="Get one event", permission="logs:read")
async def get_log(id: Annotated[Uuid, Path()]):
    async with SessionLocal() as session:
        event = await session.get(LogEvent, id)
    if event is None:
        raise not_found("Log event")
    return event
