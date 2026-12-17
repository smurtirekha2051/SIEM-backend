from typing import Annotated, Literal, Optional

from fastapi import Path, Query, Request
from pydantic import Field
from sqlalchemy import delete, func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert

from app.common.crud import update_or_404
from app.common.errors import AppError
from app.common.ip import normalize_ip
from app.common.route import Module
from app.common.schemas import ApiModel, BodyBool, BodyInt, DateCoerce, Pagination, Severity, Uuid, page_out, provided
from app.common.serialize import no_content
from app.db import SessionLocal, session_scope, utcnow
from app.models import Indicator
from app.modules.audit.service import audit
from app.modules.threat_intel.indicators import IndicatorInput, find_indicators

module = Module("/threat-intel", "Threat Intelligence")


class IndicatorsQuery(Pagination):
    type: Optional[Literal["IP", "DOMAIN", "URL", "FILE_HASH", "EMAIL"]] = None
    severity: Optional[Severity] = None
    active: Optional[Literal["true", "false"]] = None
    q: Optional[str] = Field(None, max_length=200)


class LookupQuery(ApiModel):
    value: str = Field(min_length=3, max_length=2048)


class BulkBody(ApiModel):
    indicators: list[IndicatorInput] = Field(min_length=1, max_length=500)


class UpdateIndicator(ApiModel):
    severity: Severity = None  # type: ignore[assignment]
    confidence: BodyInt = Field(default=None, ge=0, le=100)  # type: ignore[assignment]
    description: str = Field(default=None, max_length=1000)  # type: ignore[assignment]
    tags: list[Annotated[str, Field(max_length=50)]] = Field(default=None, max_length=20)  # type: ignore[assignment]
    isActive: BodyBool = None  # type: ignore[assignment]
    expiresAt: DateCoerce = None  # type: ignore[assignment]


@module.get("/", summary="Search indicators of compromise", permission="intel:read")
async def search(q: Annotated[IndicatorsQuery, Query()]):
    conds = []
    if q.type: conds.append(Indicator.type == q.type)
    if q.severity: conds.append(Indicator.severity == q.severity)
    if q.active is not None: conds.append(Indicator.isActive == (q.active == "true"))
    if q.q: conds.append(Indicator.value.icontains(q.q, autoescape=True))
    async with SessionLocal() as session:
        rows = (await session.execute(
            select(Indicator).where(*conds).order_by(Indicator.updatedAt.desc()).offset(q.offset).limit(q.pageSize)
        )).scalars().all()
        total = (await session.execute(select(func.count()).select_from(Indicator).where(*conds))).scalar_one()
    return page_out(rows, total, q)


@module.get("/lookup", summary="Check whether a value matches an active indicator", permission="intel:read")
async def lookup(q: Annotated[LookupQuery, Query()]):
    value = q.value.strip()  # z.string().trim() on the query value
    values = list(dict.fromkeys([value, value.lower(), normalize_ip(value)]))
    matches = await find_indicators(values)
    return {"value": value, "matched": len(matches) > 0, "matches": matches}


@module.post("/", summary="Add an indicator", permission="intel:write", status=201)
async def add(request: Request, body: IndicatorInput):
    async with session_scope() as session:
        indicator = Indicator(**body.model_dump())
        session.add(indicator)
        await session.flush()
    await audit(request, action="indicator.created", entity="indicator", entity_id=indicator.id)
    return indicator


@module.post("/bulk", summary="Import a feed: up to 500 indicators, upserted by type and value", permission="intel:write")
async def bulk(request: Request, body: BulkBody):
    async with session_scope() as session:
        for i in body.indicators:
            values = i.model_dump()
            now = utcnow()
            stmt = pg_insert(Indicator).values(id=str(__import__("uuid").uuid4()), createdAt=now, updatedAt=now, **values)
            stmt = stmt.on_conflict_do_update(
                index_elements=[Indicator.type, Indicator.value],
                set_={**values, "isActive": True, "updatedAt": now},
            )
            await session.execute(stmt)
    await audit(request, action="indicator.bulk_imported", entity="indicator", metadata={"count": len(body.indicators)})
    return {"imported": len(body.indicators)}


@module.patch("/{id}", summary="Update an indicator", permission="intel:write")
async def update_indicator(request: Request, id: Annotated[Uuid, Path()], body: UpdateIndicator):
    async with session_scope() as session:
        indicator = await update_or_404(session, Indicator, id, provided(body))
    await audit(request, action="indicator.updated", entity="indicator", entity_id=indicator.id)
    return indicator


@module.delete("/{id}", summary="Delete an indicator", permission="intel:delete", status=204)
async def delete_indicator(request: Request, id: Annotated[Uuid, Path()]):
    async with session_scope() as session:
        row = (await session.execute(
            delete(Indicator).where(Indicator.id == id).returning(Indicator.type, Indicator.value))).first()
    if row is None:
        raise AppError(404, "NOT_FOUND", "Record not found")
    await audit(request, action="indicator.deleted", entity="indicator", entity_id=id,
                metadata={"type": row.type, "value": row.value})
    return no_content()
