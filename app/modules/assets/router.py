import asyncio
from typing import Annotated, Optional

from fastapi import Path, Query
from pydantic import Field
from sqlalchemy import func, select

from app.common.errors import not_found
from app.common.route import Module
from app.common.schemas import Pagination, page_out
from app.db import SessionLocal, utcnow
from app.models import Alert, LogEvent
from app.modules.analytics.service import sql

module = Module("/assets", "Assets")
WEIGHT = {"INFO": 0, "LOW": 1, "MEDIUM": 3, "HIGH": 7, "CRITICAL": 15}


class AssetsQuery(Pagination):
    q: Optional[str] = Field(None, max_length=100)
    hours: int = Field(168, ge=1, le=2160)


@module.get("/", summary="Assets discovered from log telemetry, with open-alert risk", permission="assets:read")
async def list_assets(query: Annotated[AssetsQuery, Query()]):
    """Assets are discovered from telemetry: every hostname that produced events in the window.
    Risk is derived from open alerts on the host, so it needs no separately maintained inventory."""
    from datetime import timedelta

    frm = utcnow() - timedelta(hours=query.hours)
    like = "%" + query.q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%" if query.q else "%"

    rows, count = await asyncio.gather(
        sql('''SELECT hostname, count(*)::int AS events, count(DISTINCT "sourceIp")::int AS ips,
                      count(*) FILTER (WHERE severity IN ('HIGH','CRITICAL'))::int AS "highEvents",
                      min("timestamp") AS "firstSeen", max("timestamp") AS "lastSeen",
                      array_agg(DISTINCT "eventType") AS "eventTypes"
               FROM "LogEvent" WHERE hostname IS NOT NULL AND "timestamp" >= :frm AND hostname ILIKE :like
               GROUP BY hostname ORDER BY max("timestamp") DESC LIMIT :limit OFFSET :offset''',
            frm=frm, like=like, limit=query.pageSize, offset=query.offset),
        sql('''SELECT count(DISTINCT hostname)::int AS total FROM "LogEvent"
               WHERE hostname IS NOT NULL AND "timestamp" >= :frm AND hostname ILIKE :like''', frm=frm, like=like),
    )
    hosts = [r["hostname"] for r in rows]
    alerts = []
    if hosts:
        async with SessionLocal() as session:
            alerts = (await session.execute(
                select(Alert.hostname, Alert.severity, func.count())
                .where(Alert.hostname.in_(hosts), Alert.status.in_(["OPEN", "ACKNOWLEDGED"]))
                .group_by(Alert.hostname, Alert.severity))).all()
    data = []
    for r in rows:
        mine = [a for a in alerts if a[0] == r["hostname"]]
        data.append({**r, "openAlerts": sum(a[2] for a in mine),
                     "risk": min(100, sum(a[2] * WEIGHT[a[1]] for a in mine))})
    return page_out(data, count[0]["total"] if count else 0, query)


@module.get("/{hostname}", summary="One asset with recent events and alerts", permission="assets:read")
async def get_asset(hostname: Annotated[str, Path(min_length=1, max_length=256)]):
    host = hostname.lower()
    async with SessionLocal() as session:
        events = (await session.execute(
            select(LogEvent).where(LogEvent.hostname == host).order_by(LogEvent.timestamp.desc()).limit(25))).scalars().all()
        alerts = (await session.execute(
            select(Alert).where(Alert.hostname == host).order_by(Alert.lastSeenAt.desc()).limit(15))).scalars().all()
        total = (await session.execute(select(func.count()).select_from(LogEvent).where(LogEvent.hostname == host))).scalar_one()
    if not total:
        raise not_found("Asset")
    return {"hostname": host, "totalEvents": total, "events": events, "alerts": alerts}
