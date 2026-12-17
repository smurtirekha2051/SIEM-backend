import asyncio
from typing import Annotated

from fastapi import Query, Request
from pydantic import Field

from app.common.route import Module
from app.common.schemas import ApiModel
from app.db import utcnow
from app.modules.analytics import service as analytics
from app.modules.audit.service import audit

module = Module("/reports", "Reports")


class SummaryQuery(ApiModel):
    hours: int = Field(168, ge=1, le=2160)


@module.get("/summary", summary="Report snapshot: counters, response times, detections, top sources and breakdowns",
            permission="reports:read")
async def summary(request: Request, q: Annotated[SummaryQuery, Query()]):
    """One consistent snapshot for executive/shift reports. Generating a report is an audited action."""
    h = q.hours
    overview, response, detections, top_sources, breakdown, mitre, destinations = await asyncio.gather(
        analytics.overview(h), analytics.response_times(h), analytics.detections(h), analytics.top_sources(h, 10),
        analytics.event_breakdown(h), analytics.mitre(h), analytics.top_destinations(h, 10))
    await audit(request, action="report.generated", entity="report", metadata={"hours": h})
    return {"generatedAt": utcnow(), "windowHours": h, "overview": overview, "response": response,
            "detections": detections["data"], "topSources": top_sources["data"], "breakdown": breakdown,
            "mitre": mitre["data"], "topDestinations": destinations["ips"]}
