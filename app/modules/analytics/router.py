from typing import Annotated, Literal

from fastapi import Query
from pydantic import Field

from app.common.route import Module
from app.common.schemas import ApiModel, Window
from app.modules.analytics import service

module = Module("/analytics", "Analytics")
Q = Annotated  # shorthand


class Bucketed(Window):
    bucket: Literal["hour", "day"] = "hour"


class WithLimit(Window):
    limit: int = Field(10, ge=1, le=100)


class Limited(Window):
    limit: int = Field(10, ge=1, le=50)


class GeoQuery(Window):
    direction: Literal["source", "destination"] = "source"


class MapQuery(Window):
    limit: int = Field(150, ge=1, le=500)


class FlowQuery(Window):
    limit: int = Field(100, ge=1, le=300)


class EpsQuery(ApiModel):
    minutes: int = Field(60, ge=5, le=1440)


P = "analytics:read"


@module.get("/overview", summary="Headline SOC counters", permission=P)
async def overview(q: Annotated[Window, Query()]):
    return await service.overview(q.hours)


@module.get("/timeline", summary="Events and alerts over time (UTC buckets)", permission=P)
async def timeline(q: Annotated[Bucketed, Query()]):
    return await service.timeline(q.hours, q.bucket)


@module.get("/top-sources", summary="Most active source IPs", permission=P)
async def top_sources(q: Annotated[WithLimit, Query()]):
    return await service.top_sources(q.hours, q.limit)


@module.get("/detections", summary="Alerts by rule and MITRE ATT&CK technique", permission=P)
async def detections(q: Annotated[Window, Query()]):
    return await service.detections(q.hours)


@module.get("/response-times", summary="MTTA, MTTR and SLA compliance", permission=P)
async def response_times(q: Annotated[Window, Query()]):
    return await service.response_times(q.hours)


@module.get("/eps", summary="Events per second (per-minute buckets by arrival time)", permission=P)
async def eps(q: Annotated[EpsQuery, Query()]):
    return await service.eps(q.minutes)


@module.get("/trends", summary="Events and alerts per bucket split by severity", permission=P)
async def trends(q: Annotated[Bucketed, Query()]):
    return await service.trends(q.hours, q.bucket)


@module.get("/event-breakdown", summary="Events by severity, type and outcome", permission=P)
async def event_breakdown(q: Annotated[Window, Query()]):
    return await service.event_breakdown(q.hours)


@module.get("/traffic", summary="Network volume, connections and blocked connections over time", permission=P)
async def traffic(q: Annotated[Bucketed, Query()]):
    return await service.traffic(q.hours, q.bucket)


@module.get("/top-destinations", summary="Most contacted destination IPs and ports", permission=P)
async def top_destinations(q: Annotated[Limited, Query()]):
    return await service.top_destinations(q.hours, q.limit)


@module.get("/top-entities", summary="Users and hosts by failed logins and high-severity activity", permission=P)
async def top_entities(q: Annotated[Limited, Query()]):
    return await service.top_entities(q.hours, q.limit)


@module.get("/geo", summary="Event totals by country for the heatmap (source or destination side), from cached "
            "geolocation, IP reputation or log source geo fields", permission=P)
async def geo(q: Annotated[GeoQuery, Query()]):
    return await service.geo(q.hours, q.direction)


@module.get("/source-health", summary="Log source health and volume", permission=P)
async def source_health(q: Annotated[Window, Query()]):
    return await service.source_health(q.hours)


@module.get("/mitre", summary="Alerts per MITRE ATT&CK tactic and technique", permission=P)
async def mitre(q: Annotated[Window, Query()]):
    return await service.mitre(q.hours)


@module.get("/geo-map", summary="Source IPs placed on a world map by real IP geolocation (cached in PostgreSQL)", permission=P)
async def geo_map(q: Annotated[MapQuery, Query()]):
    return await service.geo_map(q.hours, q.limit)


@module.get("/detection-coverage", summary="Detection rules with MITRE ATT&CK mapping and alert counts, including "
            "rules that have not fired", permission=P)
async def detection_coverage(q: Annotated[Window, Query()]):
    return await service.detection_coverage(q.hours)


@module.get("/geo-flows", summary="Source-to-destination connections and destination IPs placed on the map by real "
            "IP geolocation", permission=P)
async def geo_flows(q: Annotated[FlowQuery, Query()]):
    return await service.geo_flows(q.hours, q.limit)
