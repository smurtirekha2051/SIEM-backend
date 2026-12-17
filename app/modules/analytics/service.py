import asyncio
import calendar
import math
from datetime import datetime, timedelta
from typing import Any, Optional

from sqlalchemy import func, select, text

from app.common.ip import is_reserved_ip, normalize_ip
from app.config import settings
from app.db import SessionLocal, utcnow
from app.models import Alert, Incident, LogEvent, LogSource
from app.modules.detection.catalog import detection_catalog
from app.modules.geo.service import geo_provider_label, resolve_locations
from app.modules.system.metrics import fixed

SEVERITY_ORDER = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
OPEN_ALERT = Alert.status.in_(["OPEN", "ACKNOWLEDGED"])
ACTIVE_INCIDENT = Incident.status.notin_(["RESOLVED", "CLOSED"])


def since(hours: float) -> datetime:
    return utcnow() - timedelta(hours=hours)


def epoch_ms(dt: datetime) -> int:
    return calendar.timegm(dt.timetuple()) * 1000 + dt.microsecond // 1000


async def sql(query: str, **params: Any) -> list[dict[str, Any]]:
    async with SessionLocal() as session:
        return [dict(r) for r in (await session.execute(text(query), params)).mappings()]


async def scalar(stmt) -> Any:
    async with SessionLocal() as session:
        return (await session.execute(stmt)).scalar_one()


async def group(stmt) -> list:
    async with SessionLocal() as session:
        return list((await session.execute(stmt)).all())


def count_where(model, *conds):
    return select(func.count()).select_from(model).where(*conds)


async def overview(hours: int) -> dict:
    frm = since(hours)
    events, by_sev, by_status, open_inc, overdue = await asyncio.gather(
        scalar(count_where(LogEvent, LogEvent.timestamp >= frm)),
        group(select(Alert.severity, func.count()).where(Alert.createdAt >= frm).group_by(Alert.severity)),
        group(select(Alert.status, func.count()).where(Alert.createdAt >= frm).group_by(Alert.status)),
        scalar(count_where(Incident, ACTIVE_INCIDENT)),
        scalar(count_where(Incident, ACTIVE_INCIDENT, Incident.dueAt < utcnow())),
    )
    return {"windowHours": hours, "events": events, "alertsBySeverity": dict(by_sev),
            "alertsByStatus": dict(by_status), "openIncidents": open_inc, "overdueIncidents": overdue}


async def live_stats() -> dict:
    now = utcnow()
    last10, last60, open_alerts, open_inc = await asyncio.gather(
        scalar(count_where(LogEvent, LogEvent.receivedAt >= now - timedelta(seconds=10))),
        scalar(count_where(LogEvent, LogEvent.receivedAt >= now - timedelta(seconds=60))),
        group(select(Alert.severity, func.count()).where(OPEN_ALERT).group_by(Alert.severity)),
        scalar(count_where(Incident, ACTIVE_INCIDENT)),
    )
    return {"at": now, "eventsLastMinute": last60, "eventsLast10s": last10,
            # Trailing-window rates: events received in the window divided by its length.
            "epsLast10s": fixed(last10 / 10, 2), "epsLast60s": fixed(last60 / 60, 2),
            "openAlerts": dict(open_alerts), "openIncidents": open_inc}


async def timeline(hours: int, bucket: str) -> dict:
    frm = since(hours)
    events, alerts = await asyncio.gather(
        sql('SELECT date_trunc(:bucket, "timestamp") AS bucket, count(*)::int AS count FROM "LogEvent" '
            'WHERE "timestamp" >= :frm GROUP BY 1 ORDER BY 1', bucket=bucket, frm=frm),
        sql('SELECT date_trunc(:bucket, "createdAt") AS bucket, count(*)::int AS count FROM "Alert" '
            'WHERE "createdAt" >= :frm GROUP BY 1 ORDER BY 1', bucket=bucket, frm=frm),
    )
    return {"bucket": bucket, "events": events, "alerts": alerts}


async def top_sources(hours: int, limit: int) -> dict:
    rows = await group(
        select(LogEvent.sourceIp, func.count().label("n"))
        .where(LogEvent.timestamp >= since(hours), LogEvent.sourceIp.is_not(None))
        .group_by(LogEvent.sourceIp).order_by(func.count().desc()).limit(limit))
    return {"data": [{"sourceIp": ip, "events": n} for ip, n in rows]}


async def detections(hours: int) -> dict:
    rows = await group(
        select(Alert.ruleId, Alert.mitreTactic, Alert.mitreTechnique, func.count())
        .where(Alert.createdAt >= since(hours)).group_by(Alert.ruleId, Alert.mitreTactic, Alert.mitreTechnique))
    data = [{"ruleId": r, "mitreTactic": t, "mitreTechnique": q, "alerts": n} for r, t, q, n in rows]
    return {"data": sorted(data, key=lambda d: -d["alerts"])}


async def response_times(hours: int) -> dict:
    frm = since(hours)
    alerts, incidents = await asyncio.gather(
        sql('SELECT avg(extract(epoch FROM "acknowledgedAt" - "createdAt"))::float AS mtta, count(*)::int AS samples '
            'FROM "Alert" WHERE "acknowledgedAt" IS NOT NULL AND "createdAt" >= :frm', frm=frm),
        sql('SELECT avg(extract(epoch FROM "resolvedAt" - "createdAt"))::float AS mttr, count(*)::int AS samples, '
            'count(*) FILTER (WHERE "resolvedAt" <= "dueAt")::int AS within '
            'FROM "Incident" WHERE "resolvedAt" IS NOT NULL AND "createdAt" >= :frm', frm=frm),
    )
    inc = incidents[0]
    return {
        "alertMeanTimeToAcknowledgeSeconds": alerts[0]["mtta"],
        "acknowledgedAlerts": alerts[0]["samples"],
        "incidentMeanTimeToResolveSeconds": inc["mttr"],
        "resolvedIncidents": inc["samples"],
        "slaComplianceRate": inc["within"] / inc["samples"] if inc["samples"] else None,
    }


def quantile(sorted_values: list[float], q: float) -> Optional[float]:
    return sorted_values[min(len(sorted_values) - 1, math.floor(q * len(sorted_values)))] if sorted_values else None


async def eps(minutes: int) -> dict:
    """Events per second by arrival time. The minute in progress is divided by the seconds elapsed, not 60; the
    window average divides by the seconds actually observed; the busiest second comes from per-second counts."""
    now = utcnow()
    current = now.replace(second=0, microsecond=0)
    start = current - timedelta(minutes=minutes - 1)
    elapsed_in_current = max(1.0, (now - current).total_seconds())
    observed_seconds = (minutes - 1) * 60 + elapsed_in_current
    lag_from = max(start, now - timedelta(hours=1))

    rows, lag, by_source, by_type, last10, last60 = await asyncio.gather(
        sql('''WITH s AS (
                 SELECT date_trunc('second', "receivedAt") AS sec, count(*)::int AS c
                 FROM "LogEvent" WHERE "receivedAt" >= :start GROUP BY 1)
               SELECT date_trunc('minute', sec) AS bucket, sum(c)::int AS count, max(c)::int AS peak,
                      (array_agg(sec ORDER BY c DESC))[1] AS "peakAt", count(*)::int AS active
               FROM s GROUP BY 1 ORDER BY 1''', start=start),
        sql('''SELECT percentile_cont(0.5) WITHIN GROUP (ORDER BY delay)::float8 AS p50,
                      percentile_cont(0.95) WITHIN GROUP (ORDER BY delay)::float8 AS p95,
                      max(delay)::float8 AS max, count(*)::int AS samples
               FROM (SELECT greatest(0, extract(epoch FROM ("receivedAt" - "timestamp"))) AS delay
                     FROM "LogEvent" WHERE "receivedAt" >= :lag_from) t''', lag_from=lag_from),
        group(select(LogEvent.sourceId, func.count()).where(LogEvent.receivedAt >= start)
              .group_by(LogEvent.sourceId).order_by(func.count().desc()).limit(12)),
        group(select(LogEvent.eventType, func.count()).where(LogEvent.receivedAt >= start)
              .group_by(LogEvent.eventType).order_by(func.count().desc()).limit(10)),
        scalar(count_where(LogEvent, LogEvent.receivedAt >= now - timedelta(seconds=10))),
        scalar(count_where(LogEvent, LogEvent.receivedAt >= now - timedelta(seconds=60))),
    )

    ids = [sid for sid, _ in by_source if sid]
    async with SessionLocal() as session:
        names = dict((await session.execute(select(LogSource.id, LogSource.name).where(LogSource.id.in_(ids)))).all()) if ids else {}
    by_minute = {epoch_ms(r["bucket"]): r for r in rows}
    points = []
    for i in range(minutes):
        t = start + timedelta(minutes=i)
        row = by_minute.get(epoch_ms(t))
        count = row["count"] if row else 0
        partial = i == minutes - 1
        points.append({"bucket": t, "count": count, "eps": fixed(count / (elapsed_in_current if partial else 60), 2),
                       "peakSecondEps": row["peak"] if row else 0, "activeSeconds": row["active"] if row else 0,
                       "partial": partial})

    total = sum(p["count"] for p in points)
    peak_minute = points[0]
    for p in points:
        if p["eps"] > peak_minute["eps"]:
            peak_minute = p
    peak_second = None
    for r in rows:
        if peak_second is None or r["peak"] > peak_second["peak"]:
            peak_second = r
    complete = sorted(p["eps"] for p in points if not p["partial"])
    lg = lag[0] if lag else None
    source_total = sum(n for _, n in by_source)

    return {
        "minutes": minutes,
        "points": points,
        "totalEvents": total,
        "observedSeconds": round(observed_seconds),
        "averageEps": fixed(total / observed_seconds, 3),
        "peakEps": peak_minute["eps"],
        "peakAt": peak_minute["bucket"] if peak_minute["count"] > 0 else None,
        "peakSecondEps": peak_second["peak"] if peak_second else 0,
        "peakSecondAt": peak_second["peakAt"] if peak_second else None,
        "percentiles": {"p50": quantile(complete, 0.5), "p95": quantile(complete, 0.95),
                        "p99": quantile(complete, 0.99), "basis": "complete minutes"},
        "activeMinutes": sum(1 for p in points if p["count"] > 0),
        "current": {"eps10s": fixed(last10 / 10, 2), "eps60s": fixed(last60 / 60, 2), "events10s": last10, "events60s": last60},
        "ingestLagSeconds": {"median": lg["p50"] if lg else None, "p95": lg["p95"] if lg else None,
                             "max": lg["max"] if lg else None, "samples": lg["samples"] if lg else 0,
                             "windowMinutes": round((now - lag_from).total_seconds() / 60)},
        "bySource": [{"sourceId": sid, "name": (names.get(sid, "Deleted source") if sid else "Unattributed"),
                      "events": n, "eps": fixed(n / observed_seconds, 3), "share": n / source_total if source_total else 0}
                     for sid, n in by_source],
        "byType": [{"name": t, "events": n, "eps": fixed(n / observed_seconds, 3)} for t, n in by_type],
    }


async def trends(hours: int, bucket: str) -> dict:
    frm = since(hours)
    events, alerts = await asyncio.gather(
        sql('SELECT date_trunc(:bucket, "timestamp") AS bucket, severity::text AS severity, count(*)::int AS count '
            'FROM "LogEvent" WHERE "timestamp" >= :frm GROUP BY 1, 2 ORDER BY 1', bucket=bucket, frm=frm),
        sql('SELECT date_trunc(:bucket, "createdAt") AS bucket, severity::text AS severity, count(*)::int AS count '
            'FROM "Alert" WHERE "createdAt" >= :frm GROUP BY 1, 2 ORDER BY 1', bucket=bucket, frm=frm),
    )
    return {"bucket": bucket, "events": events, "alerts": alerts}


async def event_breakdown(hours: int) -> dict:
    where = LogEvent.timestamp >= since(hours)
    by_sev, by_type, by_outcome = await asyncio.gather(
        group(select(LogEvent.severity, func.count()).where(where).group_by(LogEvent.severity)),
        group(select(LogEvent.eventType, func.count()).where(where).group_by(LogEvent.eventType).order_by(func.count().desc())),
        group(select(LogEvent.outcome, func.count()).where(where).group_by(LogEvent.outcome)),
    )
    sev = dict(by_sev)
    return {
        "bySeverity": [{"name": s, "value": sev.get(s, 0)} for s in SEVERITY_ORDER],
        "byType": [{"name": t, "value": n} for t, n in by_type],
        "byOutcome": [{"name": o if o is not None else "unspecified", "value": n} for o, n in by_outcome],
    }


async def traffic(hours: int, bucket: str) -> dict:
    rows = await sql('''SELECT date_trunc(:bucket, "timestamp") AS bucket,
               coalesce(sum("bytesOut"), 0)::float8 AS bytes,
               count(*) FILTER (WHERE "eventType" IN ('network_connection', 'firewall', 'data_transfer'))::int AS connections,
               count(*) FILTER (WHERE outcome = 'blocked')::int AS blocked
        FROM "LogEvent" WHERE "timestamp" >= :frm GROUP BY 1 ORDER BY 1''', bucket=bucket, frm=since(hours))
    return {"bucket": bucket, "data": rows}


async def top_destinations(hours: int, limit: int) -> dict:
    frm = since(hours)
    ips, ports = await asyncio.gather(
        sql('''SELECT "destinationIp", count(*)::int AS events, coalesce(sum("bytesOut"), 0)::float8 AS bytes
               FROM "LogEvent" WHERE "timestamp" >= :frm AND "destinationIp" IS NOT NULL
               GROUP BY 1 ORDER BY events DESC LIMIT :limit''', frm=frm, limit=limit),
        sql('''SELECT "destinationPort" AS port, count(*)::int AS events
               FROM "LogEvent" WHERE "timestamp" >= :frm AND "destinationPort" IS NOT NULL
               GROUP BY 1 ORDER BY events DESC LIMIT :limit''', frm=frm, limit=limit),
    )
    return {"ips": ips, "ports": ports}


async def top_entities(hours: int, limit: int) -> dict:
    frm = since(hours)
    users, hosts = await asyncio.gather(
        sql('''SELECT username AS name, count(*)::int AS events,
                      count(*) FILTER (WHERE "eventType" = 'authentication' AND outcome = 'failure')::int AS failures
               FROM "LogEvent" WHERE "timestamp" >= :frm AND username IS NOT NULL
               GROUP BY 1 ORDER BY failures DESC, events DESC LIMIT :limit''', frm=frm, limit=limit),
        sql('''SELECT hostname AS name, count(*)::int AS events,
                      count(*) FILTER (WHERE severity IN ('HIGH', 'CRITICAL'))::int AS high
               FROM "LogEvent" WHERE "timestamp" >= :frm AND hostname IS NOT NULL
               GROUP BY 1 ORDER BY high DESC, events DESC LIMIT :limit''', frm=frm, limit=limit),
    )
    return {"users": users, "hosts": hosts}


_GEO_EVENTS = '''
SELECT upper(cc) AS country, count(*)::int AS events, count(DISTINCT ip)::int AS ips,
       count(*) FILTER (WHERE failed)::int AS "failedLogins", count(*) FILTER (WHERE high)::int AS "highSeverity",
       count(*) FILTER (WHERE blocked)::int AS blocked, coalesce(sum(bytes), 0)::float8 AS bytes
FROM (
  SELECT __COL__ AS ip,
         coalesce(r.details->>'countryCode', g."countryCode", __METACC__) AS cc,
         (e."eventType" = 'authentication' AND e.outcome = 'failure') AS failed,
         (e.severity IN ('HIGH', 'CRITICAL')) AS high,
         (e.outcome = 'blocked') AS blocked,
         e."bytesOut" AS bytes
  FROM "LogEvent" e
  LEFT JOIN "IpReputation" r ON r.ip = __COL__
  LEFT JOIN "IpGeolocation" g ON g.ip = __COL__
  WHERE e."timestamp" >= :frm AND __COL__ IS NOT NULL) t
WHERE cc ~ '^[A-Za-z]{2}$' GROUP BY 1 ORDER BY events DESC LIMIT 250'''

_GEO_ALERTS = '''
SELECT upper(cc) AS country, count(*)::int AS alerts FROM (
  SELECT coalesce(r.details->>'countryCode', g."countryCode") AS cc
  FROM "Alert" a
  LEFT JOIN "IpReputation" r ON r.ip = a."sourceIp"
  LEFT JOIN "IpGeolocation" g ON g.ip = a."sourceIp"
  WHERE a."createdAt" >= :frm AND a."sourceIp" IS NOT NULL) t
WHERE cc ~ '^[A-Za-z]{2}$' GROUP BY 1'''


async def geo(hours: int, direction: str = "source") -> dict:
    """Event totals by country: from cached IP geolocation, cached IP reputation or a `countryCode` metadata field."""
    frm = since(hours)
    dest = direction == "destination"
    col = 'e."destinationIp"' if dest else 'e."sourceIp"'  # constants, never user input
    meta_cc = "NULL::text" if dest else "coalesce(e.metadata->>'countryCode', e.metadata->'geo'->>'countryCode')"
    events_sql = _GEO_EVENTS.replace("__COL__", col).replace("__METACC__", meta_cc)
    coverage_sql = f'SELECT count(*)::int AS total, count(DISTINCT {col})::int AS "distinctIps" FROM "LogEvent" e ' \
                   f'WHERE e."timestamp" >= :frm AND {col} IS NOT NULL'

    async def no_alerts():
        return []

    events, alerts, coverage = await asyncio.gather(
        sql(events_sql, frm=frm), no_alerts() if dest else sql(_GEO_ALERTS, frm=frm), sql(coverage_sql, frm=frm))
    alert_map = {a["country"]: a["alerts"] for a in alerts}
    data = [{**e, "alerts": alert_map.get(e["country"], 0)} for e in events]
    located = sum(d["events"] for d in data)
    total = coverage[0]["total"] if coverage else 0
    return {"direction": direction, "windowHours": hours, "data": data, "locatedEvents": located,
            "totalEventsWithIp": total, "unplacedEvents": max(0, total - located),
            "distinctIps": coverage[0]["distinctIps"] if coverage else 0,
            "coverage": located / total if total else None}


async def source_health(hours: int) -> dict:
    frm = since(hours)
    async with SessionLocal() as session:
        sources = (await session.execute(select(LogSource).order_by(LogSource.name.asc()))).scalars().all()
        volumes = dict((await session.execute(
            select(LogEvent.sourceId, func.count()).where(LogEvent.receivedAt >= frm, LogEvent.sourceId.is_not(None))
            .group_by(LogEvent.sourceId))).all())
    now = utcnow()
    data = []
    for s in sources:
        age = (now - s.lastSeenAt).total_seconds() * 1000 if s.lastSeenAt else None
        status = ("disabled" if not s.isActive else "never_seen" if age is None else "healthy" if age < 15 * 60_000
                  else "stale" if age < 6 * 3_600_000 else "silent")
        n = volumes.get(s.id, 0)
        data.append({"id": s.id, "name": s.name, "type": s.type, "isActive": s.isActive, "lastSeenAt": s.lastSeenAt,
                     "createdAt": s.createdAt, "status": status, "events": n, "eventsPerHour": fixed(n / hours, 2)})
    return {"data": data}


async def mitre(hours: int) -> dict:
    frm = since(hours)
    rows, sev = await asyncio.gather(
        group(select(Alert.mitreTactic, Alert.mitreTechnique, Alert.ruleId, func.count(), func.max(Alert.lastSeenAt))
              .where(Alert.createdAt >= frm, Alert.mitreTechnique.is_not(None))
              .group_by(Alert.mitreTactic, Alert.mitreTechnique, Alert.ruleId)),
        group(select(Alert.mitreTechnique, Alert.severity, func.count())
              .where(Alert.createdAt >= frm, Alert.mitreTechnique.is_not(None))
              .group_by(Alert.mitreTechnique, Alert.severity)),
    )
    worst: dict[str, str] = {}
    for technique, severity, _ in sev:
        cur = worst.get(technique)
        if cur is None or SEVERITY_ORDER.index(severity) > SEVERITY_ORDER.index(cur):
            worst[technique] = severity
    data = [{"tactic": tactic, "technique": tech, "ruleId": rule, "alerts": n, "lastSeenAt": last,
             "worstSeverity": worst.get(tech, "INFO")} for tactic, tech, rule, n, last in rows]
    return {"data": sorted(data, key=lambda d: -d["alerts"])}


async def geo_map(hours: int, limit: int) -> dict:
    frm = since(hours)
    rows, coverage = await asyncio.gather(
        sql('''SELECT "sourceIp" AS ip, count(*)::int AS events,
                      count(*) FILTER (WHERE "eventType" = 'authentication' AND outcome = 'failure')::int AS "failedLogins",
                      count(*) FILTER (WHERE severity IN ('HIGH', 'CRITICAL'))::int AS "highSeverity",
                      max("timestamp") AS "lastSeen",
                      max(CASE severity WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 3 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 1 ELSE 0 END)::int AS sev
               FROM "LogEvent" WHERE "timestamp" >= :frm AND "sourceIp" IS NOT NULL
               GROUP BY 1 ORDER BY events DESC LIMIT :limit''', frm=frm, limit=limit),
        sql('''SELECT count(*)::int AS total, count(DISTINCT "sourceIp")::int AS "distinctIps"
               FROM "LogEvent" WHERE "timestamp" >= :frm AND "sourceIp" IS NOT NULL''', frm=frm),
    )
    ips = [r["ip"] for r in rows]

    async def alert_rows():
        if not ips:
            return []
        return await group(select(Alert.sourceIp, Alert.severity, func.count())
                           .where(Alert.createdAt >= frm, Alert.sourceIp.in_(ips)).group_by(Alert.sourceIp, Alert.severity))

    resolved, alert_groups = await asyncio.gather(resolve_locations(ips), alert_rows())
    by_ip: dict[str, dict] = {}
    for ip, severity, n in alert_groups:
        cur = by_ip.setdefault(ip, {"alerts": 0, "worst": -1})
        cur["alerts"] += n
        cur["worst"] = max(cur["worst"], SEVERITY_ORDER.index(severity))

    points = []
    for r in rows:
        loc = resolved["located"].get(r["ip"])
        if not loc:
            continue
        al = by_ip.get(r["ip"])
        points.append({
            "ip": r["ip"], "latitude": loc["latitude"], "longitude": loc["longitude"], "city": loc["city"],
            "region": loc["region"], "country": loc["country"], "countryCode": loc["countryCode"], "asn": loc["asn"],
            "org": loc["org"], "events": r["events"], "failedLogins": r["failedLogins"],
            "highSeverity": r["highSeverity"], "alerts": al["alerts"] if al else 0,
            "worstSeverity": SEVERITY_ORDER[max(r["sev"], al["worst"] if al else -1, 0)],
            "lastSeen": r["lastSeen"], "locatedAt": loc["checkedAt"],
        })
    located_events = sum(p["events"] for p in points)
    total = coverage[0]["total"] if coverage else 0
    return {
        "windowHours": hours, "enabled": settings.geoip_enabled,
        "provider": geo_provider_label if settings.geoip_enabled else None,
        "home": settings.org_location, "points": points,
        "stats": {"distinctSourceIps": coverage[0]["distinctIps"] if coverage else 0, "shownIps": len(ips),
                  "publicIps": resolved["publicIps"], "privateIps": resolved["reservedIps"], "located": len(points),
                  "pending": resolved["pending"], "unplaceable": resolved["failed"], "locatedEvents": located_events,
                  "totalEventsWithIp": total, "coverage": located_events / total if total else None},
    }


async def detection_coverage(hours: int) -> dict:
    rows = await group(select(Alert.ruleId, func.count(), func.max(Alert.lastSeenAt))
                       .where(Alert.createdAt >= since(hours)).group_by(Alert.ruleId))
    by_rule = {r: (n, last) for r, n, last in rows}
    return {"data": [{**rule, "alerts": by_rule.get(rule["ruleId"], (0, None))[0],
                      "lastSeenAt": by_rule.get(rule["ruleId"], (0, None))[1]} for rule in detection_catalog]}


async def geo_flows(hours: int, limit: int) -> dict:
    """Connections between two places. Both ends are geolocated from public IPs; a private end is drawn at the
    protected network when ORG_LOCATION_* is set. Pairs that cannot be placed are counted, not drawn."""
    frm = since(hours)
    pairs, dests = await asyncio.gather(
        sql('''SELECT "sourceIp" AS src, "destinationIp" AS dst, count(*)::int AS events,
                      coalesce(sum("bytesOut"), 0)::float8 AS bytes,
                      count(*) FILTER (WHERE outcome = 'blocked')::int AS blocked,
                      count(*) FILTER (WHERE severity IN ('HIGH', 'CRITICAL'))::int AS "highSeverity",
                      max("timestamp") AS "lastSeen",
                      max(CASE severity WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 3 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 1 ELSE 0 END)::int AS sev,
                      mode() WITHIN GROUP (ORDER BY "destinationPort") AS port
               FROM "LogEvent" WHERE "timestamp" >= :frm AND "sourceIp" IS NOT NULL AND "destinationIp" IS NOT NULL
               GROUP BY 1, 2 ORDER BY events DESC LIMIT :limit''', frm=frm, limit=limit),
        sql('''SELECT "destinationIp" AS ip, count(*)::int AS events, coalesce(sum("bytesOut"), 0)::float8 AS bytes,
                      count(*) FILTER (WHERE outcome = 'blocked')::int AS blocked,
                      count(*) FILTER (WHERE severity IN ('HIGH', 'CRITICAL'))::int AS "highSeverity",
                      count(DISTINCT "sourceIp")::int AS sources, max("timestamp") AS "lastSeen",
                      max(CASE severity WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 3 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 1 ELSE 0 END)::int AS sev,
                      mode() WITHIN GROUP (ORDER BY "destinationPort") AS port
               FROM "LogEvent" WHERE "timestamp" >= :frm AND "destinationIp" IS NOT NULL
               GROUP BY 1 ORDER BY events DESC LIMIT :limit''', frm=frm, limit=limit),
    )
    all_ips = list(dict.fromkeys([ip for p in pairs for ip in (p["src"], p["dst"])] + [d["ip"] for d in dests]))
    resolved = await resolve_locations(all_ips)
    home = settings.org_location

    def end(ip: str):
        loc = resolved["located"].get(ip)
        return None if not loc else {"ip": ip, "latitude": loc["latitude"], "longitude": loc["longitude"],
                                     "city": loc["city"], "country": loc["country"],
                                     "countryCode": loc["countryCode"], "isHome": False}

    def home_end(ip: str):
        return None if not home else {"ip": ip, "latitude": home["lat"], "longitude": home["lon"], "city": None,
                                      "country": home["label"], "countryCode": None, "isHome": True}

    internal = unplaced = 0
    flows = []
    for p in pairs:
        src_private, dst_private = is_reserved_ip(normalize_ip(p["src"])), is_reserved_ip(normalize_ip(p["dst"]))
        if src_private and dst_private:
            internal += 1
            continue
        src = home_end(p["src"]) if src_private else end(p["src"])
        dst = home_end(p["dst"]) if dst_private else end(p["dst"])
        if not src or not dst:
            unplaced += 1
            continue
        flows.append({"src": src, "dst": dst,
                      "direction": "outbound" if src_private else "inbound" if dst_private else "external",
                      "events": p["events"], "bytes": p["bytes"], "blocked": p["blocked"],
                      "highSeverity": p["highSeverity"], "worstSeverity": SEVERITY_ORDER[max(0, p["sev"])],
                      "topPort": p["port"], "lastSeen": p["lastSeen"]})

    destinations = []
    for d in dests:
        loc = resolved["located"].get(d["ip"])
        if not loc:
            continue
        destinations.append({
            "ip": d["ip"], "latitude": loc["latitude"], "longitude": loc["longitude"], "city": loc["city"],
            "region": loc["region"], "country": loc["country"], "countryCode": loc["countryCode"], "asn": loc["asn"],
            "org": loc["org"], "events": d["events"], "bytes": d["bytes"], "blocked": d["blocked"],
            "highSeverity": d["highSeverity"], "uniqueSources": d["sources"],
            "worstSeverity": SEVERITY_ORDER[max(0, d["sev"])], "topPort": d["port"], "lastSeen": d["lastSeen"]})

    return {"windowHours": hours, "enabled": settings.geoip_enabled,
            "provider": geo_provider_label if settings.geoip_enabled else None, "home": home,
            "flows": flows, "destinations": destinations,
            "stats": {"pairs": len(pairs), "drawn": len(flows), "internalPairs": internal, "unplacedPairs": unplaced,
                      "destinationsLocated": len(destinations), "pending": resolved["pending"],
                      "unplaceable": resolved["failed"]}}
