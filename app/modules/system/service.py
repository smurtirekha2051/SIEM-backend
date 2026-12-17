import asyncio
import os
import time
from datetime import timedelta
from typing import Any, Awaitable, Callable, Optional

import psutil
from sqlalchemy import func, select, text

from app.config import settings
from app.db import SessionLocal, utcnow
from app.logger import logger
from app.models import IpGeolocation, LogEvent, LogSource
from app.modules.geo.service import geo_provider_label
from app.modules.system.metrics import (
    fixed, geo_metrics, loop_monitor, memory_limit_bytes, pipeline_metrics, request_summary, sample_process, started_at, uptime_seconds,
)
from app.realtime.socket import connected_clients, emit

started = utcnow()
SAMPLE_S = 10
MAX_SAMPLES = 360
_history: list[dict[str, Any]] = []
_task: Optional[asyncio.Task] = None


async def _timed(fn: Callable[[], Awaitable[Any]]) -> dict[str, Any]:
    t = time.perf_counter()
    value = await fn()
    return {"value": value, "ms": fixed((time.perf_counter() - t) * 1000, 1)}


async def _safe(fn: Callable[[], Awaitable[Any]]) -> Any:
    try:
        return await fn()
    except Exception as err:  # noqa: BLE001
        logger.warn("System health probe failed", err=str(err))
        return None


async def _raw(query: str, **params: Any) -> list[dict[str, Any]]:
    async with SessionLocal() as session:
        return [dict(r) for r in (await session.execute(text(query), params)).mappings()]


async def _count_since(seconds: int) -> int:
    async with SessionLocal() as session:
        return (await session.execute(select(func.count()).select_from(LogEvent)
                                      .where(LogEvent.receivedAt >= utcnow() - timedelta(seconds=seconds)))).scalar_one()


async def _ping() -> Any:
    return await _raw("SELECT 1")


async def take_sample() -> None:
    base = sample_process()
    db, recent = await asyncio.gather(_safe(lambda: _timed(_ping)), _safe(lambda: _count_since(60)))
    sample = {
        **base,
        "dbLatencyMs": db["ms"] if db else None,
        "wsClients": connected_clients(),
        "eps": 0 if recent is None else fixed(recent / 60, 2),
        "requestsPerMinute": request_summary()["requestsPerMinute"],
        "heapPercent": fixed(base["heapUsedBytes"] / memory_limit_bytes() * 100, 1),
    }
    _history.append(sample)
    if len(_history) > MAX_SAMPLES:
        _history.pop(0)
    await emit("system:sample", sample)


def start_system_sampler() -> None:
    global _task
    loop_monitor.start()
    sample_process()  # discard the first reading: it covers start-up, not steady state

    async def run() -> None:
        await take_sample()
        while True:
            await asyncio.sleep(SAMPLE_S)
            try:
                await take_sample()
            except Exception as err:  # noqa: BLE001
                logger.warn("System sampler failed", err=err)

    _task = asyncio.get_running_loop().create_task(run())


def stop_system_sampler() -> None:
    if _task:
        _task.cancel()
    loop_monitor.stop()


def system_history() -> dict[str, Any]:
    return {"intervalSeconds": SAMPLE_S, "retainedSamples": len(_history), "maxSamples": MAX_SAMPLES,
            "startedAt": started, "data": _history}


_RANK = {"ok": 0, "unknown": 1, "warn": 2, "fail": 3}


def _level(value: Optional[float], warn: float, fail: float) -> str:
    return "unknown" if value is None else "fail" if value >= fail else "warn" if value >= warn else "ok"


async def health() -> dict[str, Any]:
    now = utcnow()
    proc = _history[-1] if _history else sample_process()
    mem_limit = memory_limit_bytes()
    vm = psutil.virtual_memory()

    async def sources():
        async with SessionLocal() as s:
            return (await s.execute(select(LogSource.isActive, LogSource.lastSeenAt))).all()

    async def geo_cache():
        async with SessionLocal() as s:
            return (await s.execute(select(func.count()).select_from(IpGeolocation))).scalar_one()

    ping, size, conns, max_conns, tables, rng, migrations, srcs, per_minute, last5, geo_cached = await asyncio.gather(
        _safe(lambda: _timed(_ping)),
        _safe(lambda: _raw("SELECT pg_database_size(current_database())::float8 AS bytes")),
        _safe(lambda: _raw("""SELECT count(*) FILTER (WHERE state = 'active')::int AS active,
                                     count(*) FILTER (WHERE state = 'idle')::int AS idle, count(*)::int AS total
                              FROM pg_stat_activity WHERE datname = current_database()""")),
        _safe(lambda: _raw("SELECT current_setting('max_connections')::int AS max")),
        _safe(lambda: _raw("""SELECT relname AS name, n_live_tup::float8 AS rows, pg_total_relation_size(relid)::float8 AS bytes
                              FROM pg_stat_user_tables ORDER BY bytes DESC LIMIT 12""")),
        _safe(lambda: _raw("""SELECT min("timestamp") AS oldest, max("timestamp") AS newest, max("receivedAt") AS "lastReceived"
                              FROM "LogEvent" """)),
        _safe(lambda: _raw("""SELECT count(*) FILTER (WHERE finished_at IS NOT NULL AND rolled_back_at IS NULL)::int AS applied,
                                     count(*) FILTER (WHERE finished_at IS NULL AND rolled_back_at IS NULL)::int AS pending,
                                     count(*) FILTER (WHERE rolled_back_at IS NOT NULL)::int AS failed,
                                     (SELECT migration_name FROM _prisma_migrations WHERE finished_at IS NOT NULL
                                      ORDER BY finished_at DESC LIMIT 1) AS latest
                              FROM _prisma_migrations""")),
        _safe(sources),
        _safe(lambda: _count_since(60)),
        _safe(lambda: _count_since(300)),
        _safe(geo_cache),
    )

    pipeline, api, geo = pipeline_metrics(), request_summary(), geo_metrics()
    db_ok = ping is not None
    max_connections = max_conns[0]["max"] if max_conns else None
    connection = conns[0] if conns else None

    b = {"total": 0, "active": 0, "healthy": 0, "stale": 0, "silent": 0, "neverSeen": 0, "disabled": 0}
    for is_active, last_seen in srcs or []:
        b["total"] += 1
        if not is_active:
            b["disabled"] += 1
            continue
        b["active"] += 1
        age = (now - last_seen).total_seconds() * 1000 if last_seen else None
        if age is None: b["neverSeen"] += 1
        elif age < 15 * 60_000: b["healthy"] += 1
        elif age < 6 * 3_600_000: b["stale"] += 1
        else: b["silent"] += 1

    last_received = rng[0]["lastReceived"] if rng else None
    silence_min = (now - last_received).total_seconds() / 60 if last_received else None
    heap_ratio = proc["heapUsedBytes"] / mem_limit
    conn_ratio = connection["total"] / max_connections if connection and max_connections else None
    last_fail = pipeline["detection"]["lastFailureAt"]
    det_fail_recent = bool(last_fail and (now - last_fail).total_seconds() < 15 * 60)
    geo_attempts = geo["ok"] + geo["failed"]
    mig = migrations[0] if migrations else None

    def check(id_: str, name: str, status: str, detail: str, value: Any = None) -> dict:
        c = {"id": id_, "name": name, "status": status, "detail": detail}
        if value is not None:
            c["value"] = value
        return c

    checks = [
        check("database", "PostgreSQL", "fail" if not db_ok else _level(ping["ms"], 250, 1000),
              f"Query round-trip {ping['ms']} ms" if db_ok else "Database did not answer", ping["ms"] if ping else None),
        check("connections", "Database connections", _level(conn_ratio, 0.8, 0.95),
              f"{connection['total']} of {max_connections} connections in use ({connection['active']} active)"
              if connection and max_connections else "Connection statistics unavailable",
              None if conn_ratio is None else fixed(conn_ratio * 100, 1)),
        check("migrations", "Schema migrations",
              "unknown" if not mig else "fail" if mig["pending"] or mig["failed"] else "ok",
              (f"{mig['applied']} applied, latest {mig['latest'] or 'n/a'}"
               + (f", {mig['pending']} unfinished" if mig["pending"] else "")) if mig else "Migration table not readable"),
        check("eventloop", "API event loop", _level(proc["loopP99Ms"], 100, 500),
              f"p99 delay {proc['loopP99Ms']} ms (max {proc['loopMaxMs']} ms)", proc["loopP99Ms"]),
        check("memory", "Process memory", _level(heap_ratio, 0.8, 0.92),
              f"{proc['heapUsedBytes'] / 1048576:.0f} MB of {mem_limit / 1048576:.0f} MB memory limit",
              fixed(heap_ratio * 100, 1)),
        check("api", "API error rate", "unknown" if api["errorRate"] is None else _level(api["errorRate"], 0.02, 0.1),
              f"{api['serverErrors']} server errors in {api['requests']} requests (last {api['windowSeconds'] // 60} min)"
              if api["requests"] else "No API traffic in the last 5 minutes",
              None if api["errorRate"] is None else fixed(api["errorRate"] * 100, 2)),
        check("detection", "Detection engine",
              "warn" if det_fail_recent else "unknown" if pipeline["detection"]["runs"] == 0 else "ok",
              "No detection run since this process started" if pipeline["detection"]["runs"] == 0
              else f"Failed recently: {pipeline['detection']['lastError'] or 'unknown error'}" if det_fail_recent
              else f"{pipeline['detection']['runs']} runs since start, last took {fixed(pipeline['detection']['lastMs'], 3) if pipeline['detection']['lastMs'] is not None else 'n/a'} ms"),
        check("ingest", "Ingestion pipeline",
              "unknown" if b["active"] == 0 else "warn" if silence_min is None else "fail" if silence_min > 60
              else "warn" if silence_min > 15 else "ok",
              "No active log sources registered" if b["active"] == 0 else
              (f"Last event received {'seconds' if silence_min < 1 else f'{round(silence_min)} min'} ago"
               if last_received else "No events received yet"),
              None if silence_min is None else fixed(silence_min, 1)),
        check("sources", "Log sources",
              "unknown" if b["active"] == 0 else "warn" if (b["silent"] or b["neverSeen"] or b["stale"]) else "ok",
              "No log sources registered" if b["total"] == 0 else
              f"{b['healthy']} healthy, {b['stale']} stale, {b['silent']} silent, {b['neverSeen']} never seen, {b['disabled']} disabled"),
        check("geoip", "IP geolocation",
              "unknown" if not settings.geoip_enabled else "warn" if geo_attempts >= 5 and geo["failed"] / geo_attempts > 0.5 else "ok",
              "Disabled (GEOIP_ENABLED=false)" if not settings.geoip_enabled
              else f"{geo['ok']} lookups succeeded, {geo['failed']} failed since start" if geo_attempts
              else "No lookups attempted since start"),
    ]
    worst = "ok"
    for c in checks:
        if _RANK[c["status"]] > _RANK[worst] and c["status"] != "unknown":
            worst = c["status"]

    return {
        "at": now,
        "status": "healthy" if worst == "ok" else "degraded" if worst == "warn" else "unhealthy",
        "note": "Runtime counters (requests, ingest batches, detection runs, geolocation lookups) are measured by "
                "this API process and reset when it restarts.",
        "checks": checks,
        "process": {
            "uptimeSeconds": uptime_seconds(),
            "startedAt": started_at(),
            "cpuPercent": proc["cpuPercent"],
            "cpuCount": os.cpu_count(),
            "loadAverage": [fixed(n, 2) for n in os.getloadavg()],
            "memory": {"rssBytes": proc["rssBytes"], "heapUsedBytes": proc["heapUsedBytes"],
                       "heapLimitBytes": mem_limit, "systemTotalBytes": vm.total, "systemFreeBytes": vm.available},
            "eventLoop": {"meanMs": proc["loopMeanMs"], "p99Ms": proc["loopP99Ms"], "maxMs": proc["loopMaxMs"]},
        },
        "api": api,
        "database": {
            "reachable": db_ok,
            "latencyMs": ping["ms"] if ping else None,
            "sizeBytes": size[0]["bytes"] if size else None,
            "connections": {**connection, "max": max_connections} if connection else None,
            "tables": tables or [],
            "events": {"oldest": rng[0]["oldest"] if rng else None, "newest": rng[0]["newest"] if rng else None},
            "migrations": mig,
        },
        "pipeline": {
            "eventsLastMinute": per_minute,
            "eventsLast5Minutes": last5,
            "epsLastMinute": None if per_minute is None else fixed(per_minute / 60, 2),
            "lastEventReceivedAt": last_received,
            **pipeline,
            "sources": b,
        },
        "realtime": {"connectedClients": connected_clients()},
        "integrations": {
            "geoip": {"enabled": settings.geoip_enabled, "providers": geo_provider_label if settings.geoip_enabled else None,
                      "cachedLocations": geo_cached, "lookupsOk": geo["ok"], "lookupsFailed": geo["failed"],
                      "lastSuccessAt": geo["lastOkAt"], "lastFailureAt": geo["lastFailureAt"], "lastError": geo["lastError"]},
            "abuseipdb": {"configured": bool(settings.ABUSEIPDB_API_KEY)},
            "ai": {"configured": bool(settings.GEMINI_API_KEY), "autoAnalyze": settings.ai_auto_analyze},
        },
    }
