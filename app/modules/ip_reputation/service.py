import math
from datetime import timedelta
from typing import Any, Optional

import httpx
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert

from app.common.ip import is_reserved_ip, normalize_ip
from app.config import settings
from app.db import SessionLocal, session_scope, utcnow
from app.logger import logger
from app.models import Alert, IpReputation, LogEvent
from app.modules.threat_intel.indicators import find_indicators

SEVERITY_WEIGHT = {"INFO": 0.2, "LOW": 0.4, "MEDIUM": 0.7, "HIGH": 0.9, "CRITICAL": 1}


async def _query_abuseipdb(ip: str) -> dict[str, Any]:
    async with httpx.AsyncClient(timeout=8) as client:
        res = await client.get(
            "https://api.abuseipdb.com/api/v2/check",
            params={"ipAddress": ip, "maxAgeInDays": "90"},
            headers={"Key": settings.ABUSEIPDB_API_KEY, "Accept": "application/json"},
        )
    if res.status_code >= 400:
        raise RuntimeError(f"AbuseIPDB responded {res.status_code}")
    data = (res.json() or {}).get("data") or {}
    if not isinstance(data.get("abuseConfidenceScore"), (int, float)):
        raise RuntimeError("Unexpected AbuseIPDB response")
    return {
        "provider": "abuseipdb",
        "score": data["abuseConfidenceScore"],
        "countryCode": data.get("countryCode"),
        "isp": data.get("isp"),
        "domain": data.get("domain"),
        "usageType": data.get("usageType"),
        "totalReports": data.get("totalReports") or 0,
        "lastReportedAt": data.get("lastReportedAt"),
    }


def verdict_for(score: float, has_external_data: bool) -> str:
    if score >= 75:
        return "malicious"
    if score >= 25:
        return "suspicious"
    return "clean" if has_external_data else "unknown"  # "no data" must never read as "safe"


async def _external_report(ip: str, refresh: bool) -> dict[str, Any]:
    def result(status: str, report: Optional[dict] = None, checked_at=None) -> dict[str, Any]:
        return {"status": status, "report": report, "checkedAt": checked_at or utcnow()}

    if is_reserved_ip(ip):
        return result("skipped_reserved")
    async with SessionLocal() as session:
        cached = await session.get(IpReputation, ip)
    fresh = cached is not None and (utcnow() - cached.checkedAt) < timedelta(minutes=settings.IP_CACHE_TTL_MINUTES)
    if fresh and not refresh:
        return result("cached", cached.details, cached.checkedAt)
    if not settings.ABUSEIPDB_API_KEY:
        return result("not_configured")
    try:
        report = await _query_abuseipdb(ip)
        row = {"score": report["score"], "verdict": verdict_for(report["score"], True),
               "details": dict(report), "checkedAt": utcnow()}
        async with session_scope() as session:
            stmt = pg_insert(IpReputation).values(ip=ip, **row)
            await session.execute(stmt.on_conflict_do_update(index_elements=[IpReputation.ip], set_=row))
        return result("ok", report, row["checkedAt"])
    except Exception as err:  # noqa: BLE001
        logger.warn("IP reputation provider failed", err=err, ip=ip)
        return result("error")


async def check_ip(raw_ip: str, refresh: bool = False) -> dict[str, Any]:
    import asyncio

    ip = normalize_ip(raw_ip)
    since = utcnow() - timedelta(days=7)

    async def count(model, *conds) -> int:
        async with SessionLocal() as session:
            return (await session.execute(select(func.count()).select_from(model).where(*conds))).scalar_one()

    external, indicators, events7d, failed7d, alerts = await asyncio.gather(
        _external_report(ip, refresh),
        find_indicators([ip]),
        count(LogEvent, LogEvent.sourceIp == ip, LogEvent.timestamp >= since),
        count(LogEvent, LogEvent.sourceIp == ip, LogEvent.eventType == "authentication",
              LogEvent.outcome == "failure", LogEvent.timestamp >= since),
        count(Alert, Alert.sourceIp == ip, Alert.status.in_(["OPEN", "ACKNOWLEDGED"])),
    )
    intel_score = max([0, *(math.floor(i.confidence * SEVERITY_WEIGHT[i.severity] + 0.5) for i in indicators)])
    ext_score = external["report"]["score"] if external["report"] else 0
    score = max(ext_score, intel_score)
    return {
        "ip": ip,
        "scope": "reserved" if is_reserved_ip(ip) else "public",
        "score": score,
        "verdict": verdict_for(score, external["report"] is not None),
        "providerStatus": external["status"],
        "external": external["report"],
        "indicators": indicators,
        "localActivity": {"events7d": events7d, "failedLogins7d": failed7d, "openAlerts": alerts},
        "checkedAt": external["checkedAt"],
    }
