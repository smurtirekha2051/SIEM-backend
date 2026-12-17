import asyncio
import re
import time
from datetime import datetime, timedelta
from typing import Any, Awaitable, Callable, Optional
from urllib.parse import quote

import httpx
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert

from app.common.ip import is_reserved_ip, normalize_ip
from app.config import settings
from app.db import SessionLocal, session_scope, utcnow
from app.logger import logger
from app.models import IpGeolocation
from app.modules.system.metrics import record_geo_lookup


def _str(v: Any, maximum: int = 120) -> Optional[str]:
    return v.strip()[:maximum] if isinstance(v, str) and v.strip() else None


def _num(v: Any) -> Optional[float]:
    try:
        if isinstance(v, bool):
            return None
        if isinstance(v, str):
            v = 0.0 if v.strip() == "" else float(v)
        n = float(v)
    except (TypeError, ValueError):
        return None
    return n if n == n and abs(n) != float("inf") else None


def _asn(v: Any) -> Optional[str]:
    if v is None or v == "":
        return None
    return f"AS{re.sub(r'^AS', '', str(v), flags=re.I)}"[:20]


def _country(v: Any) -> Optional[str]:
    c = (_str(v, 2) or "").upper()
    return c if re.fullmatch(r"[A-Z]{2}", c) else None


def _valid_coords(lat: Optional[float], lon: Optional[float]) -> bool:
    """A coordinate pair is only usable if it is real: finite, in range, and not the (0, 0) "null island" default."""
    return lat is not None and lon is not None and abs(lat) <= 90 and abs(lon) <= 180 and not (lat == 0 and lon == 0)


async def _get_json(url: str) -> dict:
    async with httpx.AsyncClient(timeout=4) as client:
        res = await client.get(url, headers={"Accept": "application/json"})
    if res.status_code >= 400:
        raise RuntimeError(f"{httpx.URL(url).host} responded {res.status_code}")
    return res.json()


async def _ipwhois(ip: str) -> Optional[dict]:
    d = await _get_json(f"https://ipwho.is/{quote(ip, safe='')}")
    if d.get("success") is False:
        return None
    lat, lon = _num(d.get("latitude")), _num(d.get("longitude"))
    if not _valid_coords(lat, lon):
        return None
    conn = d.get("connection") or {}
    return {"latitude": lat, "longitude": lon, "countryCode": _country(d.get("country_code")),
            "country": _str(d.get("country")), "region": _str(d.get("region")), "city": _str(d.get("city")),
            "asn": _asn(conn.get("asn")), "org": _str(conn.get("org") or conn.get("isp")),
            "timezone": _str((d.get("timezone") or {}).get("id")), "provider": "ipwho.is"}


async def _geojs(ip: str) -> Optional[dict]:
    d = await _get_json(f"https://get.geojs.io/v1/ip/geo/{quote(ip, safe='')}.json")
    lat, lon = _num(d.get("latitude")), _num(d.get("longitude"))
    if not _valid_coords(lat, lon):
        return None
    return {"latitude": lat, "longitude": lon, "countryCode": _country(d.get("country_code")),
            "country": _str(d.get("country")), "region": _str(d.get("region")), "city": _str(d.get("city")),
            "asn": _asn(d.get("asn")), "org": _str(d.get("organization_name") or d.get("organization")),
            "timezone": _str(d.get("timezone")), "provider": "geojs.io"}


_PROVIDERS: list[tuple[str, Callable[[str], Awaitable[Optional[dict]]]]] = (
    [("ipwho.is", _ipwhois)] if settings.GEOIP_PROVIDER == "ipwhois"
    else [("geojs.io", _geojs)] if settings.GEOIP_PROVIDER == "geojs"
    else [("ipwho.is", _ipwhois), ("geojs.io", _geojs)]
)
geo_provider_label = " → ".join(name for name, _ in _PROVIDERS)

# Failed lookups are not stored; they are only remembered briefly in memory so one bad IP is not retried on every refresh.
_backoff: dict[str, float] = {}
BACKOFF_S = 15 * 60


async def _fetch_one(ip: str) -> Optional[dict]:
    errored = False
    for name, lookup in _PROVIDERS:
        try:
            found = await lookup(ip)
            if found:
                record_geo_lookup(True)
                return found
        except Exception as err:  # noqa: BLE001
            errored = True
            record_geo_lookup(False, str(err))
            logger.warn("Geolocation provider failed", err=str(err), ip=ip, provider=name)
    if not errored:
        record_geo_lookup(False, "no provider could place this address")
    return None


async def resolve_locations(raw_ips: list[str]) -> dict[str, Any]:
    """Resolves IPs from the PostgreSQL cache and, within a bounded budget, from the provider.
    Private, loopback and documentation ranges are never sent anywhere and never placed on a map."""
    ips = list(dict.fromkeys(normalize_ip(i) for i in raw_ips))
    publics = [ip for ip in ips if not is_reserved_ip(ip)]
    result: dict[str, Any] = {"located": {}, "publicIps": len(publics), "reservedIps": len(ips) - len(publics),
                              "pending": 0, "failed": 0}
    if not publics:
        return result

    cutoff = utcnow() - timedelta(days=settings.GEOIP_CACHE_TTL_DAYS)
    async with SessionLocal() as session:
        cached = (await session.execute(select(IpGeolocation).where(IpGeolocation.ip.in_(publics)))).scalars().all()
    located: dict[str, dict] = result["located"]
    for row in cached:
        located[row.ip] = row.to_dict()

    stale = {r.ip for r in cached if r.checkedAt < cutoff}
    now = time.time()
    wanted = [ip for ip in publics if (ip not in located or ip in stale) and _backoff.get(ip, 0) < now]
    # Never-seen IPs first; stale rows are refreshed only with whatever budget is left (their old location is still shown).
    wanted.sort(key=lambda ip: ip in stale)

    attempted: set[str] = set()
    if settings.geoip_enabled and wanted:
        batch = wanted[: settings.GEOIP_MAX_LOOKUPS_PER_REQUEST]
        attempted.update(batch)
        sem = asyncio.Semaphore(5)

        async def run(ip: str):
            async with sem:
                return ip, await _fetch_one(ip)

        for ip, resolved in await asyncio.gather(*(run(ip) for ip in batch)):
            if not resolved:
                _backoff[ip] = time.time() + BACKOFF_S
                continue
            row = {**resolved, "checkedAt": utcnow()}
            try:
                async with session_scope() as session:
                    stmt = pg_insert(IpGeolocation).values(ip=ip, **row)
                    await session.execute(stmt.on_conflict_do_update(index_elements=[IpGeolocation.ip], set_=row))
            except Exception as err:  # noqa: BLE001
                logger.warn("Could not cache geolocation", err=err, ip=ip)
            located[ip] = {"ip": ip, **row}
            _backoff.pop(ip, None)

    # "Pending" are public IPs we have not tried yet (budget or retry window); "failed" are those the providers
    # could not place or that are waiting out a retry delay.
    missing = [ip for ip in publics if ip not in located]
    result["pending"] = (
        len([ip for ip in missing if ip not in attempted and _backoff.get(ip, 0) < now]) if settings.geoip_enabled else 0
    )
    result["failed"] = len(missing) - result["pending"]
    return result


async def locate_ip(raw_ip: str) -> dict[str, Any]:
    """Cached lookup for one address (resolving it if needed). Location is None for reserved or unplaceable addresses."""
    ip = normalize_ip(raw_ip)
    r = await resolve_locations([ip])
    return {"ip": ip, "scope": "reserved" if is_reserved_ip(ip) else "public",
            "enabled": settings.geoip_enabled, "location": r["located"].get(ip)}
