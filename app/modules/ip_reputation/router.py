from typing import Annotated, Literal

from fastapi import Path, Query, Request

from app.common.route import Module
from app.common.schemas import ApiModel, IpAddress
from app.modules.audit.service import audit
from app.modules.geo.service import locate_ip
from app.modules.ip_reputation.service import check_ip

module = Module("/ip-reputation", "IP Reputation")


class RefreshQuery(ApiModel):
    refresh: Literal["true", "false"] = "false"


@module.get("/{ip}", summary="Reputation from AbuseIPDB (if configured), local threat intel and local activity",
            permission="ip:check")
async def reputation(request: Request, ip: Annotated[IpAddress, Path()], q: Annotated[RefreshQuery, Query()]):
    result = await check_ip(ip, q.refresh == "true")
    await audit(request, action="ip.checked", entity="ip", entity_id=result["ip"])
    return result


@module.get("/{ip}/location",
            summary="Approximate geolocation of a public IP (cached; private ranges are never looked up)",
            permission="ip:check")
async def location(ip: Annotated[IpAddress, Path()]):
    return await locate_ip(ip)
