from typing import Annotated

from fastapi import Path, Request
from pydantic import Field

from app.common.rate_limit import limits
from app.common.route import Module
from app.common.schemas import ApiModel, Uuid
from app.modules.ai import service
from app.modules.audit.service import audit

module = Module("/ai", "AI Analysis")


class LogsBody(ApiModel):
    logIds: Annotated[list[Uuid], Field(min_length=1, max_length=50)]


@module.post("/alerts/{id}", summary="Gemini threat analysis of an alert (advisory only)",
             permission="ai:analyze", before=[limits.ai], status=201)
async def analyse_alert(request: Request, id: Annotated[Uuid, Path()]):
    analysis = await service.analyse_alert(id, request.state.user.id)
    await audit(request, action="ai.analysis", entity="alert", entity_id=id)
    return analysis


@module.post("/incidents/{id}", summary="Gemini threat analysis of an incident (advisory only)",
             permission="ai:analyze", before=[limits.ai], status=201)
async def analyse_incident(request: Request, id: Annotated[Uuid, Path()]):
    analysis = await service.analyse_incident(id, request.state.user.id)
    await audit(request, action="ai.analysis", entity="incident", entity_id=id)
    return analysis


@module.post("/logs", summary="Gemini threat analysis of selected log events (advisory only)",
             permission="ai:analyze", before=[limits.ai], status=201)
async def analyse_logs(request: Request, body: LogsBody):
    analysis = await service.analyse_events(body.logIds, request.state.user.id)
    await audit(request, action="ai.analysis", entity="log_event", metadata={"logIds": body.logIds})
    return analysis
