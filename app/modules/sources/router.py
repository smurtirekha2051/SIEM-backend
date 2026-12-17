from typing import Annotated, Optional

from fastapi import Path, Request
from pydantic import Field
from sqlalchemy import select

from app.common.crud import update_or_404
from app.common.route import Module
from app.common.schemas import ApiModel, Trimmed, Uuid, provided
from app.common.security import random_token, sha256
from app.db import SessionLocal, session_scope
from app.models import LogSource
from app.modules.audit.service import audit

module = Module("/sources", "Log Sources")


def visible(s: LogSource) -> dict:
    return {
        "id": s.id, "name": s.name, "type": s.type, "description": s.description, "keyPrefix": s.keyPrefix,
        "isActive": s.isActive, "lastSeenAt": s.lastSeenAt, "createdAt": s.createdAt,
    }


def new_key() -> tuple[str, dict]:
    api_key = f"soc_{random_token(32)}"
    return api_key, {"apiKeyHash": sha256(api_key), "keyPrefix": api_key[:10]}


class CreateSource(ApiModel):
    name: Annotated[str, Trimmed, Field(min_length=2, max_length=100)]
    type: Annotated[str, Trimmed, Field(min_length=2, max_length=50)]
    description: Optional[str] = Field(default=None, max_length=500)


class UpdateSource(ApiModel):
    isActive: bool = Field(default=None, strict=True)  # type: ignore[assignment]
    description: str = Field(default=None, max_length=500)  # type: ignore[assignment]


@module.get("/", summary="List log sources", permission="sources:read")
async def list_sources():
    async with SessionLocal() as session:
        rows = (await session.execute(select(LogSource).order_by(LogSource.name.asc()))).scalars().all()
    return {"data": [visible(s) for s in rows]}


@module.post("/", summary="Register a log source; the API key is returned only once",
             permission="sources:write", status=201)
async def create_source(request: Request, body: CreateSource):
    api_key, key_data = new_key()
    async with session_scope() as session:
        source = LogSource(name=body.name, type=body.type, description=body.description, **key_data)
        session.add(source)
        await session.flush()
    await audit(request, action="source.created", entity="log_source", entity_id=source.id)
    return {**visible(source), "apiKey": api_key}


@module.patch("/{id}", summary="Enable, disable or describe a log source", permission="sources:write")
async def update_source(request: Request, id: Annotated[Uuid, Path()], body: UpdateSource):
    changes = provided(body)
    async with session_scope() as session:
        source = await update_or_404(session, LogSource, id, changes)
    await audit(request, action="source.updated", entity="log_source", entity_id=source.id, metadata=changes)
    return visible(source)


@module.post("/{id}/rotate-key", summary="Issue a new API key and invalidate the old one", permission="sources:write")
async def rotate_key(request: Request, id: Annotated[Uuid, Path()]):
    api_key, key_data = new_key()
    async with session_scope() as session:
        source = await update_or_404(session, LogSource, id, key_data)
    await audit(request, action="source.key_rotated", entity="log_source", entity_id=source.id)
    return {**visible(source), "apiKey": api_key}
