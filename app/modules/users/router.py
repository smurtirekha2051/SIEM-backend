from typing import Annotated, Literal, Optional

from fastapi import Path, Query, Request
from sqlalchemy import func, select

from app.common.crud import update_or_404
from app.common.errors import bad_request
from app.common.route import Module
from app.common.schemas import ApiModel, Email, Pagination, Trimmed, Uuid, page_out, provided
from app.common.security import hash_password
from app.db import SessionLocal, session_scope
from app.models import User
from app.modules.audit.service import audit
from app.modules.auth.password import StrongPassword
from app.modules.auth.service import public_user, revoke_all_sessions
from pydantic import Field

module = Module("/users", "Users")
Role = Literal["ADMIN", "SOC_MANAGER", "ANALYST", "VIEWER"]
Name = Annotated[str, Trimmed, Field(min_length=1, max_length=100)]


class CreateUser(ApiModel):
    email: Email
    name: Name
    password: StrongPassword
    role: Role = "VIEWER"


class UpdateUser(ApiModel):
    # Fields default to None but are only applied when the client sent them (an explicit null is rejected).
    name: Name = None  # type: ignore[assignment]
    role: Role = None  # type: ignore[assignment]
    isActive: bool = Field(default=None, strict=True)  # type: ignore[assignment]
    password: StrongPassword = None  # type: ignore[assignment]


@module.get("/", summary="List users", permission="users:read")
async def list_users(query: Annotated[Pagination, Query()]):
    async with SessionLocal() as session:
        users = (await session.execute(
            select(User).order_by(User.createdAt.asc()).offset(query.offset).limit(query.pageSize)
        )).scalars().all()
        total = (await session.execute(select(func.count()).select_from(User))).scalar_one()
    return page_out([public_user(u) for u in users], total, query)


@module.post("/", summary="Create a user (there is no public sign-up)", permission="users:write", status=201)
async def create_user(request: Request, body: CreateUser):
    async with session_scope() as session:
        user = User(email=body.email, name=body.name, role=body.role,
                    passwordHash=await hash_password(body.password))
        session.add(user)
        await session.flush()
    await audit(request, action="user.created", entity="user", entity_id=user.id, metadata={"role": user.role})
    return public_user(user)


@module.patch("/{id}", summary="Update name, role, active state, or reset the password", permission="users:write")
async def update_user(request: Request, id: Annotated[Uuid, Path()], body: UpdateUser):
    changes = provided(body)
    password = changes.pop("password", None)
    if id == request.state.user.id and ("role" in changes or changes.get("isActive") is False):
        raise bad_request("You cannot change your own role or deactivate yourself")
    values = dict(changes)
    if password:
        values.update(passwordHash=await hash_password(password), failedLogins=0, lockedUntil=None)
    async with session_scope() as session:
        user = await update_or_404(session, User, id, values)
    if password or changes.get("role") or changes.get("isActive") is False:
        await revoke_all_sessions(user.id)
    await audit(request, action="user.updated", entity="user", entity_id=user.id,
                metadata={**changes, "passwordReset": bool(password)})
    return public_user(user)
