from typing import Any, Type, TypeVar

from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession

from app.common.errors import AppError, bad_request
from app.common.permissions import can
from app.db import SessionLocal
from app.models import Base, User

T = TypeVar("T", bound=Base)


async def update_or_404(session: AsyncSession, model: Type[T], row_id: str, values: dict[str, Any]) -> T:
    """Prisma `update`: changes one row by id and returns it, or fails with 404 when it does not exist."""
    if values:
        obj = (await session.execute(
            update(model).where(model.id == row_id).values(**values).returning(model)  # type: ignore[attr-defined]
        )).scalar_one_or_none()
    else:
        obj = await session.get(model, row_id)
    if obj is None:
        raise AppError(404, "NOT_FOUND", "Record not found")
    return obj


async def assert_assignable(user_id: str, permission: str) -> None:
    async with SessionLocal() as session:
        user = await session.get(User, user_id)
    if user is None or not user.isActive or not can(user.role, permission):
        raise bad_request("Assignee must be an active user who can work on this record")
