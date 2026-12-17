import uuid
from datetime import timedelta
from typing import Any, Optional

from sqlalchemy import select, update

from app.common.errors import bad_request, unauthorized
from app.common.permissions import role_permissions
from app.common.security import (
    DUMMY_HASH, hash_password, random_token, sha256, sign_access_token, verify_password,
)
from app.config import settings
from app.db import SessionLocal, session_scope, utcnow
from app.models import RefreshToken, User
from app.realtime.socket import disconnect_user

MAX_FAILED_LOGINS = 5
LOCK_MINUTES = 15


def public_user(u: User) -> dict[str, Any]:
    return {
        "id": u.id, "email": u.email, "name": u.name, "role": u.role, "isActive": u.isActive,
        "lastLoginAt": u.lastLoginAt, "createdAt": u.createdAt,
    }


def profile(u: User) -> dict[str, Any]:
    return {**public_user(u), "permissions": role_permissions[u.role]}


async def _issue_tokens(session, user: User, family_id: Optional[str] = None) -> dict[str, Any]:
    refresh_token = random_token(48)
    session.add(RefreshToken(
        userId=user.id,
        familyId=family_id or str(uuid.uuid4()),
        tokenHash=sha256(refresh_token),
        expiresAt=utcnow() + timedelta(days=settings.REFRESH_TOKEN_TTL_DAYS),
    ))
    return {
        "accessToken": sign_access_token(user.id, user.tokenVersion),
        "refreshToken": refresh_token,
        "tokenType": "Bearer",
        "expiresIn": settings.ACCESS_TOKEN_TTL_SECONDS,
    }


async def login(email: str, password: str) -> tuple[User, dict[str, Any]]:
    async with SessionLocal() as session:
        user = (await session.execute(select(User).where(User.email == email))).scalar_one_or_none()
    valid = await verify_password(password, user.passwordHash if user else DUMMY_HASH)
    locked = bool(user and user.lockedUntil and user.lockedUntil > utcnow())

    if user is None or not user.isActive or locked or not valid:
        if user is not None and not locked and not valid:
            async with session_scope() as session:
                failed = (await session.execute(
                    update(User).where(User.id == user.id).values(failedLogins=User.failedLogins + 1)
                    .returning(User.failedLogins)
                )).scalar_one()
                if failed >= MAX_FAILED_LOGINS:
                    await session.execute(update(User).where(User.id == user.id).values(
                        failedLogins=0, lockedUntil=utcnow() + timedelta(minutes=LOCK_MINUTES)))
        # One message for every failure: no account enumeration.
        raise unauthorized("Invalid credentials")

    async with session_scope() as session:
        updated = (await session.execute(
            update(User).where(User.id == user.id)
            .values(failedLogins=0, lockedUntil=None, lastLoginAt=utcnow()).returning(User)
        )).scalar_one()
        return updated, await _issue_tokens(session, updated)


async def refresh(token: str) -> dict[str, Any]:
    """Rotating refresh tokens: presenting a used token revokes its whole family."""
    reused_by: Optional[str] = None
    tokens: dict[str, Any] = {}
    async with session_scope() as session:
        row = (await session.execute(
            select(RefreshToken, User).join(User, User.id == RefreshToken.userId)
            .where(RefreshToken.tokenHash == sha256(token))
        )).first()
        if row is None or row[0].expiresAt < utcnow() or not row[1].isActive:
            raise unauthorized("Invalid refresh token")
        record, user = row
        # Conditional update so two concurrent requests cannot both rotate the same token.
        rotated = await session.execute(
            update(RefreshToken).where(RefreshToken.id == record.id, RefreshToken.revokedAt.is_(None))
            .values(revokedAt=utcnow())
        )
        if rotated.rowcount == 0:
            reused_by = record.userId
        else:
            tokens = await _issue_tokens(session, user, record.familyId)
    if reused_by is not None:
        await revoke_all_sessions(reused_by)
        raise unauthorized("Refresh token reuse detected; all sessions revoked")
    return tokens


async def logout(token: str) -> Optional[str]:
    async with session_scope() as session:
        record = (await session.execute(
            select(RefreshToken).where(RefreshToken.tokenHash == sha256(token))
        )).scalar_one_or_none()
        if record is None:
            return None
        await session.execute(
            update(RefreshToken).where(RefreshToken.familyId == record.familyId, RefreshToken.revokedAt.is_(None))
            .values(revokedAt=utcnow())
        )
        return record.userId


async def revoke_all_sessions(user_id: str) -> None:
    """Invalidates refresh tokens, outstanding access tokens and live sockets."""
    async with session_scope() as session:
        await session.execute(
            update(RefreshToken).where(RefreshToken.userId == user_id, RefreshToken.revokedAt.is_(None))
            .values(revokedAt=utcnow())
        )
        await session.execute(update(User).where(User.id == user_id).values(tokenVersion=User.tokenVersion + 1))
    await disconnect_user(user_id)


async def change_password(user_id: str, current_password: str, new_password: str) -> None:
    from app.common.crud import update_or_404

    async with SessionLocal() as session:
        user = await session.get(User, user_id)
    if user is None:
        from app.common.errors import AppError
        raise AppError(404, "NOT_FOUND", "Record not found")
    if not await verify_password(current_password, user.passwordHash):
        raise bad_request("Current password is incorrect")
    async with session_scope() as session:
        await update_or_404(session, User, user_id, {"passwordHash": await hash_password(new_password)})
    await revoke_all_sessions(user_id)
