from dataclasses import dataclass
from typing import Optional

import jwt
from fastapi import Depends, Request
from fastapi.security import APIKeyHeader, HTTPBearer

from app.common.errors import forbidden, unauthorized
from app.common.permissions import can
from app.common.security import sha256, verify_access_token
from app.db import SessionLocal
from app.models import LogSource, User
from sqlalchemy import select


@dataclass
class AuthUser:
    id: str
    email: str
    role: str
    expires_at: int  # access token expiry, seconds since epoch


async def authenticate_token(token: str) -> AuthUser:
    """Verifies the JWT, then checks the account so deactivation and role changes apply immediately."""
    try:
        payload = verify_access_token(token)
    except jwt.PyJWTError:
        raise unauthorized("Invalid or expired token") from None
    async with SessionLocal() as session:
        user = await session.get(User, str(payload["sub"]))
    if user is None or not user.isActive or user.tokenVersion != payload.get("ver"):
        raise unauthorized("Session is no longer valid")
    return AuthUser(id=user.id, email=user.email, role=user.role, expires_at=int(payload["exp"]))


# These two only exist so the OpenAPI document shows the lock icons; parsing is done by hand below.
_bearer_doc = HTTPBearer(auto_error=False, bearerFormat="JWT")
_api_key_doc = APIKeyHeader(name="X-API-Key", auto_error=False)


async def get_current_user(request: Request, _doc: Optional[object] = Depends(_bearer_doc)) -> AuthUser:
    parts = request.headers.get("authorization", "").split(" ")
    scheme, token = parts[0], (parts[1] if len(parts) > 1 else "")
    if scheme != "Bearer" or not token:
        raise unauthorized()
    user = await authenticate_token(token)
    request.state.user = user
    return user


def require(permission: str):
    async def dependency(user: AuthUser = Depends(get_current_user)) -> AuthUser:
        if not can(user.role, permission):
            raise forbidden()
        return user

    return dependency


async def require_api_key(request: Request, _doc: Optional[str] = Depends(_api_key_doc)) -> None:
    key = request.headers.get("x-api-key")
    if not key:
        raise unauthorized("X-API-Key header required")
    async with SessionLocal() as session:
        source = (await session.execute(select(LogSource).where(LogSource.apiKeyHash == sha256(key)))).scalar_one_or_none()
    if source is None or not source.isActive:
        raise unauthorized("Invalid API key")
    request.state.log_source = {"id": source.id, "name": source.name}
