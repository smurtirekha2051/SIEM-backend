from fastapi import Request
from pydantic import Field
from sqlalchemy import select

from app.common.errors import AppError
from app.common.rate_limit import limits
from app.common.route import Module
from app.common.schemas import ApiModel, Email
from app.common.serialize import no_content
from app.db import SessionLocal
from app.models import User
from app.modules.audit.service import audit
from app.modules.auth import service
from app.modules.auth.password import StrongPassword

module = Module("/auth", "Auth")


class LoginBody(ApiModel):
    email: Email
    password: str = Field(min_length=1, max_length=200)


class RefreshBody(ApiModel):
    refreshToken: str = Field(min_length=20, max_length=200)


class ChangePasswordBody(ApiModel):
    currentPassword: str = Field(min_length=1, max_length=200)
    newPassword: StrongPassword


@module.post("/login", summary="Log in with email and password", security="none", before=[limits.login])
async def login(request: Request, body: LoginBody):
    try:
        user, tokens = await service.login(body.email, body.password)
        await audit(request, action="auth.login", entity="user", entity_id=user.id,
                    actor={"id": user.id, "email": user.email})
        return {"user": service.profile(user), **tokens}
    except Exception:
        await audit(request, action="auth.login_failed", entity="user", actor={"email": body.email})
        raise


@module.post("/refresh", summary="Rotate the refresh token and get a new access token",
             security="none", before=[limits.session])
async def refresh(body: RefreshBody):
    return await service.refresh(body.refreshToken)


@module.post("/logout", summary="Revoke a refresh token session", security="none",
             before=[limits.session], status=204)
async def logout(request: Request, body: RefreshBody):
    user_id = await service.logout(body.refreshToken)
    if user_id:
        await audit(request, action="auth.logout", entity="user", entity_id=user_id, actor={"id": user_id})
    return no_content()


@module.post("/logout-all", summary="Revoke every session of the current user", status=204)
async def logout_all(request: Request):
    user = request.state.user
    await service.revoke_all_sessions(user.id)
    await audit(request, action="auth.logout_all", entity="user", entity_id=user.id)
    return no_content()


@module.get("/me", summary="Current user profile and permissions")
async def me(request: Request):
    user = request.state.user
    async with SessionLocal() as session:
        row = await session.get(User, user.id)
    if row is None:
        raise AppError(404, "NOT_FOUND", "Record not found")
    return service.profile(row)


@module.post("/change-password", summary="Change own password (revokes all sessions)",
             before=[limits.login], status=204)
async def change_password(request: Request, body: ChangePasswordBody):
    user = request.state.user
    await service.change_password(user.id, body.currentPassword, body.newPassword)
    await audit(request, action="auth.password_changed", entity="user", entity_id=user.id)
    return no_content()
