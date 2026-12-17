"""
One declaration per endpoint drives authentication, RBAC, validation and the OpenAPI entry (FastAPI generates the
document from the same declaration), mirroring the `createModule().route(...)` builder of the Node.js version.
"""
import functools
from typing import Callable, Optional, Sequence

from fastapi import APIRouter, Depends, Response
from fastapi.routing import APIRoute

from app.common.auth import get_current_user, require, require_api_key
from app.common.serialize import ApiJSONResponse


class ApiRoute(APIRoute):
    """Serialises handler results with ApiJSONResponse (Express/Prisma-compatible JSON) instead of FastAPI's encoder."""

    def __init__(self, path, endpoint, *, status_code=None, **kwargs):
        code = status_code or 200

        @functools.wraps(endpoint)
        async def wrapper(*args, **kw):
            result = await endpoint(*args, **kw)
            if isinstance(result, Response):
                return result
            if code == 204:
                return Response(status_code=204)
            return ApiJSONResponse(result, status_code=code)

        super().__init__(path, wrapper, status_code=status_code, **kwargs)


class Module:
    def __init__(self, base_path: str, tag: str):
        self.base_path = base_path
        self.router = APIRouter(prefix=base_path, tags=[tag], route_class=ApiRoute)

    def route(
        self,
        method: str,
        path: str,
        *,
        summary: str,
        permission: Optional[str] = None,
        security: str = "bearer",  # "bearer" | "apiKey" | "none"
        before: Sequence[Callable] = (),
        status: int = 200,
    ):
        def decorator(fn):
            deps = [Depends(b) for b in before]
            if security == "apiKey":
                deps.append(Depends(require_api_key))
            elif security == "bearer":
                deps.append(Depends(require(permission)) if permission else Depends(get_current_user))
            self.router.add_api_route(
                "" if path == "/" else path,
                fn,
                methods=[method.upper()],
                summary=summary,
                description=f"Requires permission `{permission}`." if permission else None,
                dependencies=deps,
                status_code=status,
                response_model=None,
            )
            return fn

        return decorator

    def get(self, path, **kw): return self.route("get", path, **kw)
    def post(self, path, **kw): return self.route("post", path, **kw)
    def patch(self, path, **kw): return self.route("patch", path, **kw)
    def delete(self, path, **kw): return self.route("delete", path, **kw)
