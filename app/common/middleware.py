"""Pure-ASGI middleware: request ids, security headers (helmet equivalent), request/body limits, metrics, logging."""
import time
import uuid
from typing import Any

from fastapi import Request

from app.common.handlers import error_response, handle
from app.common.errors import AppError, PayloadTooLarge
from app.logger import logger
from app.modules.system.metrics import record_request

BODY_LIMIT = 1 * 1024 * 1024
INGEST_BODY_LIMIT = 5 * 1024 * 1024

# helmet() defaults
SECURITY_HEADERS = [
    (b"content-security-policy", b"default-src 'self';base-uri 'self';font-src 'self' https: data:;form-action 'self';"
     b"frame-ancestors 'self';img-src 'self' data:;object-src 'none';script-src 'self';script-src-attr 'none';"
     b"style-src 'self' https: 'unsafe-inline';upgrade-insecure-requests"),
    (b"cross-origin-opener-policy", b"same-origin"),
    (b"cross-origin-resource-policy", b"same-origin"),
    (b"origin-agent-cluster", b"?1"),
    (b"referrer-policy", b"no-referrer"),
    (b"strict-transport-security", b"max-age=31536000; includeSubDomains"),
    (b"x-content-type-options", b"nosniff"),
    (b"x-dns-prefetch-control", b"off"),
    (b"x-download-options", b"noopen"),
    (b"x-frame-options", b"SAMEORIGIN"),
    (b"x-permitted-cross-domain-policies", b"none"),
    (b"x-xss-protection", b"0"),
]


class CoreMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        # Express routing ignores a trailing slash: /api/v1/users/ and /api/v1/users are the same route.
        path: str = scope["path"]
        if len(path) > 1 and path.endswith("/"):
            scope = dict(scope, path=path.rstrip("/") or "/", raw_path=scope.get("raw_path", b"").rstrip(b"/") or b"/")
            path = scope["path"]

        request_id = str(uuid.uuid4())
        scope.setdefault("state", {})["request_id"] = request_id
        started = time.perf_counter()
        status = 500
        docs_page = path.startswith("/api/docs")

        async def send_wrapper(message: dict[str, Any]) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
                headers = list(message.get("headers", []))
                headers.append((b"x-request-id", request_id.encode()))
                # Swagger UI loads its bundle from a CDN, which the strict default CSP would block.
                headers.extend(h for h in SECURITY_HEADERS if not (docs_page and h[0] == b"content-security-policy"))
                for name, value in scope["state"].get("ratelimit_headers", {}).items():
                    headers.append((name.lower().encode(), value.encode()))
                message = {**message, "headers": headers}
            await send(message)

        limit = INGEST_BODY_LIMIT if path.startswith("/api/v1/ingest") else BODY_LIMIT
        declared = next((v for k, v in scope["headers"] if k == b"content-length"), None)
        received = 0

        async def receive_wrapper():
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > limit:
                    raise PayloadTooLarge()
            return message

        request = Request(scope)
        try:
            if declared is not None and declared.isdigit() and int(declared) > limit:
                raise PayloadTooLarge()
            await self.app(scope, receive_wrapper, send_wrapper)
        except PayloadTooLarge:
            response = error_response(AppError(413, "PAYLOAD_TOO_LARGE", "Request body too large"), request)
            await response(scope, receive, send_wrapper)
        finally:
            ms = (time.perf_counter() - started) * 1000
            if path not in ("/health", "/ready"):
                record_request(ms, status)
            level = logger.error if status >= 500 else logger.warn if status >= 400 else logger.info
            level("request completed", req={"id": request_id, "method": scope["method"], "url": path},
                  res={"statusCode": status}, responseTime=round(ms))


class ErrorBoundaryMiddleware:
    """Innermost layer: turns any unexpected exception into a JSON 500 *inside* the CORS layer, so browsers
    still see the response (and the request id) instead of an opaque network error."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        began = False

        async def send_wrapper(message):
            nonlocal began
            began = began or message["type"] == "http.response.start"
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        except Exception as exc:  # noqa: BLE001
            if began:
                raise
            request = Request(scope)
            response = await handle(request, exc)
            await response(scope, receive, send_wrapper)
