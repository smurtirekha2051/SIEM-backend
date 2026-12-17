"""Fixed-window, in-memory rate limiters (one counter per client IP per limiter), like express-rate-limit.
Each process counts separately: scaling out needs a shared store such as Redis."""
import math
import time

from fastapi import Request

from app.common.errors import AppError
from app.common.request import client_ip


class RateLimiter:
    def __init__(self, window_ms: int, limit: int):
        self.window = window_ms / 1000
        self.limit = limit
        self._hits: dict[str, tuple[int, float]] = {}
        self._calls = 0

    def _purge(self, now: float) -> None:
        self._calls += 1
        if self._calls % 2000 == 0:
            self._hits = {k: v for k, v in self._hits.items() if v[1] > now}

    async def __call__(self, request: Request) -> None:
        now = time.monotonic()
        self._purge(now)
        key = client_ip(request)
        count, reset_at = self._hits.get(key, (0, now + self.window))
        if reset_at <= now:
            count, reset_at = 0, now + self.window
        count += 1
        self._hits[key] = (count, reset_at)
        reset = max(1, math.ceil(reset_at - now))
        headers = {
            "RateLimit-Policy": f"{self.limit};w={int(self.window)}",
            "RateLimit": f"limit={self.limit}, remaining={max(0, self.limit - count)}, reset={reset}",
        }
        request.state.ratelimit_headers = headers
        if count > self.limit:
            raise AppError(429, "RATE_LIMITED", "Too many requests", headers={**headers, "Retry-After": str(reset)})


limits = type("Limits", (), {})()
limits.api = RateLimiter(60_000, 300)
limits.login = RateLimiter(15 * 60_000, 20)
limits.session = RateLimiter(15 * 60_000, 200)
limits.ingest = RateLimiter(60_000, 1200)
limits.ai = RateLimiter(60_000, 10)
