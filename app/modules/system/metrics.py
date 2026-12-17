"""
Process-local runtime telemetry. Everything here is measured from this Python process (requests served, ingest
batches handled, detection runs, geolocation lookups). Nothing is estimated or pre-filled, and all of it resets
when the process restarts; the health endpoint says so.
"""
import asyncio
import math
import os
import time
from collections import deque
from datetime import datetime, timezone
from typing import Any, Optional

import psutil

from app.db import utcnow


def percentile(sorted_values: list[float], p: float) -> Optional[float]:
    if not sorted_values:
        return None
    return sorted_values[min(len(sorted_values) - 1, math.floor((p / 100) * len(sorted_values)))]


def fixed(x: float, digits: int) -> float:
    """Number(x.toFixed(digits)): round half up on the exact binary value, like JavaScript."""
    from decimal import ROUND_HALF_UP, Decimal
    return float(Decimal(x).quantize(Decimal(1).scaleb(-digits), rounding=ROUND_HALF_UP))


# ---- HTTP requests -------------------------------------------------------------------------------
REQUEST_WINDOW_S = 5 * 60
_requests: deque[tuple[float, float, int]] = deque(maxlen=20_000)  # (time, ms, status)
_requests_total = 0
_server_errors_total = 0


def record_request(ms: float, status: int) -> None:
    global _requests_total, _server_errors_total
    _requests.append((time.time(), ms, status))
    _requests_total += 1
    if status >= 500:
        _server_errors_total += 1


def request_summary() -> dict[str, Any]:
    cutoff = time.time() - REQUEST_WINDOW_S
    recent = [r for r in _requests if r[0] >= cutoff]
    durations = sorted(r[1] for r in recent)
    errors = sum(1 for r in recent if r[2] >= 500)
    client_errors = sum(1 for r in recent if 400 <= r[2] < 500)
    return {
        "windowSeconds": REQUEST_WINDOW_S,
        "requests": len(recent),
        "requestsPerMinute": fixed(len(recent) / (REQUEST_WINDOW_S / 60), 2),
        "serverErrors": errors,
        "clientErrors": client_errors,
        "errorRate": errors / len(recent) if recent else None,
        "p50Ms": percentile(durations, 50),
        "p95Ms": percentile(durations, 95),
        "p99Ms": percentile(durations, 99),
        "totalSinceStart": _requests_total,
        "serverErrorsSinceStart": _server_errors_total,
    }


# ---- Ingest + detection --------------------------------------------------------------------------
_ingest: dict[str, Any] = {"batches": 0, "events": 0, "failedBatches": 0, "totalMs": 0.0, "lastAt": None, "lastMs": None, "recent": []}
_detection: dict[str, Any] = {
    "runs": 0, "failures": 0, "totalMs": 0.0, "alertsRaised": 0, "lastRunAt": None, "lastMs": None,
    "lastError": None, "lastFailureAt": None, "recent": [],
}


def _keep(arr: list, value: float, maximum: int = 500) -> None:
    arr.append(value)
    if len(arr) > maximum:
        arr.pop(0)


def record_ingest(events: int, ms: float, ok: bool) -> None:
    _ingest["batches"] += 1
    _ingest["events"] += events
    _ingest["totalMs"] += ms
    _ingest["lastAt"] = utcnow()
    _ingest["lastMs"] = ms
    if not ok:
        _ingest["failedBatches"] += 1
    _keep(_ingest["recent"], ms)


def record_detection(ms: float, alerts: int, error: Optional[BaseException] = None) -> None:
    _detection["runs"] += 1
    _detection["totalMs"] += ms
    _detection["lastRunAt"] = utcnow()
    _detection["lastMs"] = ms
    _keep(_detection["recent"], ms)
    if error is not None:
        _detection["failures"] += 1
        _detection["lastFailureAt"] = utcnow()
        _detection["lastError"] = str(error)[:300]
    else:
        _detection["alertsRaised"] += alerts


def pipeline_metrics() -> dict[str, Any]:
    ing = sorted(_ingest["recent"])
    det = sorted(_detection["recent"])
    return {
        "ingest": {
            "batches": _ingest["batches"],
            "events": _ingest["events"],
            "failedBatches": _ingest["failedBatches"],
            "avgBatchMs": fixed(_ingest["totalMs"] / _ingest["batches"], 1) if _ingest["batches"] else None,
            "p95BatchMs": percentile(ing, 95),
            "lastBatchAt": _ingest["lastAt"],
            "lastBatchMs": _ingest["lastMs"],
        },
        "detection": {
            "runs": _detection["runs"],
            "failures": _detection["failures"],
            "alertsRaised": _detection["alertsRaised"],
            "avgMs": fixed(_detection["totalMs"] / _detection["runs"], 1) if _detection["runs"] else None,
            "p95Ms": percentile(det, 95),
            "lastRunAt": _detection["lastRunAt"],
            "lastMs": _detection["lastMs"],
            "lastFailureAt": _detection["lastFailureAt"],
            "lastError": _detection["lastError"],
        },
    }


# ---- Geolocation providers -----------------------------------------------------------------------
_geo: dict[str, Any] = {"ok": 0, "failed": 0, "lastOkAt": None, "lastFailureAt": None, "lastError": None}


def record_geo_lookup(ok: bool, error: Optional[str] = None) -> None:
    if ok:
        _geo["ok"] += 1
        _geo["lastOkAt"] = utcnow()
    else:
        _geo["failed"] += 1
        _geo["lastFailureAt"] = utcnow()
        if error:
            _geo["lastError"] = error[:200]


def geo_metrics() -> dict[str, Any]:
    return dict(_geo)


# ---- Process sampler -----------------------------------------------------------------------------
_process = psutil.Process(os.getpid())
_started_at = time.time()


def memory_limit_bytes() -> int:
    """Container memory limit when one is set (cgroup v2/v1), otherwise total system memory."""
    for path in ("/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"):
        try:
            raw = open(path).read().strip()
            if raw.isdigit() and int(raw) < psutil.virtual_memory().total:
                return int(raw)
        except OSError:
            pass
    return psutil.virtual_memory().total


class LoopMonitor:
    """Event-loop delay: how late a 20 ms timer fires (the equivalent of Node's monitorEventLoopDelay)."""

    RESOLUTION = 0.02

    def __init__(self) -> None:
        self.samples: list[float] = []
        self._task: Optional[asyncio.Task] = None

    def start(self) -> None:
        if self._task is None:
            self._task = asyncio.get_running_loop().create_task(self._run())

    def stop(self) -> None:
        if self._task:
            self._task.cancel()
            self._task = None

    async def _run(self) -> None:
        while True:
            t = time.perf_counter()
            await asyncio.sleep(self.RESOLUTION)
            lag_ms = max(0.0, (time.perf_counter() - t - self.RESOLUTION) * 1000)
            self.samples.append(lag_ms)
            if len(self.samples) > 2000:
                del self.samples[:1000]

    def drain(self) -> list[float]:
        out, self.samples = self.samples, []
        return out


loop_monitor = LoopMonitor()
_last_cpu = time.process_time()
_last_cpu_at = time.perf_counter()


def sample_process() -> dict[str, Any]:
    """CPU use and event-loop delay accumulated since the previous call, which resets both counters."""
    global _last_cpu, _last_cpu_at
    now, cpu = time.perf_counter(), time.process_time()
    elapsed, used = now - _last_cpu_at, cpu - _last_cpu
    _last_cpu, _last_cpu_at = cpu, now
    lags = sorted(loop_monitor.drain())
    rss = _process.memory_info().rss
    return {
        "t": int(time.time() * 1000),
        "cpuPercent": fixed(used / elapsed * 100, 1) if elapsed > 0 else 0,
        "rssBytes": rss,
        "heapUsedBytes": rss,
        "loopMeanMs": fixed(sum(lags) / len(lags), 2) if lags else 0,
        "loopP99Ms": fixed(percentile(lags, 99) or 0, 2),
        "loopMaxMs": fixed(lags[-1], 2) if lags else 0,
    }


def started_at() -> datetime:
    return datetime.fromtimestamp(_started_at, tz=timezone.utc).replace(tzinfo=None)


def uptime_seconds() -> int:
    return round(time.time() - _started_at)
