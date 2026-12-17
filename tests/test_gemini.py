"""Gemini client against a mocked provider (no network, no API key needed)."""
import json
import os

os.environ.setdefault("DATABASE_URL", "postgresql://u:p@localhost:5432/x")
os.environ.setdefault("JWT_SECRET", "x" * 40)

import httpx
import pytest

from app.common.errors import AppError
from app.config import settings
from app.modules.ai import gemini

GOOD = {
    "summary": "Likely SQL injection.", "threatType": "SQL injection", "riskScore": 82, "severity": "HIGH",
    "falsePositiveLikelihood": "LOW", "mitreTechniques": [{"id": "T1190", "name": "Exploit Public-Facing Application"}],
    "indicators": ["1.2.3.4"], "recommendedActions": ["Block the IP"],
}


def mock_client(monkeypatch, handler):
    real = httpx.AsyncClient
    monkeypatch.setattr(gemini.httpx, "AsyncClient", lambda **kw: real(transport=httpx.MockTransport(handler), **kw))


def reply(payload):
    return httpx.Response(200, json={"candidates": [{"content": {"parts": [{"text": json.dumps(payload)}]}}]})


@pytest.fixture(autouse=True)
def key(monkeypatch):
    monkeypatch.setattr(settings, "GEMINI_API_KEY", "test-key")


async def test_success_request_shape_and_redaction(monkeypatch):
    seen = {}

    def handler(request: httpx.Request):
        seen["url"], seen["key"], seen["body"] = str(request.url), request.headers["x-goog-api-key"], json.loads(request.content)
        return reply(GOOD)

    mock_client(monkeypatch, handler)
    out = await gemini.analyse({"events": [{"message": "login password=hunter2 Bearer abcdefghijk", "token": "t"}]})
    assert out == GOOD
    assert seen["url"].endswith(f"/models/{settings.GEMINI_MODEL}:generateContent") and seen["key"] == "test-key"
    cfg = seen["body"]["generationConfig"]
    assert cfg["responseMimeType"] == "application/json" and cfg["responseJsonSchema"]["required"]
    sent = seen["body"]["contents"][0]["parts"][0]["text"]
    assert "hunter2" not in sent and "abcdefghijk" not in sent and '"token":"[REDACTED]"' in sent
    assert "untrusted" in seen["body"]["systemInstruction"]["parts"][0]["text"]


@pytest.mark.parametrize("handler", [
    lambda r: httpx.Response(500, json={}),
    lambda r: httpx.Response(200, json={"candidates": []}),
    lambda r: reply({**GOOD, "riskScore": 500}),
    lambda r: reply({**GOOD, "severity": "SEVERE"}),
    lambda r: httpx.Response(200, json={"candidates": [{"content": {"parts": [{"text": "not json"}]}}]}),
])
async def test_provider_failures_map_to_502(monkeypatch, handler):
    mock_client(monkeypatch, handler)
    with pytest.raises(AppError) as e:
        await gemini.analyse({"events": []})
    assert e.value.status == 502 and e.value.code == "AI_PROVIDER_ERROR"


async def test_not_configured_is_503(monkeypatch):
    monkeypatch.setattr(settings, "GEMINI_API_KEY", None)
    with pytest.raises(AppError) as e:
        await gemini.analyse({})
    assert (e.value.status, e.value.code) == (503, "SERVICE_UNAVAILABLE")
