"""Pure unit tests (no database or server needed)."""
import os

os.environ.setdefault("DATABASE_URL", "postgresql://u:p@localhost:5432/x")
os.environ.setdefault("JWT_SECRET", "x" * 40)

from datetime import datetime

import pytest

from app.common.ip import is_reserved_ip, normalize_ip
from app.common.permissions import can
from app.common.serialize import dumps
from app.modules.ai.redact import redact
from app.modules.detection.rules import SIGNATURES, _safe_decode, signature_findings
from app.models import LogEvent


def test_normalize_ip():
    assert normalize_ip("::ffff:192.168.1.5") == "192.168.1.5"
    assert normalize_ip("2001:0DB8:0:0:0:0:0:1") == "2001:db8::1"
    assert normalize_ip("10.0.0.1") == "10.0.0.1"


def test_reserved_ranges():
    for ip in ("10.1.2.3", "127.0.0.1", "192.168.0.9", "172.16.5.5", "::1", "fe80::1", "169.254.1.1", "203.0.113.7"):
        assert is_reserved_ip(ip), ip
    for ip in ("8.8.8.8", "45.155.205.1", "2606:4700::1111"):
        assert not is_reserved_ip(ip), ip


def test_permissions():
    assert can("VIEWER", "logs:read") and not can("VIEWER", "logs:write")
    assert can("ANALYST", "ai:analyze") and not can("ANALYST", "incidents:close")
    assert can("SOC_MANAGER", "audit:read") and not can("SOC_MANAGER", "users:write")
    assert can("ADMIN", "users:write")


def test_json_matches_express_format():
    out = dumps({"d": datetime(2026, 12, 9, 12, 8, 1, 123456), "n": 5.0, "f": 1.5, "b": 2**40, "x": None})
    assert out == '{"d":"2026-12-09T12:08:01.123Z","n":5,"f":1.5,"b":1099511627776,"x":null}'


def test_redaction():
    r = redact({"password": "x", "msg": "Authorization: Bearer abcdefghijkl and token=SECRET1 AKIAABCDEFGHIJKLMNOP"})
    assert r["password"] == "[REDACTED]"
    assert "abcdefghijkl" not in r["msg"] and "SECRET1" not in r["msg"] and "AKIA" not in r["msg"]


def _event(message, **kw):
    return LogEvent(id="e1", timestamp=datetime(2026, 1, 1), eventType=kw.pop("eventType", "web_request"),
                    message=message, **kw)


@pytest.mark.parametrize("message,rule", [
    ("GET /x?id=1 UNION SELECT password FROM users", "SQL_INJECTION"),
    ("GET /search?q=%3Cscript%3Ealert(1)%3C/script%3E", "XSS"),
    ("GET /../../etc/passwd", "PATH_TRAVERSAL"),
    ("GET /a?b=1; cat /etc/passwd", "COMMAND_INJECTION"),
])
def test_signatures(message, rule):
    assert rule in {f.rule_id for f in signature_findings(_event(message, sourceIp="1.2.3.4"))}


def test_benign_message_has_no_findings():
    assert signature_findings(_event("GET /index.html 200", sourceIp="1.2.3.4")) == []


def test_malformed_percent_escape_leaves_text_untouched():
    assert _safe_decode("100%zz") == "100%zz"
    assert _safe_decode("a%20b+c") == "a b c"


def test_severity_rules():
    f = signature_findings(_event("1 UNION SELECT 1", sourceIp="1.1.1.1", outcome="success"))[0]
    assert f.severity == "CRITICAL" and f.key == "SQL_INJECTION:1.1.1.1" and f.mitre_technique == "T1190"
    m = signature_findings(_event("x", eventType="malware_detected", hostname="h1", outcome="blocked"))[0]
    assert (m.rule_id, m.severity, m.key) == ("MALWARE", "MEDIUM", "MALWARE:h1")
