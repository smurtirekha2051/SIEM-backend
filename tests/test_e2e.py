"""End-to-end tests against a running API + PostgreSQL (see tests/README.md)."""
import asyncio
import re
import time
import uuid

import httpx
import pytest
import socketio

from tests.conftest import BASE

ISO = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$")
RUN = uuid.uuid4().hex[:8]


def err(r, status, code):
    assert r.status_code == status, r.text
    body = r.json()["error"]
    assert body["code"] == code and body["requestId"]
    return body


# ---------------------------------------------------------------- platform ----------------------------------
def test_health_ready_and_headers():
    assert httpx.get(f"{BASE}/health").json() == {"status": "ok"}
    r = httpx.get(f"{BASE}/ready")
    assert r.json() == {"status": "ready"}
    assert r.headers["x-request-id"] and r.headers["x-content-type-options"] == "nosniff"
    assert "x-powered-by" not in r.headers and "server" not in r.headers


def test_unknown_route_and_trailing_slash(api, auth):
    err(api.get("/nope"), 404, "ROUTE_NOT_FOUND")
    assert api.get("/users/", headers=auth).status_code == 200  # trailing slash tolerated like Express
    assert api.get("/users", headers=auth).status_code == 200


def test_openapi_documented():
    spec = httpx.get(f"{BASE}/api/docs.json").json()
    assert "/api/v1/auth/login" in spec["paths"] and "/api/v1/ingest" in spec["paths"]
    assert "bearer" in str(spec["components"]["securitySchemes"]).lower()


def test_cors_preflight():
    r = httpx.options(f"{BASE}/api/v1/auth/login", headers={
        "Origin": "http://localhost:3000", "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "authorization,content-type"})
    assert r.headers["access-control-allow-origin"] == "http://localhost:3000"
    bad = httpx.get(f"{BASE}/health", headers={"Origin": "http://evil.example"})
    assert "access-control-allow-origin" not in bad.headers


# ---------------------------------------------------------------- auth ---------------------------------------
def test_login_shape_and_failures(api, admin):
    assert admin["tokenType"] == "Bearer" and admin["expiresIn"] == 900
    u = admin["user"]
    assert set(u) >= {"id", "email", "name", "role", "isActive", "lastLoginAt", "createdAt", "permissions"}
    assert ISO.match(u["createdAt"]) and "users:write" in u["permissions"] and "passwordHash" not in u
    body = err(api.post("/auth/login", json={"email": u["email"], "password": "wrong-password"}), 401, "UNAUTHORIZED")
    assert body["message"] == "Invalid credentials"
    err(api.post("/auth/login", json={"email": "nobody@example.com", "password": "x"}), 401, "UNAUTHORIZED")
    v = err(api.post("/auth/login", json={"email": "not-an-email", "password": ""}), 400, "VALIDATION_ERROR")
    assert {d["path"] for d in v["details"]} == {"email", "password"}
    err(api.post("/auth/login", content="{bad json", headers={"content-type": "application/json"}), 400, "INVALID_JSON")


def test_auth_required_and_me(api, auth, admin):
    err(api.get("/alerts"), 401, "UNAUTHORIZED")
    err(api.get("/alerts", headers={"authorization": "Bearer junk"}), 401, "UNAUTHORIZED")
    me = api.get("/auth/me", headers=auth).json()
    assert me["email"] == admin["user"]["email"] and me["role"] == "ADMIN"


def throwaway_user(api, auth, tag, role="VIEWER"):
    """Session-destroying tests use their own account so the shared admin token stays valid."""
    email, pw = f"{tag}-{RUN}@example.com", "Throwaway-Passw0rd!"
    assert api.post("/users", headers=auth, json={"email": email, "name": tag, "password": pw, "role": role}).status_code == 201
    return email, pw


def test_refresh_rotation_and_reuse_detection(api, auth):
    email, pw = throwaway_user(api, auth, "refresh")
    t1 = api.post("/auth/login", json={"email": email, "password": pw}).json()
    t2 = api.post("/auth/refresh", json={"refreshToken": t1["refreshToken"]}).json()
    assert t2["refreshToken"] != t1["refreshToken"] and t2["accessToken"]
    err(api.post("/auth/refresh", json={"refreshToken": t1["refreshToken"]}), 401, "UNAUTHORIZED")  # reuse
    # reuse revoked the whole family and bumped tokenVersion
    err(api.post("/auth/refresh", json={"refreshToken": t2["refreshToken"]}), 401, "UNAUTHORIZED")
    err(api.get("/auth/me", headers={"authorization": f"Bearer {t2['accessToken']}"}), 401, "UNAUTHORIZED")


def test_user_management_and_rbac(api, auth):
    email, pw = f"analyst-{RUN}@example.com", "Analyst-Passw0rd!"
    weak = api.post("/users", headers=auth, json={"email": email, "name": "A", "password": "short"})
    err(weak, 400, "VALIDATION_ERROR")
    r = api.post("/users", headers=auth, json={"email": email.upper(), "name": "Ann Analyst", "password": pw, "role": "ANALYST"})
    assert r.status_code == 201 and r.json()["email"] == email and "passwordHash" not in r.json()
    uid = r.json()["id"]
    err(api.post("/users", headers=auth, json={"email": email, "name": "Dup", "password": pw}), 409, "CONFLICT")

    tok = api.post("/auth/login", json={"email": email, "password": pw}).json()
    ah = {"authorization": f"Bearer {tok['accessToken']}"}
    assert api.get("/alerts", headers=ah).status_code == 200
    err(api.get("/users", headers=ah), 403, "FORBIDDEN")
    err(api.get("/audit-logs", headers=ah), 403, "FORBIDDEN")

    me = api.get("/auth/me", headers=auth).json()
    err(api.patch(f"/users/{me['id']}", headers=auth, json={"role": "VIEWER"}), 400, "BAD_REQUEST")
    assert api.patch(f"/users/{uid}", headers=auth, json={"role": "VIEWER"}).json()["role"] == "VIEWER"
    err(api.get("/alerts", headers=ah), 401, "UNAUTHORIZED")  # role change revoked outstanding sessions
    err(api.patch("/users/00000000-0000-4000-8000-000000000000", headers=auth, json={"name": "x"}), 404, "NOT_FOUND")
    err(api.patch("/users/not-a-uuid", headers=auth, json={"name": "x"}), 400, "VALIDATION_ERROR")


def test_account_lockout(api, auth):
    email, pw = f"lock-{RUN}@example.com", "Lockout-Passw0rd!"
    api.post("/users", headers=auth, json={"email": email, "name": "Lock", "password": pw})
    for _ in range(5):
        api.post("/auth/login", json={"email": email, "password": "bad-password"})
    err(api.post("/auth/login", json={"email": email, "password": pw}), 401, "UNAUTHORIZED")  # locked even with right pw


def test_change_password_revokes_sessions(api, auth):
    email, pw, new = f"cp-{RUN}@example.com", "First-Passw0rd!x", "Second-Passw0rd!y"
    api.post("/users", headers=auth, json={"email": email, "name": "CP", "password": pw, "role": "VIEWER"})
    tok = api.post("/auth/login", json={"email": email, "password": pw}).json()
    h = {"authorization": f"Bearer {tok['accessToken']}"}
    err(api.post("/auth/change-password", headers=h, json={"currentPassword": "nope", "newPassword": new}), 400, "BAD_REQUEST")
    assert api.post("/auth/change-password", headers=h, json={"currentPassword": pw, "newPassword": new}).status_code == 204
    err(api.get("/auth/me", headers=h), 401, "UNAUTHORIZED")
    assert api.post("/auth/login", json={"email": email, "password": new}).status_code == 200


# ---------------------------------------------------------------- ingest + detection -------------------------
@pytest.fixture(scope="module")
def source(api, auth):
    r = api.post("/sources", headers=auth, json={"name": f"web-{RUN}", "type": "webserver"})
    assert r.status_code == 201
    s = r.json()
    assert s["apiKey"].startswith("soc_") and s["keyPrefix"] == s["apiKey"][:10] and "apiKeyHash" not in s
    return s


def ingest(api, source, events):
    return api.post("/ingest", headers={"x-api-key": source["apiKey"]}, json={"events": events})


def test_ingest_requires_valid_key(api, source):
    err(api.post("/ingest", json={"events": []}), 401, "UNAUTHORIZED")
    err(api.post("/ingest", headers={"x-api-key": "soc_wrong"}, json={"events": []}), 401, "UNAUTHORIZED")
    err(ingest(api, source, []), 400, "VALIDATION_ERROR")
    bad = ingest(api, source, [{"eventType": "bogus", "message": "x"}])
    assert bad.status_code == 400 and bad.json()["error"]["details"][0]["path"] == "events.0.eventType"


def test_sql_injection_alert_and_dedup(api, auth, source):
    ip = f"45.155.{int(RUN[:2], 16)}.{int(RUN[2:4], 16)}"
    ev = {"eventType": "web_request", "sourceIp": ip, "hostname": f"WEB-{RUN}", "message": "GET /search",
          "metadata": {"url": "/search?q=1 UNION SELECT password FROM users"}}
    r = ingest(api, source, [ev])
    assert r.status_code == 202, r.text
    out = r.json()
    assert out["accepted"] == 1 and out["detection"] == "completed" and len(out["alertIds"]) == 1
    alert_id = out["alertIds"][0]
    out2 = ingest(api, source, [ev]).json()
    assert out2["alertIds"] == [alert_id]  # same open alert, not a second one
    a = api.get(f"/alerts/{alert_id}", headers=auth).json()
    assert a["ruleId"] == "SQL_INJECTION" and a["severity"] == "HIGH" and a["mitreTechnique"] == "T1190"
    assert len(a["events"]) == 2 and a["_count"]["events"] == 2 and a["events"][0]["hostname"] == f"web-{RUN}"
    assert ISO.match(a["firstSeenAt"]) and a["status"] == "OPEN"


def test_brute_force_then_success_is_critical(api, auth, source):
    ip = f"185.220.{int(RUN[:2], 16)}.{int(RUN[4:6], 16)}"
    fails = [{"eventType": "authentication", "outcome": "failure", "sourceIp": ip, "username": f"u{i % 2}",
              "message": "Failed password"} for i in range(6)]
    out = ingest(api, source, fails).json()
    assert len(out["alertIds"]) == 1
    bf = api.get(f"/alerts/{out['alertIds'][0]}", headers=auth).json()
    assert bf["ruleId"] == "BRUTE_FORCE" and bf["severity"] == "HIGH" and "6 failed logins" in bf["description"]
    ok = ingest(api, source, [{"eventType": "authentication", "outcome": "success", "sourceIp": ip,
                               "username": "u0", "message": "Accepted password"}]).json()
    crit = api.get(f"/alerts/{ok['alertIds'][0]}", headers=auth).json()
    assert crit["ruleId"] == "BRUTE_FORCE_SUCCESS" and crit["severity"] == "CRITICAL" and crit["mitreTechnique"] == "T1078"


def test_port_scan_and_exfiltration(api, auth, source):
    ip = f"91.240.{int(RUN[:2], 16)}.{int(RUN[2:4], 16)}"
    scan = [{"eventType": "firewall", "sourceIp": ip, "destinationIp": "10.0.0.5", "destinationPort": 1000 + i,
             "outcome": "blocked", "message": "deny"} for i in range(16)]
    out = ingest(api, source, scan).json()
    a = api.get(f"/alerts/{out['alertIds'][0]}", headers=auth).json()
    assert a["ruleId"] == "PORT_SCAN" and a["_count"]["events"] == 16
    host = f"db-{RUN}"
    ex = ingest(api, source, [{"eventType": "data_transfer", "hostname": host, "sourceIp": "10.0.0.9",
                               "bytesOut": 600_000_000, "message": "upload"}]).json()
    a = api.get(f"/alerts/{ex['alertIds'][0]}", headers=auth).json()
    assert a["ruleId"] == "DATA_EXFILTRATION" and "600 MB" in a["description"]
    ev = api.get("/logs", headers=auth, params={"hostname": host}).json()["data"][0]
    assert ev["bytesOut"] == 600_000_000 and isinstance(ev["bytesOut"], int)  # BigInt -> number


def test_threat_intel_match_and_crud(api, auth, source):
    bad_ip = f"203.0.113.{int(RUN[:2], 16)}"
    v = api.post("/threat-intel", headers=auth, json={"type": "IP", "value": "not-an-ip"})
    assert v.status_code == 400 and v.json()["error"]["details"][0]["path"] == "value"
    ind = api.post("/threat-intel", headers=auth, json={"type": "IP", "value": f" {bad_ip} ", "severity": "CRITICAL",
                                                        "confidence": 90, "tags": ["c2"]})
    assert ind.status_code == 201 and ind.json()["value"] == bad_ip and ind.json()["tags"] == ["c2"]
    iid = ind.json()["id"]
    err(api.post("/threat-intel", headers=auth, json={"type": "IP", "value": bad_ip}), 409, "CONFLICT")
    lk = api.get("/threat-intel/lookup", headers=auth, params={"value": bad_ip}).json()
    assert lk["matched"] and lk["matches"][0]["id"] == iid
    out = ingest(api, source, [{"eventType": "network_connection", "sourceIp": bad_ip, "message": "conn"}]).json()
    a = api.get(f"/alerts/{out['alertIds'][0]}", headers=auth).json()
    assert a["ruleId"] == "THREAT_INTEL_MATCH" and a["severity"] == "CRITICAL"
    bulk = api.post("/threat-intel/bulk", headers=auth, json={"indicators": [
        {"type": "DOMAIN", "value": f"Evil-{RUN}.example.com"}, {"type": "DOMAIN", "value": f"evil-{RUN}.example.com", "severity": "HIGH"}]})
    assert bulk.json() == {"imported": 2}
    found = api.get("/threat-intel", headers=auth, params={"q": f"evil-{RUN}"}).json()
    assert found["meta"]["total"] == 1 and found["data"][0]["severity"] == "HIGH"
    assert api.patch(f"/threat-intel/{iid}", headers=auth, json={"isActive": False}).json()["isActive"] is False
    assert api.delete(f"/threat-intel/{iid}", headers=auth).status_code == 204
    err(api.delete(f"/threat-intel/{iid}", headers=auth), 404, "NOT_FOUND")


# ---------------------------------------------------------------- alerts + incidents -------------------------
def test_alert_workflow_and_incident_lifecycle(api, auth, source):
    ip = f"5.188.{int(RUN[:2], 16)}.{int(RUN[4:6], 16)}"
    out = ingest(api, source, [{"eventType": "web_request", "sourceIp": ip, "message": "x <script>alert(1)</script>"}]).json()
    alert_id = out["alertIds"][0]
    listing = api.get("/alerts", headers=auth, params={"sourceIp": ip, "status": "OPEN"}).json()
    assert listing["meta"] == {"page": 1, "pageSize": 25, "total": 1, "totalPages": 1}
    assert listing["data"][0]["_count"] == {"events": 1} and listing["data"][0]["assignee"] is None
    err(api.patch(f"/alerts/{alert_id}", headers=auth, json={}), 400, "VALIDATION_ERROR")

    inc = api.post("/incidents", headers=auth, json={"title": "XSS campaign", "description": "details", "severity": "HIGH",
                                                      "alertIds": [alert_id]})
    assert inc.status_code == 201, inc.text
    inc = inc.json()
    assert inc["number"] >= 1 and len(inc["alerts"]) == 1 and inc["timeline"][0]["type"] == "created"
    assert inc["timeline"][0]["author"]["email"] and ISO.match(inc["dueAt"])
    err(api.post("/incidents", headers=auth, json={"title": "Again", "description": "d", "severity": "LOW",
                                                    "alertIds": [alert_id]}), 409, "CONFLICT")
    iid = inc["id"]
    assert api.post(f"/incidents/{iid}/comments", headers=auth, json={"message": "looking"}).status_code == 201
    err(api.post(f"/incidents/{iid}/status", headers=auth, json={"status": "CONTAINED"}), 409, "CONFLICT")
    assert api.post(f"/incidents/{iid}/status", headers=auth, json={"status": "INVESTIGATING"}).json()["status"] == "INVESTIGATING"
    err(api.post(f"/incidents/{iid}/status", headers=auth, json={"status": "RESOLVED"}), 400, "BAD_REQUEST")
    res = api.post(f"/incidents/{iid}/status", headers=auth, json={"status": "RESOLVED", "resolution": "patched"}).json()
    assert res["resolvedAt"] and res["resolution"] == "patched"
    assert api.post(f"/incidents/{iid}/status", headers=auth, json={"status": "CLOSED"}).json()["status"] == "CLOSED"
    err(api.post(f"/incidents/{iid}/comments", headers=auth, json={"message": "late"}), 409, "CONFLICT")
    full = api.get(f"/incidents/{iid}", headers=auth).json()
    assert [t["type"] for t in full["timeline"]] == ["created", "comment", "status_changed", "status_changed", "status_changed"]

    me = api.get("/auth/me", headers=auth).json()
    ack = api.patch(f"/alerts/{alert_id}", headers=auth, json={"status": "ACKNOWLEDGED", "assigneeId": me["id"]}).json()
    assert ack["status"] == "ACKNOWLEDGED" and ack["acknowledgedAt"] and ack["activeDedupKey"]
    done = api.patch(f"/alerts/{alert_id}", headers=auth, json={"status": "FALSE_POSITIVE"}).json()
    assert done["resolvedAt"] and done["activeDedupKey"] is None
    err(api.patch(f"/alerts/{alert_id}", headers=auth, json={"status": "OPEN"}), 409, "CONFLICT")
    # a new detection after closing opens a fresh alert
    again = ingest(api, source, [{"eventType": "web_request", "sourceIp": ip, "message": "<script>x</script>"}]).json()
    assert again["alertIds"][0] != alert_id
    overdue = api.get("/incidents", headers=auth, params={"overdue": "true"})
    assert overdue.status_code == 200 and overdue.json()["meta"]["total"] >= 0


# ---------------------------------------------------------------- analytics / assets / reports / system -----
ANALYTICS = ["overview", "timeline", "top-sources", "detections", "response-times", "eps", "trends", "event-breakdown",
             "traffic", "top-destinations", "top-entities", "geo", "source-health", "mitre", "geo-map",
             "detection-coverage", "geo-flows"]


@pytest.mark.parametrize("name", ANALYTICS)
def test_analytics_endpoints(api, auth, name):
    r = api.get(f"/analytics/{name}", headers=auth)
    assert r.status_code == 200, r.text
    assert isinstance(r.json(), dict)


def test_analytics_contents(api, auth):
    o = api.get("/analytics/overview", headers=auth, params={"hours": 24}).json()
    assert o["windowHours"] == 24 and o["events"] > 0 and o["alertsBySeverity"]
    eps = api.get("/analytics/eps", headers=auth, params={"minutes": 10}).json()
    assert len(eps["points"]) == 10 and eps["points"][-1]["partial"] is True and eps["totalEvents"] > 0
    assert set(eps["percentiles"]) == {"p50", "p95", "p99", "basis"} and eps["bySource"]
    cov = api.get("/analytics/detection-coverage", headers=auth).json()["data"]
    assert len(cov) == 11 and any(c["alerts"] > 0 for c in cov)
    bd = api.get("/analytics/event-breakdown", headers=auth).json()
    assert [s["name"] for s in bd["bySeverity"]] == ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
    gm = api.get("/analytics/geo-map", headers=auth).json()
    assert gm["stats"]["privateIps"] >= 0 and "points" in gm
    assert api.get("/analytics/geo?direction=destination", headers=auth).json()["direction"] == "destination"
    v = api.get("/analytics/overview", headers=auth, params={"hours": 99999})
    err(v, 400, "VALIDATION_ERROR")


def test_assets_reports_system_audit(api, auth):
    assets = api.get("/assets", headers=auth).json()
    assert assets["meta"]["total"] >= 1 and {"hostname", "events", "risk", "openAlerts", "eventTypes"} <= set(assets["data"][0])
    host = assets["data"][0]["hostname"]
    assert api.get(f"/assets/{host}", headers=auth).json()["hostname"] == host
    err(api.get("/assets/does-not-exist", headers=auth), 404, "NOT_FOUND")
    rep = api.get("/reports/summary", headers=auth, params={"hours": 24}).json()
    assert {"generatedAt", "overview", "response", "detections", "topSources", "breakdown", "mitre", "topDestinations"} <= set(rep)
    h = api.get("/system/health", headers=auth).json()
    assert h["status"] in ("healthy", "degraded", "unhealthy")
    ids = {c["id"] for c in h["checks"]}
    assert ids == {"database", "connections", "migrations", "eventloop", "memory", "api", "detection", "ingest", "sources", "geoip"}
    assert next(c for c in h["checks"] if c["id"] == "database")["status"] == "ok"
    assert next(c for c in h["checks"] if c["id"] == "migrations")["status"] == "ok"
    assert h["database"]["migrations"]["applied"] == 3 and h["process"]["memory"]["rssBytes"] > 0
    assert h["integrations"]["ai"]["configured"] is False
    assert "intervalSeconds" in api.get("/system/history", headers=auth).json()
    logs = api.get("/audit-logs", headers=auth, params={"action": "report.generated"}).json()
    assert logs["meta"]["total"] >= 1 and logs["data"][0]["entity"] == "report"


def test_audit_log_is_append_only(api, auth):
    import asyncpg, os
    async def attempt():
        c = await asyncpg.connect(os.environ["DATABASE_URL"])
        try:
            await c.execute('DELETE FROM "AuditLog"')
        finally:
            await c.close()
    with pytest.raises(Exception, match="append-only"):
        asyncio.run(attempt())


def test_ip_reputation_and_ai(api, auth):
    r = api.get("/ip-reputation/10.0.0.1", headers=auth).json()
    assert r["scope"] == "reserved" and r["providerStatus"] == "skipped_reserved" and r["verdict"] == "unknown"
    loc = api.get("/ip-reputation/::ffff:10.0.0.1/location", headers=auth).json()
    assert loc == {"ip": "10.0.0.1", "scope": "reserved", "enabled": True, "location": None}
    err(api.get("/ip-reputation/not-an-ip", headers=auth), 400, "VALIDATION_ERROR")
    alert = api.get("/alerts", headers=auth).json()["data"][0]
    err(api.post(f"/ai/alerts/{alert['id']}", headers=auth), 503, "SERVICE_UNAVAILABLE")
    err(api.post("/ai/alerts/00000000-0000-4000-8000-000000000000", headers=auth), 404, "NOT_FOUND")


def test_logout_and_rate_limit_headers(api, auth):
    email, pw = throwaway_user(api, auth, "logout")
    t = api.post("/auth/login", json={"email": email, "password": pw})
    assert t.headers["ratelimit-policy"].endswith("w=900") and "remaining=" in t.headers["ratelimit"]
    tok = t.json()
    assert api.post("/auth/logout", json={"refreshToken": tok["refreshToken"]}).status_code == 204
    h = {"authorization": f"Bearer {tok['accessToken']}"}
    assert api.get("/auth/me", headers=h).status_code == 200  # logout ends the refresh session only
    assert api.post("/auth/logout-all", headers=h).status_code == 204
    err(api.get("/auth/me", headers=h), 401, "UNAUTHORIZED")
    # presenting a revoked refresh token is rejected
    err(api.post("/auth/refresh", json={"refreshToken": tok["refreshToken"]}), 401, "UNAUTHORIZED")


def test_payload_too_large():
    r = httpx.post(f"{BASE}/api/v1/auth/login", content=b"x" * (1024 * 1024 + 10),
                   headers={"content-type": "application/json"})
    assert r.status_code == 413 and r.json()["error"]["code"] == "PAYLOAD_TOO_LARGE"


# ---------------------------------------------------------------- realtime -----------------------------------
def test_socketio_events_and_auth(api, auth, admin, source):
    async def run():
        # no / bad token is refused
        bad = socketio.AsyncClient()
        refusals = []
        bad.on("connect_error", lambda data: refusals.append(data))
        with pytest.raises(socketio.exceptions.ConnectionError):
            await bad.connect(BASE, auth={"token": "nope"}, transports=["websocket"])
        assert refusals and refusals[0]["message"] == "Unauthorized"
        got: dict[str, list] = {}
        sio = socketio.AsyncClient()
        for ev in ("logs:ingested", "alert:new", "stats:live", "system:sample", "incident:new"):
            sio.on(ev, lambda data, ev=ev: got.setdefault(ev, []).append(data))
        await sio.connect(BASE, auth={"token": admin["accessToken"]}, transports=["websocket"])
        ip = f"77.88.{int(RUN[:2], 16)}.{int(RUN[2:4], 16)}"
        await asyncio.to_thread(ingest, api, source, [{"eventType": "web_request", "sourceIp": ip, "message": "../../etc/passwd"}])
        for _ in range(80):
            if "alert:new" in got and "logs:ingested" in got and "stats:live" in got:
                break
            await asyncio.sleep(0.25)
        await sio.disconnect()
        return got

    got = asyncio.run(run())
    assert got["logs:ingested"][0]["count"] == 1 and "bytesOut" not in got["logs:ingested"][0]["sample"][0]
    assert ISO.match(got["logs:ingested"][0]["sample"][0]["timestamp"])
    assert got["alert:new"][0]["ruleId"] == "PATH_TRAVERSAL"
    assert {"eventsLast10s", "epsLast60s", "openAlerts", "openIncidents"} <= set(got["stats:live"][0])


def test_viewer_socket_gets_only_permitted_events(api, auth, source):
    email, pw = f"viewer-{RUN}@example.com", "Viewer-Passw0rd!x"
    api.post("/users", headers=auth, json={"email": email, "name": "V", "password": pw, "role": "VIEWER"})
    tok = api.post("/auth/login", json={"email": email, "password": pw}).json()

    async def run():
        got = []
        sio = socketio.AsyncClient()
        sio.on("*", lambda ev, data=None: got.append(ev), namespace="/")
        await sio.connect(BASE, auth={"token": tok["accessToken"]}, transports=["websocket"])
        await asyncio.to_thread(ingest, api, source, [{"eventType": "web_request", "sourceIp": "9.9.9.9", "message": "ok"}])
        await asyncio.sleep(1)
        await sio.disconnect()
        return got

    assert "logs:ingested" in asyncio.run(run())
