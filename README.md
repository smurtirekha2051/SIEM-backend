# Enterprise SOC Command Center (FastAPI)

AI-powered SIEM and threat intelligence backend: **Python 3.12, FastAPI, SQLAlchemy 2 (async), PostgreSQL,
python-socketio, Gemini**. This is a one-to-one port of the Node.js/Express/Prisma backend. Same REST API
(`/api/v1`), same JSON, same PostgreSQL schema, same Socket.IO events, so the Next.js frontend is unchanged.
See `MIGRATION_NOTES.md` for what moved where and the few intentional differences.

## Run with Docker

```bash
cp .env.example .env      # set JWT_SECRET, POSTGRES_PASSWORD, ADMIN_EMAIL, ADMIN_PASSWORD
docker compose up --build
```

- API: `http://localhost:4000/api/v1`
- Swagger UI: `http://localhost:4000/api/docs` (OpenAPI JSON at `/api/docs.json`)
- Health: `/health`, readiness: `/ready`
- Full stack with the Next.js console: `docker compose -f docker-compose.fullstack.yml up -d --build`
  (frontend project expected in `../soc-command-center-frontend`; add its origin to `CORS_ORIGINS`).

The `migrate` service runs `python -m app.migrate && python -m app.seed` before the API starts.

## Run locally

Needs Python 3.12+ and PostgreSQL 14+.

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env      # also set DATABASE_URL, JWT_SECRET (32+ chars), ADMIN_*
python -m app.migrate     # applies the SQL in migrations/
python -m app.seed        # first administrator (idempotent)
python -m app                 # starts on $PORT (default 4000)
```

`uvicorn app.main:asgi --reload` works for development. Run **one** process (see "Known limits").

## First steps

```bash
API=http://localhost:4000/api/v1
TOKEN=$(curl -s $API/auth/login -H 'content-type: application/json' \
  -d '{"email":"admin@example.com","password":"<ADMIN_PASSWORD>"}' | python -c 'import sys,json;print(json.load(sys.stdin)["accessToken"])')
curl -s $API/sources -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '{"name":"web-01","type":"webserver"}'                     # apiKey is shown once
curl -s $API/ingest -H "x-api-key: <apiKey>" -H 'content-type: application/json' -d '{"events":[
  {"eventType":"web_request","sourceIp":"45.155.205.1","message":"GET /search",
   "metadata":{"url":"/search?q=1 UNION SELECT password FROM users"}}]}'
curl -s $API/alerts -H "authorization: Bearer $TOKEN"
```

## Layout

```
migrations/             the original Prisma SQL migrations, unchanged (same schema, same checksums)
app/
  main.py               app factory + ASGI entry (FastAPI at /, Socket.IO at /socket.io)
  config.py logger.py db.py models.py migrate.py seed.py
  common/               auth, RBAC, route builder, errors, rate limits, middleware, validators, serialisation
  modules/<feature>/    router (+ service) per feature: same module names as before
  realtime/socket.py    Socket.IO server
tests/                  unit tests + end-to-end tests (see tests/README.md)
```

Each endpoint is declared once (`@module.get(..., permission="logs:read")`). That declaration drives authentication,
RBAC, validation and the OpenAPI entry, as `createModule().route()` did.

## Roles, detection rules, real time, integrations

Unchanged from the Node version:

| Capability | VIEWER | ANALYST | SOC_MANAGER | ADMIN |
|---|:-:|:-:|:-:|:-:|
| Read logs, alerts, incidents, intel, analytics, assets | ✓ | ✓ | ✓ | ✓ |
| Triage, manage incidents and intel, IP checks, AI analysis, manual ingest, reports | | ✓ | ✓ | ✓ |
| Close incidents, delete indicators, read audit logs, list users and sources | | | ✓ | ✓ |
| Manage users and log sources | | | | ✓ |

Detection: BRUTE_FORCE, BRUTE_FORCE_SUCCESS, PORT_SCAN, SQL_INJECTION, XSS, PATH_TRAVERSAL, COMMAND_INJECTION, MALWARE,
PRIVILEGE_ESCALATION, DATA_EXFILTRATION, THREAT_INTEL_MATCH (same thresholds via `BRUTE_FORCE_THRESHOLD`,
`PORT_SCAN_THRESHOLD`, `DETECTION_WINDOW_MINUTES`, `EXFIL_BYTES_THRESHOLD`). Repeat detections merge into the open alert.

Socket.IO (`io(url, { auth: { token } })`): `logs:ingested`, `alert:new`, `alert:updated`, `incident:new`,
`incident:updated`, `ai:analysis`, `stats:live` (every 5 s), `system:sample` (every 10 s). Delivery is filtered by role;
sockets are closed when their access token expires.

- **Gemini** (`GEMINI_API_KEY`): advisory analysis of alerts, incidents or events; 503 without a key. **Log content is sent
  to Google**; common secret formats are redacted first (best effort).
- **AbuseIPDB** (`ABUSEIPDB_API_KEY`), **IP geolocation** (`GEOIP_ENABLED`, ipwho.is → geojs.io, cached in PostgreSQL;
  private ranges never leave the network): behaviour as before.

## Security notes

Short-lived JWT access tokens; rotating refresh tokens with reuse detection; lockout after 5 failures; API keys and refresh
tokens stored hashed; bcrypt (cost 12, off the event loop); security headers, CORS allow-list, rate limits, body limits
(1 MB, 5 MB for ingest), input validation. The audit table rejects UPDATE/DELETE/TRUNCATE by trigger: run the API with a
non-owner database role and ship audit logs off-host for stronger guarantees. Terminate TLS at a reverse proxy.

## Known limits before production scale

- Detection runs inside the ingest request; at high volume move it to a queue/worker.
- Ingestion is not idempotent (a retried batch is stored twice). No retention/partitioning policy yet.
- Rate limits, Socket.IO rooms, metrics history and the AI queue are in memory: run a **single API process**. Scaling out
  needs a shared store (for example Redis).
- Signature rules are a starting set, not a replacement for a WAF or EDR.
