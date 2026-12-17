# Node.js/TypeScript → Python/FastAPI migration notes

## What was preserved (and how it is checked)

| Area | Port |
|---|---|
| REST API | All 61 operations under `/api/v1` + `/health`, `/ready`, `/api/docs`, `/api/docs.json`; same paths, methods, status codes, permissions, query/body fields, pagination (`{data, meta}`), `{error:{code,message,details?,requestId}}` envelope, trailing-slash tolerance |
| JSON format | Dates as ISO-8601 with milliseconds and `Z`; `BigInt` as numbers; camelCase fields; relation embeds (`assignee`, `_count`, …) identical |
| Auth | Same JWT claims (`sub`, `ver`, `iss`, `exp`), same secret/issuer, so **tokens issued by the old backend stay valid**; bcrypt hashes, refresh-token and API-key hashes are interchangeable; rotation, reuse detection, lockout, RBAC matrix |
| Database | The original SQL migrations are shipped untouched in `migrations/`. `python -m app.migrate` records them in `_prisma_migrations` with identical checksums, so an existing database is recognised as up to date and a new one gets the identical schema (including the append-only audit trigger and indexes) |
| Detection engine | Same rules, regexes, thresholds, dedup keys, severities, MITRE mapping, alert merge/upsert and race handling |
| Analytics | Same SQL for the 17 endpoints, same response fields |
| AI | Same prompt/instructions, evidence shape, redaction, JSON schema, validation, error mapping (503/502), rate limit, auto-analysis queue |
| WebSocket | Same path `/socket.io`, handshake `auth.token`, per-permission rooms, event names/payloads, `stats:live`, disconnect on token expiry or session revocation |
| Config | Same environment variables (`NODE_ENV` still accepted; `APP_ENV` preferred) |

## Intentional differences (please read)

1. **Validation messages** come from Pydantic instead of Zod (e.g. "Input should be less than or equal to 200"). Status
   (400), `code` (`VALIDATION_ERROR`), and `details: [{path, message}]` are unchanged; only the wording differs. A frontend
   that displays `error.message` is unaffected; one that matches `details[].message` text would need adjusting.
2. **Gemini** is called through its REST API (`generateContent`, structured JSON output) with `httpx`, not the Node SDK;
   same request semantics, one fewer dependency.
3. **System health**: Node's V8 heap figures have no Python equivalent, so `heapUsedBytes` is the process RSS and
   `heapLimitBytes` the container memory limit (or system RAM). The check id `memory` is unchanged (its label is now
   "Process memory"). Event-loop delay is measured with an equivalent 20 ms timer-lag monitor.
4. **Swagger UI** assets load from a CDN (FastAPI default), so `/api/docs` needs internet access on the viewer's browser;
   the strict CSP is relaxed for that page only. OpenAPI paths include the `/api/v1` prefix.
5. **Prisma CLI is gone.** Schema changes are now plain SQL files added to `migrations/<timestamp>_<name>/migration.sql`
   (applied by `python -m app.migrate`), or adopt Alembic if you prefer autogeneration.
6. Blank environment values are treated as "not set" (Node coerced `''` to `0` for numbers).
7. Express's case-insensitive routing is not replicated (`/API/V1/...` is a 404); bcrypt inputs are truncated at 72 bytes
   exactly as `bcryptjs` did.

## Verification performed

- 19 unit tests (signatures, redaction, IP handling, RBAC, JSON format, mocked Gemini incl. failure modes).
- 41 end-to-end tests against a real PostgreSQL 16 and a running server: login/refresh/reuse/lockout/password change,
  RBAC, users, sources, ingest → each detection rule → alert dedup → incident lifecycle, threat intel CRUD/bulk/lookup,
  all 17 analytics endpoints, assets, reports, audit (including the append-only trigger), system health, CORS,
  body-size limit, rate-limit headers, and Socket.IO (auth refusal, event delivery, per-role filtering).
- Cross-compatibility checked with the real Node libraries: a `bcryptjs` hash verifies in Python (and vice versa), and
  a JWT signed by `jsonwebtoken` is accepted by the Python API (and vice versa).
- The official JavaScript `socket.io-client` 4.8.4 (what the Next.js app uses) was run against the Python server:
  refusal message `"Unauthorized"`, polling → WebSocket upgrade, and delivery of `logs:ingested`, `alert:new`,
  `stats:live` and `system:sample`.
- **Not verifiable here:** your actual Next.js frontend (it was not part of the upload) and live Gemini / AbuseIPDB /
  geolocation calls (no outbound network in the build sandbox; Gemini was tested against a mock and the geolocation and
  AbuseIPDB failure paths were exercised). Run the full-stack compose once and click through the console.

## Suggested cut-over

1. Back up the database. 2. Deploy the FastAPI image against the **same** `DATABASE_URL` and `JWT_SECRET`
(`python -m app.migrate` reports "No pending migrations"). 3. Point the frontend's `NEXT_PUBLIC_API_URL` at it.
Users stay logged in because tokens are compatible.
