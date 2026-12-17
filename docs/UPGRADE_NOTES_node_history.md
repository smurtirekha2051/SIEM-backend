# Upgrade notes

## Release 2: destination geolocation, country heatmap, accurate EPS, system health

Additive only. Existing endpoints, auth, Prisma models, stored data and the detection engine are unchanged. No new dependencies and no new environment variables.

### New / extended API
| Endpoint | Change |
|---|---|
| `GET /system/health` | **New.** Checks for PostgreSQL latency, connections, migrations, API event loop, heap, API error rate, detection engine, ingestion silence, log sources and geolocation. Plus process, database, pipeline, integration and websocket figures. |
| `GET /system/history` | **New.** One sample every 10 s for the last hour (CPU, memory, event-loop delay, DB latency, EPS, requests/min, websocket clients). Held in memory. |
| `GET /analytics/eps` | **Extended.** Existing fields keep their names. Adds `current` (10 s / 60 s EPS), `peakSecondEps`, `percentiles` (p50/p95/p99 of complete minutes), `ingestLagSeconds`, `bySource`, `byType`, and per-point `peakSecondEps`, `activeSeconds`, `partial`. |
| `GET /analytics/geo` | **Extended.** New `direction=source\|destination` (default `source`). Rows now include `failedLogins`, `highSeverity`, `blocked`, `bytes`; response adds `unplacedEvents`, `distinctIps`. |
| `GET /analytics/geo-flows` | **New.** Source-to-destination connections and the busiest destination IPs, geolocated. |
| `GET /logs` | New optional `destinationIp` filter. |
| Websocket | New `system:sample` event (permission `analytics:read`); `stats:live` gains `eventsLast10s`, `epsLast10s`, `epsLast60s` (the old fields stay). |

### Database
One migration, `20261209100000_analytics_indexes`, adds two **indexes only** (no columns or data change):
`LogEvent(receivedAt)` for EPS and live-rate queries, `LogEvent(destinationIp, timestamp)` for destination analytics.
On a very large `LogEvent` table the index build briefly blocks writes; run it in a quiet period.

### Accuracy notes
- EPS is by **arrival time** (`receivedAt`). The minute in progress is divided by elapsed seconds, not 60. The window average divides by observed seconds. "Busiest second" is measured from per-second counts.
- Ingest lag is `receivedAt - timestamp`. Sources that back-fill or buffer will show higher lag.
- System runtime counters (requests, ingest batches, detection runs, geo lookups) and the history buffer live in the API process and reset on restart. With several API replicas, each reports itself.
- Destination private addresses and source private addresses are drawn at `ORG_LOCATION_*` only if you set it; otherwise those connections are counted, not drawn.

### You must run
`npm run build` then `npm run db:migrate` (or `docker compose up --build`, whose `migrate` service applies it).

---

## Release 1: IP geolocation + threat map

Additive only. Existing endpoints, auth, Prisma models, data and the detection engine are unchanged.

## What changed
- New table `IpGeolocation` (migration `20261209000000_ip_geolocation`) caching geolocation per public IP.
- New module `src/modules/geo/geoip.service.ts`: ipwho.is, falling back to geojs.io. Public IPs only; private/reserved ranges are never sent or placed.
- New endpoints: `GET /analytics/geo-map`, `GET /analytics/detection-coverage`, `GET /ip-reputation/:ip/location`.
- `GET /analytics/geo` now also uses cached geolocation for country totals.
- New optional env vars (see `.env.example`): GEOIP_ENABLED, GEOIP_PROVIDER, GEOIP_CACHE_TTL_DAYS, GEOIP_MAX_LOOKUPS_PER_REQUEST, ORG_LOCATION_LAT/LON/LABEL.

## You must run
`npm run build` (regenerates the Prisma client for the new model) then `npm run db:migrate`.
With Docker, `docker compose up --build` applies the migration through the `migrate` service.
