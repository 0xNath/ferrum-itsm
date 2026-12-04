# Changelog

All notable changes to Ferrum ITSM will be documented in this file.
Versioning follows Semantic Versioning (`0.x.y` during initial development; `1.0.0` reserved for production GA).

## [0.1.0] - 2026-12-04

### Added
- Greenfield Cargo workspace (`ferrum-core`, `ferrum-db`, `ferrum-tickets`, `ferrum-webhooks`, `ferrum-server`) with `#![forbid(unsafe_code)]`.
- Materialized-path hierarchical entity tree (`/root/corp/fr/`) with strict slug validation.
- Type-safe RBAC (`AuthorizedContext`) with granular permissions and recursive/non-recursive entity role assignments.
- Dual database backend: PostgreSQL (`PostgresStore`) and SQLite (`SqliteStore`) with embedded SQL migrations.
- ITIL Tickets module: Incidents, Requests, Changes, Impact x Urgency priority matrix, state transition machine, business-hours SLA engine (TTO/TTR + pause-on-Pending), and public/private followups.
- Tamper-evident SHA-256 audit hash chain with `/api/v1/audit/verify` and `/admin/audit`.
- Real-time `EventBus` (`InMemoryBus`) and RBAC-filtered WebSocket hub (`/ws`) with live room presence.
- Outbound HMAC-SHA256 signed webhook dispatcher with SSRF URL guard, event allowlist, and bounded retries.
- Axum + Askama SSR web UI with embedded zero-CDN CSS/JS and strict CSP headers.
- Operational endpoints (`/healthz`, `/readyz` draining-aware, `/metrics` Prometheus exposition), hardened `systemd` unit, `Containerfile` (distroless non-root), and `deploy/build-deb.sh`.
