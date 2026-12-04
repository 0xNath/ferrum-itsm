# Changelog

All notable changes to Ferrum ITSM will be documented in this file.
Versioning follows Semantic Versioning (`0.x.y` during initial development; `1.0.0` reserved for production GA).

## [0.2.0-rc.1] - 2026-12-04

See [docs/ROADMAP-v0.2.md](docs/ROADMAP-v0.2.md) for the full v0.2 plan (milestone 2 follows in `0.2.0`).

### Added
- SSO: OIDC Authorization Code + PKCE (S256). `GET /auth/oidc/login` and `GET /auth/oidc/callback`, random `state`/`nonce` in the HMAC-signed `ferrum_oidc_tx` cookie (`HttpOnly; SameSite=Lax`, 5 minutes), `iss`/`aud`/`exp`/`nonce` checks, JIT user creation keyed by `(issuer, sub)`, declarative `[[auth.oidc.group_mappings]]` to `(entity_path, role, recursive)` re-synchronised on every login, audit events `user.jit_provision` and `auth.oidc_login`. "Sign in with SSO" appears on `/login` when OIDC is enabled.
- ACL-first native full-text search: SQLite FTS5 (`tickets_fts`) and PostgreSQL `tsvector` + GIN (`ticket_search`), `TicketRepo::search_tickets`, `TicketService::search`. Private followups are never indexed.
- `/portal` self-service portal (submit a request or incident, live "My Tickets" cards with SLA indicator, read-only ticket page) and a reworked `/tickets` technician console (quick views All / My Tickets / Unassigned / SLA At Risk, live search and filters via `GET /tickets/rows`, no-JS fallback).
- `GET /api/v1/tickets` accepts `q`, `view`, `status`, `priority`, `kind` and `limit`.
- Migrations `0002_fts.sql` and `0003_oidc.sql` (`user_identities`, `role_assignments.source`) for both SQLite and PostgreSQL.

### Changed
- After login requesters are redirected to `/portal`, technicians and administrators to `/tickets`; `/` redirects by role. Requesters opening `/tickets` or `/tickets/{id}` are sent to the portal.
- `GET /api/v1/tickets` now runs through the search path (same visibility rules, ordered by ticket number, at most 500 results unless `limit` is given, 1000 max).
- Configuration: `[auth.oidc]` gained optional keys (`client_secret`, `authorization_endpoint`, `token_endpoint`, `scopes`, `groups_claim`, `default_entity_path`, `default_role`, `group_mappings`); existing configurations keep working. Without `default_entity_path`, SSO users matching no mapping are refused. See `deploy/config.example.toml`.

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
