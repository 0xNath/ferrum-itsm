# Changelog

All notable changes to Ferrum ITSM will be documented in this file.
Versioning follows Semantic Versioning (`0.x.y` during initial development; `1.0.0` reserved for production GA).

## [0.2.0] - 2026-12-04

Completes Milestone 2 of [docs/ROADMAP-v0.2.md](docs/ROADMAP-v0.2.md).

### Added
- **Pluggable `BlobStore` (`crates/ferrum-blobs/`)**:
  - `LocalFsBlobStore` with SHA-256 content-addressed sharding (`<root>/<aa>/<bb>/<sha256>`), atomic temp-file write + rename, strict 64-hex digest validation (path-traversal impossible), and configurable `max_upload_bytes` (default 10 MiB).
  - `S3BlobStore` with pure-Rust AWS Signature Version 4 (`AWS4-HMAC-SHA256`) signing for S3/MinIO in HA mode, validated in `--check`.
- **Zero-Egress Pure-Rust `SecretGuard` (`crates/ferrum-blobs/`)**:
  - Single-pass byte-offset scanner detecting and redacting IBANs (ISO 13616 mod-97 + check digits `02`–`98`), payment cards (IIN/BIN + length + Luhn, rejecting timestamps/SIRETs/ticket IDs), French NIR (including Corsican `2A`/`2B` departments), API tokens (`ghp_`, `glpat-`, `AKIA...`, etc.), PEM private keys, credentialed connection strings, and Bearer tokens.
  - Global and per-entity policies (`off` | `warn` | `redact` | `block`) applied to tickets, followups, inbound/outbound emails, and text-based attachments (`text/*`, `.log`, `.json`, `.toml`, `.env`, `.eml`, `.csv`).
- **Attachments (`0004_attachments.sql` for SQLite & PostgreSQL)**:
  - `POST /tickets/{id}/attachments`, `POST /portal/tickets/{id}/attachments`, and `GET /attachments/{id}` (`Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, strict `AuthorizedContext` entity + private-attachment RBAC).
  - Integrated into `/tickets/{id}` and `/portal/tickets/{id}` templates under strict CSP.
- **Email Gateway (`crates/ferrum-mail/`)**:
  - Outbound SMTP over TLS (`SmtpSender` + `MockMailSender`) with deterministic `Message-ID: <ticket-{id}@domain>`, `In-Reply-To`, `References`, and `[#{number}]` subject tags; private technician notes are never emailed to requesters.
  - Pure-Rust RFC 5322 / MIME parser (`parse_email`) supporting multipart, RFC 2047 Q/B headers, and `In-Reply-To` / `References` / `[#number]` threading.
  - Strict Out-of-Office / Auto-Reply anti-loop guard (`Auto-Submitted`, `X-Auto-Response-Suppress`, `Precedence`, empty `Return-Path: <>`, OOO subject patterns) with audit logging and Prometheus counter `ferrum_mail_auto_replies_ignored_total`.
  - HMAC-SHA256 signed `POST /api/v1/mail/ingest` endpoint (`X-Ferrum-Signature` + `X-Ferrum-Timestamp`, 300s replay window) and configurable `ImapCollector` with TLS strictly enforced.
- **Live Screenshots**: Real Playwright screenshots of the technician console, ticket detail (with timeline & SecretGuard-redacted attachments), self-service portal, and SHA-256 audit hash chain in `docs/img/`.

### Changed
- Configuration: added optional `[storage]`, `[storage.s3]`, `[secret_guard]`, `[mail.smtp]`, `[mail.ingest]`, and `[mail.imap]` sections (all default cleanly so existing configurations keep working). See `deploy/config.example.toml`.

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
