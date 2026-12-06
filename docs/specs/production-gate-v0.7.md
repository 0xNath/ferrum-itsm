# Spec: Production Gate Hardening & Operability (`v0.7.0`)

- **Status**: Approved
- **Owner**: Ferrum ITSM Maintainers
- **Target Version**: `0.7.0`

## 1. Problem Statement & Non-Goals

- **Problem**: Advancing from `v0.6.0` toward the `v1.0.0` Production Gate requires first-class backup/restore verification, structured JSON logging for SIEM ingestion, BREACH-safe response compression, reproducible CRUD/FTS/WebSocket load benchmarks, PostgreSQL `EXPLAIN` index validation, and containerized `.deb`/`.rpm` install smoke tests.
- **Non-Goals**: No new top-level external crates (only enabling `json` on `tracing-subscriber` and `compression-gzip`/`compression-br` on `tower-http`), no breaking API/schema changes, and no `v1.0.0` tag until maintainer pilot sign-off.

## 2. Security, RBAC & Audit Impact

- **Permissions (`AuthorizedContext`)**: Runtime RBAC unchanged; CLI subcommands `verify-audit` and `backup` operate locally with direct DB/filesystem privileges.
- **Private Data Boundaries**: Dynamic HTTP compression defaults to `server.compression = false` (BREACH-safe by default) while embedded static assets (`/static/*`) are always gzip/brotli-compressed.
- **Audit Log**: `verify-audit` and `backup` validate the entire sequential SHA-256 `audit_log` hash chain via `HashChain::verify_all` before finalizing backup artifacts.

## 3. Dual-DB Parity

- **Migrations**: No schema change required; validates existing `0001_init.sql`..`0009_perf_indexes.sql` across SQLite and PostgreSQL 16.
- **Query & Concurrency**: Adds `SqliteStore::backup_to` (`VACUUM INTO`) and PostgreSQL `EXPLAIN (ANALYZE, BUFFERS)` integration test verifying `0009_perf_indexes.sql` index usage + idempotent migrations.

## 4. UX & Strict CSP Contract

- **Routes & Views**: Unchanged SSR/API routes; zero new client JS/CSS or template modifications.
- **CSP**: Zero inline scripts/styles, zero `innerHTML`, zero external CDNs (`make check` enforces `csp-check` + `js-check`).

## 5. Acceptance Criteria & Verification

- [ ] `make check` exits `0` (`fmt`, `clippy --all-targets --locked -- -D warnings`, `test --locked`, `csp-check`, `js-check`, `pkg-check`).
- [ ] Backup → restore → `verify-audit` round-trip test passes with matching manifest digests.
- [ ] `ferrum_bench` example executes CRUD, FTS, and concurrent WebSocket benchmarks cleanly (`make bench`).
- [ ] CI runs PostgreSQL 16 `EXPLAIN` checks and containerized `.deb` / `.rpm` installation smoke tests.
