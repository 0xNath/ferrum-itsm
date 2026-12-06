# Spec: <Feature or Change Title>

- **Status**: Draft | Approved | Implemented
- **Owner**: <author/team>
- **Target Version**: `0.x.y`

## 1. Problem Statement & Non-Goals

- **Problem**: What concrete operational, security, performance, or UX problem does this solve?
- **Non-Goals**: What is explicitly out of scope to preserve KISS?

## 2. Security, RBAC & Audit Impact

- **Permissions (`AuthorizedContext`)**: Which permissions guard read/write paths?
- **Private Data Boundaries**: How are `is_private = true` followups/attachments, Vault plaintexts, and cross-entity paths isolated?
- **Guards**: Impact on `SecretGuard`, SSRF checks, rate limiting, cookie flags, CSWSH `Origin` checks, and strict CSP.
- **Audit Log**: What domain events are appended to the SHA-256 `audit_log` hash chain?

## 3. Dual-DB Parity

- **Migrations**: Exact mirrored filenames in `crates/ferrum-db/migrations/sqlite/` and `crates/ferrum-db/migrations/postgres/`.
- **Query & Concurrency**: Indexes added, `EXPLAIN QUERY PLAN` expectations, and `BEGIN IMMEDIATE` usage for SQLite read-modify-write transactions.

## 4. UX & Strict CSP Contract

- **Routes & Views**: SSR routes, API endpoints, and WebSocket events affected.
- **States & A11y**: Empty, loading, and error states; light/dark CSS tokens; mobile `<= 640px` layout (`.table-wrap`); keyboard/focus behavior.
- **CSP**: Confirm zero inline `<script>`, `<style>`, `on*=`, `innerHTML`, and zero external CDNs.

## 5. Acceptance Criteria & Verification

- [ ] Failing-first (or co-located) regression tests added for each invariant.
- [ ] `make check` exits `0`.
- [ ] PostgreSQL integration tests pass (`cargo test -p ferrum-db --test postgres_store -- --nocapture`) when DB changes are present.
