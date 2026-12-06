---
name: ferrum-dual-db-change
description: Implement and verify schema, index, or repository changes in Ferrum ITSM while maintaining strict SQLite and PostgreSQL parity, concurrency safety, and query performance.
---

# Ferrum ITSM Dual-DB Change Playbook

Follow these steps whenever modifying database migrations, queries, or `ferrum-db` repositories.

## Procedure

1. **Mirrored Migrations**:
   - Add identically named sequential `.sql` files in BOTH `crates/ferrum-db/migrations/sqlite/` and `crates/ferrum-db/migrations/postgres/`.
   - Use `CREATE INDEX IF NOT EXISTS` and compatible semantics across SQLite and PostgreSQL (`TEXT` vs `TIMESTAMPTZ` / `UUID`, `INTEGER` vs `BOOLEAN`/`BIGINT` matching `0001_init.sql`..`0009_perf_indexes.sql`).
2. **Repository & Concurrency Parity**:
   - Implement matching methods in both `crates/ferrum-db/src/sqlite.rs` and `crates/ferrum-db/src/postgres.rs` behind the shared trait in `crates/ferrum-db/src/repo.rs`.
   - For any SQLite read-modify-write transaction, use `begin_with("BEGIN IMMEDIATE")` so concurrent writers respect `busy_timeout` instead of failing with `SQLITE_BUSY_SNAPSHOT`.
   - Preserve microsecond timestamp parity when hashing `audit_log` entries across SQLite and PostgreSQL `TIMESTAMPTZ`.
3. **FTS & Privacy Invariant**:
   - Never index `is_private = true` followups in `SQLite FTS5` or `PostgreSQL tsvector`, and always filter search results by the caller's entity scopes first.
4. **Query Plan & Parity Verification**:
   - Add or update tests in `crates/ferrum-db/tests/migration_parity.rs` and `crates/ferrum-db/tests/pool_perf.rs` (including `EXPLAIN QUERY PLAN` assertions for new hot queries).
   - Run SQLite tests + Clippy + formatting, and run PostgreSQL integration tests whenever a PostgreSQL instance is available:

```bash
cargo fmt --all --check
cargo clippy -p ferrum-db --all-targets --locked -- -D warnings
cargo test -p ferrum-db --locked
# With PostgreSQL 16 running:
# DATABASE_URL=postgres://ferrum:ferrum_ci_password@127.0.0.1:5432/ferrum_itsm \
#   cargo test -p ferrum-db --test postgres_store -- --nocapture
```
