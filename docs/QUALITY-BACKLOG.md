# Ferrum ITSM — Continuous Quality Backlog

Living, prioritized backlog driving bounded engineering waves across **Security**, **Robustness & Concurrency**, **Performance**, **UX/UI & Accessibility**, and **Packaging & DevEx**.

## Wave Execution Protocol

1. **Select 2–3 disjoint items** from this backlog (non-overlapping crates/files).
2. **Spec first (if architectural)**: for any new module, DB migration, or public API change, create a 1-page spec from [docs/specs/TEMPLATE.md](specs/TEMPLATE.md).
3. **Failing-first test + minimal KISS diff**: prefer `std` and existing workspace crates; implement with `#![forbid(unsafe_code)]` and dual-DB parity.
4. **Independent review & full gate**: inspect diffs using [.github/prompts/pr-review.md](../.github/prompts/pr-review.md) and run `make check` until exit `0`.
5. **Check off & rotate**: mark completed items `[x]` below and start the next wave in a clean context.

---

## Backlog

### Security
- [x] Verify `Origin` / `Sec-Fetch-Site` on state-mutating cookie-authenticated SSR `POST` endpoints (`crates/ferrum-server/src/middleware.rs`) as defense-in-depth alongside `SameSite=Lax`.
- [x] Add per-IP (forwarded-aware or socket peer) rate-limit layer alongside per-username `LoginRateLimiter` to prevent credential-stuffing sprays across multiple accounts.
- [ ] Add integration test verifying PostgreSQL `cargo test --workspace` suite in CI (not only `ferrum-db`) so all server/module flows run against PostgreSQL 16.

### Robustness & Concurrency
- [x] Close active `/ws` connections gracefully when `AppState::set_draining(true)` triggers during `SIGTERM`/`Ctrl+C` shutdown.
- [x] Add structured JSON logging toggle (`[server] log_format = "json" | "pretty"`) for native ingestion into SIEM/log aggregators.
- [x] Add automated chaos/recovery tests for `ValkeyEventBus` and `NatsEventBus` reconnect backoff.

### Performance
- [x] Add Prometheus HTTP request latency histogram (`ferrum_http_request_duration_seconds`) and DB query timing labels on `/metrics`.
- [x] Benchmark & verify PostgreSQL `EXPLAIN (ANALYZE, BUFFERS)` query plans for `0009_perf_indexes.sql` hot paths.
- [x] Add optional gzip/brotli response compression (`tower_http::compression`) or verify reverse-proxy compression guidance.

### UX/UI & Accessibility
- [x] Add live inline followup fragment refresh on `/tickets/{id}` (fetching server-rendered followup cards while keeping `ticket:read_private` server-side) instead of requiring a manual page reload.
- [x] Add automated headless-browser screenshot & visual-regression script refreshing `docs/img/*.png` (`scripts/capture-screenshots.py`).
- [x] Audit ARIA landmarks, table captions, and screen-reader announcements across `/cmdb`, `/workflows`, `/vault`, and `/admin/siem`.

### Packaging & DevEx
- [ ] Verify `.github/workflows/security.yml` (`cargo deny check`) passes cleanly on GitHub Actions and tighten `deny.toml` `multiple-versions` exceptions.
- [x] Add automated `.deb` and `.rpm` install + `ferrum-itsm --check` container smoke test in CI.
- [x] Add `ferrum-itsm verify-audit`, `ferrum-itsm backup` (SQLite `VACUUM INTO` + BlobStore + `MANIFEST.json`), `docs/OPERATIONS.md`, and backup/restore integration test.
- [x] Add self-contained CRUD/FTS/1000-WS load benchmark (`crates/ferrum-server/examples/ferrum_bench.rs` + `make bench`).
- [x] Add CI config (`--check`), release consistency (`make release-check`), and JS syntax (`make js-check`) smoke checks in `.github/workflows/ci.yml`.
- [x] Add `scripts/release.sh` helper validating `Cargo.toml`, `CHANGELOG.md`, `PKGBUILD`, `APKBUILD`, and `0.x.y` tag consistency before tagging.
- [x] Add zero-dependency local git pre-commit hook (`.githooks/pre-commit` + `make hooks`).
- [x] Add deterministic parser fuzz/property tests across `ferrum-mail`, `ferrum-blobs`, `ferrum-workflows`, and `ferrum-core`.
- [x] Add CycloneDX 1.5 SBOM (`scripts/generate-sbom.py`) and SLSA provenance manifest generation in `release.yml`.
