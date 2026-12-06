# Contributing to Ferrum ITSM

Thank you for your interest in contributing! Ferrum ITSM prioritizes **quality, robustness, security, and simplicity**.

## Development Setup

Requirements:
- Rust `1.85+` (edition 2024) with `rustfmt` and `clippy`
- Optional: PostgreSQL 16+ for dual-DB integration tests

Run locally with SQLite + demo data:

```bash
make hooks      # Enable local pre-commit checks (fmt, csp-check, js-check, pkg-check)
make run-demo
# Open http://127.0.0.1:8080/login (admin / Admin1234!)
```

## Non-Negotiable Engineering Invariants

1. **Zero Unsafe Rust**: `#![forbid(unsafe_code)]` is required in every crate.
2. **RBAC at the Type Boundary**: Every domain service operation takes `&AuthorizedContext`. Never expose private notes (`is_private = true`) to callers lacking `ticket:read_private` (REST, SSR, search, or WebSocket).
3. **Strict CSP**: Zero external CDNs, zero inline `<script>` / `<style>`, zero `on*=` attributes, and zero `innerHTML` in templates or `static/js/`.
4. **Dual-DB Parity**: Schema or query changes must be mirrored in both `crates/ferrum-db/migrations/sqlite/` and `crates/ferrum-db/migrations/postgres/`.
5. **Audit Integrity**: State-mutating domain actions must append to the SHA-256 `audit_log` hash chain.

## Quality Gate

Before opening a pull request, run:

```bash
make check
```

To also run PostgreSQL integration tests:

```bash
DATABASE_URL=postgres://ferrum:ferrum_ci_password@127.0.0.1:5432/ferrum_itsm \
  cargo test -p ferrum-db --test postgres_store -- --nocapture
```

## Commit & PR Guidelines

- Use [Conventional Commits](https://www.conventionalcommits.org/) (`feat(scope): ...`, `fix(scope): ...`, `docs: ...`, `chore: ...`).
- Keep pull requests focused, small, and accompanied by unit or integration tests.
- Report security vulnerabilities privately via [Security Policy](docs/SECURITY.md).
