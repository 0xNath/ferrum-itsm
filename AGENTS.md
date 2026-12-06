# Ferrum ITSM: Engineering Constitution for Coding Agents

## 1. Core Invariants (Non-Negotiable)

- **Zero Unsafe Rust**: `#![forbid(unsafe_code)]` is mandatory in every crate and binary target.
- **RBAC at the Type Boundary**: Every domain service operation must take `&AuthorizedContext`. Never expose private followups (`is_private = true`) or out-of-scope entities to callers lacking `ticket:read_private` across REST, SSR, FTS, WebSockets (`/ws`), or outbound email.
- **Strict CSP & XSS Defense**: `script-src 'self'`, `style-src 'self'`, zero external CDNs, zero inline `<script>`, zero inline `<style>`, zero `on*=` attributes, and zero `innerHTML` in `crates/ferrum-server/templates/` or `crates/ferrum-server/static/js/`.
- **Dual-DB Parity**: Schema, index, and store changes must stay in parity between `crates/ferrum-db/migrations/sqlite/` and `crates/ferrum-db/migrations/postgres/` (plus `sqlite.rs` and `postgres.rs`). Use `BEGIN IMMEDIATE` for SQLite read-modify-write transactions.
- **Tamper-Evident Audit Chain**: Every state-mutating domain action must append to the sequential SHA-256 `audit_log` hash chain.
- **Pre-1.0 Release Discipline**: Keep `1.0.0` strictly reserved for production GA; use `0.x.y` tags for pre-1.0 releases.

## 2. Engineering & Anti-Slop Discipline

- **KISS & Minimal Dependencies**: Prefer `std` and existing workspace crates over adding new dependencies. Justify any new crate in [docs/specs/](docs/specs/TEMPLATE.md) and ensure [deny.toml](deny.toml) passes.
- **Spec-Driven Design**: Any new module, DB migration, or public API change requires a concise 1-page spec under `docs/specs/` (copied from [docs/specs/TEMPLATE.md](docs/specs/TEMPLATE.md)) before implementation.
- **TDD for Fixes & Hardening**: Every bug fix or security hardening must include a failing-first (or co-located) regression test. Never weaken assertions or silence `clippy` warnings.
- **UX/UI Craft**: Every UI change must support both light and dark CSS tokens in `app.css`, stay usable at `<= 640px` mobile width (wrap tables in `.table-wrap`), include clear empty/error/loading states, and preserve keyboard navigation and `:focus-visible` accessibility.

## 3. Mandatory Verification Gate

Never mark a task complete until `make check` exits `0`:

```bash
make check
```

(`cargo fmt --all --check`, `cargo clippy --all-targets --locked -- -D warnings`, `cargo test --locked`, `make csp-check`, `make js-check`, `make pkg-check`).

## 4. Workspace Skills & Key Docs

- Security audit playbook: [.agents/skills/ferrum-security-audit/SKILL.md](.agents/skills/ferrum-security-audit/SKILL.md)
- Dual-DB change playbook: [.agents/skills/ferrum-dual-db-change/SKILL.md](.agents/skills/ferrum-dual-db-change/SKILL.md)
- UI & CSP QA playbook: [.agents/skills/ferrum-ui-qa/SKILL.md](.agents/skills/ferrum-ui-qa/SKILL.md)
- Release gate playbook: [.agents/skills/ferrum-release-gate/SKILL.md](.agents/skills/ferrum-release-gate/SKILL.md)
- Prioritized improvement backlog: [docs/QUALITY-BACKLOG.md](docs/QUALITY-BACKLOG.md)
- Architecture & security references: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/SECURITY.md](docs/SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md)
