# Ferrum ITSM - Engineering Rules

## Core Invariants
1. **No unsafe Rust**: `#![forbid(unsafe_code)]` in every crate.
2. **RBAC at the Type Boundary**: Every domain service operation takes `&AuthorizedContext`. Never leak private followups (`is_private = true`) to callers lacking `ticket:read_private`, neither over REST/SSR nor over `/ws`.
3. **Strict CSP**: Zero external CDN dependencies, zero inline scripts/styles/event handlers, zero `innerHTML`.
4. **Dual-DB Parity**: Schema changes must be added to both `crates/ferrum-db/migrations/sqlite/` and `crates/ferrum-db/migrations/postgres/` and verified against both backends.
5. **Audit Integrity**: Every state-mutating domain action must append to the SHA-256 `audit_log` hash chain.

## Verification Commands
```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
bash -n deploy/build-deb.sh
```
