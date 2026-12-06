## Summary

- What changed and why?

## Checklist

- [ ] `make check` passes (`cargo fmt`, `cargo clippy -- -D warnings`, `cargo test`, CSP check, packaging syntax check)
- [ ] `#![forbid(unsafe_code)]` preserved across all crates
- [ ] Dual-DB parity maintained (SQLite + PostgreSQL migrations & store) if schema/queries changed
- [ ] Strict CSP preserved (no inline JS/CSS/handlers, no `innerHTML`, no CDN)
- [ ] Tests added or updated for the change
