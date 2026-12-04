# Ferrum ITSM: Notes for Coding Agents

- `#![forbid(unsafe_code)]` is mandatory in every crate.
- Always run `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test` before pushing.
- Never introduce inline `<script>`, inline `<style>`, inline `on*=` attributes, or `innerHTML` in templates or `static/js/`.
- Maintain parity between SQLite and PostgreSQL migrations and repository implementations.
- Keep `1.0.0` strictly reserved for production GA; use `0.x.y` tags for pre-1.0 releases.
- See [CLAUDE.md](CLAUDE.md) and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for full architecture rules.
