# Ferrum ITSM

[![CI](https://github.com/0xNath/ferrum-itsm/actions/workflows/ci.yml/badge.svg)](https://github.com/0xNath/ferrum-itsm/actions/workflows/ci.yml)
![Rust](https://img.shields.io/badge/Rust-2024%20%7C%20forbid(unsafe__code)-orange)
![Database](https://img.shields.io/badge/Database-PostgreSQL%20%7C%20SQLite-blue)
![License](https://img.shields.io/badge/License-GPL--3.0--or--later-green)

**KISS, memory-safe (`#![forbid(unsafe_code)]`) modular ITSM & CMDB server written from scratch in Rust.**

## Highlights

- **100% Greenfield**: Zero legacy SQL or PHP debt; clean Cargo workspace (`ferrum-core`, `ferrum-db`, `ferrum-tickets`, `ferrum-webhooks`, `ferrum-server`).
- **PostgreSQL + SQLite**: Run a single self-contained binary with embedded migrations on SQLite for instant evaluation/edge deployments, or PostgreSQL 16+ for production.
- **Hierarchical Entities & Type-Safe RBAC**: Materialized paths (`/root/corp/fr/`), granular permissions (`ticket:read`, `ticket:write`, `ticket:assign`, `ticket:read_private`, `change:approve`, `entity:admin`, `audit:read`, `webhook:manage`) enforced at the type boundary via `AuthorizedContext`.
- **ITIL Core**: Incidents, Requests, and Changes with explicit state transitions, ITIL Impact x Urgency priority matrix, deterministic business-hours SLA engine (TTO/TTR + pause-on-Pending), and strictly isolated public/private followups.
- **Real-Time Live Updates**: Built-in WebSocket hub (`/ws`) with live room presence and RBAC-filtered event streaming over a pluggable `EventBus` (`InMemoryBus` default, Valkey/NATS ready).
- **Tamper-Evident Audit Log**: Sequential SHA-256 hash chain verifiable via `/api/v1/audit/verify` and `/admin/audit`.
- **SSO (OIDC + PKCE)**: Authorization Code flow with PKCE S256, JIT provisioning and declarative group-to-`(entity, role, recursive)` mapping re-synced on every login.
- **ACL-First Full-Text Search**: SQLite FTS5 / PostgreSQL `tsvector`; results are restricted to the caller's entity scopes and private followups are never indexed.
- **Role-Adapted UI**: `/portal` self-service for requesters, `/tickets` technician console with quick views and live search (progressive enhancement, works without JS).
- **Strict SSR Security**: Axum + Askama compile-time XSS-escaped templates, embedded zero-CDN Tabler-inspired CSS/JS, strict CSP (`script-src 'self'`, `style-src 'self'`, zero inline handlers, zero `innerHTML`), Argon2id passwords, and SSRF-guarded HMAC-SHA256 webhooks.

## 1-Binary Quickstart

```bash
# 1. Build and run with SQLite + demo seed data
cargo run --bin ferrum-itsm -- --seed-demo

# 2. Open http://127.0.0.1:8080/login
# Demo accounts:
#   admin   / Admin1234!  (recursive admin on /root/)
#   tech-fr / Tech1234!   (technician on /root/corp/fr/)
#   req-fr  / Req1234!    (requester on /root/corp/fr/, cannot see private notes)
#   tech-de / Tech1234!   (technician on /root/corp/de/)
```

Search the queue (JSON): `GET /api/v1/tickets?q=vpn&view=unassigned&status=New&priority=High`.

Validate a configuration file before starting:

```bash
cargo run --bin ferrum-itsm -- --config deploy/config.example.toml --check
```

Run with PostgreSQL:

```bash
DATABASE_URL=postgres://ferrum:secret@127.0.0.1:5432/ferrum_itsm \
FERRUM_SESSION_SECRET=$(openssl rand -hex 32) \
  ferrum-itsm
```

## Documentation

- [Roadmap v0.2](docs/ROADMAP-v0.2.md)
- [Architecture Decision Record (ADR)](docs/ARCHITECTURE.md)
- [Security Policy](docs/SECURITY.md)
- [Changelog](CHANGELOG.md)

## License

GNU General Public License v3.0 or later ([LICENSE](LICENSE)).
