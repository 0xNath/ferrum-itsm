# Architecture Decision Record (ADR) - Ferrum ITSM

## 1. Guiding Principles

- **100% Greenfield**: Built from scratch in Rust with zero legacy GLPI SQL or PHP debt.
- **KISS & Single-Binary Friendly**: One statically linked binary embeds all SQL migrations and static CSS/JS assets, running out of the box with SQLite and an in-memory event bus, while scaling cleanly to PostgreSQL and Valkey/NATS.
- **Memory & Type Safety**: `#![forbid(unsafe_code)]` enforced at the workspace lint level across every crate.
- **Defense in Depth**: Compile-time XSS-escaped Askama SSR templates, strict CSP (`script-src 'self'`, `style-src 'self'`, zero inline handlers, zero `innerHTML`), Argon2id passwords, HMAC-SHA256 signed HttpOnly cookies, SSRF-guarded outbound webhooks, and a tamper-evident SHA-256 audit hash chain.

## 2. Cargo Workspace Crate Graph

```
ferrum-server (Axum HTTP/WS, Askama SSR, embedded assets, CLI)
 ├── ferrum-tickets  (ITIL Incidents/Requests/Changes, SLA engine, TicketService)
 ├── ferrum-webhooks (HMAC-SHA256 signed outbound webhooks, SSRF guard, retries)
 ├── ferrum-db       (Repository traits, SQLite + PostgreSQL stores & migrations)
 └── ferrum-core     (Entities, RBAC AuthorizedContext, Auth, Audit HashChain, EventBus, Config)
```

Every crate compiles with `#![forbid(unsafe_code)]`.

## 3. Hierarchical Entities (Materialized Path)

Entities form an arbitrary-depth tree using canonicalized materialized paths such as `/root/`, `/root/corp/`, `/root/corp/fr/`.

- **Why Materialized Path**: Fast prefix lookups (`LIKE '/root/corp/fr/%'` with `text_pattern_ops` on PostgreSQL and standard B-Tree index on SQLite) without recursive CTE overhead on every authorization check.
- **Prefix-Confusion Prevention**: Every path starts and ends with `/`, and slugs are validated as `[a-z0-9-]{1,64}` without leading/trailing `-`. Thus `/root/fr/` is never confused with `/root/france/`.

## 4. Type-Safe RBAC (`AuthorizedContext`)

Granular permissions (`ticket:read`, `ticket:write`, `ticket:assign`, `ticket:read_private`, `change:approve`, `entity:admin`, `audit:read`, `webhook:manage`) are assigned to `(user_id, entity_id, recursive: bool, role_id)`.

Domain services (such as `TicketService`) require `&AuthorizedContext` as an explicit parameter on every method, enforcing authorization at the type boundary rather than relying on scattered route-level checks:
- Listing tickets filters strictly by `ctx.can(Permission::TicketRead, &ticket.entity_path)`.
- Private followups require `Permission::TicketReadPrivate` on both REST endpoints and live WebSocket broadcasts (`/ws`), guaranteeing requesters never receive internal technician notes.

## 5. Dual Database Strategy (PostgreSQL + SQLite)

`ferrum-db` defines clean async `Repository` traits (`EntityRepo`, `UserRepo`, `TicketRepo`, `AuditRepo`) implemented by:
- **`PostgresStore`**: Production backend using native `UUID`, `TIMESTAMPTZ`, `BOOLEAN`, and `text_pattern_ops` indexes. Tested in CI against a real PostgreSQL 16 service container.
- **`SqliteStore`**: Single-binary, edge, development, and fast `sqlite::memory:` test backend with WAL mode and foreign keys enabled.

Migrations for both engines are embedded directly in the binary via `sqlx::migrate!`.

## 6. Real-Time EventBus & HA Path

`ferrum-core::EventBus` decouples domain mutations from live delivery:
- **Default (`InMemoryBus`)**: Zero external dependency using `tokio::sync::broadcast`.
- **Multi-Node HA Roadmap**: Valkey Pub/Sub or NATS JetStream adapters implement the same `EventBus` trait and are selected via `[event_bus] backend = "valkey" | "nats"` without modifying domain crates.

## 7. Authentication & Identity Providers

- **Local Auth**: Argon2id password hashing + constant-time HMAC-SHA256 signed `HttpOnly` session cookies.
- **Enterprise Providers**: `AuthProvider` trait and typed `OidcConfig` (Keycloak / Microsoft Entra ID, HTTPS enforced) and `LdapConfig` (LDAPS TLS enforced) are validated at startup via `--check`.

## 8. Module Roadmap

Modules are gated via `ModuleRegistry` in `[modules]` configuration:
1. **v0.1.0 (Current)**: `tickets` (Incidents, Requests, Changes, SLA engine, live WebSocket timeline & presence) + `webhooks` (HMAC-SHA256 outbound bridge).
2. **v0.2.x**: `cmdb` (Assets, Configuration Items, dependency impact graph, agentless & agent inventory ingestion).
3. **v0.3.x**: `workflows` (Visual forms and DAG approval/automation engine).
4. **v0.4.x**: `knowledge_base` (Full-text search, OCR attachments, runbooks).
5. **v0.5.x**: `sovereign_ai` (Local/on-prem LLM triage, ticket summarization, and KB drafting with strict entity isolation).
