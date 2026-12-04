# Ferrum ITSM

[![CI](https://github.com/0xNath/ferrum-itsm/actions/workflows/ci.yml/badge.svg)](https://github.com/0xNath/ferrum-itsm/actions/workflows/ci.yml)
![Rust](https://img.shields.io/badge/Rust-2024%20%7C%20forbid(unsafe__code)-orange)
![Database](https://img.shields.io/badge/Database-PostgreSQL%20%7C%20SQLite-blue)
![License](https://img.shields.io/badge/License-GPL--3.0--or--later-green)

**KISS, memory-safe (`#![forbid(unsafe_code)]`) modular ITSM & CMDB server written from scratch in Rust.**

## Highlights

- **100% Greenfield**: Zero legacy SQL or PHP debt; clean Cargo workspace (`ferrum-core`, `ferrum-blobs`, `ferrum-mail`, `ferrum-db`, `ferrum-tickets`, `ferrum-cmdb`, `ferrum-workflows`, `ferrum-kb`, `ferrum-ai`, `ferrum-vault`, `ferrum-siem`, `ferrum-webhooks`, `ferrum-server`).
- **PostgreSQL + SQLite**: Run a single self-contained binary with embedded migrations on SQLite for instant evaluation/edge deployments, or PostgreSQL 16+ for production.
- **Hierarchical Entities & Type-Safe RBAC**: Materialized paths (`/root/corp/fr/`), granular permissions (`ticket:read`, `ticket:write`, `ticket:assign`, `ticket:read_private`, `change:approve`, `entity:admin`, `audit:read`, `webhook:manage`, `cmdb:read`, `cmdb:write`, `cmdb:reconcile`, `workflow:read`, `workflow:manage`, `project:manage`, `kb:read`, `kb:write`, `kb:read_internal`, `ai:use`, `ai:finops_read`, `vault:read`, `vault:write`, `vault:approve`, `siem:read`, `siem:manage`) enforced at the type boundary via `AuthorizedContext`.
- **Multi-Node HA `EventBus` (`Valkey` & `NATS`)**: Pure-Rust `ValkeyEventBus` (RESP2/RESP3 `PUBLISH`/`SUBSCRIBE` over TCP or rustls TLS) and `NatsEventBus` (NATS `PUB`/`SUB`/`PING`/`PONG` over TCP or rustls TLS) with automatic reconnect and `tls_required = true` enforcement rejecting non-loopback plaintext URLs in `--check`.
- **Ephemeral AEAD Vault & 2-Person Break-Glass (`ferrum-vault`)**: Module-gated behind `[modules] vault = true`; pure-Rust `XChaCha20Poly1305` + HKDF-SHA256 per-secret keys, unique 192-bit nonces, AAD bound to `(secret_id, entity_path)`, atomic burn-after-reading (second read always returns `410 Gone`), strict 2-person break-glass dual custody forbidding self-approval (`vault:approve`), zero-plaintext rotation tracker, and zero-plaintext SHA-256 audit trail.
- **Compliance-Mapped SIEM & Legal Hold (`ferrum-siem`)**: Module-gated behind `[modules] siem = true`; maps every audit event to **NIS2** (Art. 21.2), **ISO/IEC 27001:2022** (Annex A.5/A.8), and **SOC 2** (CC6/CC7/CC8) controls, unconditionally scrubs every outbound record with `SecretGuard`, exports JSON / CEF / RFC 5424 Syslog / Dynatrace Grail Log Ingest JSON, enforces immutable Legal Holds blocking premature purge, and ships SSRF-guarded `HttpSink`, `SyslogSink`, and `JsonlFileSink`.
- **Knowledge Base & Self-Service Deflection (`ferrum-kb`)**: Versioned `Public` & `Internal` Markdown articles with revision history, mandatory `SecretGuard` public-leak shield, local zero-egress text extraction, and ACL-first native FTS deflection (`SQLite FTS5` / `PostgreSQL tsvector` + GIN) wired directly into `/portal`.
- **Native Sovereign Hybrid AI Copilot & FinOps (`ferrum-ai`)**: Zero-sidecar AI module gated via `[modules] sovereign_ai = true` with local Ollama/vLLM + HTTPS-enforced cloud OpenAI-compatible support, per-entity **Sovereign Lock** circuit breaker (strict fail-closed, zero cloud failover), **ACL-Before-LLM** hybrid BM25 + pure-Rust cosine vector RAG with Reciprocal Rank Fusion (standard PostgreSQL 16 compatible, optional `pgvector` upgrade path), ACL-scoped LRU+TTL prompt cache, FinOps monthly caps (80% warn / 100% block) + OWASP-safe CSV export, native Axum SSE streaming (`/api/v1/ai/copilot/stream`), and AI Workflow DAG Designer (`/workflows`).
- **Dynamic Forms, DAG Workflow Engine & Project Stage-Gates (`ferrum-workflows`)**: Pure-Rust Kahn-validated DAG engine with zero-`eval` typed expression AST (`==`, `!=`, `<`, `<=`, `>`, `>=`, `&&`, `||`, `!`, `in`, `contains`), deterministic dry-run simulator & interactive SVG visual designer (`/workflows`, built purely via `document.createElementNS` under strict CSP), N-of-M parallel quorum with anti-self-approval & SLA escalation, entity-scoped Change Freeze Windows & deterministic CMDB-aware Change Risk Scorer (`0–100`), HITL-gated outbound n8n webhooks, Self-Service Dynamic Forms (`/forms`), and Project Stage-Gate Governance (`/projects`).
- **Unified CMDB & Business-Service Impact Graph (`ferrum-cmdb`)**: Schema-validated typed CIs (`server`, `workstation`, `network_device`, `business_service`, `application`, `certificate`, `license`), cycle-safe BFS blast-radius analysis (`0–100` impact score), HMAC-SHA256 `glpi-agent-rs` telemetry ingestion (`POST /api/v1/cmdb/ingest`), read-only SSRF-guarded Dynatrace Entities API v2 adapter, and zero-blind-delete HITL Drift / Shadow IT reconciliation sealed in the SHA-256 audit chain.
- **ITIL Core**: Incidents, Requests, and Changes with explicit state transitions, ITIL Impact x Urgency priority matrix, deterministic business-hours SLA engine (TTO/TTR + pause-on-Pending), and strictly isolated public/private followups.
- **Pluggable `BlobStore` & Zero-Egress `SecretGuard`**: Content-addressed SHA-256 local storage (or S3/MinIO with pure-Rust AWS SigV4) paired with an offline pure-Rust scanner that detects/redacts/blocks IBANs, payment cards, French NIR (including Corsican `2A`/`2B`), API tokens, private keys, and connection strings across tickets, followups, emails, and text attachments.
- **Email Gateway (`ferrum-mail`)**: Outbound SMTP over TLS with deterministic RFC 5322 threading (`Message-ID`, `In-Reply-To`, `References`), private-note isolation, pure-Rust MIME/RFC 2047 parser, strict OOO/auto-reply anti-loop guard, HMAC-SHA256 `POST /api/v1/mail/ingest`, and TLS-enforced IMAP collector.
- **Real-Time Live Updates**: Built-in WebSocket hub (`/ws`) with live room presence and RBAC-filtered event streaming over a pluggable `EventBus` (`InMemoryBus` default, Valkey/NATS ready).
- **Tamper-Evident Audit Log**: Sequential SHA-256 hash chain verifiable via `/api/v1/audit/verify` and `/admin/audit`.
- **SSO (OIDC + PKCE)**: Authorization Code flow with PKCE S256, JIT provisioning and declarative group-to-`(entity, role, recursive)` mapping re-synced on every login.
- **ACL-First Full-Text Search**: SQLite FTS5 / PostgreSQL `tsvector`; results are restricted to the caller's entity scopes and private followups are never indexed.
- **Role-Adapted UI**: `/portal` self-service for requesters, `/tickets` technician console with quick views and live search (progressive enhancement, works without JS).
- **Strict SSR Security**: Axum + Askama compile-time XSS-escaped templates, embedded zero-CDN Tabler-inspired CSS/JS, strict CSP (`script-src 'self'`, `style-src 'self'`, zero inline handlers, zero `innerHTML`), Argon2id passwords, and SSRF-guarded HMAC-SHA256 webhooks.

## Screenshots

Captured from a live `ferrum-itsm --seed-demo` instance:

### Technician Console (`/tickets`)
![Technician Console](docs/img/technician-console.png)

### Ticket Detail with Live Timeline & SecretGuard-Redacted Attachments (`/tickets/{id}`)
![Ticket Detail](docs/img/ticket-detail.png)

### Self-Service Portal (`/portal`)
![Self-Service Portal](docs/img/self-service-portal.png)

### Tamper-Evident Audit Hash Chain (`/admin/audit`)
![Audit Hash Chain](docs/img/audit-chain.png)

### CMDB Explorer & HITL Drift / Shadow IT Queue (`/cmdb`)
![CMDB Explorer](docs/img/cmdb-explorer.png)

### CI Detail & Business-Service Blast Radius (`/cmdb/{id}`)
![CMDB Detail](docs/img/cmdb-detail.png)

### Algorithmic DAG Workflow Designer & Dry-Run Simulator (`/workflows`)
![Algorithmic DAG Workflow Designer](docs/img/workflow-designer.png)

### Self-Service Dynamic Form Catalog (`/forms`)
![Self-Service Dynamic Form Catalog](docs/img/forms-portal.png)

### Knowledge Base Explorer (`/kb`)
![Knowledge Base Explorer](docs/img/kb-explorer.png)

### AI FinOps & Sovereign Governance Dashboard (`/admin/finops`)
![AI FinOps & Sovereign Governance Dashboard](docs/img/finops-dashboard.png)

### Ephemeral AEAD Vault & 2-Person Break-Glass Workbench (`/vault`)
![Ephemeral Vault & 2-Person Break-Glass Workbench](docs/img/vault-workbench.png)

### Unified SIEM & NIS2 / ISO 27001 / SOC 2 Compliance Dashboard (`/admin/siem`)
![SIEM & Compliance Dashboard](docs/img/siem-compliance.png)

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

- [Long-Term Roadmap](docs/ROADMAP.md)
- [CMDB Native Agent Protocol](docs/CMDB-PROTOCOL.md)
- [Roadmap v0.2](docs/ROADMAP-v0.2.md)
- [Architecture Decision Record (ADR)](docs/ARCHITECTURE.md)
- [Security Policy](docs/SECURITY.md)
- [Changelog](CHANGELOG.md)

## License

GNU General Public License v3.0 or later ([LICENSE](LICENSE)).
