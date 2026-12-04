# Ferrum ITSM — Long-Term Roadmap (`v0.1.0 → v1.0.0`)

This document captures the full product and architectural roadmap for `ferrum-itsm` from the `v0.1.0` MVP through the production `v1.0.0` gate. For detailed Milestone 1 & 2 specifications of `v0.2.0`, see [`ROADMAP-v0.2.md`](ROADMAP-v0.2.md).

> **Versioning Policy**: `v0.x.y` releases are published as soon as full CI (SQLite + PostgreSQL 16 + Clippy `-D warnings` + strict CSP) passes. **`v1.0.0`** is strictly reserved for production-ready sign-off by the maintainer after every Production Gate criterion (§4) is satisfied.

---

## 1. Non-Negotiable Architectural Invariants

- **100% Greenfield KISS**: Clean SQL schema with zero legacy GLPI debt.
- **Memory & Type Safety**: `#![forbid(unsafe_code)]` enforced workspace-wide; every domain service method requires a typed `AuthorizedContext` at compile time.
- **Defense in Depth**: Compile-time XSS-escaped Askama SSR templates, strict CSP (`script-src 'self'`, `style-src 'self'`, zero inline handlers, zero `innerHTML`), Argon2id passwords, HMAC-SHA256 HttpOnly cookies, SSRF-guarded outbound webhooks, and a tamper-evident SHA-256 audit hash chain.
- **Dual Database Strategy**: **PostgreSQL** (production) + **SQLite** (single-binary / dev / fast tests) behind clean `Repository` traits, with materialized-path hierarchical entities (`/root/corp/fr/`).
- **Single Modular Binary**: Workspace crates gated via `[modules]` in `config.toml`, embedded SQL migrations and static assets, `.deb` / hardened `systemd` unit + distroless non-root `Containerfile` (`UID 65532`), licensed under **GPL-3.0-or-later**.

---

## 2. Release Sequence (`v0.1.0` → `v0.7+`)

| Version | Focus | Key Crates & Deliverables |
|---|---|---|
| **`v0.1.0`** | **Core + ITIL MVP** | `ferrum-core`, `ferrum-db` (SQLite + PostgreSQL 16), `ferrum-tickets` (Incidents/Requests/Changes, SLA engine, private followups), `ferrum-webhooks`, `ferrum-server` (SSR/WS/API/`/readyz`/`/metrics`), `Containerfile`, `.deb` |
| **`v0.2.0-rc.1`** | **Pilot Helpdesk (Milestone 1)** | OIDC Authorization Code + PKCE (S256) + JIT provisioning + declarative group-to-`(entity_path, role, recursive)` mapping; ACL-first native full-text search (**SQLite FTS5** + **PostgreSQL `tsvector`**); Dual Role-Adapted UI (`/portal` Self-Service + `/tickets` Technician Console with quick views & partial DOM-safe updates) |
| **`v0.2.0`** | **Pilot Helpdesk (Milestone 2)** | Pluggable `BlobStore` trait (local SHA-256 content-addressed disk default + optional S3/MinIO) + zero-egress pure-Rust `SecretGuard` (IBAN mod-97, card IIN+Luhn, Corsica `2A`/`2B` NIR, API tokens/keys); `ferrum-mail` (SMTP/TLS outbound + hybrid IMAP/TLS collector & HMAC HTTP `/api/v1/mail/ingest` with RFC 5322 threading & OOO anti-loop); authentic live Playwright UI screenshots |
| **`v0.3.0`** | **Unified CMDB & Real-Time Agent** | `ferrum-cmdb`: typed unified CI model (`ci_types` + `ci_items` with schema-validated JSON attributes + `ci_relations` dependency & business-impact graph); dual-mode `glpi-agent-rs` (GLPI + native Ferrum WS/HMAC protocol); read-only Dynatrace drift & Shadow IT connector with HITL reconciliation (zero blind deletes) |
| **`v0.4.0`** | **Forms, DAG Workflows & Projects** | `ferrum-workflows`: pure-Rust DAG engine (zero `eval`, typed expressions, dry-run simulator, N-of-M parallel quorum, SLA escalations), visual SVG/TS editor island + AI designer assistant covering Self-Service Forms, Tickets, Changes (freeze windows + CMDB risk scoring), and Projects (stage-gates), plus HITL-gated HMAC n8n webhooks |
| **`v0.5.0`** | **Knowledge Base, Local OCR & Sovereign AI** | `ferrum-kb` (versioned articles, FTS, local text/OCR extraction) + native `ferrum-ai` module gated via `[modules] ai = true` (local Ollama/vLLM + hybrid cloud, per-entity **Sovereign Lock**, **ACL-before-LLM** via `AuthorizedContext`, hybrid BM25 + `pgvector` RAG on Postgres / BM25 on SQLite, ACL-scoped cache, FinOps quotas, native SSE streaming — zero sidecar required) |
| **`v0.6.0`** | **Ops, Compliance & Multi-Node HA** | `EventBus` adapters for **Valkey Pub/Sub** and **NATS** (horizontal HA); `ferrum-vault` (AEAD burn-after-reading ephemeral secrets + 2-person break-glass); `ferrum-siem` (NIS2 / ISO 27001 / SOC 2 export in JSON, CEF, RFC 5424 Syslog, and Dynatrace Grail backed by the SHA-256 audit chain) |
| **`v0.7+`** | **Optional À-la-Carte Ops Modules** | `ferrum-warroom` (SEV1 crisis command, status page, post-mortems), `ferrum-oncall` (DST-safe rotations, `.ics`, fatigue scoring), `ferrum-chatbridge` (Teams/Slack/Mattermost ACL bridge), `ferrum-csat` (1-click HMAC surveys), `ferrum-wallboard` (NOC TV kiosk) |

---

## 3. Cross-Milestone Dependencies

1. **`v0.2.0`** establishes daily pilot usability (SSO, email gateway, protected attachments, self-service portal) before adding new domain modules.
2. **`v0.3.0` (`ferrum-cmdb`)** provides the CI and business-service impact graph consumed by `v0.4.0` (change risk scoring, CI collision checks, criticality-driven approvals) and `v0.5.0` (AI incident correlation).
3. **`v0.5.0` (`ferrum-ai`)** powers both the AI workflow designer in `ferrum-workflows` and self-service ticket deflection on `/portal`.

---

## 4. Production Gate — Mandatory Criteria for `v1.0.0`

No **`v1.0.0`** tag may be cut until all four gates pass:

1. **E2E & Load Verification**:
   - Full Playwright E2E suite covering Requester (`/portal`), Technician (`/tickets`), Admin, OIDC login, attachments/`SecretGuard`, live WebSockets, and strict CSP (0 violations).
   - Reproducible load benchmarks (1,000+ concurrent WebSockets, p99 < 50 ms on CRUD and full-text search).
2. **Upgrades & Data Resilience**:
   - Automated forward-upgrade migration tests (`v0.x → v1.0`) in CI on both **SQLite** and **PostgreSQL 16**.
   - Verified backup/restore playbook (DB + `BlobStore`) confirming SHA-256 audit hash-chain integrity post-restore.
3. **Security & Supply Chain**:
   - Blocking `cargo-audit` and `cargo-deny` in CI (zero unmitigated critical/high CVEs, license compliance verified).
   - Continuous fuzzing (`cargo-fuzz`) on external parsers: email/MIME (`ferrum-mail`), OIDC/JWT claims, DAG expressions (`ferrum-workflows`), and `SecretGuard`.
   - CycloneDX SBOM, `SHA256SUMS`, and signed release artifacts published on GitHub Releases.
4. **Maintainer Field Sign-Off**:
   - Real-world pre-production pilot validated by the maintainer; **only the maintainer authorizes the `v1.0.0` release**.
