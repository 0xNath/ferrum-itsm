# Changelog

All notable changes to Ferrum ITSM will be documented in this file.
Versioning follows Semantic Versioning (`0.x.y` during initial development; `1.0.0` reserved for production GA).

## [Unreleased]

## [0.8.0] - 2026-12-06

### Added
- **First-Class Entity Management Console & API (`/admin/entities`, `/api/v1/entities`)**: Hierarchical entity creation, inline display-name editing, `EntityAdmin` boundary enforcement, and SHA-256 audit logging ([docs/specs/entity-management.md](docs/specs/entity-management.md)).
- **IAM Users & Roles Consoles (`/admin/users`, `/admin/roles`, `/api/v1/users*`, `/api/v1/roles*`)**: Full entity-scoped user provisioning, profile/active toggles, password resets, and role grant/revoke workflows with anti-privilege-escalation and self-lockout/self-deactivation guards (`Current session` UI indicator).
- **Ticket Triage Workbench & Full Metadata Editing**: Above-the-fold queue with `<dialog>` ticket creation, `.ticket-link` full-cell targets, 2-column `.ticket-workbench`, `Assign to me` / `Unassign`, `PATCH /api/v1/tickets/{id}` + SSR details editor (`Kind`, `Impact`, `Urgency`, `Title`, `Description`), and CMDB CI unlinking (`DELETE /api/v1/tickets/{id}/cis/{ci_id}`).
- **Operational Write Consoles & Topology Visualizations**:
  - CMDB text/entity filters, `+ New Configuration Item`, CI edit + relation management, and interactive 3-column SVG `#cmdb-dep-graph` dependency topology with outward downstream impact edges.
  - Workflows DAG curve rerouting around obstructing nodes, collision-free edge labels, clickable `#wf-node-inspector`, and visible inline approval rationale inputs.
  - Projects `datetime-local` freeze scheduling, freeze cancellation (`POST /freeze-windows/{id}/cancel`, `DELETE /api/v1/freeze-windows/{id}`), `Gate Linked ->` deep links, and disabled `Gate Pending` button guard.
  - AI FinOps per-entity governance policy write console (`PUT /api/v1/ai/policies`), SIEM custom legal hold reason input, and Audit Trail overhaul (`seq DESC` newest-first ordering, `Timestamp`/`Actor` columns, ACL-scoped filters, 50/page pagination, and SHA-256 hash copy).
- **Employee Portal & Sovereign AI Polish**: Create-time multipart portal attachments with pre-create `SecretGuard` scanning, 4-step `.status-stepper`, human-readable Service Catalog ticket descriptions, pure-DOM Markdown KB renderer + `#kb-reader-dialog`, context-grounded non-leaking local AI Copilot (`Draft Reply` strictly excluding `- [PRIVATE]` notes), and Rust MSRV `1.89` with updated `Containerfile` / `deploy/compose.yml`.

### Changed
- **Strictly RBAC-Scoped Grouped Navigation**: Grouped technician/admin menus into `Console`, `Service Desk`, `Ops & Changes`, `Security & AI`, and `Administration` gated per capability via `NavCaps` across both top menus and `#shortcuts-dialog`, keeping employee portals free of internal paths/slugs and technician controls.
- **Accessible Light/Dark High-Contrast Tokens**: Switched priority/severity badges, `.btn-copy` scrollbar offset, and inline table layouts for clear readability across `1280x800` desktop and `390x844` mobile viewports.

### Fixed
- **Quick-Search `/` Keystroke Leak & Modal Isolation**: Suppressed stray literal `'/'` characters in `#quick-search-input` and raised `.hidden { display: none !important; }` specificity so `.shortcut-row.hidden` stays concealed.
- **Vault Optional Fields & Masking**: Fixed HTTP `422` errors when optional `rotation_days` or `ttl_hours` fields are blank and masked the secret payload input by default with a CSP-safe `Show`/`Hide` toggle.
- **SIEM Export & RAG Filtering**: Added `Content-Disposition: attachment` on `/api/v1/siem/export` and stopped deterministic local AI ticket note parsing before appended RAG citation sections.

## [0.7.1] - 2026-12-06

### Fixed
- **`Referrer-Policy` vs Same-Origin Form `POST` CSRF**: Changed `Referrer-Policy` from `no-referrer` to `same-origin` in `crates/ferrum-server/src/middleware.rs` so Chromium and other WHATWG-compliant browsers include the real `Origin` header on same-origin HTML `<form method="post">` submissions (such as `/login`) instead of `Origin: null`, while continuing to withhold referrer details on cross-origin requests and keeping `Origin: null` rejected by `csrf_guard` (with a regression test in `security_hardening.rs`).
- **CI `cargo-deny` Workspace Paths**: Marked internal workspace crates `publish = false` in `crates/*/Cargo.toml` so `cargo-deny`'s `allow-wildcard-paths` check passes cleanly in CI.

## [0.7.0] - 2026-12-06

### Added
- **Clean Production Bootstrap & Backup CLI (`bootstrap-admin`, `backup`, `verify-backup`)**:
  - Idempotent `bootstrap-admin` initializing `/root/`, base roles, and an initial administrator account without seeding demo data, enforcing strong passwords (`>= 12` characters).
  - Offline SQLite+attachment backup/restore verification (`verify-backup`) with symlink-safe archive handling and SHA-256 manifest validation.
- **Production Config Pre-Flight & Observability**:
  - `AppConfig::security_warnings()` detecting placeholder secrets, non-loopback `cookie_secure = false`, `allow_private_webhooks_dev = true`, and HA `event_bus.tls_required = false`; logged on startup and enforced fail-closed with `--check --strict`.
  - Structured JSON logging (`--log-format json`), BREACH-safe response compression, graceful WebSocket drain on shutdown, HTTP request latency histograms (`ferrum_http_request_duration_seconds`), and auth/5xx counters (`ferrum_auth_login_success_total`, `ferrum_auth_login_failures_total`, `ferrum_auth_rate_limited_total`, `ferrum_http_responses_5xx_total`).
- **Live Real-Time Hybrid UX & Power-User Shortcuts**:
  - Debounced WebSocket auto-refresh on `/tickets` updating `#ticket-rows` and `#matching-tickets-count`, `AbortController`-canceled live search requests with automatic session-expiry recovery, and a toolbar `Reset` button.
  - DOM-only accessible toast notifications (`#toast-region`), multi-viewer collision warning banner (`#collision-banner`), and live timeline reload banner (`#timeline-refresh-banner`) on `/tickets/{id}`.
  - Native `<dialog>` keyboard shortcuts help (`?`), role-aware `g <key>` chord navigation, POST double-submit guard with `pageshow` bfcache reset, CSP-safe confirmation forms, `.code-preview` copy-to-clipboard buttons, and an audit-grade `@media print` stylesheet (concealing revealed vault secrets).
- **Branded Strict-CSP 404 Fallback**: Serves a strict-CSP HTML `.error-card` for browser routes and `{"error":"not_found"}` JSON for `/api/*` or `Accept: application/json`.
- **Multi-Distro Packaging & Deployment**:
  - Fedora / RHEL / Rocky / AlmaLinux / openSUSE `.rpm` builder (`deploy/build-rpm.sh` and `deploy/packaging/rpm/ferrum-itsm.spec`).
  - Arch Linux `PKGBUILD` (`deploy/packaging/arch/PKGBUILD`) and Alpine Linux `APKBUILD` + OpenRC init script (`deploy/packaging/alpine/`).
  - Hardened rootless `deploy/compose.yml` pairing PostgreSQL 16 with the distroless non-root `Containerfile` image.
- **Developer Tooling & Repository Hygiene**: Added `Makefile` (`make check`, `fmt`, `lint`, `test`, `csp-check`, `pkg-check`, `pkg-deb`, `pkg-rpm`, `container`), `CONTRIBUTING.md`, `deny.toml`, `rustfmt.toml`, `.editorconfig`, `.github/dependabot.yml`, GitHub PR/issue templates, and automated SQLite/PostgreSQL migration parity tests.

### Changed
- **UX/UI & Accessibility Polish (Strict CSP)**: Added light/dark theme toggle with accessible dark-mode tokens, responsive navigation and overflow-safe `.table-wrap` tables, fixed `<select id="status">` pre-selection on `/tickets/{id}`, structured `.ticket-meta-bar` semantic badges, normalized portal empty states, disabled/`aria-busy` button states, and heading/label accessibility fixes — keeping zero inline JS/CSS and zero `innerHTML`.
- **Multi-Tab WebSocket Presence & Keepalive**: Switched `/ws` presence to ref-counted per-`(room, username)` tracking, added 30s `Ping` keepalive with `RecvError::Lagged` resilience, HA event-bus chaos/reconnect tests, and RAII active connection gauges.
- **Debian Packaging (`deploy/build-deb.sh`)**: Added `systemd` maintainer scripts (`postinst`, `prerm`, `postrm`), `/etc/ferrum-itsm/config.toml` `conffiles` preservation, and `--root-owner-group` packaging.
- **Dependencies & CI**: Upgraded `tokio-tungstenite` (`0.29`), `tower-http` (`0.7`), `base64` (`0.23`), and pinned GitHub Actions (`upload-artifact` v7.0.2, `download-artifact` v8.0.2, `cache` v6.1.0); tuned `deny.toml` (`0BSD` license, `allow-wildcard-paths`, and documented upstream advisories).
- **Documentation**: Streamlined `README.md` (including `--check --strict` pre-flight validation) and updated `docs/SECURITY.md` with full defense-in-depth coverage.

### Security
- **Defense-in-Depth HTTP Headers, Bounds & Input Hardening**:
  - Added `Permissions-Policy`, `Cross-Origin-Opener-Policy: same-origin`, conditional `Strict-Transport-Security` (`server.cookie_secure = true`), default `Cache-Control: no-store`, validated/generated `X-Request-Id`, and router-level `DefaultBodyLimit` (`storage.max_upload_bytes + 1 MiB`).
  - Strict ticket/followup input bounds (`MAX_TICKET_TITLE_CHARS`, `MAX_TICKET_DESCRIPTION_BYTES`, `MAX_FOLLOWUP_BODY_BYTES`), strict CMDB `status`/`criticality` validation, and bounded webhook concurrency semaphore.
- **KB, Vault, Mail, Blob & OIDC Hardening**:
  - Required `Permission::KbReadInternal` for creating/updating `Internal` KB articles and filtered former-`Internal` revisions in `list_revisions`.
  - Bounded ephemeral vault plaintext (`MAX_SECRET_PLAINTEXT_BYTES`), zero-copy `Zeroizing` reveal/burn handling, and explicit `require_second_approver` boolean form parsing.
  - Enforced OIDC `PublicDnsResolver` SSRF protection + discovery issuer validation, `S3BlobStore` redirect blocking + SHA-256 download integrity checks, and SMTP/IMAP I/O timeouts + CRLF header injection guards.
- **CSRF & WebSocket CSWSH Protection**: Added Fetch Metadata (`Sec-Fetch-Site: cross-site`) + `Origin` vs `Host` CSRF middleware on state-changing HTTP routes (exempting HMAC-signed `/api/v1/{mail,cmdb}/ingest`), plus WebSocket `Origin` validation, room sanitization, and room-scoped presence isolation.
- **Login Brute-Force & IP Spray Rate Limiters + Timing-Oracle Shield**: Added bounded per-username and per-IP sliding-window rate limiters (`429` + `Retry-After`) on `/login` and `/api/v1/auth/login`, plus dummy-hash Argon2id verification on missing/inactive accounts.
- **Attachment Download XSS Neutralization**: Forced active/scriptable MIME types (`text/html`, `image/svg+xml`, JavaScript, XML) to `application/octet-stream`, sanitized download filenames to printable ASCII, added `X-Download-Options: noopen`, and enabled post-RBAC private `ETag` / `304` caching.

### Performance
- **Dual-DB Performance Indexes (`0009_perf_indexes.sql`)**: Added 13 mirrored indexes across SQLite and PostgreSQL covering hot ticket, followup timeline, audit target/chronology, case-insensitive user email, attachment, CMDB, KB, and vault queries, verified with `EXPLAIN QUERY PLAN`.
- **SQLite & PostgreSQL Pool Robustness**: Tuned file-backed SQLite (`WAL`, `busy_timeout=5s`, `synchronous=NORMAL`, 32 MiB `cache_size`, `temp_store=MEMORY`, `BEGIN IMMEDIATE` on read-modify-write transactions, pool `acquire_timeout=10s` / `idle_timeout=300s`) and PostgreSQL (`acquire_timeout=10s`, `idle_timeout=300s`, `max_lifetime=1800s`, `test_before_acquire=true`).
- **Non-Blocking Argon2id & Static Asset ETag Caching**: Moved Argon2id verification onto `tokio::task::spawn_blocking` to keep async workers responsive under login bursts, and added `LazyLock` SHA-256 `ETag` + `304 Not Modified` + `Cache-Control: public, max-age=3600` caching for embedded static assets.

## [0.6.0] - 2026-12-04

Implements the Ops, Compliance & Multi-Node HA milestone from [docs/ROADMAP.md](docs/ROADMAP.md).

### Added
- **Multi-Node HA `EventBus` Adapters (`crates/ferrum-core/`)**:
  - Pure-Rust `ValkeyEventBus` (RESP2/RESP3 `PUBLISH`/`SUBSCRIBE` over Tokio TCP or rustls TLS) and `NatsEventBus` (NATS text protocol `PUB`/`SUB`/`PING`/`PONG` over Tokio TCP or rustls TLS) with bounded reconnect loops and `DynamicEventBus` runtime wiring.
  - Extended `[event_bus]` with `channel_prefix` and `tls_required` (default `true`), validated in `--check` to reject non-loopback plaintext Valkey/NATS URLs.
  - In-process mock TCP RESP and NATS broker integration tests proving cross-node `DomainEvent` fan-out.
- **Ephemeral AEAD Vault Crate (`crates/ferrum-vault/`)**:
  - Pure-Rust `XChaCha20Poly1305` AEAD encryption with HKDF-SHA256 per-secret derived keys, unique 192-bit random nonces, AAD bound to `(secret_id, entity_path)`, and `Zeroizing` key/plaintext memory wiping.
  - Atomic burn-after-reading (`create_secret`, `reveal_and_burn`) wiping ciphertext and nonce in a DB transaction so a second read always fails with `VaultError::AlreadyBurned` (`410 Gone`).
  - 2-person break-glass dual custody (`require_second_approver: true`) enforcing `Permission::VaultApprove` and strictly forbidding self-approval (`approver_id != owner_id`).
  - Zero-plaintext rotation metadata tracker (`Active` | `PendingApproval` | `Burned` | `Expired` | `RotationOverdue`) and zero-plaintext SHA-256 audit entries (`vault.created`, `vault.breakglass_approved`, `vault.burned`, `vault.expired`).
- **SIEM & Compliance Crate (`crates/ferrum-siem/`)**:
  - Structured **NIS2** (Art. 21.2), **ISO/IEC 27001:2022** (Annex A.5/A.8), and **SOC 2** (CC6/CC7/CC8) compliance control mapper and per-framework coverage summary.
  - Unconditional `SecretGuard` redaction before serializing to **JSON**, **CEF**, **RFC 5424 Syslog**, or **Dynatrace Grail Log Ingest JSON**.
  - Configurable retention policy (`default_days` / `security_days`) with immutable `LegalHold` enforcement blocking premature purge.
  - Outbound sinks: HTTPS/SSRF-guarded `HttpSink`, `SyslogSink` (TCP/UDP RFC 5424), `JsonlFileSink`, and `MockSink`.
- **Database Migrations (`0008_vault_siem.sql` for SQLite & PostgreSQL 16)**:
  - `vault_secrets` and `siem_legal_holds` tables with `VaultRepo` and `SiemRepo` implemented and integration-tested on both `SqliteStore` and `PostgresStore`.
- **REST API, Strict-CSP SSR UI & Automated Releases (`crates/ferrum-server/`, `.github/workflows/release.yml`)**:
  - Module-gated behind `[modules] vault = true` and `[modules] siem = true`.
  - REST endpoints: `GET/POST /api/v1/vault/secrets`, `POST /api/v1/vault/secrets/{id}/approve`, `POST /api/v1/vault/secrets/{id}/reveal` (POST-only, `Cache-Control: no-store`), `GET /api/v1/siem/export?format=json|cef|syslog|grail`, and `POST /api/v1/siem/legal-hold`.
  - Strict-CSP SSR pages: `/vault` (Ephemeral Secret Workbench) and `/admin/siem` (Unified SIEM & Compliance Dashboard), live Playwright screenshots (`docs/img/vault-workbench.png`, `docs/img/siem-compliance.png`), and enriched `--seed-demo` dataset.
  - Pinned `.github/workflows/release.yml` building native `x86_64` (`ubuntu-24.04`) and `aarch64` (`ubuntu-24.04-arm`) tarballs, `.deb` packages, and `SHA256SUMS` with least-privilege `contents: write` scoped strictly to the `publish` job.

### Changed
- Configuration: added `channel_prefix` and `tls_required` to `[event_bus]`, added `[vault]` and `[siem]` sections, and enabled `[modules] vault = true` and `siem = true` in `deploy/config.example.toml` (existing configs default `vault` and `siem` to `false` until opted in).

## [0.5.0] - 2026-12-04

Implements the Knowledge Base (`ferrum-kb`) and Native Sovereign Hybrid AI Copilot (`ferrum-ai`) milestone from [docs/ROADMAP.md](docs/ROADMAP.md).

### Added
- **Knowledge Base Crate (`crates/ferrum-kb/`)**:
  - Versioned `KbArticle` (`Public` | `Internal`) and revision history (`kb_revisions`) with strict `AuthorizedContext` RBAC (`kb:read`, `kb:write`, `kb:read_internal`) and entity materialized-path isolation.
  - Mandatory `SecretGuard` scan before publishing `Public` articles to block accidental credential/PII leaks.
  - Zero-egress local text extraction helper (`extract_text_from_attachment`) and deterministic pure-Rust 64-dim feature-hashing embeddings (`compute_text_embedding`, `cosine_similarity`) for hybrid vector RAG (zero custom `pgvector` extension required in CI, with optional `pgvector` upgrade path).
  - Native FTS self-service deflection matcher (`suggest_deflections`) backed by SQLite FTS5 (`kb_fts`) and PostgreSQL `tsvector` + GIN (`kb_search`).
- **Native Sovereign Hybrid AI Crate (`crates/ferrum-ai/`)**:
  - Pluggable `LlmProvider` trait with `OpenAiCompatProvider` (Ollama / vLLM / HTTPS-enforced cloud endpoints), `DeterministicLocalProvider`, and `MockLlmProvider`.
  - `SovereignCircuitBreaker` (`Closed` -> `Open` -> `HalfOpen`) and `SovereignRouter`: entities with `sovereign_only = true` strictly fail closed with `AiError::SovereignFailClosed` and never fail over to cloud; hybrid entities run `SecretGuard` on every prompt before external egress.
  - **ACL-Before-LLM Hybrid RAG** (`hybrid_retrieve`): filters candidate documents by `AuthorizedContext` (`entity_path` + `Public`/`Internal` visibility) BEFORE pure-Rust BM25 + cosine vector scoring and Reciprocal Rank Fusion (`1 / (60 + rank)`), returning verifiable citations.
  - **ACL-Scoped Bounded LRU+TTL Prompt Cache** (`AclScopedCache`): hashes `(user_id, sorted entity_scopes, can_read_private, sovereign_only, model, action, normalized_prompt)` with SHA-256 to guarantee zero cross-user or cross-entity cache leakage.
  - **FinOps Ledger & Governance**: per-entity monthly spend/token caps (80% warning, 100% hard block) and OWASP CSV formula-injection safe exporter (`=`, `+`, `-`, `@`, `\t`, `\r`, `\n`).
  - **Copilot & AI Workflow Designer**: `summarize_ticket`, `draft_reply`, `auto_triage`, `generate_kb_draft`, and `generate_workflow_dag` (producing a `WorkflowDefinition` validated by `ferrum_workflows::validate_dag()`), all audited in the SHA-256 hash chain (`ai.copilot_used`, `ai.workflow_generated`).
- **Database Migrations (`0007_kb_ai.sql` for SQLite & PostgreSQL 16)**:
  - `kb_articles`, `kb_revisions`, `kb_fts`/`kb_search`, `ai_entity_policies`, and `ai_usage_ledger` with `KbRepo` & `AiRepo` implemented and integration-tested on both `SqliteStore` and `PostgresStore`.
- **REST, Native SSE Streaming & Strict-CSP Tabler SSR UI (`crates/ferrum-server/`)**:
  - Module-gated behind `[modules] knowledge_base = true` (`kb`) and `[modules] sovereign_ai = true` (`ai`).
  - REST & SSE endpoints: `GET/POST /api/v1/kb`, `GET /api/v1/kb/deflect`, `GET/PATCH /api/v1/kb/{id}`, `POST /api/v1/ai/copilot`, `POST /api/v1/ai/copilot/stream` (native Axum SSE), `POST /api/v1/ai/workflows/generate`, `GET /api/v1/ai/finops`, and `GET /api/v1/ai/finops.csv`.
  - Strict-CSP SSR pages & islands: `/kb` (Knowledge Base Explorer), `/admin/finops` (FinOps & Sovereign Governance dashboard with CSP-safe CSS budget bars), embedded AI Copilot panel on `/tickets/{id}`, "Generate with Sovereign AI" prompt box on `/workflows`, and live KB Deflection on `/portal`.
  - Live Playwright screenshots (`docs/img/kb-explorer.png`, `docs/img/finops-dashboard.png`) and enriched `--seed-demo` dataset.

### Changed
- Configuration: added `[ai]` section and enabled `[modules] knowledge_base = true` and `sovereign_ai = true` in `deploy/config.example.toml` (also accepts `kb` and `ai` aliases; existing configs default both to `false` until opted in).

## [0.4.0] - 2026-12-04

Implements the Dynamic Self-Service Forms, Pure-Rust Algorithmic DAG Approval Engine, Change Freeze/Risk Governance, and Project Stage-Gates milestone from [docs/ROADMAP.md](docs/ROADMAP.md).

### Added
- **Algorithmic DAG Workflow Crate (`crates/ferrum-workflows/`)**:
  - Typed `WorkflowDefinition` DAG model (`Start`, `Condition`, `Approval`, `ParallelSplit`, `ParallelJoin`, `FreezeCheck`, `WebhookAction` enforcing `require_hitl: true`, `End`), Kahn's topological cycle detector, reachability check, and 4 built-in validated templates (`it_purchase_tiered`, `production_change_cab`, `project_stage_gate`, `privileged_access_form`).
  - Zero-`eval` deterministic lexer & recursive-descent AST expression evaluator (`==`, `!=`, `<`, `<=`, `>`, `>=`, `&&`, `||`, `!`, `in`, `contains`, dotted paths) with resolved-variable trace capture.
  - Deterministic dry-run simulator (`simulate_dag`) and live `WorkflowService` state machine enforcing `AuthorizedContext` (`workflow:read`, `workflow:manage`, `change:approve`, `project:manage`), entity materialized-path isolation, anti-self-approval, N-of-M quorum, SLA timeout escalation, SHA-256 audit log entries (`workflow.started`, `workflow.approved`, `workflow.rejected`, `workflow.escalated`), and RBAC-filtered `EventBus` domain events.
  - Entity-scoped `FreezeWindow` (`warn` | `block`) + deterministic `ChangeRiskScorer` (`0–100` combining freeze overlap, `ferrum-cmdb` blast-radius `impact_score`, rollback plan presence, and target criticality).
  - Typed Dynamic Self-Service `FormDefinition` (`Text`, `Number`, `Select`, `Boolean`, `CiReference`) validating submissions, mapping answers into `form.*`, creating linked Tickets/Changes, and launching attached workflows.
  - `Project` stage-gate model (`Proposal → Architecture → Security → Build → GoLive → Closed`) linked to DAG approval gates.
- **Database Migrations (`0006_workflows.sql` for SQLite & PostgreSQL 16)**:
  - `workflow_definitions`, `workflow_instances`, `workflow_approvals`, `form_definitions`, `freeze_windows`, and `projects` tables with `WorkflowRepo` implemented and integration-tested on both `SqliteStore` and `PostgresStore`.
- **REST API, Strict-CSP SSR UI & Interactive SVG Designer (`crates/ferrum-server/`)**:
  - Gated cleanly behind `[modules] workflows = true`.
  - REST endpoints: `GET/POST /api/v1/workflows`, `POST /api/v1/workflows/{id}/simulate`, `POST /api/v1/workflows/{id}/start`, `POST /api/v1/approvals/{id}/decide`, `GET/POST /api/v1/forms`, `POST /api/v1/forms/{slug}/submit`, `GET/POST /api/v1/projects`, and `GET/POST /api/v1/freeze-windows`.
  - Strict-CSP SSR pages: `/workflows` (interactive SVG DAG canvas rendered via `document.createElementNS` in `static/js/workflow-designer.js` with dry-run simulation path highlighting & `#1`, `#2` badges + Pending Approvals inbox), `/forms` (linked from `/portal`), and `/projects` (Project Stage-Gates & Freeze Windows).
  - Live Playwright screenshots (`docs/img/workflow-designer.png` and `docs/img/forms-portal.png`) and enriched `--seed-demo` dataset.

### Changed
- Configuration: enabled `[modules] workflows = true` in `deploy/config.example.toml` (existing configs default `workflows = false` until opted in).

## [0.3.0] - 2026-12-04

Implements the Unified CMDB, Business-Service Impact Graph, Drift/Shadow IT Detection, and Live Agent Ingestion milestone from [docs/ROADMAP.md](docs/ROADMAP.md).

### Added
- **Unified CMDB Crate (`crates/ferrum-cmdb/`)**:
  - Typed `CiType`, `CiItem`, and `CiRelation` (`RunsOn`, `DependsOn`, `OwnedBy`, `Impacts`, `ConnectsTo`) with strict JSON schema validation (`validate_attributes`) and 7 built-in CI types (`server`, `workstation`, `network_device`, `business_service`, `application`, `certificate`, `license`).
  - Cycle-safe Business-Service Impact Graph (`ImpactGraph::compute_blast_radius`) returning impacted business services, highest criticality tier, exact dependency paths, and deterministic `0–100` impact score.
  - Drift & Shadow IT Detection engine classifying `ShadowIt`, `GhostCi`, `AttributeDrift` (respecting `ignored_fields`), and `InSync` into explicit human-in-the-loop (HITL) `ReconciliationProposal`s (`CreateCi`, `UpdateAttributes`, `MarkRetired`, `Ignore`) — zero blind deletes.
  - Read-only Dynatrace Entities API v2 adapter (`DynatraceClient`) with strict HTTPS + SSRF URL guard.
  - Canonical `AgentTelemetryPayload` wire schema and constant-time HMAC-SHA256 + 300s anti-replay verification (`X-Ferrum-Agent-Signature`, `X-Ferrum-Agent-Timestamp`) documented in [docs/CMDB-PROTOCOL.md](docs/CMDB-PROTOCOL.md).
  - `CmdbService` enforcing `AuthorizedContext` (`cmdb:read`, `cmdb:write`, `cmdb:reconcile`) + entity materialized-path isolation, tamper-evident SHA-256 audit entries (`cmdb.ci_created`, `cmdb.ci_updated`, `cmdb.relation_added`, `cmdb.drift_reconciled`, `cmdb.agent_ingested`, `cmdb.ticket_linked`), and RBAC-filtered `EventBus` domain events.
- **Database Migrations (`0005_cmdb.sql` for SQLite & PostgreSQL 16)**:
  - `ci_types`, `ci_items`, `ci_relations`, `ticket_cis`, and `cmdb_drift_findings` tables with `CmdbRepo` implemented and integration-tested on both `SqliteStore` and `PostgresStore`.
- **CMDB REST API & Native Tabler SSR UI (`crates/ferrum-server/`)**:
  - Gated cleanly behind `[modules] cmdb = true`.
  - REST endpoints: `GET/POST /api/v1/cmdb/cis`, `GET/PATCH /api/v1/cmdb/cis/{id}`, `POST /api/v1/cmdb/relations`, `GET /api/v1/cmdb/cis/{id}/impact`, `POST /api/v1/cmdb/ingest`, `GET /api/v1/cmdb/drift`, `POST /api/v1/cmdb/drift/{id}/reconcile`, and `POST /api/v1/tickets/{id}/cis`.
  - Strict-CSP SSR pages: `/cmdb` (CMDB Explorer + KPI cards + HITL Drift & Shadow IT queue), `/cmdb/{id}` (validated attributes, upstream/downstream dependencies, Business-Service Blast Radius card, linked tickets), and linked CIs + business-service impact badges on `/tickets/{id}`.
  - Live Playwright screenshots (`docs/img/cmdb-explorer.png` and `docs/img/cmdb-detail.png`) and enriched `--seed-demo` CMDB dataset.

### Changed
- Configuration: added `[cmdb]`, `[cmdb.agent_ingest]`, and `[cmdb.dynatrace]` sections and enabled `[modules] cmdb = true` in `deploy/config.example.toml` (all defaults remain backwards-compatible for existing configs).

## [0.2.0] - 2026-12-04

Completes Milestone 2 of [docs/ROADMAP-v0.2.md](docs/ROADMAP-v0.2.md).

### Added
- **Pluggable `BlobStore` (`crates/ferrum-blobs/`)**:
  - `LocalFsBlobStore` with SHA-256 content-addressed sharding (`<root>/<aa>/<bb>/<sha256>`), atomic temp-file write + rename, strict 64-hex digest validation (path-traversal impossible), and configurable `max_upload_bytes` (default 10 MiB).
  - `S3BlobStore` with pure-Rust AWS Signature Version 4 (`AWS4-HMAC-SHA256`) signing for S3/MinIO in HA mode, validated in `--check`.
- **Zero-Egress Pure-Rust `SecretGuard` (`crates/ferrum-blobs/`)**:
  - Single-pass byte-offset scanner detecting and redacting IBANs (ISO 13616 mod-97 + check digits `02`–`98`), payment cards (IIN/BIN + length + Luhn, rejecting timestamps/SIRETs/ticket IDs), French NIR (including Corsican `2A`/`2B` departments), API tokens (`ghp_`, `glpat-`, `AKIA...`, etc.), PEM private keys, credentialed connection strings, and Bearer tokens.
  - Global and per-entity policies (`off` | `warn` | `redact` | `block`) applied to tickets, followups, inbound/outbound emails, and text-based attachments (`text/*`, `.log`, `.json`, `.toml`, `.env`, `.eml`, `.csv`).
- **Attachments (`0004_attachments.sql` for SQLite & PostgreSQL)**:
  - `POST /tickets/{id}/attachments`, `POST /portal/tickets/{id}/attachments`, and `GET /attachments/{id}` (`Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, strict `AuthorizedContext` entity + private-attachment RBAC).
  - Integrated into `/tickets/{id}` and `/portal/tickets/{id}` templates under strict CSP.
- **Email Gateway (`crates/ferrum-mail/`)**:
  - Outbound SMTP over TLS (`SmtpSender` + `MockMailSender`) with deterministic `Message-ID: <ticket-{id}@domain>`, `In-Reply-To`, `References`, and `[#{number}]` subject tags; private technician notes are never emailed to requesters.
  - Pure-Rust RFC 5322 / MIME parser (`parse_email`) supporting multipart, RFC 2047 Q/B headers, and `In-Reply-To` / `References` / `[#number]` threading.
  - Strict Out-of-Office / Auto-Reply anti-loop guard (`Auto-Submitted`, `X-Auto-Response-Suppress`, `Precedence`, empty `Return-Path: <>`, OOO subject patterns) with audit logging and Prometheus counter `ferrum_mail_auto_replies_ignored_total`.
  - HMAC-SHA256 signed `POST /api/v1/mail/ingest` endpoint (`X-Ferrum-Signature` + `X-Ferrum-Timestamp`, 300s replay window) and configurable `ImapCollector` with TLS strictly enforced.
- **Live Screenshots**: Real Playwright screenshots of the technician console, ticket detail (with timeline & SecretGuard-redacted attachments), self-service portal, and SHA-256 audit hash chain in `docs/img/`.

### Changed
- Configuration: added optional `[storage]`, `[storage.s3]`, `[secret_guard]`, `[mail.smtp]`, `[mail.ingest]`, and `[mail.imap]` sections (all default cleanly so existing configurations keep working). See `deploy/config.example.toml`.

## [0.2.0-rc.1] - 2026-12-04

See [docs/ROADMAP-v0.2.md](docs/ROADMAP-v0.2.md) for the full v0.2 plan (milestone 2 follows in `0.2.0`).

### Added
- SSO: OIDC Authorization Code + PKCE (S256). `GET /auth/oidc/login` and `GET /auth/oidc/callback`, random `state`/`nonce` in the HMAC-signed `ferrum_oidc_tx` cookie (`HttpOnly; SameSite=Lax`, 5 minutes), `iss`/`aud`/`exp`/`nonce` checks, JIT user creation keyed by `(issuer, sub)`, declarative `[[auth.oidc.group_mappings]]` to `(entity_path, role, recursive)` re-synchronised on every login, audit events `user.jit_provision` and `auth.oidc_login`. "Sign in with SSO" appears on `/login` when OIDC is enabled.
- ACL-first native full-text search: SQLite FTS5 (`tickets_fts`) and PostgreSQL `tsvector` + GIN (`ticket_search`), `TicketRepo::search_tickets`, `TicketService::search`. Private followups are never indexed.
- `/portal` self-service portal (submit a request or incident, live "My Tickets" cards with SLA indicator, read-only ticket page) and a reworked `/tickets` technician console (quick views All / My Tickets / Unassigned / SLA At Risk, live search and filters via `GET /tickets/rows`, no-JS fallback).
- `GET /api/v1/tickets` accepts `q`, `view`, `status`, `priority`, `kind` and `limit`.
- Migrations `0002_fts.sql` and `0003_oidc.sql` (`user_identities`, `role_assignments.source`) for both SQLite and PostgreSQL.

### Changed
- After login requesters are redirected to `/portal`, technicians and administrators to `/tickets`; `/` redirects by role. Requesters opening `/tickets` or `/tickets/{id}` are sent to the portal.
- `GET /api/v1/tickets` now runs through the search path (same visibility rules, ordered by ticket number, at most 500 results unless `limit` is given, 1000 max).
- Configuration: `[auth.oidc]` gained optional keys (`client_secret`, `authorization_endpoint`, `token_endpoint`, `scopes`, `groups_claim`, `default_entity_path`, `default_role`, `group_mappings`); existing configurations keep working. Without `default_entity_path`, SSO users matching no mapping are refused. See `deploy/config.example.toml`.

## [0.1.0] - 2026-12-04

### Added
- Greenfield Cargo workspace (`ferrum-core`, `ferrum-db`, `ferrum-tickets`, `ferrum-webhooks`, `ferrum-server`) with `#![forbid(unsafe_code)]`.
- Materialized-path hierarchical entity tree (`/root/corp/fr/`) with strict slug validation.
- Type-safe RBAC (`AuthorizedContext`) with granular permissions and recursive/non-recursive entity role assignments.
- Dual database backend: PostgreSQL (`PostgresStore`) and SQLite (`SqliteStore`) with embedded SQL migrations.
- ITIL Tickets module: Incidents, Requests, Changes, Impact x Urgency priority matrix, state transition machine, business-hours SLA engine (TTO/TTR + pause-on-Pending), and public/private followups.
- Tamper-evident SHA-256 audit hash chain with `/api/v1/audit/verify` and `/admin/audit`.
- Real-time `EventBus` (`InMemoryBus`) and RBAC-filtered WebSocket hub (`/ws`) with live room presence.
- Outbound HMAC-SHA256 signed webhook dispatcher with SSRF URL guard, event allowlist, and bounded retries.
- Axum + Askama SSR web UI with embedded zero-CDN CSS/JS and strict CSP headers.
- Operational endpoints (`/healthz`, `/readyz` draining-aware, `/metrics` Prometheus exposition), hardened `systemd` unit, `Containerfile` (distroless non-root), and `deploy/build-deb.sh`.
