# Spec: Wave 2 — Missing Core Consoles & Operational Write UIs (P1)

- **Status**: Implemented
- **Owner**: ferrum-db / ferrum-cmdb / ferrum-ai / ferrum-workflows / ferrum-server
- **Target Version**: `0.8.0`

## 1. Problem Statement & Non-Goals

- **Problem**: Live Acme Corp persona testing (CISO David, SRE Sofia, Platform Admin Alex) identified missing core operational write interfaces and read-only consoles:
  1. Zero IAM UI (`/admin/users`, `/admin/roles`) or REST endpoints to create/manage users, reset passwords, or grant/revoke entity-scoped roles.
  2. CMDB explorer lacks text search and entity filter, and neither `/cmdb` nor `/cmdb/{id}` provides UI forms to create/edit CIs or add/remove dependency relations.
  3. `/admin/finops` displays sovereign lock & monthly budgets read-only without a UI to configure per-entity AI governance policies.
  4. `/admin/audit` sorts oldest-first, omits Timestamp & Actor, duplicates the Entity Hierarchy table, lacks search/entity/action/actor filters & pagination, and `/admin/siem` hardcodes legal hold reasons without a case-ID/reason input.
  5. `/projects` lacks datetime inputs and cancellation controls for freeze windows, and `Gate Linked` & workflow approvals lack deep links.
- **Non-Goals**: Top navigation mega-grouping, safe Markdown rendering, portal create-time attachments, Copilot prompt enrichment, and SVG DAG visual redesign belong to Wave 3.

## 2. Security, RBAC & Audit Impact

- **Permissions (`AuthorizedContext`)**:
  - IAM (`/admin/users`, `/admin/roles`, `/api/v1/users*`, `/api/v1/roles*`): requires `Permission::EntityAdmin` on the target entity path, enforces **anti-privilege-escalation** (caller can only grant roles whose permissions are all held by the caller on the target entity path), blocks self-deactivation and revoking one's own last `EntityAdmin` grant, and scopes sub-entity admins strictly to users/assignments within their managed entity subtrees.
  - CMDB relations: `CmdbService::remove_relation` requires `Permission::CmdbWrite` on both source and target CIs (`require_anywhere` first to prevent existence oracles).
  - AI FinOps policy management (`/admin/finops/policies`, `PUT /api/v1/ai/policies`): `AiService::upsert_entity_policy` requires `Permission::EntityAdmin` on the target `entity_path` and validates finite non-negative bounds.
  - Freeze windows (`POST /freeze-windows/{id}/cancel`, `DELETE /api/v1/freeze-windows/{id}`): `WorkflowEngine::cancel_freeze_window` requires `Permission::WorkflowManage` on the freeze window's entity path (`can_anywhere` first).
  - `/admin/audit`: enforces `Permission::AuditRead` on both entities and entries before applying search/entity/action/actor filters; hash chain verification runs across all entries.
- **Guards**:
  - Passwords hashed via Argon2id (`hash_password`), minimum 12 chars (`BOOTSTRAP_MIN_PASSWORD_LEN`-compatible), and never logged or placed in `audit_log` payloads.
  - Strictly whitelisted flash notice keys (zero untrusted `?msg=` reflection).
  - Strict CSP preserved: zero inline `<script>`, `<style>`, `on*=`, `innerHTML`, or external CDNs.
- **Audit Log**:
  - `user.created`, `user.updated`, `user.password_reset`, `role.assigned`, `role.revoked`, `cmdb.relation_removed`, `ai.policy_updated`, `workflow.freeze_window_created`, and `workflow.freeze_window_cancelled` all append to the SHA-256 `audit_log` hash chain.

## 3. Dual-DB Parity

- **Migrations**: No schema change required.
- **Repository & Query Parity**:
  - `UserRepo` adds `update_user_profile`, `update_user_password`, `list_roles`, `get_role_by_id`, `list_all_role_assignments`, `get_role_assignment`, `delete_role_assignment` in `SqliteStore`, `PostgresStore`, and `Database`.
  - `CmdbRepo` adds `get_ci_relation`, `delete_ci_relation` in `SqliteStore`, `PostgresStore`, and `Database`.
  - `WorkflowRepo` adds `get_freeze_window`, `delete_freeze_window` in `SqliteStore`, `PostgresStore`, and `Database`.

## 4. UX & Strict CSP Contract

- **Routes & Views**:
  - IAM: `GET/POST /admin/users`, `POST /admin/users/{id}/update`, `POST /admin/users/{id}/password`, `GET /admin/roles`, `POST /admin/roles/assign`, `POST /admin/roles/assignments/{id}/revoke`, and REST `/api/v1/users*`, `/api/v1/roles*`.
  - CMDB: `/cmdb?q=&entity=...`, `POST /cmdb`, `POST /cmdb/{id}/update`, `POST /cmdb/{id}/relations`, `POST /cmdb/{id}/relations/{rel_id}/delete`, `DELETE /api/v1/cmdb/relations/{id}`.
  - FinOps: `POST /admin/finops/policies`, `PUT /api/v1/ai/policies`.
  - Audit & SIEM: `/admin/audit?q=&entity=&action=&actor=&page=` sorted `seq DESC` (50/page) with truncated SHA-256 + CSP-safe `[data-copy-text]` copy button; `/admin/siem` legal hold reason input.
  - Projects & Workflows: `POST /freeze-windows/{id}/cancel`, `DELETE /api/v1/freeze-windows/{id}`, `starts_at`/`ends_at` inputs, linked `Gate Linked` -> `/workflows#approvals` and approval target deep links.
- **States & A11y**: Clean empty/error states across all new tables and forms; `.table-wrap` responsive scrolling; keyboard focus and dark/light theme token consistency.

## 5. Acceptance Criteria & Verification

- [x] Unit tests in `ferrum-ai`, dual-DB parity tests in `ferrum-db`, and server integration tests in `wave2_consoles.rs` + `wave1_ux.rs`.
- [x] `make check` exits `0`.
