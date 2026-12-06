# Spec: Wave 1 — Technician Triage Workbench, P0 Bug Fixes & Role-Scoped Navigation

- **Status**: Implemented
- **Owner**: ferrum-tickets / ferrum-cmdb / ferrum-db / ferrum-server
- **Target Version**: `0.7.2`

## 1. Problem Statement & Non-Goals

- **Problem**: Live Acme Corp persona reviews revealed P0 blockers and usability defects:
  1. Technicians cannot assign tickets or edit Priority/Impact/Urgency/Kind/Title/Description from the UI, cannot unlink mistakenly linked CMDB CIs, and see an oversized 480px "Create Ticket" box pushing the entire `/tickets` queue below the fold.
  2. `POST /vault` returns HTTP 422 when optional `rotation_days`/`ttl_hours` inputs are submitted blank; `/admin/siem` export opens raw JSON in-tab (`Content-Disposition: attachment` missing); `/` leaks a literal `/` character into inputs and fails on portal detail pages; AI Copilot leaves `Summarize Ticket` highlighted active-blue regardless of button clicked.
  3. `/kb` and `/forms` expose the 12-link admin navbar (`Vault`, `SIEM`, `FinOps`, `Audit`) to requesters, and `/forms` exposes `Change` (CAB) forms to employees.
- **Non-Goals**: User/Role IAM consoles (`/admin/users`, `/admin/roles`), CMDB CI creation UI, FinOps policy write UI, and Markdown rendering belong to Waves 2–3.

## 2. Security, RBAC & Audit Impact

- **Permissions (`AuthorizedContext`)**:
  - `TicketService::update_details` requires `Permission::TicketWrite` on `ticket.entity_path`.
  - `TicketService::assign_ticket` continues to require `Permission::TicketAssign` on `ticket.entity_path`.
  - `CmdbService::unlink_ticket_ci` requires `Permission::CmdbWrite` on CI path AND `Permission::TicketWrite` on ticket path.
  - `KbTemplate`, `FormsTemplate`, and `PortalTicketTemplate` strictly scope navigation links using `is_technician(&ctx)`; `/forms` filters out `TicketKind::Change` forms when `!is_technician(&ctx)`.
- **Guards**:
  - `title` and `description` edits pass through `state.scan_text` (`SecretGuard`) before calling `TicketService::update_details`.
  - Secret payload on `/vault` uses `type="password"` with a client-side reveal toggle.
  - Strict CSP preserved: zero inline `<script>`, `<style>`, `on*=`, `innerHTML`, or external CDNs.
- **Audit Log**:
  - `TicketService::update_details` appends `ticket.update` (`target_type = "ticket"`) to the SHA-256 hash chain.
  - `CmdbService::unlink_ticket_ci` appends `cmdb.ticket_ci_unlinked` (`target_type = "ticket"`) to the SHA-256 hash chain.

## 3. Dual-DB Parity

- **Migrations**: No schema change required.
- **Repository & Query Parity**:
  - Add `CmdbRepo::unlink_ticket_ci(&self, ticket_id: Uuid, ci_id: Uuid) -> Result<bool, DbError>` implemented identically in `SqliteStore` (`DELETE FROM ticket_cis WHERE ticket_id = ?1 AND ci_id = ?2`), `PostgresStore` (`DELETE FROM ticket_cis WHERE ticket_id = $1 AND ci_id = $2`), and `Database`.
  - Update `TicketRepo::update_ticket` in both `SqliteStore` and `PostgresStore` to persist `kind`, `impact`, `urgency`, `title`, `description`, and `tto_due_at` alongside status/priority/assignee/SLA fields.

## 4. UX & Strict CSP Contract

- **Routes & Views**:
  - Added SSR routes: `POST /tickets/{id}/assign`, `POST /tickets/{id}/details`, `POST /tickets/{id}/cis/{ci_id}/unlink`.
  - Added REST route: `DELETE /api/v1/tickets/{id}/cis/{ci_id}`; extended `PATCH /api/v1/tickets/{id}`.
  - `/tickets`: moves Create Ticket form into `<dialog id="create-ticket-dialog">`, shows Queue + Assignee + Updated + severity-colored badges immediately above the fold.
  - `/tickets/{id}`: 2-column `.ticket-workbench` (Timeline/Followups/Attachments left; Status/Assign/Edit Details/CMDB/Copilot right).
  - `/forms`: redirects to `/forms?msg=Form+submitted+...&ticket_id=...&ticket_number=...` and renders a direct View Request link to the created ticket (`/portal/tickets/{id}` or `/tickets/{id}`).
- **States & A11y**: High-contrast severity badges in both light and dark modes; clean formatted timestamps (`YYYY-MM-DD HH:MM UTC`); desktop shortcut hints hidden at `<= 640px`.

## 5. Acceptance Criteria & Verification

- [x] Unit tests in `ferrum-tickets`, dual-DB parity test in `ferrum-db`, and server integration tests in `vault_siem.rs` + `wave1_ux.rs`.
- [x] `make check` exits `0`.
