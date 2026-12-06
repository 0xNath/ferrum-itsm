# Spec: Wave 3 — Visual Craft, Employee Polish & Power-User Ergonomics (P2)

- **Status**: Implemented
- **Owner**: ferrum-ai / ferrum-server
- **Target Version**: `0.8.0`

## 1. Problem Statement & Non-Goals

- **Problem**: After Wave 1 and Wave 2 unblocked daily triage and write operations, the field review noted visual and employee experience polish gaps:
  1. 14 flat links crowd the top header without domain grouping.
  2. `/kb` renders raw Markdown characters (`##`, `**`, backticks) with narrow inline cards, and `/portal` deflection exposes internal terminology and raw Markdown snippets.
  3. Employees cannot upload screenshots/logs at initial `/portal` request creation and lack a visual status progress stepper on `/portal/tickets/{id}`.
  4. `DeterministicLocalProvider` produces boilerplate responses ignoring description/notes context, risking private-note leakage unless tagged and stripped in customer reply drafts.
  5. `/workflows` SVG edge labels overlap neighboring nodes and `/cmdb/{id}` lacks a visual upstream/downstream dependency topology diagram.
- **Non-Goals**: Database schema changes or third-party JavaScript libraries (all interactive upgrades use zero-dependency pure DOM + CSS under strict CSP).

## 2. Security, RBAC & Audit Impact

- **Permissions & Privacy**:
  - Grouped nav stays strictly absent from requester views (`/portal`, `/portal/tickets/{id}`, `/kb`, `/forms` for non-technicians).
  - `/portal` multipart attachment scans text uploads with `SecretGuard` *before* ticket creation when a `block` policy is active, preventing orphan tickets; uploaded portal attachments force `is_private = false` and inherit ticket RBAC.
  - `resolve_copilot_request` continues querying only RBAC-filtered followups (`state.tickets.list_followups(ctx, tid)`) and marks `[PRIVATE]` notes so `DeterministicLocalProvider::complete` for `draft_reply` strips all private notes before drafting customer-facing text.
- **Strict CSP**: Zero inline `<script>`, zero inline `<style>`, zero `on*=`, zero `innerHTML`, zero external CDNs. Progressive Markdown rendering builds DOM elements via `document.createElement` + `textContent`; SVG graphs use `document.createElementNS`.
- **Audit Log**: Portal create-time attachments append `attachment.upload` to the SHA-256 `audit_log` hash chain via `store_ticket_attachment`.

## 3. Dual-DB Parity

- No database or migration changes required.

## 4. UX & Strict CSP Contract

- **Navigation**: `Console` plus 4 grouped `<details class="nav-group">` dropdowns (`Service Desk`, `Ops & Changes`, `Security & AI`, `Administration`) with mobile responsive stacking.
- **Employee Portal**: `enctype="multipart/form-data"` create form with `.file-dropzone`, optional URL-encoded fallback preserved, `"Helpful Guides & Quick Fixes"` label, and 4-step `.status-stepper` (`Submitted -> Triaged -> In Progress -> Resolved`).
- **KB, CMDB & Workflows**: Pure-DOM Markdown cards + `#kb-reader-dialog`, `#cmdb-dep-graph` 3-column SVG topology, and collision-free `labelsLayer` + `.wf-edge-label-bg` + `#wf-node-inspector` on `/workflows`.

## 5. Acceptance Criteria & Verification

- [x] Unit tests in `ferrum-ai` (`provider.rs`) and server integration tests in `wave3_polish.rs`.
- [x] `make check` exits `0`.
