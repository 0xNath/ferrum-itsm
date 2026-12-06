# Spec: Shared SSRF Guard, Connect-Time DNS Pinning & RBAC Closure

- **Status**: Implemented
- **Owner**: Security & Platform Engineering
- **Target Version**: `0.6.1`

## 1. Problem Statement & Non-Goals

- **Problem**:
  1. Outbound HTTP clients (`ferrum-webhooks`, `ferrum-cmdb`, `ferrum-siem`, `ferrum-ai`) duplicated IPv4/IPv6 SSRF checks, missed IPv4-compatible/NAT64/6to4/reserved ranges and `AppConfig::validate()` parity, and lacked connect-time DNS resolution filtering against DNS-rebinding attacks.
  2. Several authorization and `SecretGuard` gaps remained: SIEM legal-hold release/place checked DB existence before `Permission::SiemManage`, Vault SSR POST routes rendered `200 OK` instead of `403`, `POST /tickets` lacked `is_technician`, `WorkflowService::start_instance` allowed starting foreign-entity workflow definitions, `POST /api/v1/workflows/{id}/start` bypassed `SecretGuard`, form submission swallowed `create_ticket` errors, and mail ingest ran `SecretGuard` before sender authorization.
- **Non-Goals**: No new third-party dependencies, no schema/migration changes, and no breaking changes to existing public REST/SSR contracts.

## 2. Security, RBAC & Audit Impact

- **Permissions (`AuthorizedContext`)**:
  - `SiemService::place_legal_hold` & `remove_legal_hold`: enforce `Permission::SiemManage` before any DB lookup.
  - Vault SSR POST handlers (`/vault`, `/vault/{id}/approve`, `/vault/{id}/reveal`): enforce Vault permissions upfront (`403 Forbidden`) and return `403` on authorization/self-approval errors.
  - `POST /tickets`: enforce `is_technician(&ctx)` (`403 Forbidden` for requesters).
  - `WorkflowService::start_instance`: enforce `def.entity_path.is_ancestor_of(&entity.path)` so cross-entity workflow definitions cannot be executed.
  - Dynamic form submission: propagate `create_ticket` failures (`403` on missing `TicketWrite`) instead of fabricating a synthetic UUID.
- **Private Data Boundaries**: No private followups or cross-entity data exposed.
- **Guards**:
  - Shared `ferrum_core::ssrf` validates hostnames, IPv4/IPv6/NAT64/6to4/IPv4-compatible/reserved ranges, and provides async `resolve_public_addrs()` used by `reqwest::dns::Resolve` to fail closed on DNS rebinding to non-public IPs.
  - `SecretGuard` recursively scans JSON values in `api_start_workflow` and dynamic form submissions.
  - `api_mail_ingest` authorizes sender status and ticket-thread participation before running `SecretGuard` or provisioning users.
- **Audit Log**: Existing SHA-256 hash-chain audit entries remain unchanged and verified.

## 3. Dual-DB Parity

- **Migrations**: None.
- **Query & Concurrency**: No DB schema or query changes.

## 4. UX & Strict CSP Contract

- **Routes & Views**: `/admin/siem` normalizes `?preview=` to the canonical `SiemExportFormat` in its download link; Vault SSR error banners preserve `no-store` and accurate HTTP status codes.
- **States & A11y**: No regressions; zero inline JS/CSS.
- **CSP**: Zero inline `<script>`, `<style>`, `on*=`, `innerHTML`, or external CDNs.

## 5. Acceptance Criteria & Verification

- [x] Failing-first regression tests added for every security and SSRF invariant.
- [ ] `make check` exits `0`.
