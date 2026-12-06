# Spec: First-Class Entity Management

- **Status**: Implemented
- **Owner**: ferrum-server / ferrum-db
- **Target Version**: `0.7.2`

## 1. Problem Statement & Non-Goals

- **Problem**: Ferrum ITSM models hierarchical tenants/organizations with materialized `EntityPath` strings (`/root/`, `/root/acme/fr/`) and `Permission::EntityAdmin` (`entity:admin`), and exposes read-only `GET /api/v1/entities`. However, administrators cannot create child entities or rename existing entities via REST or UI—only via CLI (`bootstrap-admin`, `--seed-demo`) or raw SQL.
- **Non-Goals**:
  - Destructive entity deletion and subtree re-parenting are explicitly out of scope to preserve materialized-path referential integrity across tickets, followups, attachments, CMDB CIs, workflows, KB articles, vaults, and `audit_log`.
  - User creation and role-assignment administration remain separate future work.

## 2. Security, RBAC & Audit Impact

- **Permissions (`AuthorizedContext`)**:
  - `GET /admin/entities`: requires `ctx.can_anywhere(Permission::EntityAdmin)` (returns `403` otherwise); lists only entities where `ctx.can(Permission::EntityAdmin, &entity.path)`.
  - `POST /admin/entities` & `POST /api/v1/entities`: requires `ctx.can(Permission::EntityAdmin, &parent.path)`.
  - `POST /admin/entities/{id}/rename` & `PATCH /api/v1/entities/{id}`: requires `ctx.can(Permission::EntityAdmin, &entity.path)`.
  - `GET /api/v1/entities`: lists entities where `ctx.can(Permission::TicketRead, &entity.path) || ctx.can(Permission::EntityAdmin, &entity.path)`.
- **Private Data & Existence Oracles**:
  - Cross-entity lookups or mutations targeting an entity outside a sub-entity administrator's `EntityAdmin` scope return `403 Forbidden`; parent entities outside scope are excluded from both REST and SSR tables.
- **Guards**:
  - Strict slug validation via `ferrum_core::validate_slug` (`1..=64` chars, lowercase ASCII `a-z0-9-`, no leading/trailing `-`).
  - Entity display name trimmed and bounded to `1..=120` characters; maximum materialized-path depth capped at `16`.
  - Protected by existing `csrf_guard` (`Sec-Fetch-Site` + `Origin`), strict `CSP_POLICY`, `Referrer-Policy: same-origin`, and zero `innerHTML` / inline JS.
- **Audit Log**:
  - Every mutation appends to the sequential SHA-256 `audit_log` hash chain:
    - `entity.created` (`target_type = "entity"`, payload `{ parent_id, parent_path, slug, name, path }`)
    - `entity.renamed` (`target_type = "entity"`, payload `{ old_name, new_name, path }`)

## 3. Dual-DB Parity

- **Migrations**: No schema change required (`entities` table and `idx_entities_path` already exist in SQLite and PostgreSQL).
- **Repository & Query Parity**:
  - Add `EntityRepo::update_entity_name(&self, id: Uuid, name: &str) -> Result<bool, DbError>` in `crates/ferrum-db/src/repo.rs`.
  - Implement identically in `SqliteStore` (`UPDATE entities SET name = ?1 WHERE id = ?2`) and `PostgresStore` (`UPDATE entities SET name = $1 WHERE id = $2`) and delegate in `Database`.

## 4. UX & Strict CSP Contract

- **Routes & Views**:
  - SSR: `GET /admin/entities`, `POST /admin/entities`, `POST /admin/entities/{id}/rename` (`crates/ferrum-server/templates/entities.html`).
  - REST: `POST /api/v1/entities` (`201`), `PATCH /api/v1/entities/{id}` (`200`).
  - Navigation: `Entities` link added in `base.html` and keyboard chord `g e` registered in `app.js`.
- **States & A11y**:
  - Re-renders `/admin/entities` with accurate `4xx` HTTP status and `.alert-danger` banner on validation/conflict/RBAC errors; displays clean empty state when no entities are in scope.
  - Uses existing `--tblr-*` light/dark theme variables, wraps tables in `.table-wrap` with `<caption class="sr-only">`, and labels all inputs (`<label>` / `aria-label`).
- **CSP**: Zero inline `<script>`, `<style>`, `on*=`, `innerHTML`, and zero external CDNs.

## 5. Acceptance Criteria & Verification

- [x] Regression tests cover REST create/rename, validation (`400`), duplicate conflict (`409`), sub-entity vs unprivileged RBAC isolation (`403`), SHA-256 `audit_log` chain verification, and SSR UI round-trips.
- [x] Dual-DB parity test covers `update_entity_name` in `ferrum-db`.
- [x] `make check` exits `0`.
