# Roadmap v0.2

Agreed architecture for `v0.2.0`, delivered in two milestones. Every item below keeps
the project invariants: `#![forbid(unsafe_code)]` in every crate, strict CSP (no inline
script/style/handler, no `innerHTML`), SQLite **and** PostgreSQL 16 green in CI, RBAC at
the type boundary (`AuthorizedContext`) and no leak of private followups or of tickets of
other entities (search, `/portal`, REST, `/ws`).

## Milestone 1: `v0.2.0-rc.1` (this release)

### 1. SSO: OIDC Authorization Code + PKCE (S256) with JIT provisioning

- `GET /auth/oidc/login` redirects to the IdP with `code_challenge_method=S256`, a random
  `state` and `nonce`. They travel in the HMAC-signed transient cookie `ferrum_oidc_tx`
  (`HttpOnly; SameSite=Lax`, 5 minutes), so no server-side session storage is needed.
- `GET /auth/oidc/callback` verifies the cookie signature and TTL, the `state`, exchanges
  the code (sending the PKCE verifier) through the `OidcClient` trait (real `reqwest`
  client or a mock), then checks `iss`, `aud`, `exp` and `nonce`, provisions the user and
  opens the usual signed session cookie.
- The ID token is read straight from the token endpoint over TLS (OIDC Core 3.1.3.7), so its
  signature is not re-verified; the claims above are.
- Identities are keyed by `(issuer, sub)` (table `user_identities`), never by username or
  e-mail, so an IdP user cannot take over a local account.
- Declarative mapping, evaluated on **every** login:

  ```toml
  [auth.oidc]
  groups_claim = "groups"                 # default
  default_entity_path = "/root/corp/fr/"  # fallback for users matching no mapping
  default_role = "requester"              # default

  [[auth.oidc.group_mappings]]
  claim_value = "itsm-techs-fr"
  entity_path = "/root/corp/fr/"
  role = "technician"
  recursive = true
  ```

  Without `default_entity_path`, users matching no mapping are refused (HTTP 403).
- SSO-managed grants carry `source = 'oidc'` and are replaced on each login; roles assigned
  locally are never touched. Provisioning and logins are written to the audit hash chain
  (`user.jit_provision`, `auth.oidc_login`).
- `/login` shows "Sign in with SSO" only when OIDC is enabled.

### 2. ACL-first native full-text search

- SQLite: FTS5 virtual table `tickets_fts` kept in sync by triggers. PostgreSQL: `tsvector`
  table `ticket_search` with a GIN index, maintained by triggers (migrations `0002_fts.sql`).
- The index covers title, description and **public** followups only. Private followups are
  never indexed, so searching for text found only in a private note returns nothing, for
  everybody.
- `TicketRepo::search_tickets(&TicketSearchFilter)` on both back ends: `q` (prefix, AND
  semantics), `status`, `priority`, `kind`, quick views `all | mine | unassigned | sla_risk`.
- `TicketService::search` derives the entity scopes from the caller's `ticket:read`
  assignments (deny by default), pushes them into the SQL and re-checks every hit.

### 3. Dual role-adapted UI

- `/portal` (self-service): submit a request or report an incident, "My Tickets" cards with
  an SLA indicator refreshed live, read-only ticket page with the public conversation only.
  A requester can only open tickets they created.
- `/tickets` (technician console): quick-view pills (All, My Tickets, Unassigned, SLA At Risk),
  live search box and status/priority/kind filters. Progressive enhancement: `app.js` fetches
  `GET /tickets/rows` and swaps rows with `DOMParser` + `replaceChildren`; without JS the
  same controls are a plain GET form.
- After login (password or SSO) requesters land on `/portal`, technicians and admins on
  `/tickets`; the navigation switches between console and portal.
- `GET /api/v1/tickets?q=&view=&status=&priority=&kind=&limit=` exposes the same search as JSON.

## Milestone 2: `v0.2.0` (next)

- Pluggable `BlobStore` for attachments: local SHA-256 content-addressed store by default,
  optional S3/MinIO.
- Zero-egress, pure-Rust `SecretGuard` scanning content before it is stored or sent: IBAN
  (mod 97), payment cards (IIN + Luhn), French NIR including the Corsican `2A`/`2B`
  departments, API tokens and keys.
- `ferrum-mail`: outbound SMTP over TLS; inbound through an IMAP/TLS collector and an HMAC
  protected `POST /api/v1/mail/ingest`, with RFC 5322 threading (`Message-ID`, `In-Reply-To`,
  `References`) and out-of-office / auto-reply anti-loop handling.
- Real Playwright screenshots of a live `ferrum-itsm` for the documentation.
