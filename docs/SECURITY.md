# Security Policy - Ferrum ITSM

## Security Architecture

1. **Memory Safety**: `#![forbid(unsafe_code)]` is enabled workspace-wide across all crates and binaries.
2. **Strict Content Security Policy (CSP) & Defense-in-Depth Headers**:
   - `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self' ws: wss:; frame-ancestors 'none'`
   - Zero external CDNs, zero inline `<script>` or `<style>` tags, zero inline `on*=` handlers, and zero `innerHTML` usage in client JavaScript (verified continuously via `make csp-check` and CI).
   - Every response sets `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()`, `Cross-Origin-Opener-Policy: same-origin`, conditional `Strict-Transport-Security: max-age=31536000; includeSubDomains` (when `server.cookie_secure = true`), default `Cache-Control: no-store` (unless a route explicitly opts in, e.g., public static assets), and a sanitized or generated `X-Request-Id`.
   - Router-level `DefaultBodyLimit` (`storage.max_upload_bytes + 1 MiB`) caps request payloads against memory exhaustion DoS.
3. **XSS, CSRF & WebSocket (CSWSH) Defenses**:
   - All HTML is rendered server-side through Askama compile-time auto-escaped templates.
   - Session cookies are `HttpOnly`, `SameSite=Lax`, and `Secure` when `server.cookie_secure = true` (recommended behind TLS termination).
   - State-changing HTTP routes (`POST`, `PUT`, `PATCH`, `DELETE`) enforce a Fetch Metadata (`Sec-Fetch-Site: cross-site`) and `Origin` vs `Host` CSRF guard (exempting HMAC-authenticated ingest endpoints `/api/v1/mail/ingest` and `/api/v1/cmdb/ingest`).
   - WebSocket upgrades (`/ws`) validate `Origin` against `Host` (CSWSH protection), sanitize room identifiers (`[A-Za-z0-9:_-]`, 1–128 chars), and strictly isolate presence broadcasts per room.
4. **Authentication, Rate Limiting & Session Cryptography**:
   - Passwords are hashed and verified with Argon2id (`argon2` crate, per-password CSPRNG salt) on `tokio::task::spawn_blocking` threads so login bursts never starve async workers; unknown or inactive accounts execute a dummy-hash Argon2id check to eliminate username-enumeration timing oracles.
   - A bounded in-memory sliding-window brute-force rate limiter (10 failures per 300s per normalized username, 4096-key cap) guards both `/login` and `/api/v1/auth/login`, returning `429 Too Many Requests` with `Retry-After`.
   - Session tokens are signed with HMAC-SHA256 and verified in constant time (`subtle::ConstantTimeEq`).
5. **Attachment Download Hardening**:
   - Active/scriptable MIME types (`text/html`, `application/xhtml+xml`, `image/svg+xml`, JavaScript/ECMAScript, XML) are forced to `application/octet-stream`.
   - Downloads enforce `Content-Disposition: attachment` with ASCII-safe sanitized filenames, `X-Download-Options: noopen`, `X-Content-Type-Options: nosniff`, `Cache-Control: private, max-age=300`, and post-RBAC `ETag` / `304 Not Modified` caching.
6. **Tamper-Evident Audit Log**:
   - Every domain mutation appends a sequential SHA-256 hash-chained record to `audit_log`.
   - Chain integrity can be verified anytime via `GET /api/v1/audit/verify` or `/admin/audit`.
7. **Outbound Webhook SSRF Guard**:
   - Outbound webhooks enforce `https://` and block loopback, RFC1918 private networks, link-local (including cloud metadata `169.254.169.254`), CGNAT, unique-local IPv6, and `.local`/`.internal` hostnames by default.
   - Every webhook request is signed with `X-Ferrum-Signature: sha256=<hex>` over `<timestamp>.<body>`.
8. **Production Pre-Flight Gate & Hardened Runtime**:
   - `ferrum-itsm --config /etc/ferrum-itsm/config.toml --check --strict` fails closed if any production security warnings are detected (default/placeholder secrets, non-loopback `cookie_secure = false`, `allow_private_webhooks_dev = true`, or HA `event_bus.tls_required = false`).
   - Distroless non-root container (`UID 65532:65532`).
   - Hardened `systemd` unit (`DynamicUser=yes`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `MemoryDenyWriteExecute=yes`).

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately via GitHub Security Advisories on `https://github.com/0xNath/ferrum-itsm/security/advisories/new`. Do not open public issues for unpatched security vulnerabilities.
