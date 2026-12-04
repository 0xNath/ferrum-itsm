# Security Policy - Ferrum ITSM

## Security Architecture

1. **Memory Safety**: `#![forbid(unsafe_code)]` is enabled workspace-wide across all crates.
2. **Strict Content Security Policy (CSP)**:
   - `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self' ws: wss:; frame-ancestors 'none'`
   - Zero external CDNs, zero inline `<script>` or `<style>` tags, zero inline `on*=` handlers, and zero `innerHTML` usage in client JavaScript (verified continuously in CI).
3. **XSS & CSRF Defenses**:
   - All HTML is rendered server-side through Askama compile-time auto-escaped templates.
   - Session cookies are `HttpOnly`, `SameSite=Lax`, and `Secure` when `server.cookie_secure = true` (recommended behind TLS termination).
4. **Password & Session Cryptography**:
   - Passwords are hashed with Argon2id (`argon2` crate, per-password CSPRNG salt).
   - Session tokens are signed with HMAC-SHA256 and verified in constant time (`subtle::ConstantTimeEq`).
5. **Tamper-Evident Audit Log**:
   - Every domain mutation appends a sequential SHA-256 hash-chained record to `audit_log`.
   - Chain integrity can be verified anytime via `GET /api/v1/audit/verify` or `/admin/audit`.
6. **Outbound Webhook SSRF Guard**:
   - Outbound webhooks enforce `https://` and block loopback, RFC1918 private networks, link-local (including cloud metadata `169.254.169.254`), CGNAT, unique-local IPv6, and `.local`/`.internal` hostnames by default.
   - Every webhook request is signed with `X-Ferrum-Signature: sha256=<hex>` over `<timestamp>.<body>`.
7. **Hardened Runtime**:
   - Distroless non-root container (`UID 65532:65532`).
   - Hardened `systemd` unit (`DynamicUser=yes`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `MemoryDenyWriteExecute=yes`).

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately via GitHub Security Advisories on `https://github.com/0xNath/ferrum-itsm/security/advisories/new`. Do not open public issues for unpatched security vulnerabilities.
