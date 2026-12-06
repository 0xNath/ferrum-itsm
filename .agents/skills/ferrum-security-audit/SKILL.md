---
name: ferrum-security-audit
description: Audit Ferrum ITSM code or diffs for memory safety, AuthorizedContext RBAC, private followup isolation, strict CSP, CSWSH, rate limiting, SSRF, SecretGuard, and audit hash-chain integrity.
---

# Ferrum ITSM Security Audit Playbook

Run this read-only audit before approving or shipping any security-sensitive change. Cite exact `file:line` references for every finding.

## Audit Checklist

1. **Memory Safety**:
   - Confirm `#![forbid(unsafe_code)]` is present in every crate root and binary entrypoint (`grep -rn "forbid(unsafe_code)" crates/`).
2. **RBAC & Private Note Isolation**:
   - Verify every domain service operation requires `&AuthorizedContext`.
   - Confirm `is_private = true` followups and attachments are never returned to callers lacking `ticket:read_private` in REST handlers, SSR templates, full-text search indexes, WebSocket `event_visible_to`, or outbound email notifications.
3. **HTTP Headers, Cookies & Rate Limiting**:
   - Verify `middleware.rs` sets `CSP_POLICY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, `Permissions-Policy`, `Cross-Origin-Opener-Policy: same-origin`, conditional `Strict-Transport-Security`, default `Cache-Control: no-store`, and `X-Request-Id`.
   - Confirm session login/logout cookies preserve `HttpOnly`, `SameSite=Lax`, and conditional `Secure`.
   - Verify brute-force `LoginRateLimiter` runs before Argon2id verification on both `/login` and `/api/v1/auth/login`.
4. **WebSocket CSWSH & Room Isolation**:
   - Confirm `/ws` validates `Origin` host against `Host` (returning `403` on mismatch), validates `room` characters (`400` on invalid), filters `PresenceChanged` by room, and uses ref-counted presence.
5. **Strict CSP & XSS**:
   - Run `make csp-check` and `make js-check` and confirm 0 violations.
   - Verify dynamic DOM updates use `document.createElement` / `textContent` / `DOMParser` rather than HTML string injection.
6. **SSRF, SecretGuard & Audit Chain**:
   - Confirm outbound webhooks, AI cloud endpoints, and Dynatrace adapters enforce HTTPS + private-IP/metadata SSRF guards.
   - Confirm `SecretGuard` runs on ticket inputs, attachments, mail ingest, KB public checks, and SIEM exports.
   - Confirm every state-mutating action appends to the SHA-256 `audit_log` chain.

## Required Verification Commands

```bash
make check
```
