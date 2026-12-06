---
name: ferrum-ui-qa
description: Perform UX/UI, strict CSP, accessibility, light/dark theme, and responsive layout QA across Ferrum ITSM templates, CSS, and client JavaScript.
---

# Ferrum ITSM UI & CSP QA Playbook

Use this playbook when editing or reviewing Askama templates (`crates/ferrum-server/templates/`), `app.css`, or `static/js/*.js`.

## Checklist

1. **Static Safety & Syntax**:
   - Run `make csp-check` (0 inline `<script>`, `<style>`, `on*=`, `innerHTML`).
   - Run `make js-check` (`node --check` on every `static/js/*.js`).
   - Confirm zero external CDN links (`http://` or `https://` assets) in templates or CSS.
2. **Theming & Contrast**:
   - Use semantic CSS variables (`--tblr-bg`, `--tblr-surface`, `--tblr-surface-subtle`, `--tblr-border`, `--tblr-text`, `--tblr-muted`) instead of hardcoded light-only hex colors.
   - Verify readability in both light mode and `[data-theme="dark"]`.
3. **Responsive & Accessibility**:
   - Wrap every `<table>` in `<div class="table-wrap">` for mobile `<= 640px`.
   - Ensure all interactive controls have visible `:focus-visible` states, form `<label>` or `aria-label` attributes, and clean empty/loading/error states.
   - Verify keyboard shortcuts (`/` search, `Esc` blur, `?` shortcuts dialog, role-aware `g <key>` chords) and double-submit protection still work.
4. **Live Smoke Check (optional when server/browser is available)**:
   - Start `cargo run --bin ferrum-itsm -- --seed-demo`, check `/login`, `/tickets`, `/tickets/{id}`, `/portal`, `/cmdb`, `/workflows`, `/kb`, `/vault`, `/admin/siem`, `/admin/finops`, `/admin/audit` at desktop (`1280px`) and mobile (`390px`) in light and dark themes with zero console/network errors.

## Required Verification Commands

```bash
make csp-check
make js-check
cargo test -p ferrum-server --locked
```
