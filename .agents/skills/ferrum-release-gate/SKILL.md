---
name: ferrum-release-gate
description: Execute Ferrum ITSM pre-release validation including quality gates, cargo-deny, config validation, multi-distro packaging (.deb/.rpm/Arch/Alpine), and pre-1.0 tag checks.
---

# Ferrum ITSM Release Gate Playbook

Run this procedure before tagging any `0.x.y` release (keep `1.0.0` strictly reserved for production GA).

## Steps

1. **Full Quality Gate**:
   - Run `make check` (`fmt`, `clippy -- -D warnings`, `test --locked`, `csp-check`, `js-check`, `pkg-check`).
2. **Dependency & Supply-Chain Audit**:
   - Run `make deny` (`cargo deny check` against `deny.toml`) when `cargo-deny` is installed.
3. **Config & Bootstrap Smoke Test**:
   - Run `cargo run --bin ferrum-itsm -- --config deploy/config.example.toml --check` and verify `Configuration OK`.
4. **Package Builds & Inspection**:
   - Debian/Ubuntu: `bash deploy/build-deb.sh` (inspect with `dpkg-deb -I` and `dpkg-deb -c` if `dpkg-deb` is available).
   - Fedora/RHEL/openSUSE: `SKIP_BUILD=1 bash deploy/build-rpm.sh` (inspect with `rpm -qip`, `rpm -qlvp`, `rpm -q --scripts -p` if `rpmbuild` is available).
   - Verify `deploy/packaging/arch/PKGBUILD` and `deploy/packaging/alpine/{APKBUILD,ferrum-itsm.initd}` versions match `Cargo.toml`.
   - Clean temporary `dist/` artifacts after inspection (`rm -rf dist/`).
5. **Release Notes & Version Tag**:
   - Verify `CHANGELOG.md` and `Cargo.toml` workspace version match the `0.x.y` release tag.
