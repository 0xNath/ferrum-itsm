#!/usr/bin/env bash
set -euo pipefail
umask 022

detect_version() {
  awk -F'"' '/^version = "/ { print $2; exit }' Cargo.toml
}

detect_arch() {
  if command -v dpkg >/dev/null 2>&1; then
    dpkg --print-architecture
  else
    case "$(uname -m)" in
      x86_64) echo "amd64" ;;
      aarch64|arm64) echo "arm64" ;;
      *) echo "amd64" ;;
    esac
  fi
}

VERSION="${VERSION:-$(detect_version)}"
ARCH="${ARCH:-$(detect_arch)}"
PKG_NAME="ferrum-itsm"
BIN_PATH="${BIN_PATH:-target/release/ferrum-itsm}"
STAGE_DIR="dist/${PKG_NAME}_${VERSION}_${ARCH}"

if [[ "${SKIP_BUILD:-0}" != "1" ]]; then
  echo "Building release binary..."
  cargo build --release --locked --bin ferrum-itsm
fi

rm -rf "${STAGE_DIR}"
mkdir -p "${STAGE_DIR}/DEBIAN"
mkdir -p "${STAGE_DIR}/usr/bin"
mkdir -p "${STAGE_DIR}/lib/systemd/system"
install -d -m 0750 "${STAGE_DIR}/etc/ferrum-itsm"

install -m 0755 "${BIN_PATH}" "${STAGE_DIR}/usr/bin/ferrum-itsm"
install -m 0644 deploy/ferrum-itsm.service "${STAGE_DIR}/lib/systemd/system/ferrum-itsm.service"
install -m 0640 deploy/config.example.toml "${STAGE_DIR}/etc/ferrum-itsm/config.toml"

cat > "${STAGE_DIR}/DEBIAN/control" <<EOF
Package: ${PKG_NAME}
Version: ${VERSION}
Section: admin
Priority: optional
Architecture: ${ARCH}
Depends: libc6
Homepage: https://github.com/0xNath/ferrum-itsm
Maintainer: Ferrum ITSM Maintainers <maintainers@ferrum-itsm.local>
Description: KISS, memory-safe modular ITSM & CMDB server written in Rust
 Self-contained ITSM & CMDB server with PostgreSQL and SQLite support,
 hierarchical entity RBAC, ITIL ticket workflows, SLA engine, DAG workflows,
 Knowledge Base, Sovereign AI Copilot, Ephemeral Vault, SIEM compliance,
 live WebSockets, and tamper-evident SHA-256 audit logging.
EOF

cat > "${STAGE_DIR}/DEBIAN/conffiles" <<EOF
/etc/ferrum-itsm/config.toml
EOF

cat > "${STAGE_DIR}/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "configure" ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload || true
fi
EOF
chmod 0755 "${STAGE_DIR}/DEBIAN/postinst"

cat > "${STAGE_DIR}/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "remove" ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl stop ferrum-itsm.service || true
  systemctl disable ferrum-itsm.service || true
fi
EOF
chmod 0755 "${STAGE_DIR}/DEBIAN/prerm"

cat > "${STAGE_DIR}/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload || true
fi
EOF
chmod 0755 "${STAGE_DIR}/DEBIAN/postrm"

if command -v dpkg-deb >/dev/null 2>&1; then
  dpkg-deb --build --root-owner-group "${STAGE_DIR}"
  echo "Created ${STAGE_DIR}.deb"
else
  echo "Staged Debian package directory at ${STAGE_DIR} (install dpkg-deb to build .deb archive)"
fi
