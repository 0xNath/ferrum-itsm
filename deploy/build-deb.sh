#!/usr/bin/env bash
set -euo pipefail

VERSION="${VERSION:-0.2.0~rc.1}"
ARCH="${ARCH:-amd64}"
PKG_NAME="ferrum-itsm"
STAGE_DIR="dist/${PKG_NAME}_${VERSION}_${ARCH}"

echo "Building release binary..."
cargo build --release --bin ferrum-itsm

rm -rf "${STAGE_DIR}"
mkdir -p "${STAGE_DIR}/DEBIAN"
mkdir -p "${STAGE_DIR}/usr/bin"
mkdir -p "${STAGE_DIR}/lib/systemd/system"
mkdir -p "${STAGE_DIR}/etc/ferrum-itsm"

install -m 0755 target/release/ferrum-itsm "${STAGE_DIR}/usr/bin/ferrum-itsm"
install -m 0644 deploy/ferrum-itsm.service "${STAGE_DIR}/lib/systemd/system/ferrum-itsm.service"
install -m 0640 deploy/config.example.toml "${STAGE_DIR}/etc/ferrum-itsm/config.toml"

cat > "${STAGE_DIR}/DEBIAN/control" <<EOF
Package: ${PKG_NAME}
Version: ${VERSION}
Section: admin
Priority: optional
Architecture: ${ARCH}
Maintainer: Ferrum ITSM Maintainers <maintainers@ferrum-itsm.local>
Description: KISS, memory-safe modular ITSM server written in Rust
 Self-contained ITSM server with PostgreSQL and SQLite support,
 hierarchical entity RBAC, ITIL ticket workflows, SLA engine,
 live WebSockets, and tamper-evident SHA-256 audit logging.
EOF

cat > "${STAGE_DIR}/DEBIAN/conffiles" <<EOF
/etc/ferrum-itsm/config.toml
EOF

if command -v dpkg-deb >/dev/null 2>&1; then
  dpkg-deb --build --root-owner-group "${STAGE_DIR}"
  echo "Created ${STAGE_DIR}.deb"
else
  echo "Staged Debian package directory at ${STAGE_DIR} (install dpkg-deb to build .deb archive)"
fi
