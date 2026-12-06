#!/usr/bin/env bash
set -euo pipefail

detect_version() {
  awk -F'"' '/^version = "/ { print $2; exit }' Cargo.toml
}

detect_rpm_arch() {
  case "$(uname -m)" in
    x86_64|amd64) echo "x86_64" ;;
    aarch64|arm64) echo "aarch64" ;;
    *) uname -m ;;
  esac
}

VERSION="${VERSION:-$(detect_version)}"
RPM_ARCH="${RPM_ARCH:-$(detect_rpm_arch)}"
BIN_PATH="${BIN_PATH:-$(pwd)/target/release/ferrum-itsm}"
TOPDIR="$(pwd)/dist/rpmbuild"

if [[ "${SKIP_BUILD:-0}" != "1" ]]; then
  echo "Building release binary..."
  cargo build --release --locked --bin ferrum-itsm
fi

if ! command -v rpmbuild >/dev/null 2>&1; then
  echo "rpmbuild not found; install rpm / rpm-build to build .rpm packages" >&2
  exit 1
fi

rm -rf "${TOPDIR}"
mkdir -p "${TOPDIR}"/{BUILD,RPMS,SOURCES,SPECS,SRPMS,TMP}

rpmbuild -bb \
  --target "${RPM_ARCH}" \
  --define "_topdir ${TOPDIR}" \
  --define "_tmppath ${TOPDIR}/TMP" \
  --define "_ferrum_version ${VERSION}" \
  --define "_ferrum_bin ${BIN_PATH}" \
  --define "_ferrum_service $(pwd)/deploy/ferrum-itsm.service" \
  --define "_ferrum_config $(pwd)/deploy/config.example.toml" \
  deploy/packaging/rpm/ferrum-itsm.spec

mkdir -p dist
find "${TOPDIR}/RPMS" -name '*.rpm' -exec cp {} dist/ \;
echo "Created RPM package(s) in dist/:"
ls -1 dist/*.rpm
