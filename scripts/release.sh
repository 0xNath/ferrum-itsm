#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

SKIP_CHECK=0
TAG=""

usage() {
  cat <<'EOF'
Usage: scripts/release.sh [--tag vX.Y.Z] [--skip-check]

Validates Ferrum ITSM release readiness:
  - Extracts workspace version from Cargo.toml
  - Enforces pre-1.0 release discipline (rejects >= 1.0.0 unless ALLOW_GA_RELEASE=1)
  - Verifies exact version parity across Cargo.toml, PKGBUILD, and APKBUILD
  - Verifies CHANGELOG.md contains [Unreleased] or [<version>] (and exact [<version>] when --tag is set)
  - Runs `make check` and `ferrum-itsm --config deploy/config.example.toml --check` unless --skip-check is given
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --skip-check)
      SKIP_CHECK=1
      shift
      ;;
    --tag)
      if [[ $# -lt 2 ]]; then
        echo "ERROR: --tag requires a value (e.g. --tag v0.6.0)" >&2
        exit 2
      fi
      TAG="$2"
      shift 2
      ;;
    --tag=*)
      TAG="${1#--tag=}"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: unknown argument '$1'" >&2
      usage >&2
      exit 2
      ;;
  esac
done

fail() {
  echo "ERROR: $1" >&2
  exit 1
}

extract_cargo_version() {
  awk '
    /^\[workspace\.package\]/ { in_sec = 1; next }
    /^\[/ { in_sec = 0 }
    in_sec && /^[[:space:]]*version[[:space:]]*=[[:space:]]*"[^"]+"/ {
      sub(/^[^"]*"/, "")
      sub(/".*$/, "")
      print
      exit
    }
  ' Cargo.toml
}

extract_pkgver() {
  local file="$1"
  [[ -f "$file" ]] || fail "missing packaging manifest: $file"
  awk -F= '/^[[:space:]]*pkgver[[:space:]]*=/ {
    val = $2
    gsub(/^[[:space:]]+|[[:space:]]+$/, "", val)
    gsub(/^["\047]|["\047]$/, "", val)
    print val
    exit
  }' "$file"
}

VERSION="$(extract_cargo_version)"
[[ -n "$VERSION" ]] || fail "could not extract [workspace.package] version from Cargo.toml"
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] \
  || fail "Cargo.toml version '$VERSION' is not valid SemVer"

MAJOR="${VERSION%%.*}"
if (( MAJOR >= 1 )) && [[ "${ALLOW_GA_RELEASE:-0}" != "1" ]]; then
  fail "version '$VERSION' is >= 1.0.0; 1.0.0+ is reserved for production GA (set ALLOW_GA_RELEASE=1 to override)"
fi

PKGBUILD_FILE="deploy/packaging/arch/PKGBUILD"
APKBUILD_FILE="deploy/packaging/alpine/APKBUILD"
PKGBUILD_VER="$(extract_pkgver "$PKGBUILD_FILE")"
APKBUILD_VER="$(extract_pkgver "$APKBUILD_FILE")"

[[ "$PKGBUILD_VER" == "$VERSION" ]] \
  || fail "version mismatch: Cargo.toml=$VERSION vs $PKGBUILD_FILE=$PKGBUILD_VER"
[[ "$APKBUILD_VER" == "$VERSION" ]] \
  || fail "version mismatch: Cargo.toml=$VERSION vs $APKBUILD_FILE=$APKBUILD_VER"

[[ -f CHANGELOG.md ]] || fail "missing CHANGELOG.md"
if ! grep -qF "## [${VERSION}]" CHANGELOG.md && ! grep -qF "## [Unreleased]" CHANGELOG.md; then
  fail "CHANGELOG.md must contain '## [Unreleased]' or '## [${VERSION}]'"
fi

TAG_STATUS="not specified"
if [[ -n "$TAG" ]]; then
  [[ "$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] \
    || fail "--tag '$TAG' must match vX.Y.Z (e.g. v0.7.0)"
  TAG_NO_V="${TAG#v}"
  TAG_MAJOR="${TAG_NO_V%%.*}"
  if (( TAG_MAJOR >= 1 )) && [[ "${ALLOW_GA_RELEASE:-0}" != "1" ]]; then
    fail "tag '$TAG' violates pre-1.0 discipline (expected v0.x.y; set ALLOW_GA_RELEASE=1 for GA)"
  fi
  [[ "$TAG" == "v${VERSION}" ]] \
    || fail "tag '$TAG' does not match Cargo.toml version 'v${VERSION}'"
  grep -qF "## [${VERSION}]" CHANGELOG.md \
    || fail "CHANGELOG.md is missing an explicit '## [${VERSION}]' section for tag '$TAG'"
  TAG_STATUS="verified (${TAG})"
fi

CHECK_STATUS="skipped (--skip-check)"
if [[ "$SKIP_CHECK" -eq 0 ]]; then
  make check
  cargo run --bin ferrum-itsm -- --config deploy/config.example.toml --check
  CHECK_STATUS="passed (make check + config --check)"
fi

echo "Release consistency OK:"
echo "  - Workspace version : ${VERSION} (pre-1.0 gate: OK)"
echo "  - Arch PKGBUILD     : ${PKGBUILD_VER} (matches)"
echo "  - Alpine APKBUILD   : ${APKBUILD_VER} (matches)"
echo "  - CHANGELOG.md      : OK"
echo "  - Release tag       : ${TAG_STATUS}"
echo "  - Quality gates     : ${CHECK_STATUS}"
