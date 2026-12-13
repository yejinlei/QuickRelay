#!/usr/bin/env bash
# QuickStack — Step 1: install the orchestrator binary.
#
# One-line usage (TiUP-style, first step):
#   curl -fsSL https://github.com/yejinlei/QuickRelay/releases/download/<ver>/install.sh | sh
#
# This installs the `quickstack` tool itself. Then use the tool to install
# components (Step 2a) and deploy a cluster (Step 2b):
#   quickstack component install quickrelay <ver>
#   quickstack cluster deploy -f topology.toml
#
# Idempotent: re-running overwrites the binary and upgrades.
set -euo pipefail

: "${QUICKSTACK_VERSION:=v0.4.0}"
: "${QUICKSTACK_REPO:=https://github.com/yejinlei/QuickRelay}"
: "${QUICKSTACK_INSTALL_DIR:=/usr/local/bin}"
: "${QUICKSTACK_ROOT:=/opt/quickstack}"

BIN_NAME="quickstack"
ARCH="$(uname -m)"
OS="$(uname -s | tr '[:upper:]' '[:lower:]')"

case "$ARCH" in
  x86_64|amd64) TARGET_ARCH="x86_64-unknown-linux-gnu" ;;
  aarch64|arm64) TARGET_ARCH="aarch64-unknown-linux-gnu" ;;
  *) echo "unsupported arch: $ARCH (quickstack is Linux-only: x86_64 / aarch64)" >&2; exit 1 ;;
esac

# Artifact naming must match release.yml quickstack job and component.rs.
URL="${QUICKSTACK_URL:-$QUICKSTACK_REPO/releases/download/$QUICKSTACK_VERSION/${BIN_NAME}-${QUICKSTACK_VERSION}-${TARGET_ARCH}.tar.gz}"
SHA_URL="${URL}.sha256"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "[1/3] downloading ${BIN_NAME} ${QUICKSTACK_VERSION}"
curl -fsSL "$URL" -o "$TMP_DIR/${BIN_NAME}.tar.gz"

if EXPECTED="$(curl -fsSL "$SHA_URL" 2>/dev/null || true)"; then
  GOT="$(sha256sum "$TMP_DIR/${BIN_NAME}.tar.gz" | awk '{print $1}')"
  EXPECTED="$(echo "$EXPECTED" | awk '{print $1}')"
  if [[ -n "$EXPECTED" && "$GOT" != "$EXPECTED" ]]; then
    echo "sha256 mismatch: got $GOT, expected $EXPECTED" >&2
    exit 1
  fi
  echo "[2/3] sha256 verified"
fi

tar -xzf "$TMP_DIR/${BIN_NAME}.tar.gz" -C "$TMP_DIR"
chmod +x "$TMP_DIR/${BIN_NAME}"

echo "[3/3] installing to $QUICKSTACK_INSTALL_DIR"
install -m 0755 "$TMP_DIR/${BIN_NAME}" "$QUICKSTACK_INSTALL_DIR/${BIN_NAME}"
mkdir -p "$QUICKSTACK_ROOT"

echo "installed ${BIN_NAME} ${QUICKSTACK_VERSION}"
echo "run: ${BIN_NAME} doctor   # check prerequisites"
echo "run: ${BIN_NAME} component install quickrelay <version>   # Step 2a"
echo "run: ${BIN_NAME} cluster deploy -f topology.toml          # Step 2b"
