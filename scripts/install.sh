#!/usr/bin/env bash
# QuickStack — Step 1: install the orchestrator binary.
#
# One-line usage (TiUP-style, first step). No version number needed — the
# `latest` redirect always resolves to the newest release:
#   curl -fsSL https://github.com/yejinlei/QuickRelay/releases/latest/download/install.sh | sh
#
# This installs the `quickstack` tool itself. Then use the tool to install
# components (Step 2a) and deploy a cluster (Step 2b):
#   quickstack component install quickrelay <ver>
#   quickstack cluster deploy -f topology.toml
#
# Idempotent: re-running overwrites the binary and upgrades.
#
# POSIX-only on purpose: `curl ... | sh` runs this under the user's /bin/sh,
# which on Debian/Ubuntu is dash (no `[[`, no `pipefail`). We deliberately keep
# the body POSIX-sh compatible so it works under both dash and bash.
#
# Note: we do NOT self-bootstrap with `exec bash "$0"` — under a pipe, `$0` is
# the fd of an already-consumed stream and would re-run an empty script.
set -eu

# Empty QUICKSTACK_VERSION == "resolve the latest release" (the default).
# Set it to pin, e.g. QUICKSTACK_VERSION=v0.4.0.
: "${QUICKSTACK_VERSION:=}"
: "${QUICKSTACK_REPO:=https://github.com/yejinlei/QuickRelay}"
: "${QUICKSTACK_INSTALL_DIR:=/usr/local/bin}"
: "${QUICKSTACK_ROOT:=/opt/quickstack}"

BIN_NAME="quickstack"
ARCH="$(uname -m)"

case "$ARCH" in
  x86_64|amd64) TARGET_ARCH="x86_64-unknown-linux-gnu" ;;
  aarch64|arm64) TARGET_ARCH="aarch64-unknown-linux-gnu" ;;
  *) echo "unsupported arch: $ARCH (quickstack is Linux-only: x86_64 / aarch64)" >&2; exit 1 ;;
esac

# Derive the GitHub API base for a repo URL.
#   https://github.com/yejinlei/QuickRelay -> https://api.github.com/repos/yejinlei/QuickRelay
repo_api() {
  printf '%s' "$QUICKSTACK_REPO" \
    | sed -E 's#https?://github\.com/##; s#\.git$##; s#/*$##'
}

# Resolve the newest release tag via the GitHub API. This avoids depending on
# header-redirect parsing (which needs `github.com` reachable and varies by
# curl version); api.github.com is the canonical, stable source.
#
# Extraction uses grep -o + awk (POSIX/mawk-compatible), NOT gawk's three-arg
# `match(s, re, arr)` which the dash host's mawk does not implement.
resolve_latest() {
  curl -fsSL "https://api.github.com/repos/$(repo_api)/releases/latest" 2>/dev/null \
    | grep -o '"tag_name"[^,]*' | awk -F'"' '{print $4}' | head -n 1
}

if [ -z "$QUICKSTACK_VERSION" ]; then
  QUICKSTACK_VERSION="$(resolve_latest)"
fi

if [ -z "$QUICKSTACK_VERSION" ]; then
  echo "error: could not resolve the latest release of $QUICKSTACK_REPO" >&2
  echo "        pin a version explicitly, e.g. QUICKSTACK_VERSION=v0.4.0 $0" >&2
  exit 1
fi

# Artifact naming must match release.yml quickstack job and component.rs.
URL="${QUICKSTACK_URL:-$QUICKSTACK_REPO/releases/download/$QUICKSTACK_VERSION/${BIN_NAME}-${QUICKSTACK_VERSION}-${TARGET_ARCH}.tar.gz}"
SHA_URL="${URL}.sha256"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "[1/3] downloading ${BIN_NAME} ${QUICKSTACK_VERSION}"
curl -fsSL "$URL" -o "$TMP_DIR/${BIN_NAME}.tar.gz"

# Strict sha256 verification. On mismatch (or unreadable checksum) fail loudly
# instead of silently proceeding. POSIX test syntax, no `[[`.
if curl -fsSL "$SHA_URL" -o "$TMP_DIR/${BIN_NAME}.sha256" 2>/dev/null; then
  EXPECTED="$(awk '{print $1}' "$TMP_DIR/${BIN_NAME}.sha256")"
  GOT="$(sha256sum "$TMP_DIR/${BIN_NAME}.tar.gz" | awk '{print $1}')"
  if [ -z "$EXPECTED" ] || [ "$GOT" != "$EXPECTED" ]; then
    echo "sha256 mismatch: got $GOT, expected $EXPECTED" >&2
    exit 1
  fi
  echo "[2/3] sha256 verified"
else
  echo "warning: could not fetch ${SHA_URL}; skipping sha256 verification" >&2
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
