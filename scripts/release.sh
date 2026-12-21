#!/usr/bin/env bash
# Build, verify, and package a release (binary + complete source tree).
set -euo pipefail

# Resolve repo root and read version/target from the current toolchain.
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n 1)"
TARGET="$(rustc -vV | awk '/^host:/ {print $2}')"
if [[ -z "$VERSION" || -z "$TARGET" ]]; then
  echo "release: failed to determine version or target" >&2
  exit 1
fi

# Run the project quality gates before packaging.
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked

# Verify the binary reports the expected version.
BIN_VERSION="$(./target/release/rustwatch --version)"
if [[ "$BIN_VERSION" != "rustwatch $VERSION" ]]; then
  echo "release: unexpected binary version: $BIN_VERSION" >&2
  exit 1
fi

# Stage binary + complete source tree for rebuilding on another machine.
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
PKG="$STAGE/rustwatch-v$VERSION"
mkdir -p "$PKG"
cp target/release/rustwatch "$PKG/rustwatch"
cp Cargo.toml Cargo.lock README.md AGENTS.md config.example.json "$PKG/"
cp -R src tests scripts docs "$PKG/"
rustc -vV > "$PKG/RUST_TOOLCHAIN.txt"

# Create versioned artifacts under dist/.
mkdir -p dist
NAME="rustwatch-v${VERSION}-${TARGET}"
cp target/release/rustwatch "dist/${NAME}"
tar -C "$STAGE" -czf "dist/${NAME}.tar.gz" "rustwatch-v${VERSION}"
( cd dist && sha256sum "${NAME}" "${NAME}.tar.gz" > "${NAME}.sha256" )

echo "release: dist/${NAME}"
echo "release: dist/${NAME}.tar.gz"
echo "release: dist/${NAME}.sha256"
