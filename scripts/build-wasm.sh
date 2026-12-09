#!/bin/sh
# Builds the browser module into core/target/wasm-pkg (run inside `nix develop` in core/, or with a Rust toolchain
# that has wasm32-unknown-unknown and wasm-bindgen-cli matching the wasm-bindgen crate version).
# TARGET=web (default, for browsers) or nodejs (for core/wasm/test).
set -eu
cd "$(dirname "$0")/../core"
TARGET=${TARGET:-web}
cargo build -p paste-wasm --target wasm32-unknown-unknown --release --locked
wasm-bindgen --target "$TARGET" --out-dir "target/wasm-pkg-$TARGET" target/wasm32-unknown-unknown/release/paste_wasm.wasm
if command -v wasm-opt >/dev/null 2>&1; then
  wasm-opt -Oz --enable-bulk-memory --enable-nontrapping-float-to-int -o "target/wasm-pkg-$TARGET/paste_wasm_bg.wasm" "target/wasm-pkg-$TARGET/paste_wasm_bg.wasm"
fi
ls -l "target/wasm-pkg-$TARGET"
# DEST=../cmd/paste/static/wasm installs the browser module next to the UI (the Go binary embeds it).
if [ -n "${DEST:-}" ]; then
  mkdir -p "$DEST"
  cp "target/wasm-pkg-$TARGET/paste_wasm.js" "target/wasm-pkg-$TARGET/paste_wasm_bg.wasm" "$DEST/"
fi
