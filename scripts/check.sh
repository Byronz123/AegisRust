#!/usr/bin/env bash
# Every check from AGENTS.md, then trim the target directory automatically
# (also when a check fails).
set -euo pipefail
cd "$(dirname "$0")/.."
trap 'scripts/cargo_gc.sh || true' EXIT

TARGET="${CARGO_TARGET_DIR:-target}"
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build -p mcp-server
python3 scripts/smoke_mcp.py "$TARGET/debug/aegis-mcp-server"
