#!/usr/bin/env bash
set -euo pipefail

cargo build --locked --release -p onedrive_rs-cli -p onedrive_rs-parity
BIN="${CARGO_TARGET_DIR:-target}/release/onedrive-rs"

echo "==> Benchmarking $BIN on parity fixtures"
"$BIN" --version
"${CARGO_TARGET_DIR:-target}/release/onedrive_rs-parity" bench
