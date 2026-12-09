#!/usr/bin/env bash
set -euo pipefail

echo "==> [1/5] cargo fmt --check"
cargo fmt --all -- --check

echo "==> [2/5] cargo clippy (strict)"
cargo clippy --workspace --all-targets -- -D warnings

echo "==> [3/5] cargo test --workspace (unit + proptest stability)"
cargo test --workspace

echo "==> [4/5] differential parity harness"
cargo run -p onedrive_rs-parity -- verify --strict "$@"

echo "==> [5/5] release binary check"
cargo build --release -p onedrive_rs-cli

echo "ALL GATES PASSED."
