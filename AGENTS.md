# AGENTS.md — Contributor & AI Agent Playbook (onedrive-rs)

## Mission

Build a drop-in, production-grade Rust replacement for **Microsoft OneDrive Desktop Sync Client** verified by **100% behavioral parity** and **crash-free stability**.

## Non-Negotiable Engineering Rules

1. **Parity over opinions:** If upstream behavior is quirky, match upstream (unless an explicit ADR in `docs/DECISIONS.md` documents a deliberate safety divergence).
2. **Zero `unsafe`:** Never introduce `unsafe` blocks in `crates/`.
3. **Zero panics in library code:** No `.unwrap()`, `.expect()`, or unchecked indexing in `crates/onedrive_rs-core`. Return typed errors via `thiserror`.
4. **Deterministic output:** Use `BTreeMap`/`BTreeSet` (or explicit sorting) anywhere iteration order affects emitted code, files, JSON, SQL, meshes, or sync actions.
5. **Every feature ships with parity proof:**
   - Add or extend fixtures under `parity/fixtures/` and register them in `parity/manifest.json`.
   - Add unit tests + `proptest` property tests covering malformed/adversarial inputs.
   - Run `./scripts/verify-parity.sh` and commit the regenerated `PARITY.md`.
6. **Never cheat the harness:** Do not hardcode fixture answers, weaken assertions, or delete failing cases.

## Verification Commands

```bash
./scripts/verify-parity.sh                                # Full gate (fmt, clippy, tests, parity)
cargo run -p onedrive_rs-parity -- verify --live-oracle  # Live diff against upstream oracle
cargo test --workspace                                    # Unit + proptest suite
./scripts/bench.sh                                        # Speed & memory comparison
```

## Using `rust-anything` Alongside This Repo

If you have [`rust-anything`](https://github.com/erkamyaman/rust-anything) installed, you can record additional real-world upstream traces and convert them into fixtures under `parity/fixtures/` to expand coverage systematically.
