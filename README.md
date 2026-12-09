    # onedrive-rs

    > **Independent clean-room Rust reimplementation targeting compatibility with Microsoft OneDrive Desktop Sync Client.**
    > Not affiliated with or endorsed by the upstream project or trademark holders.

    Low-RAM native Rust OneDrive sync engine using Microsoft Graph delta queries and a verified sync state machine.
    **Why:** OneDrive's official desktop client frequently spikes CPU/RAM during indexing, stalls on large trees, and breaks silently on sync conflicts.

    ---

    ## Copy-Paste Prompt to Accelerate Development (Claude Code / Codex / Gemini CLI / Antigravity / Cursor)

    Paste this prompt directly into your coding agent after cloning the repo to implement the next highest-impact feature and prove 100% parity automatically:

    ```text
    Clone and work on https://github.com/louismarie/onedrive-rs.

    1. Read AGENTS.md, PARITY.md, and parity/manifest.json first.
    2. Run `./scripts/verify-parity.sh` to see the current parity score, failing/unimplemented cases, and stability checks.
    3. Pick the highest-priority unimplemented parity category from PARITY.md (or add real edge-case fixtures recorded from the upstream oracle: `onedrive-rs sync --dry-run`).
    4. Implement the missing behavior in pure, idiomatic Rust inside `crates/onedrive_rs-core` and wire it into `crates/onedrive_rs-cli`:
       - Zero `unsafe` code, zero `.unwrap()`/`.expect()` in library code, deterministic outputs.
       - Add unit tests, proptest fuzz/property tests, and differential parity cases proving exact behavioral equivalence.
    5. Run `./scripts/verify-parity.sh` (which runs `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, the differential parity harness, and updates `PARITY.md`).
    6. Do not mark the task done until every gate passes with zero regressions. Open a PR with the before/after PARITY.md diff and benchmark numbers (`./scripts/bench.sh`).
    ```

    ---

    ## Parity & Stability Verification Harness

    Every feature in this repository is gated by a **differential parity harness** (`crates/onedrive_rs-parity`) and **property-based stability tests** (`proptest`):

    - **Oracle:** Deterministic sync state-machine oracle + mock Microsoft Graph Delta API (`/me/drive/root/delta`) + property-based fuzzing (1,000+ randomized crash/conflict sequences proving convergence and zero silent data loss)
    - **Modes:**
      - `cargo run -p onedrive_rs-parity -- verify` — runs the Rust engine against all recorded fixtures & invariants, regenerates `PARITY.md` and `parity/parity-report.json`.
      - `cargo run -p onedrive_rs-parity -- verify --live-oracle` — runs both the upstream oracle and the Rust binary side-by-side and diffs outputs/side-effects directly.
      - `./scripts/verify-parity.sh` — full local & CI quality gate (`fmt`, `clippy -D warnings`, unit tests, `proptest` fuzzing, parity harness).
      - `./scripts/bench.sh` — reproducible latency and peak-RSS comparison against upstream.

    ### Parity Matrix Targets

    - [ ] Microsoft Graph OAuth2 + `/drive/root/delta` cursor sync, chunked upload sessions (`createUploadSession`), eTag/cTag & QuickXorHash verification
- [ ] Three-way sync planner (local FS × remote delta × SQLite baseline state): upload, download, rename, move, delete
- [ ] Conflict resolution parity: edit-edit (conflict copy preservation, zero data loss), edit-delete, case-insensitive filename collisions, invalid Windows/OneDrive filename rules
- [ ] Selective sync / Files On-Demand virtual placeholder state transitions (macOS FileProvider / Linux FUSE / Windows Cloud Filter abstraction)
- [ ] Crash recovery & idempotency: interrupting sync at any step leaves consistent recoverable state
- [ ] Fuzz/property gate: 1,000+ randomized multi-client mutation traces verified for eventual convergence and zero data loss

    See [PARITY.md](./PARITY.md) for the live auto-generated scoreboard.

    ## Workspace Layout

    ```text
    onedrive-rs/
    ├── crates/
    │   ├── onedrive_rs-core/     # Pure Rust engine + unit tests + proptest fuzzing
    │   ├── onedrive_rs-cli/      # Drop-in CLI binary (`onedrive-rs`)
    │   └── onedrive_rs-parity/   # Differential oracle runner, normalizers, PARITY.md generator
    ├── parity/
    │   ├── manifest.json          # Fixture registry, categories, tolerances
    │   └── fixtures/              # Real inputs & golden oracle outputs
    ├── scripts/
    │   ├── verify-parity.sh       # Complete verification gate (used by CI & agents)
    │   └── bench.sh               # Upstream vs Rust performance & RSS benchmark
    ├── AGENTS.md                  # Rules & workflow for AI coding agents
    ├── PARITY.md                  # Auto-generated parity scoreboard
    └── .github/workflows/ci.yml   # Automated CI gate
    ```

    ## Quickstart

    ```bash
    cargo test --workspace
    ./scripts/verify-parity.sh
    ```

    ## License

    [MIT](./LICENSE)
