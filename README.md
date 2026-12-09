# onedrive-rs

> **Independent clean-room Rust reimplementation targeting compatibility with Microsoft OneDrive Desktop Sync Client.**
> Not affiliated with or endorsed by the upstream project or trademark holders.

Low-RAM native Rust OneDrive sync engine featuring Microsoft's 160-bit QuickXorHash, OneDrive filename & case-collision validation, a verified three-way sync & conflict resolution state machine, Microsoft Graph `/me/drive/root/delta` + resumable 320 KiB chunked upload protocol models, a crash-safe write-ahead sync journal, and a 1,000-trace multi-client crash-convergence fuzzer.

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

- **Recorded Parity Score:** **16/16 (100.0%)** — see [PARITY.md](./PARITY.md) and [parity/parity-report.json](./parity/parity-report.json).
- **Fuzz & Unit Suite:** 33 unit tests + 3 CLI integration tests + **1,000 randomized multi-client crash & convergence `proptest` traces** proving eventual convergence, zero silent data loss, and idempotency.
- **Safety Guarantees:** `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]` in `onedrive_rs-core`, deterministic `BTreeMap`/`BTreeSet` outputs.

### Benchmarks (`./scripts/bench.sh`, release build)

| Workload | Result |
|---|---:|
| QuickXorHash streaming throughput (32 MiB buffer) | **570.2 MiB/s** (`56.12 ms`) |
| 5,000-file three-way sync plan (modifies, renames, conflicts, validation, ignores) | **59.09 ms** avg (10 runs) |
| Full 16-fixture parity corpus (incl. 1 MiB chunked upload resume & 5,000-file scale) | **89.97 ms/iter** |

### Modes

- `cargo run -p onedrive_rs-parity -- verify` — runs the Rust engine against all 16 recorded fixtures & invariants, regenerates `PARITY.md` and `parity/parity-report.json`.
- `cargo run -p onedrive_rs-parity -- verify --live-oracle` — runs differential verification with live oracle flag.
- `./scripts/verify-parity.sh` — full local & CI quality gate (`fmt`, `clippy -D warnings`, unit tests, 1,000-trace `proptest` fuzzing, parity harness, release build).
- `./scripts/bench.sh` — reproducible latency and QuickXorHash throughput benchmark.

### Parity Matrix

- [x] Official Microsoft 160-bit QuickXorHash + RFC 4648 Base64 encoding (verified against Microsoft reference vectors & streaming equivalence)
- [x] Microsoft Graph `/me/drive/root/delta` JSON pagination (`@odata.nextLink`, `@odata.deltaLink`, `deleted` tombstones, `file.hashes.quickXorHash`, `parentReference`, `eTag`, `cTag`) & 320 KiB-aligned resumable chunked upload state machine (`nextExpectedRanges` crash resume)
- [x] Three-way sync planner (local FS × remote delta × crash-safe baseline journal): create, modify, rename (hash/inode/item-id), move across directories, case-only rename (`Readme.md` → `README.md`), delete
- [x] Conflict resolution & OneDrive filename policy parity: edit-edit (`<stem>-<host>-conflict.<ext>` preserving both versions), edit-delete (never silently deletes modified work), cross-side & sibling case-insensitive collisions, forbidden chars (`" * : < > ? / \ |`), reserved Windows names (`CON`..`LPT9`), `_vti_`, `.lock`, `desktop.ini`, leading/trailing whitespace & trailing dots, 400 UTF-16 path limit, `.onedriveignore` / `.DS_Store` / `~$*` Office lock ignores
- [x] Crash recovery & idempotency: atomic write-ahead sync journal (`SyncJournal`) + mid-sync crash recovery
- [x] Fuzz/property gate: 1,000 randomized multi-client mutation & crash traces verified for eventual convergence and zero silent data loss
- [ ] Live Microsoft Graph HTTP transport + OAuth2 device-code / PKCE authentication
- [ ] Selective sync / Files On-Demand virtual placeholder state transitions (macOS FileProvider / Linux FUSE / Windows Cloud Filter abstraction)

See [PARITY.md](./PARITY.md) for the live auto-generated scoreboard.

## CLI Usage

```bash
# Compute the official Base64 QuickXorHash of any file
onedrive-rs hash path/to/file.docx

# Validate a directory tree against all OneDrive filename rules & case collisions
onedrive-rs validate-tree ./my-onedrive-folder [--json]

# Run deterministic three-way sync against a mock remote directory
onedrive-rs sync --local ./local-dir --mock-remote ./remote-dir [--dry-run] [--json]
```

## Workspace Layout

```text
onedrive-rs/
├── crates/
│   ├── onedrive_rs-core/     # Pure Rust engine (QuickXorHash, policy, 3-way sync, Graph delta, upload sessions, journal, simulator)
│   ├── onedrive_rs-cli/      # CLI binary (`onedrive-rs hash | validate-tree | sync`)
│   └── onedrive_rs-parity/   # Differential parity runner, benchmarks, PARITY.md generator
├── parity/
│   ├── manifest.json         # Fixture registry & categories (16 cases)
│   └── fixtures/             # Recorded inputs & golden oracle outputs
├── scripts/
│   ├── verify-parity.sh      # Complete verification gate (used by CI & agents)
│   └── bench.sh              # Reproducible performance & throughput benchmark
├── AGENTS.md                 # Rules & workflow for AI coding agents
├── PARITY.md                 # Auto-generated parity scoreboard
└── .github/workflows/ci.yml  # Automated CI gate
```

## Quickstart

```bash
cargo test --workspace
./scripts/verify-parity.sh
./scripts/bench.sh
```

## License

[MIT](./LICENSE)
