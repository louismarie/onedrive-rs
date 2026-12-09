# onedrive-rs

> **Independent clean-room Rust reimplementation targeting compatibility with Microsoft OneDrive Desktop Sync Client.**
> Not affiliated with or endorsed by the upstream project or trademark holders.

Low-RAM native Rust OneDrive sync engine featuring Microsoft's 160-bit QuickXorHash, OneDrive filename & case-collision validation, a verified three-way sync & conflict resolution state machine, a persistent **SQLite WAL sync state database**, a **live Microsoft Graph HTTP client** (`/me/drive/root/delta` pagination, `If-Match` eTag optimistic concurrency, 320 KiB resumable chunked uploads, `429`/`503` `Retry-After` exponential backoff, atomic QuickXorHash-verified streaming downloads), **Files On-Demand** placeholder state transitions (`Hydrated` | `Dehydrated` | `Pinned`), and a 1,000-case property & crash-convergence test suite.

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

- **Recorded Parity Score:** **28/28 (100.0%)** — see [PARITY.md](./PARITY.md) and [parity/parity-report.json](./parity/parity-report.json).
- **Test & Fuzz Suite:** 57 total test cases (33 core unit tests + 6 SQLite/HTTP unit & property tests + 6 crash-convergence fuzz/regression tests + 8 live TCP/HTTP 2-client on-disk sync & crash-recovery integration tests + 4 CLI integration tests), verified with `PROPTEST_CASES=1000` proving eventual convergence, zero silent data loss, and idempotency.
- **Safety Guarantees:** `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]` in `onedrive_rs-core`, ACID SQLite WAL persistence, deterministic `BTreeMap`/`BTreeSet` outputs.

### Benchmarks (`./scripts/bench.sh`, release build)

| Workload | Result |
|---|---:|
| QuickXorHash streaming throughput (32 MiB buffer) | **672.2 MiB/s** (`47.61 ms`) |
| 5,000-file three-way sync plan (modifies, renames, conflicts, validation, ignores) | **47.91 ms** avg (10 runs) |
| Full 28-fixture parity corpus (incl. SQLite WAL fsyncs, live TCP/HTTP mock server, >1 MiB chunked crash-resume, 2-client disk sync & 5,000-file scale) | **3,599.48 ms/iter** |

### Modes

- `cargo run -p onedrive_rs-parity -- verify` — runs the Rust engine against all 28 recorded fixtures & live HTTP invariants, regenerates `PARITY.md` and `parity/parity-report.json`.
- `cargo run -p onedrive_rs-parity -- verify --live-oracle` — runs differential verification with live oracle flag.
- `./scripts/verify-parity.sh` — full local & CI quality gate (`fmt`, `clippy -D warnings`, workspace tests, differential parity harness, release build).
- `./scripts/bench.sh` — reproducible latency and QuickXorHash throughput benchmark.

### Parity Matrix

- [x] Official Microsoft 160-bit QuickXorHash + RFC 4648 Base64 encoding (verified against Microsoft reference vectors & streaming equivalence)
- [x] Persistent SQLite WAL sync state database (`SyncDb`: `delta_link`, tracked items, `etag`/`ctag`/`quickxorhash`, `PlaceholderState`, resumable `pending_uploads`, crash-safe audit log)
- [x] Real Microsoft Graph HTTP client (`HttpGraphClient` over `ureq` with zero `unsafe`) + stateful in-process HTTP mock Graph server (`LiveMockGraphServer`):
  - `GET /me/drive/root/delta` multi-page `@odata.nextLink` -> `@odata.deltaLink` pagination & incremental tombstones
  - `PUT /me/drive/root:/{path}:/content` simple upload <= 4 MiB with `If-Match` eTag optimistic concurrency & `412 Precondition Failed` conflict recovery
  - `POST /me/drive/root:/{path}:/createUploadSession` + 320 KiB-aligned `PUT` (`Content-Range`) + `GET uploadUrl` (`nextExpectedRanges`) crash resume across process restarts
  - `GET /me/drive/items/{id}/content` streaming download with QuickXorHash integrity check & atomic sibling temp-file rename
  - `PATCH /me/drive/items/{id}` remote rename/move & `DELETE /me/drive/items/{id}` tombstones
  - Automatic `429 Too Many Requests` / `503 Service Unavailable` exponential backoff honoring `Retry-After`
- [x] Three-way sync planner & real on-disk two-client sync engine (`DiskSyncClient`): create, modify, rename (hash/inode/item-id), move across directories, case-only rename (`Readme.md` → `README.md`), delete, Unicode filenames, binary payloads
- [x] Conflict resolution & OneDrive filename policy parity: edit-edit (`<stem>-<host>-conflict.<ext>` preserving both versions), edit-delete (never silently deletes modified work), cross-side & sibling case-insensitive collisions, forbidden chars (`" * : < > ? / \ |`), reserved Windows names (`CON`..`LPT9`), `_vti_`, `.lock`, `desktop.ini`, leading/trailing whitespace & trailing dots, 400 UTF-16 path limit, `.onedriveignore` / `.DS_Store` / `~$*` Office lock ignores
- [x] Files On-Demand placeholder state machine (`Hydrated` | `Dehydrated` | `Pinned`): dehydrated placeholders never trigger remote deletes, refresh metadata without re-downloading bytes, re-hydrate with QuickXorHash verification, and `Pinned` items refuse dehydration until unpinned
- [x] Crash recovery & fuzz/property gate: `PROPTEST_CASES=1000` randomized multi-client mutation & crash traces + real on-disk crash mid-chunked-upload resume proving convergence and zero silent data loss
- [ ] Interactive OAuth2 device-code / PKCE token acquisition & OS keychain storage
- [ ] OS kernel-level virtual filesystem integration (macOS FileProvider / Linux FUSE / Windows Cloud Filter)

See [PARITY.md](./PARITY.md) for the live auto-generated scoreboard.

## CLI Usage

```bash
# Compute the official Base64 QuickXorHash of any file
onedrive-rs hash path/to/file.docx

# Validate a directory tree against all OneDrive filename rules & case collisions
onedrive-rs validate-tree ./my-onedrive-folder [--json]

# Run deterministic three-way sync against a Microsoft Graph HTTP endpoint (backed by SQLite WAL)
onedrive-rs sync --local ./my-onedrive-folder --graph-url https://graph.microsoft.com/v1.0 --token "$GRAPH_TOKEN" [--db ./state.db] [--dry-run] [--json]

# Run deterministic three-way sync against a local mock remote directory
onedrive-rs sync --local ./local-dir --mock-remote ./remote-dir [--dry-run] [--json]
```

## Workspace Layout

```text
onedrive-rs/
├── crates/
│   ├── onedrive_rs-core/     # Pure Rust engine (QuickXorHash, policy, 3-way sync, SQLite WAL DB, Graph HTTP client, disk sync, placeholders, journal, simulator)
│   ├── onedrive_rs-cli/      # CLI binary (`onedrive-rs hash | validate-tree | sync`)
│   └── onedrive_rs-parity/   # Stateful live HTTP mock Graph server, differential parity runner, 2-client disk sync suite, benchmarks, PARITY.md generator
├── parity/
│   ├── manifest.json         # Fixture registry & categories (28 cases)
│   └── fixtures/             # Recorded inputs & golden oracle outputs
├── scripts/
│   ├── verify-parity.sh      # Complete verification gate (used by CI & agents)
│   └── bench.sh              # Reproducible performance & throughput benchmark
├── AGENTS.md                 # Rules & workflow for AI coding agents
├── PARITY.md                 # Auto-generated parity scoreboard
└── .github/workflows/
    ├── ci.yml                # Automated CI & parity gate
    └── release.yml           # Cross-platform release workflow (Linux, macOS, Windows)
```

## Quickstart

```bash
PROPTEST_CASES=1000 cargo test --workspace
./scripts/verify-parity.sh
./scripts/bench.sh
```

## License

[MIT](./LICENSE)
