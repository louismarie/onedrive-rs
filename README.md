# onedrive-rs

> **Independent clean-room Rust reimplementation targeting compatibility with Microsoft OneDrive Desktop Sync Client.**
> Not affiliated with or endorsed by the upstream project or trademark holders.

Low-RAM native Rust OneDrive sync engine and continuous watch daemon featuring Microsoft's 160-bit QuickXorHash, OneDrive filename & case-collision validation, a verified three-way sync & conflict resolution state machine, a persistent **SQLite WAL sync state database**, a **live Microsoft Graph HTTP client** (`/me/drive/root/delta` pagination, `410 Gone` / `resyncRequired` full recovery, `If-Match` eTag optimistic concurrency, 320 KiB resumable chunked uploads, `429`/`503` `Retry-After` exponential backoff, atomic QuickXorHash-verified streaming downloads), a **continuous OS watch daemon** (`notify` + burst debouncing + atomic editor-save coalescing), **selective sync** (`sync_list` + `.onedriveignore` with non-destructive local eviction), **adversarial path-confinement & OS edge-case hardening**, **Files On-Demand** placeholder state transitions (`Hydrated` | `Dehydrated` | `Pinned`), and a 1,000-case `proptest` fuzz & crash-convergence suite.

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

- **Recorded Parity Score:** **40/40 (100.0%)** — see [PARITY.md](./PARITY.md) and [parity/parity-report.json](./parity/parity-report.json).
- **Test & Fuzz Suite:** 73 total test cases (33 core unit tests + 6 SQLite/HTTP unit & property tests + 6 crash-convergence fuzz/regression tests + 10 watch/selective-sync/security/410-recovery unit & `proptest` fuzz tests + 13 live TCP/HTTP on-disk sync, watch daemon, selective sync, 410 recovery & security integration tests + 5 CLI integration tests), verified with `PROPTEST_CASES=1000` proving eventual convergence, zero silent data loss, zero path escapes, and idempotency.
- **Safety Guarantees:** `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]` in `onedrive_rs-core`, ACID SQLite WAL persistence, strict root path confinement, cycle-free `parentReference.id` validation, safe non-blocking local scans (skipping escaping symlinks, FIFOs, sockets, devices), and deterministic `BTreeMap`/`BTreeSet` outputs.

### Benchmarks (`./scripts/bench.sh`, release build)

| Workload | Result |
|---|---:|
| QuickXorHash streaming throughput (32 MiB buffer) | **492.0 MiB/s** (`65.04 ms`) |
| 5,000-file three-way sync plan (modifies, renames, conflicts, validation, ignores) | **57.13 ms** avg (10 runs) |
| 10,000-file real-disk + SQLite WAL sync (`scan` 179 ms + `sqlite_write` 249 ms + `sqlite_read` 25 ms + `plan` 126 ms) | **579 ms** total |
| Full 40-fixture parity corpus (incl. live `watch` daemon, SQLite WAL fsyncs, live TCP/HTTP mock server, >1 MiB chunked crash-resume, 2-client disk sync, 410 recovery, security & 10,000-file real-disk scale) | **11,020.16 ms/iter** |

### Modes

- `cargo run -p onedrive_rs-parity -- verify` — runs the Rust engine against all 40 recorded fixtures & live HTTP invariants, regenerates `PARITY.md` and `parity/parity-report.json`.
- `cargo run -p onedrive_rs-parity -- verify --live-oracle` — runs differential verification with live oracle flag.
- `./scripts/verify-parity.sh` — full local & CI quality gate (`fmt`, `clippy -D warnings`, workspace tests, differential parity harness, release build).
- `./scripts/bench.sh` — reproducible latency, 10,000-file real-disk/SQLite scale, and QuickXorHash throughput benchmark.

### Parity Matrix

- [x] Official Microsoft 160-bit QuickXorHash + RFC 4648 Base64 encoding (verified against Microsoft reference vectors & streaming equivalence)
- [x] Persistent SQLite WAL sync state database (`SyncDb` v2 with automatic v1 migration: `delta_link`, tracked items, `etag`/`ctag`/`quickxorhash`, `PlaceholderState`, Unix `is_executable`, resumable `pending_uploads`, crash-safe audit log)
- [x] Continuous Watch Daemon (`onedrive-rs watch` + `EventCoalescer`): native OS notifications (`notify` with automatic `PollWatcher` fallback), burst debouncing, atomic editor-save coalescing (`write .tmp -> rename .tmp -> doc.md` produces 1 clean upload with zero `.tmp` uploads), periodic remote delta polling, and cooperative graceful shutdown (`WatchShutdownToken`)
- [x] Selective Sync & Ignore Engine (`sync_list` + `.onedriveignore`): nested folder inclusion (`/Projects/Active/*`), negation (`!*.pdf`), Office lock files (`~$*`), `.DS_Store`, `desktop.ini`, partial downloads (`.part`, `.crdownload`), and non-destructive deselection (toggling a folder out of `sync_list` removes local copies cleanly with **zero remote DELETEs** and re-downloads cleanly if re-enabled)
- [x] Real Microsoft Graph HTTP client (`HttpGraphClient` over `ureq` with zero `unsafe`) + stateful in-process HTTP mock Graph server (`LiveMockGraphServer`):
  - `GET /me/drive/root/delta` multi-page `@odata.nextLink` -> `@odata.deltaLink` pagination & incremental tombstones
  - `HTTP 410 Gone` & Graph `error.code == "resyncRequired"` full delta re-enumeration detecting silent remote deletions while preserving local dirty edits with zero silent data loss
  - `PUT /me/drive/root:/{path}:/content` simple upload <= 4 MiB with `If-Match` eTag optimistic concurrency & `412 Precondition Failed` conflict recovery
  - `POST /me/drive/root:/{path}:/createUploadSession` + 320 KiB-aligned `PUT` (`Content-Range`) + `GET uploadUrl` (`nextExpectedRanges`) crash resume across process restarts
  - `GET /me/drive/items/{id}/content` streaming download with QuickXorHash integrity check & atomic sibling temp-file rename
  - `PATCH /me/drive/items/{id}` remote rename/move & `DELETE /me/drive/items/{id}` tombstones
  - Automatic `429 Too Many Requests` / `503 Service Unavailable` exponential backoff honoring `Retry-After`
- [x] Adversarial Security & OS Hardening: strict root path-confinement rejecting malicious Graph payloads (`../../etc/passwd`, absolute paths, backslashes, NUL/control bytes, Windows drive prefixes, cyclic `parentReference.id` chains), safe non-blocking local scans skipping escaping symlinks/FIFOs/sockets/devices, and Unix executable bit (`+x`) preservation across atomic updates & dehydrate/hydrate cycles
- [x] Three-way sync planner & real on-disk two-client sync engine (`DiskSyncClient`): create, modify, rename (hash/inode/item-id), move across directories, case-only rename (`Readme.md` → `README.md`), delete, Unicode filenames, binary payloads
- [x] Conflict resolution & OneDrive filename policy parity: edit-edit (`<stem>-<host>-conflict.<ext>` preserving both versions), edit-delete (never silently deletes modified work), cross-side & sibling case-insensitive collisions, forbidden chars (`" * : < > ? / \ |`), reserved Windows names (`CON`..`LPT9`), `_vti_`, `.lock`, `desktop.ini`, leading/trailing whitespace & trailing dots, 400 UTF-16 path limit
- [x] Files On-Demand placeholder state machine (`Hydrated` | `Dehydrated` | `Pinned`): dehydrated placeholders never trigger remote deletes, refresh metadata without re-downloading bytes, re-hydrate with QuickXorHash verification, and `Pinned` items refuse dehydration until unpinned
- [x] Crash recovery & fuzz/property gate: `PROPTEST_CASES=1000` randomized multi-client mutation, `410 Gone` recovery, adversarial Graph JSON/cycle, selective-sync/coalescer event-stream & crash traces proving convergence and zero silent data loss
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
onedrive-rs sync --local ./my-onedrive-folder --graph-url https://graph.microsoft.com/v1.0 --token "$GRAPH_TOKEN" [--db ./state.db] [--sync-list ./sync_list] [--dry-run] [--json]

# Run continuous OS watch daemon with burst debouncing & atomic editor-save coalescing
onedrive-rs watch --local ./my-onedrive-folder --graph-url https://graph.microsoft.com/v1.0 --token "$GRAPH_TOKEN" [--sync-list ./sync_list] [--debounce-ms 250] [--poll-interval-ms 2000] [--poll-fallback] [--max-cycles 10] [--json]

# Run deterministic three-way sync against a local mock remote directory
onedrive-rs sync --local ./local-dir --mock-remote ./remote-dir [--sync-list ./sync_list] [--dry-run] [--json]
```

## Workspace Layout

```text
onedrive-rs/
├── crates/
│   ├── onedrive_rs-core/     # Pure Rust engine (QuickXorHash, policy & sync_list, security confinement, watch daemon & coalescer, 3-way sync, SQLite WAL DB, Graph HTTP client, disk sync, placeholders, journal, simulator)
│   ├── onedrive_rs-cli/      # CLI binary (`onedrive-rs hash | validate-tree | sync | watch`)
│   └── onedrive_rs-parity/   # Stateful live HTTP mock Graph server, differential parity runner, live disk/watch sync suite, 10k-file benchmarks, PARITY.md generator
├── parity/
│   ├── manifest.json         # Fixture registry & categories (40 cases)
│   └── fixtures/             # Recorded inputs & golden oracle outputs
├── scripts/
│   ├── verify-parity.sh      # Complete verification gate (used by CI & agents)
│   └── bench.sh              # Reproducible performance, 10k-file disk/SQLite & throughput benchmark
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
