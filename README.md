# onedrive-rs

> **Independent clean-room Rust reimplementation targeting compatibility with Microsoft OneDrive Desktop Sync Client.**
> Not affiliated with or endorsed by the upstream project or trademark holders.

Low-RAM native Rust OneDrive & SharePoint sync engine and continuous watch daemon featuring Microsoft's 160-bit QuickXorHash, OneDrive filename & case-collision validation, a verified three-way sync & conflict resolution state machine, a persistent **multi-drive SQLite WAL v4 sync state database** (supporting personal OneDrive + SharePoint document libraries, active conflict tracking, encrypted vault remote metadata, and per-drive observability in a single WAL DB), **optional client-side zero-knowledge AES-256-GCM encrypted vault folders** (`--vault-key` + `--vault-folder` with streaming chunked `ODV1` AEAD, deterministic Base32 HMAC-SHA256 filename mapping, tamper rejection, key rotation, and zero-key-leak redaction), **explicit conflict resolution CLI** (`conflicts` + `resolve --strategy keep-local|keep-remote|keep-both`), **production observability** (`status --json`, `doctor` with SQLite `PRAGMA integrity_check` & orphan `.part` cleanup, and Prometheus 0.0.4 `/metrics` + `/healthz`), **Files On-Demand** (`CloudOnly` | `Hydrated` | `AlwaysKeep` with `hydrate <path>` and safe LRU `dehydrate --max-cache-bytes <N>`), a **hardened Microsoft Graph HTTP transfer engine** (`/delta` pagination, `410 Gone` / `resyncRequired` recovery, `If-Match` eTag optimistic concurrency, 320 KiB resumable chunked uploads, HTTP `Range` + `If-Match` `.part` download crash-resume with mid-download eTag mutation restart, deterministic token-bucket bandwidth shaping, bounded concurrent transfer worker pool, `429`/`503` `Retry-After` backoff, and OAuth2 `401` single-flight token refresh with `0600` credential storage & strict zero-token-leak redaction), a **continuous OS watch daemon** (`notify` + burst debouncing + atomic editor-save coalescing), **selective sync** (`sync_list` + `.onedriveignore`), **adversarial path-confinement & OS edge-case hardening**, and a 2,000-case `proptest` fuzz & 3-client real-disk chaos convergence suite.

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

- **Recorded Parity Score:** **72/72 (100.0%)** — see [PARITY.md](./PARITY.md) and [parity/parity-report.json](./parity/parity-report.json).
- **Test & Fuzz Suite:** **99 total test cases** (4 pure-Rust NIST AES-256-GCM/SHA-256/HMAC-SHA256 vault lib tests + 33 core unit tests + 6 SQLite/HTTP unit & property tests + 6 crash-convergence fuzz/regression tests + 10 watch/selective-sync/security/410-recovery unit & `proptest` fuzz tests + 9 Files On-Demand/multi-drive/token-bucket/OAuth2/adversarial crash-race unit & `proptest` fuzz tests + 5 encrypted-vault/zero-key-leak/conflict/observability/doctor unit & `proptest` fuzz tests + 19 live TCP/HTTP real-disk sync, 3-client chaos convergence, zero-knowledge vault, conflict resolution, watch daemon, selective sync, 410 recovery, security, Files On-Demand LRU, multi-drive SharePoint, HTTP `Range` resume, OAuth2 single-flight & Prometheus `/metrics` integration tests + 7 CLI integration tests), verified with `PROPTEST_CASES=2000` proving eventual convergence, zero silent data loss, zero path escapes, zero key/token leaks, tamper rejection, and idempotency.
- **Safety Guarantees:** `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]` in `onedrive_rs-core`, ACID SQLite WAL v4 persistence, pure-Rust authenticated AES-256-GCM (`ODV1`) + HMAC-SHA256 filename mapping, strict root path confinement, cycle-free `parentReference.id` validation, safe non-blocking local scans (skipping escaping symlinks, FIFOs, sockets, devices), zero-token/key-leak secret redaction across logs/errors/SQLite audit table, `0600` credential & vault key store enforcement, and deterministic `BTreeMap`/`BTreeSet` outputs.

### Benchmarks (`./scripts/bench.sh`, release build)

| Workload | Result |
|---|---:|
| QuickXorHash streaming throughput (32 MiB buffer) | **493.5 MiB/s** (`64.84 ms`) |
| 5,000-file three-way sync plan (modifies, renames, conflicts, validation, ignores) | **60.13 ms** avg (10 runs) |
| 10,000-file real-disk + SQLite WAL sync (`scan` 153 ms + `sqlite_write` 327 ms + `sqlite_read` 25 ms + `plan` 97 ms) | **602 ms** total (`545 ms` in parity corpus) |
| **20,000-file real-disk + SQLite WAL sync** (`scan` 314 ms + `sqlite_write` 1,929 ms + `sqlite_read` 44 ms + `plan` 199 ms; warm corpus: `1,446 ms`) | **2,486 ms** total (`1,446 ms` in parity corpus) |
| Full 72-fixture parity corpus (incl. 3-client chaos convergence, AES-256-GCM vault + tamper + rotation, conflict CLI, `status`/`doctor`/`/metrics`, Files On-Demand LRU, SharePoint multi-drive, HTTP `Range` resume, OAuth2 `401` single-flight, 24-file pool, live `watch` daemon, CLI end-to-end, 10k & 20k real-disk scale) | **36,049.87 ms/iter** |

### Modes

- `cargo run -p onedrive_rs-parity -- verify` — runs the Rust engine against all 72 recorded fixtures & live HTTP invariants, regenerates `PARITY.md` and `parity/parity-report.json`.
- `cargo run -p onedrive_rs-parity -- verify --live-oracle` — runs differential verification with live oracle flag.
- `./scripts/verify-parity.sh` — full local & CI quality gate (`fmt`, `clippy -D warnings`, workspace tests, differential parity harness, release build).
- `./scripts/bench.sh` — reproducible latency, 10,000-file & 20,000-file real-disk/SQLite scale, and QuickXorHash throughput benchmark.

### Parity Matrix

- [x] Official Microsoft 160-bit QuickXorHash + RFC 4648 Base64 encoding (verified against Microsoft reference vectors & streaming equivalence)
- [x] Persistent SQLite WAL v4 sync state database (`SyncDb` with automatic non-destructive v1/v2/v3 → v4 migration: per-drive isolation, SharePoint site drives, `delta_link`, `last_sync_ns`, tracked items, `etag`/`ctag`/`quickxorhash`, `PlaceholderState`, LRU `last_accessed_ns`, Unix `is_executable`, resumable `pending_uploads` & `pending_downloads`, `active_conflicts`, `vault_item_meta`, and secret-redacted crash-safe audit log)
- [x] **3-Client Real-Disk Chaos Convergence & Conflict Resolution CLI**: live 3-client concurrent convergence under interleaved edits, renames, moves, edit-vs-delete races, `412`, `410 Gone`, `429 Retry-After`, and mid-transfer crashes with zero silent data loss, plus `onedrive-rs conflicts` & `onedrive-rs resolve <path> --strategy keep-local|keep-remote|keep-both`
- [x] **Optional Client-Side Zero-Knowledge Encrypted Vault Sync (`--vault-key`, `--vault-folder`)**: pure-Rust `#![forbid(unsafe_code)]` NIST SP 800-38D AES-256-GCM streaming chunked (`ODV1`) file encryption + deterministic lowercase Base32 HMAC-SHA256 filename mapping, bit-flip/truncation/path-swap tamper rejection, live key rotation (`rotate_vault_key`), `0600` key file storage, and zero-key-leak redaction
- [x] **Production Observability (`status --json`, `doctor`, & Prometheus `/metrics`)**: per-drive hydrated vs CloudOnly bytes, pending queues, active conflicts, last delta timestamp, SQLite `PRAGMA integrity_check`, orphan `.part`/temp cleanup preserving active resumable downloads, broken/escaping symlink & policy scan, and Prometheus 0.0.4 exposition (`metrics` CLI + live HTTP `/metrics` & `/healthz`)
- [x] Files On-Demand (`CloudOnly` | `Hydrated` | `AlwaysKeep`): cloud-only metadata sync (`--files-on-demand`), `onedrive-rs hydrate <path>` with QuickXorHash verification & atomic temp-file swap, `onedrive-rs pin` / `unpin`, and safe LRU eviction `onedrive-rs dehydrate --max-cache-bytes <N>` guaranteeing locally dirty/unsynced and `AlwaysKeep` pinned files are **never** dehydrated
- [x] Multi-Drive & SharePoint Document Libraries (`MultiDriveManager`, `DriveTarget`): personal OneDrive (`/me/drive`), explicit drives (`/drives/{drive-id}`), and SharePoint site libraries (`/sites/{site-id}/drives/{drive-id}` + `GET /sites/{site-id}/drives` discovery) sharing a single SQLite WAL DB with per-drive `deltaLink`, independent local roots, and independent `sync_list` rules
- [x] Hardened Transfer Engine (`HttpGraphClient` + `TokenBucket` + `TransferPool` + `TokenManager`):
  - Resumable `.part` downloads via HTTP `Range: bytes=<offset>-` (`206 Partial Content`) with `If-Match` eTag verification (automatic clean byte-0 restart on mid-download eTag mutation / `412` + full-file QuickXorHash check)
  - Deterministic integer token-bucket bandwidth shaping (`--max-upload-bps`, `--max-download-bps`) and bounded concurrent transfer worker pool (`--max-concurrent`)
  - OAuth2 token refresh lifecycle (`401 Unauthorized` → single-flight refresh across concurrent workers → retry) with atomic `0600` credential persistence and strict zero-token-leak redaction in `Debug`, errors, and SQLite `sync_audit_log`
  - `GET .../root/delta` multi-page `@odata.nextLink` → `@odata.deltaLink` pagination, `410 Gone` & `resyncRequired` recovery, `If-Match` `412` conflict resolution, 320 KiB resumable chunked uploads, `PATCH` rename/move, `DELETE` tombstones, and `429`/`503` `Retry-After` exponential backoff
- [x] Continuous Watch Daemon (`onedrive-rs watch` + `EventCoalescer`): native OS notifications (`notify` with automatic `PollWatcher` fallback), burst debouncing, atomic editor-save coalescing (`write .tmp -> rename .tmp -> doc.md` produces 1 clean upload with zero `.tmp` uploads), periodic remote delta polling, and cooperative graceful shutdown (`WatchShutdownToken`)
- [x] Selective Sync & Ignore Engine (`sync_list` + `.onedriveignore`): nested folder inclusion (`/Projects/Active/*`), negation (`!*.pdf`), Office lock files (`~$*`), `.DS_Store`, `desktop.ini`, partial downloads (`.part`, `.crdownload`), and non-destructive deselection (zero remote DELETEs)
- [x] Adversarial Security & OS Hardening: strict root path-confinement rejecting malicious Graph payloads (`../../etc/passwd`, absolute paths, backslashes, NUL/control bytes, Windows drive prefixes, cyclic `parentReference.id` chains), safe non-blocking local scans skipping escaping symlinks/FIFOs/sockets/devices, and Unix executable bit (`+x`) preservation across atomic updates & dehydrate/hydrate cycles
- [x] Three-way sync planner & real on-disk two-client sync engine (`DiskSyncClient`): create, modify, rename (hash/inode/item-id), move across directories, case-only rename (`Readme.md` → `README.md`), delete, Unicode filenames, binary payloads, edit-edit & edit-delete conflict preservation, and full OneDrive filename/path policy parity
- [x] Crash recovery & fuzz/property gate: `PROPTEST_CASES=2000` randomized multi-client crash/race, Files On-Demand LRU safety, multi-drive SQLite isolation, token-bucket rate-limit, zero-leak redaction, `410 Gone` recovery, adversarial Graph JSON/cycle, and coalescer traces proving convergence and zero silent data loss
- [ ] Interactive OAuth2 device-code / PKCE login prompt & OS keychain integration
- [ ] OS kernel-level virtual filesystem integration (macOS FileProvider / Linux FUSE / Windows Cloud Filter)

See [PARITY.md](./PARITY.md) for the live auto-generated scoreboard.

## CLI Usage

```bash
# Compute the official Base64 QuickXorHash of any file
onedrive-rs hash path/to/file.docx

# Validate a directory tree against all OneDrive filename rules & case collisions
onedrive-rs validate-tree ./my-onedrive-folder [--json]

# Sync personal OneDrive or a SharePoint document library with optional encrypted vault, bandwidth shaping & Files On-Demand
onedrive-rs sync --local ./my-onedrive-folder --graph-url https://graph.microsoft.com/v1.0 \
  [--token "$GRAPH_TOKEN" | --credentials ~/.config/onedrive-rs/creds.json] \
  [--db ./state.db] [--site-id "$SITE_ID" --drive-id "$DRIVE_ID"] \
  [--vault-key file:~/.config/onedrive-rs/vault.key --vault-folder Vault] \
  [--files-on-demand] [--max-upload-bps 1048576] [--max-download-bps 5242880] \
  [--max-concurrent 4] [--sync-list ./sync_list] [--dry-run] [--json]

# List active sync conflicts & resolve explicitly (keep-local | keep-remote | keep-both)
onedrive-rs conflicts --local ./my-onedrive-folder [--drive-id "$DRIVE_ID"] [--json]
onedrive-rs resolve docs/spec.md --strategy keep-local --local ./my-onedrive-folder \
  --graph-url https://graph.microsoft.com/v1.0 [--credentials ./creds.json] [--json]

# Inspect per-drive status, run SQLite/orphan-.part/symlink doctor, or export Prometheus metrics
onedrive-rs status --local ./my-onedrive-folder [--db ./state.db] [--json]
onedrive-rs doctor --local ./my-onedrive-folder [--db ./state.db] [--dry-run] [--json]
onedrive-rs metrics --local ./my-onedrive-folder [--db ./state.db] [--listen 127.0.0.1:9108]

# Hydrate a Files On-Demand CloudOnly placeholder with QuickXorHash verification & Range resume
onedrive-rs hydrate docs/report.pdf --local ./my-onedrive-folder \
  --graph-url https://graph.microsoft.com/v1.0 [--credentials ./creds.json] [--drive-id "$DRIVE_ID"] [--json]

# Safe LRU dehydration down to a cache budget (NEVER evicts dirty/unsynced or AlwaysKeep pinned files)
onedrive-rs dehydrate --local ./my-onedrive-folder --max-cache-bytes 104857600 [--drive-id "$DRIVE_ID"] [--json]

# Pin / unpin Files On-Demand items (AlwaysKeep vs Hydrated)
onedrive-rs pin docs/handbook.pdf --local ./my-onedrive-folder --graph-url https://graph.microsoft.com/v1.0
onedrive-rs unpin docs/handbook.pdf --local ./my-onedrive-folder

# Run continuous OS watch daemon with burst debouncing & atomic editor-save coalescing
onedrive-rs watch --local ./my-onedrive-folder --graph-url https://graph.microsoft.com/v1.0 \
  [--credentials ./creds.json] [--sync-list ./sync_list] [--debounce-ms 250] [--poll-interval-ms 2000] [--json]

# Run deterministic three-way sync against a local mock remote directory
onedrive-rs sync --local ./local-dir --mock-remote ./remote-dir [--sync-list ./sync_list] [--dry-run] [--json]
```

## Workspace Layout

```text
onedrive-rs/
├── crates/
│   ├── onedrive_rs-core/     # Pure Rust engine (QuickXorHash, policy & sync_list, security confinement, pure-Rust AES-256-GCM/HMAC-SHA256 vault, conflict resolver, observability/doctor/Prometheus metrics, auth & zero-leak redaction, token-bucket & TransferPool, watch daemon & coalescer, 3-way sync, SQLite WAL v4 multi-drive DB, Graph HTTP client with Range resume, Files On-Demand LRU, MultiDriveManager, journal, simulator)
│   ├── onedrive_rs-cli/      # CLI binary (`onedrive-rs hash | validate-tree | sync | hydrate | dehydrate | pin | unpin | watch | conflicts | resolve | status | doctor | metrics`)
│   └── onedrive_rs-parity/   # Multi-drive/Range/OAuth2 live HTTP mock Graph server, 72-case differential parity runner, 3-client chaos & vault live suites, 10k/20k-file benchmarks, PARITY.md generator
├── parity/
│   ├── manifest.json         # Fixture registry & categories (72 cases)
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
PROPTEST_CASES=2000 cargo test --workspace
./scripts/verify-parity.sh
./scripts/bench.sh
```

## License

[MIT](./LICENSE)
