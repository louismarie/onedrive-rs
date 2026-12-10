# onedrive-rs

> **Independent clean-room Rust reimplementation targeting compatibility with Microsoft OneDrive Desktop Sync Client.**
> Not affiliated with or endorsed by the upstream project or trademark holders.

Low-RAM native Rust OneDrive & SharePoint sync engine, **kernel-ready POSIX Virtual Filesystem (VFS) projection engine** (for Linux FUSE / macOS FileProvider), and continuous watch daemon featuring Microsoft's 160-bit QuickXorHash, OneDrive filename & case-collision validation, a verified three-way sync & conflict resolution state machine, **Mass-Delete Safety Circuit Breaker** (`--max-delete-percent` + `--allow-mass-delete` audit-logged protection against unmounted volumes or rogue scripts), **OneDrive Recycle Bin Recovery** (`trash list` / `trash restore` with collision disambiguation), **OneDrive File Version History & Point-in-Time Restore** (`versions list` / `download` / `restore` with automatic atomic backup of unsynced dirty local edits), **End-to-End QuickXorHash + SHA-256 Integrity Scrubber** (`onedrive-rs scrub [--verify-remote] [--repair]` detecting silent bit-rot or truncation and queueing clean re-downloads so corruption is never uploaded), **Deterministic Bandwidth Quiet-Hours Scheduler** (`--bandwidth-schedule`), a persistent **multi-drive SQLite WAL v6 sync state database** (supporting personal OneDrive + SharePoint document libraries + `/me/drive/sharedWithMe` remote mount points, dual-hash `item_digests` & `scrub_repair_queue`, Content-Addressed Block Deduplication reference counting, HTTP `423 Locked` Office co-authoring deferral queue, persistent VFS inodes & writeback ops, active conflict tracking, encrypted vault remote metadata, and per-drive observability in a single WAL DB), a **Pure-Rust Content-Addressed Local Block Deduplication Store (`cas.rs`)** keyed by `(QuickXorHash, SHA-256)` with copy-on-write edit isolation, dual-hash bitrot rejection, reference-counted `gc`, and >50% cache space savings across personal OneDrive + SharePoint + Teams libraries, **Microsoft Teams / `sharedWithMe` remote mount points** (preserving read-only `EACCES` vs read-write semantics), **Office `HTTP 423 Locked` co-authoring graceful deferral + retry queue** (zero conflict storms, zero lost local edits), **optional client-side zero-knowledge AES-256-GCM encrypted vault folders** (`--vault-key` + `--vault-folder` with streaming chunked `ODV1` AEAD, deterministic Base32 HMAC-SHA256 filename mapping, tamper rejection, key rotation, and zero-key-leak redaction — working transparently through disk sync, VFS, Recycle Bin, version history, and scrubbing), **explicit conflict resolution CLI** (`conflicts` + `resolve --strategy keep-local|keep-remote|keep-both`), **production observability** (`status --json`, `doctor` with SQLite `PRAGMA integrity_check` & orphan `.part` cleanup, and Prometheus 0.0.4 `/metrics` + `/healthz`), **Files On-Demand** (`CloudOnly` | `Hydrated` | `AlwaysKeep` with `hydrate <path>` and safe LRU `dehydrate --max-cache-bytes <N>`), a **hardened Microsoft Graph HTTP transfer engine**, a **continuous OS watch daemon**, **selective sync**, **adversarial path-confinement & OS edge-case hardening**, and a 2,000-case `proptest` fuzz & 3-client real-disk chaos convergence suite.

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

- **Recorded Parity Score:** **126/126 (100.0%)** — see [PARITY.md](./PARITY.md) and [parity/parity-report.json](./parity/parity-report.json).
- **Test & Fuzz Suite:** **120 total test cases** (4 pure-Rust NIST AES-256-GCM/SHA-256/HMAC-SHA256 vault lib tests + 33 core unit tests + 6 SQLite/HTTP unit & property tests + 6 crash-convergence fuzz/regression tests + 10 watch/selective-sync/security/410-recovery unit & `proptest` fuzz tests + 9 Files On-Demand/multi-drive/token-bucket/OAuth2/adversarial crash-race unit & `proptest` fuzz tests + 5 encrypted-vault/zero-key-leak/conflict/observability/doctor unit & `proptest` fuzz tests + 6 POSIX VFS / CAS dedup / `sharedWithMe` / SQLite v4→v5 migration unit & randomized POSIX model-equivalence / CAS GC `proptest` fuzz tests + 6 mass-delete circuit breaker / collision-safe restore & backup naming / quiet-hours bandwidth schedule / dynamic token-bucket / streaming SHA-256 / SQLite v5→v6 migration unit & `proptest` fuzz tests + 27 live TCP/HTTP real-disk sync, mass-delete breaker, Recycle Bin restore, version history restore, integrity scrub, bandwidth schedule, POSIX VFS mount-simulation round-trip, CAS 3-drive dedup savings, `sharedWithMe` RO/RW, Office `423 Locked` deferral/recovery, 3-client chaos convergence, zero-knowledge vault, conflict resolution, watch daemon, selective sync, 410 recovery, security, Files On-Demand LRU, multi-drive SharePoint, HTTP `Range` resume, OAuth2 single-flight & Prometheus `/metrics` integration tests + 8 CLI integration tests), verified with `PROPTEST_CASES=2000` proving mass-delete integer-bound accuracy, zero-collision restore naming, midnight-wrapping schedule determinism, POSIX model equivalence, CAS CoW & GC safety, eventual convergence, zero silent data loss, zero path escapes, zero key/token leaks, tamper rejection, and idempotency.
- **Safety Guarantees:** `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]` in `onedrive_rs-core`, ACID SQLite WAL v6 persistence (`BEGIN IMMEDIATE` concurrency safety), Mass-Delete Safety Circuit Breaker halting catastrophic local or remote wipes with structured audit alerts, atomic pre-restore local dirty backups on version rollback, dual-hash `(QuickXorHash, SHA-256)` end-to-end integrity scrubbing & repair queue preventing corrupted uploads, thread-safe `Send + Sync` POSIX VFS projection engine (`ENOENT`/`EEXIST`/`ENOTEMPTY`/`EISDIR`/`ENOTDIR`/`EACCES`/`EINVAL`/`EBADF`), dual-hash `(QuickXorHash, SHA-256)` immutable CAS blobs with bitrot rejection, pure-Rust authenticated AES-256-GCM (`ODV1`) + HMAC-SHA256 filename mapping, strict root path confinement, cycle-free `parentReference.id` validation, safe non-blocking local scans (skipping escaping symlinks, FIFOs, sockets, devices), zero-token/key-leak secret redaction across logs/errors/SQLite audit table, `0600` credential & vault key store enforcement, and deterministic `BTreeMap`/`BTreeSet` outputs.

### Benchmarks (`./scripts/bench.sh`, release build)

| Workload | Result |
|---|---:|
| QuickXorHash streaming throughput (32 MiB buffer) | **609.5 MiB/s** (`52.50 ms`) |
| 5,000-file three-way sync plan (modifies, renames, conflicts, validation, ignores) | **55.47 ms** avg (10 runs) |
| 10,000-file real-disk + SQLite WAL sync (`scan` 128 ms + `sqlite_write` 897 ms + `sqlite_read` 27 ms + `plan` 134 ms) | **1,186 ms** total |
| 20,000-file real-disk + SQLite WAL sync (`scan` 275 ms + `sqlite_write` 3,832 ms + `sqlite_read` 73 ms + `plan` 733 ms) | **4,913 ms** total |
| **50,000-file three-way sync plan + mass-delete circuit breaker guard** (`650` mixed actions + `15,000`-file mass-delete guard probe; warm corpus: `1,028 ms` plan + `21 ms` guard) | **1,834 ms** plan + **63 ms** guard (`1,028 ms` + `21 ms` in parity corpus) |
| Full **126-fixture** parity corpus (incl. mass-delete breaker, Recycle Bin restore, version history & dirty-local backup, QuickXorHash+SHA-256 bit-rot scrub, quiet-hours bandwidth scheduling, POSIX VFS mount-simulation & 150-step model equivalence, encrypted VFS, CAS 3-drive dedup & GC, `sharedWithMe` RO/RW, Office `423 Locked` deferral/recovery, 3-client chaos convergence, AES-256-GCM vault + tamper + rotation, conflict CLI, `status`/`doctor`/`/metrics`, Files On-Demand LRU, SharePoint multi-drive, HTTP `Range` resume, OAuth2 `401` single-flight, 24-file pool, live `watch` daemon, CLI end-to-end, 10k/20k/50k scale) | **112,235.16 ms/iter** |

### Modes

- `cargo run -p onedrive_rs-parity -- verify` — runs the Rust engine against all 126 recorded fixtures & live HTTP invariants, regenerates `PARITY.md` and `parity/parity-report.json`.
- `cargo run -p onedrive_rs-parity -- verify --live-oracle` — runs differential verification with live oracle flag.
- `./scripts/verify-parity.sh` — full local & CI quality gate (`fmt`, `clippy -D warnings`, workspace tests, differential parity harness, release build).
- `./scripts/bench.sh` — reproducible latency, 10,000-file / 20,000-file / 50,000-file scale, and QuickXorHash throughput benchmark.

### Parity Matrix

- [x] Official Microsoft 160-bit QuickXorHash + RFC 4648 Base64 encoding (verified against Microsoft reference vectors & streaming equivalence)
- [x] Persistent SQLite WAL v6 sync state database (`SyncDb` with automatic non-destructive v1/v2/v3/v4/v5 → v6 migration: per-drive isolation, SharePoint site drives, `delta_link`, `last_sync_ns`, tracked items, `etag`/`ctag`/`quickxorhash`, `PlaceholderState`, LRU `last_accessed_ns`, Unix `is_executable`, resumable `pending_uploads` & `pending_downloads`, `active_conflicts`, `vault_item_meta`, `cas_blobs`/`cas_refs`, `shared_mounts`, `locked_items`, `vfs_inodes`/`vfs_pending_ops`, `item_digests` dual-hash QuickXorHash+SHA-256 table, `scrub_repair_queue`, and secret-redacted crash-safe audit log)
- [x] **Mass-Delete Safety Circuit Breaker (`--max-delete-percent`, `--mass-delete-min-files`, `--allow-mass-delete`)**: exact integer-bound protection halting catastrophic local or remote mass wipes (e.g., unmounted volumes or rogue scripts deleting >20% of synced files) BEFORE executing any destructive `DELETE` or local unlink, emitting structured audit alerts, previewing cleanly in `--dry-run`, and requiring explicit `--allow-mass-delete` override
- [x] **OneDrive Recycle Bin Recovery (`trash list`, `trash restore <item-id>`)**: live Microsoft Graph `GET /recycleBin/items` + `POST /items/{id}/restore` recovery preserving original paths, automatically recreating deleted parent directories, transparently decrypting AES-256-GCM vault items, and cleanly disambiguating path collisions (`<stem>-restored.<ext>`, `-restored-2`, ...) without overwriting active occupants
- [x] **OneDrive File Version History & Point-in-Time Restore (`versions list`, `versions download`, `versions restore`)**: live Microsoft Graph `GET /items/{id}/versions` (newest-first), `GET /items/{id}/versions/{vid}/content`, and `POST /items/{id}/versions/{vid}/restoreVersion` preserving full revision history, automatically backing up unsynced dirty local modifications (`<stem>-<host>-pre-restore.<ext>`) before overwriting local files, respecting `HTTP 423 Locked`, and transparently supporting encrypted vault files
- [x] **End-to-End Integrity Scrubber (`onedrive-rs scrub [--verify-remote] [--repair]`)**: scans every local hydrated/`AlwaysKeep` file (skipping `CloudOnly` placeholders), verifies both QuickXorHash and streaming SHA-256 against SQLite WAL & live remote Graph metadata, detects silent bit-rot, truncation, missing files, and remote drift, and queues clean re-downloads in `scrub_repair_queue` (or auto-repairs immediately with `--repair`) so corrupted bytes are **never** uploaded to OneDrive
- [x] **Deterministic Bandwidth Quiet-Hours Scheduler (`--bandwidth-schedule`)**: pure-Rust day-of-week & time-of-day scheduler supporting work-hours throttle vs off-peak full speed (`mon-fri@09:00-18:00=512K/2M;default=unlimited`) and overnight midnight-wrapping windows (`daily@22:00-06:00=unlimited;default=128K/512K`), dynamically adjusting live `TokenBucket`/`RateLimiter` caps without losing transfer accounting
- [x] **Pure-Rust POSIX Virtual Filesystem Projection Engine (`vfs.rs`, ready for Linux FUSE / macOS FileProvider)**: deterministic, thread-safe (`Send + Sync`) SQLite WAL-backed POSIX layer (`lookup`, `getattr`, `readdir`, `open`, `read` with transparent on-demand HTTP Graph hydration + byte-range slicing, `create`, `write` into CoW dirty writeback cache, `truncate`, `rename`, `unlink`, `mkdir`, `rmdir`, `flush`/`fsync`/`release` async upload queue), exact POSIX errno enforcement (`ENOENT`, `EEXIST`, `ENOTEMPTY`, `EISDIR`, `ENOTDIR`, `EACCES`, `EINVAL`, `EBADF`), transparent encrypted vault VFS reads/writes, restart persistence, and 2,000-case `proptest` randomized POSIX model-equivalence verification
- [x] **Content-Addressed Local Block Deduplication Store (`cas.rs`)**: deduplicates hydrated/synced blobs by `(QuickXorHash, SHA-256)` with ACID SQLite reference counting across Personal OneDrive + SharePoint + Teams libraries (proven >50% / 66.7% cache space savings on duplicate trees), copy-on-write edit isolation, dual-hash bitrot corruption rejection, and reference-counted + crash-orphan-safe `gc`
- [x] **Microsoft Teams / `sharedWithMe` Remote Mount Points**: `GET /me/drive/sharedWithMe` discovery parsing `remoteItem`, owner `driveId`, and `ReadOnly` vs `ReadWrite` permissions; mounted in both `DiskSyncClient` and `VfsProjection` with strict `PosixErrno::EACCES` on read-only mutations and full round-trip writeback on read-write mounts
- [x] **Office `HTTP 423 Locked` Co-Authoring Deferral & Retry Queue**: graceful deferral of uploads, renames, and deletes into persistent SQLite `locked_items` with `Retry-After` tracking, zero conflict storms, preserved local edits/VFS dirty buffers, automatic convergence upon unlock, and clean `412` conflict preservation when co-author edits occur before unlock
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
- [ ] Kernel driver binding crates wrapping `VfsProjection` (`fuser` Linux mount daemon / macOS FileProvider extension / Windows Cloud Filter)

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
  [--cas-dir ~/.cache/onedrive-rs/cas] \
  [--files-on-demand] [--max-upload-bps 1048576] [--max-download-bps 5242880] \
  [--bandwidth-schedule "mon-fri@09:00-18:00=512K/2M;default=unlimited"] \
  [--max-delete-percent 20] [--allow-mass-delete] \
  [--max-concurrent 4] [--sync-list ./sync_list] [--dry-run] [--json]

# Inspect & restore deleted items from the OneDrive Recycle Bin (disambiguating path collisions safely)
onedrive-rs trash list --graph-url https://graph.microsoft.com/v1.0 [--credentials ./creds.json] [--json]
onedrive-rs trash restore <ITEM_ID> --local ./my-onedrive-folder --graph-url https://graph.microsoft.com/v1.0 [--json]

# Inspect, download, and point-in-time restore OneDrive file version history (backing up dirty local edits first)
onedrive-rs versions list docs/spec.md --local ./my-onedrive-folder --graph-url https://graph.microsoft.com/v1.0 [--json]
onedrive-rs versions download docs/spec.md 1.0 --output ./spec-v1.md --local ./my-onedrive-folder --graph-url https://graph.microsoft.com/v1.0
onedrive-rs versions restore docs/spec.md 1.0 --local ./my-onedrive-folder --graph-url https://graph.microsoft.com/v1.0 [--json]

# End-to-end QuickXorHash + SHA-256 integrity scrubber detecting bit-rot or truncated files (with optional auto-repair)
onedrive-rs scrub --local ./my-onedrive-folder --graph-url https://graph.microsoft.com/v1.0 [--verify-remote] [--repair] [--json]

# Inspect Content-Addressed Block Dedup Store savings & run reference-counted GC
onedrive-rs cas-stats --cas-dir ~/.cache/onedrive-rs/cas [--db ./state.db] [--json]
onedrive-rs cas-gc --cas-dir ~/.cache/onedrive-rs/cas [--db ./state.db] [--json]

# Discover /me/drive/sharedWithMe remote items & inspect deferred HTTP 423 Locked Office files
onedrive-rs shared --graph-url https://graph.microsoft.com/v1.0 [--credentials ./creds.json] [--json]
onedrive-rs locked --local ./my-onedrive-folder [--db ./state.db] [--drive-id "$DRIVE_ID"] [--json]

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
│   ├── onedrive_rs-core/     # Pure Rust engine (Mass-Delete Safety Circuit Breaker, Recycle Bin recovery, Version History & point-in-time restore, QuickXorHash+SHA-256 integrity scrubber, quiet-hours bandwidth scheduler, POSIX VFS projection engine for FUSE/FileProvider, Content-Addressed Block Dedup Store `(QuickXorHash, SHA-256)`, `sharedWithMe` remote mounts, HTTP `423 Locked` deferral queue, QuickXorHash, policy & sync_list, security confinement, pure-Rust AES-256-GCM/HMAC-SHA256 vault, conflict resolver, observability/doctor/Prometheus metrics, auth & zero-leak redaction, token-bucket & TransferPool, watch daemon & coalescer, 3-way sync, SQLite WAL v6 multi-drive DB, Graph HTTP client with Range resume, Files On-Demand LRU, MultiDriveManager, journal, simulator)
│   ├── onedrive_rs-cli/      # CLI binary (`onedrive-rs hash | validate-tree | sync | hydrate | dehydrate | pin | unpin | watch | conflicts | resolve | status | doctor | metrics | cas-stats | cas-gc | shared | locked | trash | versions | scrub`)
│   └── onedrive_rs-parity/   # Multi-drive/Range/OAuth2/sharedWithMe/423-Locked/RecycleBin/Versions live HTTP mock Graph server, 126-case differential parity runner, VFS/CAS/governance/3-client chaos & vault live suites, 10k/20k/50k-file benchmarks, PARITY.md generator
├── parity/
│   ├── manifest.json         # Fixture registry & categories (126 cases)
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
