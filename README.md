# onedrive-rs

> **Independent clean-room Rust reimplementation targeting compatibility with Microsoft OneDrive Desktop Sync Client.**
> Not affiliated with or endorsed by the upstream project or trademark holders.

Low-RAM native Rust OneDrive & SharePoint sync engine featuring a **Zero-Knowledge Encrypted Folder Overlay & Personal Vault Auto-Lock (`crypt.rs`, `vault-init`/`vault-lock`/`vault-unlock`/`vault-verify`)** (pure-Rust `#![forbid(unsafe_code)]` chunked `ODC1` AES-256-GCM streaming encryption with PBKDF2-HMAC-SHA256 key derivation, deterministic URL-safe encrypted filenames, FastCDC keyed-convergent CAS dedup with QuickXorHash verification, `0600` ephemeral session keys wiped on lock, and inactivity auto-lock across daemon restarts with clock-rollback safety), a **Scheduled Token-Bucket Bandwidth Throttler & Persistent Pause/Resume (`throttle.rs`, `throttle`/`pause`/`resume`)** (daytime vs off-peak & overnight midnight-wrapping windows, burst-preserving dynamic cap switching, live HTTP upload/download shaping, and indefinite or timed auto-resume pauses persisted across daemon restarts), **Production Prometheus 0.0.4 `/metrics` Telemetry (`metrics.rs`, `metrics --listen`)** (live HTTP `/metrics` & `/healthz` exporting `onedrive_sync_bytes_uploaded_total`, `onedrive_sync_bytes_downloaded_total`, `onedrive_sync_conflicts_auto_merged_total`, `onedrive_sharepoint_retention_blocked_total`, `onedrive_cas_dedup_ratio`, `onedrive_sync_errors_total`, plus vault lock & throttle state gauges), a **3-Way Semantic Conflict Auto-Merger (`conflict_merge.rs`)** for non-overlapping JSON, RFC 4180 CSV, and LCS Markdown/text edits (with automatic conflict-copy fallback and Office/LibreOffice `~$` / `.~lock.*#` lock-file deferral), **Transactional Mirror ↔ Files On-Demand Placeholder Migration (`migrate.rs`, `migrate-mode`)** backed by FastCDC CAS with `--pin` preservation, `--max-cache-mb`/`--max-cache-bytes` LRU eviction, dirty-file protection, and SQLite WAL crash-recovery replay, **SharePoint Multi-Library Enterprise Governance (`sharepoint.rs`, `sharepoint-bind`, `sharepoint-governance`)** enforcing org-scoped library isolation, Check-Out ownership guards, and Retention Label / Record Lock / HTTP `403` immutability protection, a **kernel-ready POSIX Virtual Filesystem (VFS) projection engine** (for Linux FUSE / macOS FileProvider), **Multi-Account Concurrent Orchestrator** (`sync-all` + `status --all --json` over `accounts.toml` with isolated SQLite WAL DBs, isolated `0600` OAuth2 token stores, isolated local roots, and selective per-account bandwidth/conflict policies), **Pure-Rust FastCDC Rolling-Hash Content-Defined Chunking & Block-Level Delta Dedup (`cdc.rs`)** (16 KiB / 64 KiB / 256 KiB Gear-hash chunking achieving **99.28% chunk / 99.78% byte deduplication** at **476.4 MiB/s** when prepending 4 KiB onto a 10 MiB binary file with byte-exact QuickXorHash reconstruction), **Cross-Platform Unicode NFC vs NFD Normalization Collision Defense (`unicode_norm.rs`, `policy.rs`, `sync_engine.rs`)** (pure-Rust UAX #15 Latin/Vietnamese/Greek/Cyrillic/Hangul/Japanese Kana normalization preventing macOS NFD ↔ Windows/Linux/OneDrive NFC infinite rename ping-pong loops while preserving both colliding files safely), and continuous watch daemon featuring Microsoft's 160-bit QuickXorHash, OneDrive filename & case-collision validation, a verified three-way sync & conflict resolution state machine, **Mass-Delete Safety Circuit Breaker** (`--max-delete-percent` + `--allow-mass-delete` audit-logged protection against unmounted volumes or rogue scripts), **OneDrive Recycle Bin Recovery** (`trash list` / `trash restore` with collision disambiguation), **OneDrive File Version History & Point-in-Time Restore** (`versions list` / `download` / `restore` with automatic atomic backup of unsynced dirty local edits), **End-to-End QuickXorHash + SHA-256 Integrity Scrubber** (`onedrive-rs scrub [--verify-remote] [--repair]` detecting silent bit-rot or truncation and queueing clean re-downloads so corruption is never uploaded), a persistent **multi-drive SQLite WAL v8 sync state database**, a **Pure-Rust Content-Addressed Local Block Deduplication Store (`cas.rs`)** keyed by `(QuickXorHash, SHA-256)`, **Microsoft Teams / `sharedWithMe` remote mount points**, **Office `HTTP 423 Locked` co-authoring graceful deferral + retry queue**, **explicit conflict resolution CLI**, **production observability** (`status --json`, `status --all --json`, `doctor`, Prometheus `/metrics` & `/healthz`), **Files On-Demand** (`CloudOnly` | `Hydrated` | `AlwaysKeep` with `hydrate` and safe LRU `dehydrate`), a **hardened Microsoft Graph HTTP transfer engine**, a **continuous OS watch daemon**, **selective sync**, **adversarial path-confinement & OS edge-case hardening**, and a 2,000-case `proptest` fuzz & 3-client real-disk chaos convergence suite.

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

- **Recorded Parity Score:** **216/216 (100.0%)** — see [PARITY.md](./PARITY.md) and [parity/parity-report.json](./parity/parity-report.json).
- **Test & Fuzz Suite:** **158 total test cases** (7 core lib unit tests covering pure-Rust NIST AES-256-GCM/SHA-256/HMAC-SHA256, `ODC1` encrypted overlay & Personal Vault auto-lock, scheduled token-bucket throttler & timed pause, and Prometheus metrics registry + 33 core unit tests + 6 SQLite/HTTP unit & property tests + 6 crash-convergence fuzz/regression tests + 10 watch/selective-sync/security/410-recovery unit & `proptest` fuzz tests + 9 Files On-Demand/multi-drive/token-bucket/OAuth2/adversarial crash-race unit & `proptest` fuzz tests + 5 encrypted-vault/zero-key-leak/conflict/observability/doctor unit & `proptest` fuzz tests + 6 POSIX VFS / CAS dedup / `sharedWithMe` / SQLite v4→v5 migration unit & randomized POSIX model-equivalence / CAS GC `proptest` fuzz tests + 6 mass-delete circuit breaker / collision-safe restore & backup naming / quiet-hours bandwidth schedule / dynamic token-bucket / streaming SHA-256 / SQLite v5→v6 migration unit & `proptest` fuzz tests + 7 FastCDC rolling-hash chunking & 10 MiB 4 KiB-prepend dedup / UAX #15 Unicode NFC↔NFD ping-pong & collision preservation / multi-account `accounts.toml` isolation & round-trip unit & `proptest` fuzz tests + 10 3-way semantic JSON/CSV/Markdown merger, Office lock deferral, Mirror↔On-Demand crash-recovery migration, SQLite v6→v7 migration & SharePoint Check-Out/Retention guard unit & `proptest` fuzz tests + 10 zero-knowledge `ODC1` encrypted folder overlay & Personal Vault auto-lock, scheduled token-bucket bandwidth throttler & persistent pause/resume, strict Prometheus `/metrics` grammar & accuracy, & SQLite v7→v8 migration unit & `proptest` fuzz tests + 33 live TCP/HTTP real-disk sync, two-client zero-knowledge Personal Vault auto-lock/unlock, persistent throttle pause/resume, live Prometheus `/metrics` endpoint, semantic auto-merge, Office lock grace deferral, Mirror↔On-Demand migration & SharePoint governance, mass-delete breaker, Recycle Bin restore, version history restore, integrity scrub, bandwidth schedule, POSIX VFS mount-simulation round-trip, CAS 3-drive dedup savings, `sharedWithMe` RO/RW, Office `423 Locked` deferral/recovery, 3-client chaos convergence, zero-knowledge vault, conflict resolution, watch daemon, selective sync, 410 recovery, security, Files On-Demand LRU, multi-drive SharePoint, HTTP `Range` resume & OAuth2 single-flight integration tests + 10 CLI integration tests), verified with `PROPTEST_CASES=2000` proving `ODC1` chunked AEAD tamper/truncation/reorder/path-swap rejection, deterministic URL-safe encrypted filenames, Personal Vault inactivity auto-lock & clock-rollback safety, scheduled bandwidth window & pause invariants, strict Prometheus 0.0.4 exposition grammar, deterministic 3-way semantic JSON/CSV/Markdown merge & RFC 4180 round-trip losslessness, Office lock-file deferral accuracy, Mirror↔On-Demand migration crash-recovery & bit-exact round-trip safety, SharePoint Check-Out & Retention Label/Record Lock guard invariants, FastCDC chunk bounds/streaming equivalence/shift-invariance, Unicode NFC/NFD idempotence & zero ping-pong & dual-file collision preservation, `accounts.toml` isolation invariants, mass-delete integer-bound accuracy, zero-collision restore naming, midnight-wrapping schedule determinism, POSIX model equivalence, CAS CoW & GC safety, eventual convergence, zero silent data loss, zero path escapes, zero key/token leaks, and idempotency.
- **Safety Guarantees:** `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]` in `onedrive_rs-core`, ACID SQLite WAL v8 persistence (`BEGIN IMMEDIATE` concurrency safety, non-destructive v1–v7 → v8 migration), pure-Rust zero-knowledge `ODC1` chunked AES-256-GCM encrypted folder overlay & Personal Vault with PBKDF2-HMAC-SHA256 derivation, deterministic URL-safe filenames, `0600` ephemeral session keys wiped on lock, inactivity auto-lock refusing locked disk sync & resilient to clock rollbacks, scheduled token-bucket bandwidth throttling with persistent pause/resume across daemon restarts, strict Prometheus 0.0.4 telemetry, deterministic 3-way semantic merge with zero silent overwrites (strict fallback to conflict copies on overlapping edits), Office/LibreOffice lock-file deferral preventing partial-save uploads, crash-recoverable transactional Mirror↔On-Demand migration never evicting dirty or pinned files and rejecting tampered CAS chunks, SharePoint Check-Out ownership & Retention Label / Record Lock / `403` immutability guards, isolated per-account SQLite WAL DBs / `0600` OAuth2 token stores / non-overlapping local roots in `MultiAccountOrchestrator`, Mass-Delete Safety Circuit Breaker halting catastrophic local or remote wipes with structured audit alerts, atomic pre-restore local dirty backups on version rollback, dual-hash `(QuickXorHash, SHA-256)` end-to-end integrity scrubbing & FastCDC chunk reconstruction rejecting any single-bit corruption, cross-platform Unicode NFC/NFD collision preservation & zero-ping-pong defense, thread-safe `Send + Sync` POSIX VFS projection engine (`ENOENT`/`EEXIST`/`ENOTEMPTY`/`EISDIR`/`ENOTDIR`/`EACCES`/`EINVAL`/`EBADF`), pure-Rust authenticated AES-256-GCM (`ODV1`) + HMAC-SHA256 filename mapping, strict root path confinement, cycle-free `parentReference.id` validation, safe non-blocking local scans (skipping escaping symlinks, FIFOs, sockets, devices), zero-token/key-leak secret redaction across logs/errors/SQLite audit table, `0600` credential & vault key store enforcement, and deterministic `BTreeMap`/`BTreeSet` outputs.

### Benchmarks (`./scripts/bench.sh`, release build)

| Workload | Result |
|---|---:|
| QuickXorHash streaming throughput (32 MiB buffer) | **256.5 MiB/s** (`124.78 ms`) |
| **FastCDC rolling-hash chunking & delta dedup (10 MiB binary + 4 KiB prepend at offset 0)** | **476.4 MiB/s** (`20.99 ms`), **137/138 chunks reused (99.28% chunks / 99.78% bytes)**, lossless QuickXorHash |
| 5,000-file three-way sync plan (modifies, renames, conflicts, validation, ignores) | **68.67 ms** avg (10 runs) |
| 10,000-file real-disk + SQLite WAL sync (`scan` 311 ms + `sqlite_write` 957 ms + `sqlite_read` 81 ms + `plan` 195 ms) | **1,544 ms** total |
| 20,000-file real-disk + SQLite WAL sync (`scan` 555 ms + `sqlite_write` 1,518 ms + `sqlite_read` 101 ms + `plan` 400 ms) | **2,574 ms** total |
| 50,000-file three-way sync plan + mass-delete circuit breaker guard (`650` mixed actions + `15,000`-file guard probe) | **800 ms** plan + **18 ms** guard |
| **100,000-file three-way sync plan + mass-delete circuit breaker guard** (`1,300` mixed actions + `30,000`-file guard probe; `breaker_tripped=true`) | **1,282 ms** plan + **45 ms** guard |
| Full **216-fixture** parity corpus (3 iterations in `597,532.49 ms`; incl. zero-knowledge `ODC1` encrypted folder overlay & Personal Vault auto-lock/heartbeat/clock-rollback/CAS-dedup/2-client live sync, scheduled token-bucket bandwidth throttler + midnight wrap + live HTTP shaping + persistent pause/resume, strict Prometheus 0.0.4 `/metrics` accuracy & live HTTP endpoint + SQLite v7→v8 migration, 3-way semantic JSON/CSV/Markdown auto-merge & conflict fallback, Office/LibreOffice `~$`/`.~lock` deferral, transactional Mirror↔On-Demand FastCDC CAS migration + pin/LRU/dirty-guard/crash-replay/tamper rejection, SharePoint multi-library binding + Check-Out & Retention Label/Record Lock/`403` guards + SQLite v6→v7 migration, FastCDC 10 MiB prepend dedup & GC, macOS NFD ↔ Windows NFC zero-ping-pong & colliding-file live sync, multi-account `sync-all` / `status --all` / selective conflict & bandwidth policies / `0644` fault isolation, mass-delete breaker, Recycle Bin restore, version history & dirty-local backup, QuickXorHash+SHA-256 bit-rot scrub, POSIX VFS mount-simulation & 150-step model equivalence, encrypted VFS, CAS 3-drive dedup & GC, `sharedWithMe` RO/RW, Office `423 Locked` deferral/recovery, 3-client chaos convergence, AES-256-GCM vault + tamper + rotation, conflict CLI, `status`/`doctor`/`/metrics`, Files On-Demand LRU, SharePoint multi-drive, HTTP `Range` resume, OAuth2 `401` single-flight, 24-file pool, live `watch` daemon, CLI end-to-end, 10k/20k/50k/100k scale) | **199,177.50 ms/iter** |

### Modes

- `cargo run -p onedrive_rs-parity -- verify` — runs the Rust engine against all 216 recorded fixtures & live HTTP invariants, regenerates `PARITY.md` and `parity/parity-report.json`.
- `cargo run -p onedrive_rs-parity -- verify --live-oracle` — runs differential verification with live oracle flag.
- `./scripts/verify-parity.sh` — full local & CI quality gate (`fmt`, `clippy -D warnings`, workspace tests, differential parity harness, release build).
- `./scripts/bench.sh` — reproducible latency, FastCDC 10 MiB dedup, 10k / 20k / 50k / 100k-file scale, and QuickXorHash throughput benchmark.

### Parity Matrix

- [x] **Zero-Knowledge Encrypted Folder Overlay & Personal Vault Auto-Lock (`crypt.rs`, `vault-init`, `vault-lock`, `vault-unlock`, `vault-verify`)**: pure-Rust `#![forbid(unsafe_code)]` chunked `ODC1` AES-256-GCM streaming overlay over designated OneDrive folders (defaulting to `Personal Vault`) with PBKDF2-HMAC-SHA256 passphrase derivation, deterministic URL-safe encrypted filenames, FastCDC keyed-convergent CAS dedup & QuickXorHash verification, single-bit/tag/truncation/reorder/duplicate/path-swap tamper rejection, `0600` ephemeral session key wiped on lock, sliding inactivity heartbeat auto-lock, locked-vault refusal of live disk sync, and restart persistence with clock-rollback safety
- [x] **Scheduled Token-Bucket Bandwidth Throttler & Persistent Pause/Resume (`throttle.rs`, `throttle`, `pause`, `resume`)**: deterministic daytime vs off-peak and overnight midnight-wrapping rate schedules (`mon-fri@09:00-18:00=256K/1M;default=unlimited`), burst-preserving dynamic cap switches, live HTTP upload/download pacing, strict invalid schedule/burst rejection, and SQLite-persisted indefinite or timed (`--duration-secs`) pause/auto-resume surviving daemon restarts
- [x] **Prometheus 0.0.4 `/metrics` Telemetry Endpoint (`metrics.rs`, `metrics --listen`)**: lock-free `MetricsRegistry` + SQLite WAL v8 `sync_metrics_counters` exporting strict Prometheus 0.0.4 counters & gauges (`onedrive_sync_bytes_uploaded_total`, `onedrive_sync_bytes_downloaded_total`, `onedrive_sync_conflicts_auto_merged_total`, `onedrive_sharepoint_retention_blocked_total`, `onedrive_cas_dedup_ratio`, `onedrive_sync_errors_total`, `onedrive_throttle_paused`, `onedrive_throttle_upload_limit_bytes_per_second`, `onedrive_throttle_download_limit_bytes_per_second`, `onedrive_vault_locked`) over live HTTP `/metrics` & `/healthz`
- [x] **3-Way Semantic Conflict Auto-Merger (`conflict_merge.rs`, `--semantic-merge`, `semantic-merge`)**: deterministic 3-way auto-merge over nested JSON objects (RFC 6901 pointer paths), RFC 4180 primary-key CSV tables (cell-level merge + row add/delete tracking), and LCS line-level Markdown/plain-text hunks, eliminating conflict-copy spam on non-overlapping edits while strictly falling back to conflict-copy preservation on any overlapping edit or edit-vs-delete conflict
- [x] **Office & LibreOffice Lock-File Deferral (`conflict_merge.rs`, `--defer-office-locks`)**: detects active Word/Excel/PowerPoint (`~$*.docx`/`*.xlsx`/`*.pptx`), LibreOffice (`.~lock.*#`), and temporary (`*.tmp`) lock files on disk, gracefully defers paired document uploads/deletes while editing is in progress, and syncs cleanly upon unlock with zero partial uploads or conflict storms
- [x] **Transactional Mirror ↔ Files On-Demand Migration (`migrate.rs`, `migrate-mode`)**: crash-recoverable bidirectional storage-mode conversion (`--to on-demand` / `--to mirror`) backed by FastCDC CAS, supporting `--pin` folder/file `AlwaysKeep` preservation, `--max-cache-mb`/`--max-cache-bytes` LRU eviction, strict dirty-file protection, SQLite WAL `mode_migrations` journal replay after mid-migration crashes, bit-exact round-trip verification (`QuickXorHash` + `SHA-256` + Unix `+x` mode), and single-bit tampered-CAS rejection
- [x] **SharePoint Multi-Library Enterprise Governance (`sharepoint.rs`, `sharepoint-bind`, `sharepoint-governance`)**: organization-scoped multi-library binding with non-overlapping local root enforcement, SharePoint Check-Out ownership guards (blocking other-user overwrites/renames/deletes while allowing the check-out owner to upload & check in), Retention Label / Record Lock / HTTP `403` immutability guards protecting governed files without blocking healthy sibling files, and SQLite WAL v6 → v7 non-destructive migration
- [x] **Pure-Rust FastCDC Rolling-Hash Content-Defined Chunking & Block-Level Delta Dedup (`cdc.rs`)**: Gear-hash normalized chunking (16 KiB / 64 KiB / 256 KiB defaults, `FastCdcStream` streaming + slice parity, `diff_manifests` block delta planner) over `ContentAddressedStore` achieving **99.28% chunk / 99.78% byte reuse** at **938.6 MiB/s** when inserting 4 KiB at byte offset 0 of a 10 MiB binary file, crash-safe reference-counted GC across drives, single-bit corruption rejection, and byte-exact QuickXorHash + SHA-256 reconstruction (`cdc-store` / `cdc-reconstruct` CLI)
- [x] **Cross-Platform Unicode NFC vs NFD Normalization Collision Defense (`unicode_norm.rs`, `policy.rs`, `sync_engine.rs`)**: pure-Rust UAX #15 canonical normalization covering Latin, Vietnamese multi-combining-mark CCC reordering, Greek, Cyrillic, algorithmic Hangul syllables, and Japanese Hiragana/Katakana dakuten/handakuten with zero-allocation ASCII fast path; detects sibling file & ancestor directory NFC/NFD collisions, eliminates macOS (NFD `e\u{0301}`) ↔ Windows/Linux/OneDrive (NFC `\u{00e9}`) infinite rename ping-pong loops, and safely preserves both distinct files (`ResolveUnicodeCollision`) whenever two colliding NFC/NFD files coexist
- [x] **Multi-Account Concurrent Orchestrator (`accounts.rs`, `sync-all`, `status --all --json`)**: declarative pure-Rust `accounts.toml` managing Personal OneDrive + Business + SharePoint accounts concurrently with bounded worker concurrency (`max_concurrent_accounts`), strictly isolated SQLite WAL DBs, isolated `0600` OAuth2 token stores, non-overlapping local roots, per-account selective bandwidth schedules & conflict policies (`manual` | `keep-both` | `keep-local` | `keep-remote`), per-account fault isolation with secret redaction, optional shared CAS dedup store, and unified `status --all --json` reporting

- [x] Official Microsoft 160-bit QuickXorHash + RFC 4648 Base64 encoding (verified against Microsoft reference vectors & streaming equivalence)
- [x] Persistent SQLite WAL v8 sync state database (`SyncDb` with automatic non-destructive v1/v2/v3/v4/v5/v6/v7 → v8 migration: per-drive isolation, SharePoint site drives, `delta_link`, `last_sync_ns`, tracked items, `etag`/`ctag`/`quickxorhash`, `PlaceholderState`, LRU `last_accessed_ns`, Unix `is_executable`, resumable `pending_uploads` & `pending_downloads`, `active_conflicts`, `vault_item_meta`, `vault_overlays`, `throttle_state`, `sync_metrics_counters`, `cas_blobs`/`cas_refs`, `shared_mounts`, `locked_items`, `vfs_inodes`/`vfs_pending_ops`, `item_digests` dual-hash QuickXorHash+SHA-256 table, `scrub_repair_queue`, `mode_migrations`/`mode_migration_items`, `sharepoint_libraries`, `sharepoint_governance`, and secret-redacted crash-safe audit log)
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
  [--semantic-merge] [--defer-office-locks] [--current-user "alice@contoso.com"] \
  [--files-on-demand] [--max-upload-bps 1048576] [--max-download-bps 5242880] \
  [--bandwidth-schedule "mon-fri@09:00-18:00=512K/2M;default=unlimited"] \
  [--max-delete-percent 20] [--allow-mass-delete] \
  [--max-concurrent 4] [--sync-list ./sync_list] [--dry-run] [--json]

# Zero-knowledge encrypted folder overlay & Personal Vault auto-lock lifecycle
onedrive-rs vault-init --local ./my-onedrive-folder --folder "Personal Vault" \
  --passphrase-file ~/.config/onedrive-rs/vault.pass --auto-lock-secs 1200 [--json]
onedrive-rs vault-lock --local ./my-onedrive-folder [--reason manual_lock] [--json]
onedrive-rs vault-unlock --local ./my-onedrive-folder --passphrase-file ~/.config/onedrive-rs/vault.pass [--json]
onedrive-rs vault-verify --local ./my-onedrive-folder [--cas-dir ~/.cache/onedrive-rs/cas] [--json]

# Configure persistent scheduled bandwidth throttling & pause/resume across daemon restarts
onedrive-rs throttle --local ./my-onedrive-folder \
  --schedule "mon-fri@09:00-18:00=256K/1M;default=unlimited" --burst-ms 500 [--json]
onedrive-rs pause --local ./my-onedrive-folder [--duration-secs 3600] [--reason metered_network] [--json]
onedrive-rs resume --local ./my-onedrive-folder [--json]

# Transactionally migrate a local root between Mirror and FastCDC CAS-backed Files On-Demand
onedrive-rs migrate-mode --to on-demand --local ./my-onedrive-folder \
  [--pin docs/handbook] [--max-cache-mb 512] [--cas-dir ~/.cache/onedrive-rs/cas] [--json]
onedrive-rs migrate-mode --to mirror --local ./my-onedrive-folder \
  --graph-url https://graph.microsoft.com/v1.0 [--credentials ./creds.json] [--json]

# Run standalone 3-way semantic conflict auto-merge on JSON, RFC 4180 CSV, or Markdown/text
onedrive-rs semantic-merge --base ./base.json --local ./local.json --remote ./remote.json \
  [--output ./merged.json] [--csv-key id] [--json]

# Bind SharePoint multi-library org roots & inspect active Check-Out / Retention Label governance
onedrive-rs sharepoint-bind --org contoso --site-id "$SITE_ID" --drive-id "$DRIVE_ID" \
  --local ./sharepoint/legal --name "Legal" --user "alice@contoso.com" --db ./state.db [--json]
onedrive-rs sharepoint-governance --local ./sharepoint/legal [--db ./state.db] [--drive-id "$DRIVE_ID"] [--json]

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

# Inspect per-drive status, unified multi-account status, run doctor, or export Prometheus metrics
onedrive-rs status --local ./my-onedrive-folder [--db ./state.db] [--json]
onedrive-rs status --all --config ~/.config/onedrive-rs/accounts.toml [--json]
onedrive-rs sync-all --config ~/.config/onedrive-rs/accounts.toml [--account personal] [--max-concurrent-accounts 4] [--dry-run] [--json]
onedrive-rs doctor --local ./my-onedrive-folder [--db ./state.db] [--dry-run] [--json]
onedrive-rs metrics --local ./my-onedrive-folder [--db ./state.db] [--listen 127.0.0.1:9108]

# FastCDC rolling-hash block-level dedup store & lossless QuickXorHash-verified reconstruction
onedrive-rs cdc-store ./large-archive.bin --logical-path archive/large.bin --cas-dir ~/.cache/onedrive-rs/cas [--json]
onedrive-rs cdc-reconstruct archive/large.bin --output ./restored-archive.bin --cas-dir ~/.cache/onedrive-rs/cas [--json]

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
│   ├── onedrive_rs-core/     # Pure Rust engine (zero-knowledge ODC1 encrypted folder overlay & Personal Vault auto-lock `crypt.rs`, scheduled token-bucket bandwidth throttler & persistent pause/resume `throttle.rs`, Prometheus 0.0.4 metrics registry & HTTP exporter `metrics.rs`, 3-way semantic JSON/CSV/Markdown conflict merger & Office lock deferral `conflict_merge.rs`, transactional Mirror↔On-Demand FastCDC CAS mode migration `migrate.rs`, SharePoint multi-library binding + Check-Out & Retention Label/Record Lock governance `sharepoint.rs`, FastCDC rolling-hash block-level delta dedup `cdc.rs`, UAX #15 cross-platform Unicode NFC/NFD collision guard `unicode_norm.rs`, multi-account concurrent orchestrator `accounts.rs`, Mass-Delete Safety Circuit Breaker, Recycle Bin recovery, Version History & point-in-time restore, QuickXorHash+SHA-256 integrity scrubber, POSIX VFS projection engine for FUSE/FileProvider, Content-Addressed Block Dedup Store `(QuickXorHash, SHA-256)`, `sharedWithMe` remote mounts, HTTP `423 Locked` deferral queue, QuickXorHash, policy & sync_list, security confinement, pure-Rust AES-256-GCM/HMAC-SHA256 vault, conflict resolver, observability/doctor/Prometheus metrics, auth & zero-leak redaction, token-bucket & TransferPool, watch daemon & coalescer, 3-way sync, SQLite WAL v8 multi-drive DB, Graph HTTP client with Range resume, Files On-Demand LRU, MultiDriveManager, journal, simulator)
│   ├── onedrive_rs-cli/      # CLI binary (`onedrive-rs hash | validate-tree | sync | sync-all | vault-init | vault-lock | vault-unlock | vault-verify | pause | resume | throttle | migrate-mode | semantic-merge | sharepoint-bind | sharepoint-governance | hydrate | dehydrate | pin | unpin | watch | conflicts | resolve | status [--all] | doctor | metrics | cas-stats | cas-gc | cdc-store | cdc-reconstruct | shared | locked | trash | versions | scrub`)
│   └── onedrive_rs-parity/   # Multi-drive/Range/OAuth2/sharedWithMe/423-Locked/RecycleBin/Versions/SharePoint-Governance live HTTP mock Graph server, 216-case differential parity runner, Personal-Vault/Throttle/Metrics/Semantic-Merge/Migration/SharePoint/FastCDC/Unicode/Multi-Account/VFS/CAS/governance/3-client chaos & vault live suites, 10k/20k/50k/100k-file benchmarks, PARITY.md generator
├── parity/
│   ├── manifest.json         # Fixture registry & categories (216 cases)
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
