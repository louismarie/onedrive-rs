# Parity Scoreboard — onedrive-rs

Upstream target: `Microsoft OneDrive Desktop Sync Client`

**Recorded Corpus Score:** `16/16` (100.0%)

| Case | Category | Status | Time (us) | Detail |
|---|---|---|---:|---|
| `01_clean_bidirectional_sync` | `sync-legacy` | PASS | 84 | actions=["upload:local_new.txt", "download:remote_new.txt"] |
| `02_edit_edit_conflict` | `sync-legacy` | PASS | 13 | actions=["conflict:budget.xlsx"] |
| `03_quickxorhash_vectors` | `quickxorhash` | PASS | 81 | verified 5 QuickXorHash vectors (single-shot + streaming) |
| `04_invalid_filename_chars_and_reserved` | `policy` | PASS | 270 | scanned=23 violations=22 collisions=0 |
| `05_utf16_path_limit_and_case_collisions` | `policy` | PASS | 216 | scanned=6 violations=1 collisions=2 |
| `06_rename_detection_hash_and_inode` | `rename-move` | PASS | 192 | actions=3 ignored=0 |
| `07_move_across_directories` | `rename-move` | PASS | 128 | actions=3 ignored=0 |
| `08_case_only_rename` | `rename-move` | PASS | 132 | actions=2 ignored=0 |
| `09_edit_edit_conflict_preservation` | `conflicts` | PASS | 218 | actions=2 ignored=0 |
| `10_edit_delete_conflict_protection` | `conflicts` | PASS | 132 | actions=4 ignored=0 |
| `11_ignore_rules_office_locks` | `ignore` | PASS | 125 | actions=2 ignored=4 |
| `12_cross_side_case_collision` | `conflicts` | PASS | 69 | actions=1 ignored=0 |
| `13_graph_delta_pagination_tombstones` | `graph-delta` | PASS | 78 | pages=3 nextLinks=2 active_files=2 |
| `14_chunked_upload_crash_resume` | `upload-session` | PASS | 121377 | total_chunks=4 crashed_after=2 resumed_chunks=2 qxh_ok=true |
| `15_multi_client_crash_convergence` | `crash-safety` | PASS | 2106 | converged=true no_loss=true idempotent=true crashes=2 recoveries=2 files=4 |
| `16_scale_5000_file_tree_plan` | `benchmark` | PASS | 209086 | files=5000 actions=135 (up=50, dl=50, ren=25, conf=10, ign=15) plan_ms=178 |
