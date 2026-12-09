# Parity Scoreboard — onedrive-rs

Upstream target: `Microsoft OneDrive Desktop Sync Client`

**Recorded Corpus Score:** `28/28` (100.0%)

| Case | Category | Status | Time (us) | Detail |
|---|---|---|---:|---|
| `01_clean_bidirectional_sync` | `sync-legacy` | PASS | 142 | actions=["upload:local_new.txt", "download:remote_new.txt"] |
| `02_edit_edit_conflict` | `sync-legacy` | PASS | 13 | actions=["conflict:budget.xlsx"] |
| `03_quickxorhash_vectors` | `quickxorhash` | PASS | 94 | verified 5 QuickXorHash vectors (single-shot + streaming) |
| `04_invalid_filename_chars_and_reserved` | `policy` | PASS | 374 | scanned=23 violations=22 collisions=0 |
| `05_utf16_path_limit_and_case_collisions` | `policy` | PASS | 166 | scanned=6 violations=1 collisions=2 |
| `06_rename_detection_hash_and_inode` | `rename-move` | PASS | 158 | actions=3 ignored=0 |
| `07_move_across_directories` | `rename-move` | PASS | 128 | actions=3 ignored=0 |
| `08_case_only_rename` | `rename-move` | PASS | 165 | actions=2 ignored=0 |
| `09_edit_edit_conflict_preservation` | `conflicts` | PASS | 136 | actions=2 ignored=0 |
| `10_edit_delete_conflict_protection` | `conflicts` | PASS | 127 | actions=4 ignored=0 |
| `11_ignore_rules_office_locks` | `ignore` | PASS | 132 | actions=2 ignored=4 |
| `12_cross_side_case_collision` | `conflicts` | PASS | 69 | actions=1 ignored=0 |
| `13_graph_delta_pagination_tombstones` | `graph-delta` | PASS | 101 | pages=3 nextLinks=2 active_files=2 |
| `14_chunked_upload_crash_resume` | `upload-session` | PASS | 136998 | total_chunks=4 crashed_after=2 resumed_chunks=2 qxh_ok=true |
| `15_multi_client_crash_convergence` | `crash-safety` | PASS | 1997 | converged=true no_loss=true idempotent=true crashes=2 recoveries=2 files=4 |
| `16_scale_5000_file_tree_plan` | `benchmark` | PASS | 230093 | files=5000 actions=135 (up=50, dl=50, ren=25, conf=10, ign=15) plan_ms=202 |
| `17_sqlite_wal_state_persistence` | `sqlite-wal` | PASS | 122291 | journal=wal items=3 delta_ok=true audit=1 |
| `18_sqlite_upload_session_crash_recovery` | `sqlite-wal` | PASS | 139949 | resumed_offset=983040 removed=true empty_after=true |
| `19_http_graph_delta_live_pagination` | `http-graph` | PASS | 3716 | init_pages=4 inc_pages=1 tombstones=1 active_files=3 |
| `20_http_graph_simple_upload_etag_412` | `http-graph` | PASS | 1578 | etag_changed=true rejected_412=true v2_intact=true |
| `21_http_graph_chunked_upload_live_resume` | `http-graph` | PASS | 352800 | pre_crash_chunks=2 offset=655360 resumed_chunks=3 srv_chunks=5 qxh_ok=true |
| `22_http_graph_rate_limit_429_503_backoff` | `http-graph` | PASS | 16516 | retries=3 (429=2, 503=1) retry_after_ok=true |
| `23_http_graph_rename_move_delete` | `http-graph` | PASS | 4572 | id_preserved=true moved_ok=true tombstones=1 |
| `24_http_graph_download_qxh_atomic` | `http-graph` | PASS | 17243 | rejected_corrupt=true intact_on_err=true v2_ok=true |
| `25_two_client_disk_unicode_binary_sync` | `live-disk-sync` | PASS | 1030188 | files=6 chunks=4 delta_pages_b=5 qxh_ok=true idempotent=true |
| `26_two_client_disk_edit_edit_conflict` | `live-disk-sync` | PASS | 515125 | converged=true conflict_copy=true zero_loss=true idempotent=true |
| `27_files_on_demand_placeholder_lifecycle` | `placeholders` | PASS | 315853 | no_delete=true meta_refresh=true hydrate_v2=true pin_guard=true |
| `28_onedriveignore_disk_live_sync` | `live-disk-sync` | PASS | 372568 | synced=2 filtered=4 |
