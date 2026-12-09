# Parity Scoreboard — onedrive-rs

Upstream target: `Microsoft OneDrive Desktop Sync Client`

**Recorded Corpus Score:** `56/56` (100.0%)

| Case | Category | Status | Time (us) | Detail |
|---|---|---|---:|---|
| `01_clean_bidirectional_sync` | `sync-legacy` | PASS | 15 | actions=["upload:local_new.txt", "download:remote_new.txt"] |
| `02_edit_edit_conflict` | `sync-legacy` | PASS | 5 | actions=["conflict:budget.xlsx"] |
| `03_quickxorhash_vectors` | `quickxorhash` | PASS | 20 | verified 5 QuickXorHash vectors (single-shot + streaming) |
| `04_invalid_filename_chars_and_reserved` | `policy` | PASS | 94 | scanned=23 violations=22 collisions=0 |
| `05_utf16_path_limit_and_case_collisions` | `policy` | PASS | 24 | scanned=6 violations=1 collisions=2 |
| `06_rename_detection_hash_and_inode` | `rename-move` | PASS | 58 | actions=3 ignored=0 |
| `07_move_across_directories` | `rename-move` | PASS | 43 | actions=3 ignored=0 |
| `08_case_only_rename` | `rename-move` | PASS | 54 | actions=2 ignored=0 |
| `09_edit_edit_conflict_preservation` | `conflicts` | PASS | 49 | actions=2 ignored=0 |
| `10_edit_delete_conflict_protection` | `conflicts` | PASS | 41 | actions=4 ignored=0 |
| `11_ignore_rules_office_locks` | `ignore` | PASS | 42 | actions=2 ignored=4 |
| `12_cross_side_case_collision` | `conflicts` | PASS | 21 | actions=1 ignored=0 |
| `13_graph_delta_pagination_tombstones` | `graph-delta` | PASS | 46 | pages=3 nextLinks=2 active_files=2 |
| `14_chunked_upload_crash_resume` | `upload-session` | PASS | 8366 | total_chunks=4 crashed_after=2 resumed_chunks=2 qxh_ok=true |
| `15_multi_client_crash_convergence` | `crash-safety` | PASS | 915 | converged=true no_loss=true idempotent=true crashes=2 recoveries=2 files=4 |
| `16_scale_5000_file_tree_plan` | `benchmark` | PASS | 69072 | files=5000 actions=135 (up=50, dl=50, ren=25, conf=10, ign=15) plan_ms=51 |
| `17_sqlite_wal_state_persistence` | `sqlite-wal` | PASS | 106464 | journal=wal items=3 delta_ok=true audit=1 |
| `18_sqlite_upload_session_crash_recovery` | `sqlite-wal` | PASS | 190113 | resumed_offset=983040 removed=true empty_after=true |
| `19_http_graph_delta_live_pagination` | `http-graph` | PASS | 3540 | init_pages=4 inc_pages=1 tombstones=1 active_files=3 |
| `20_http_graph_simple_upload_etag_412` | `http-graph` | PASS | 1959 | etag_changed=true rejected_412=true v2_intact=true |
| `21_http_graph_chunked_upload_live_resume` | `http-graph` | PASS | 338712 | pre_crash_chunks=2 offset=655360 resumed_chunks=3 srv_chunks=5 qxh_ok=true |
| `22_http_graph_rate_limit_429_503_backoff` | `http-graph` | PASS | 15779 | retries=3 (429=2, 503=1) retry_after_ok=true |
| `23_http_graph_rename_move_delete` | `http-graph` | PASS | 2307 | id_preserved=true moved_ok=true tombstones=1 |
| `24_http_graph_download_qxh_atomic` | `http-graph` | PASS | 9152 | rejected_corrupt=true intact_on_err=true v2_ok=true |
| `25_two_client_disk_unicode_binary_sync` | `live-disk-sync` | PASS | 611550 | files=6 chunks=4 delta_pages_b=5 qxh_ok=true idempotent=true |
| `26_two_client_disk_edit_edit_conflict` | `live-disk-sync` | PASS | 574331 | converged=true conflict_copy=true zero_loss=true idempotent=true |
| `27_files_on_demand_placeholder_lifecycle` | `placeholders` | PASS | 364597 | no_delete=true meta_refresh=true hydrate_v2=true pin_guard=true |
| `28_onedriveignore_disk_live_sync` | `live-disk-sync` | PASS | 297873 | synced=2 filtered=4 |
| `29_watch_atomic_save_coalescing` | `watch-daemon` | PASS | 33 | raw_events=12 coalesced=2 (zero_tmp=true) |
| `30_watch_daemon_live_http_sync` | `watch-daemon` | PASS | 278919 | cycles=2 target_uploads=1 zero_tmp=true remote_pulled=true |
| `31_selective_sync_nested_and_negation` | `selective-sync` | PASS | 32 | verified 10 selective-sync rules |
| `32_selective_sync_toggle_no_remote_delete` | `selective-sync` | PASS | 372846 | evicted=3 remote_deletes=0 remote_files=3 restored=2 |
| `33_delta_410_gone_resync_recovery` | `resync-410` | PASS | 219020 | recovered=true silent_del=true dirty_kept=true conflict=true converged=true |
| `34_delta_resync_required_error_code` | `resync-410` | PASS | 258356 | status=400 recovered=true pages=4 converged=true |
| `35_security_malicious_graph_path_traversal` | `security` | PASS | 317265 | rejected=6/6 live_http_rejected=true |
| `36_security_cyclic_parent_reference_graph` | `security` | PASS | 32 | self_cycle_rejected=true multi_cycle_rejected=true |
| `37_security_symlink_escape_and_special_files` | `security` | PASS | 289248 | uploaded=1 skipped_specials=4 no_secret_leak=true |
| `38_security_executable_bit_preservation` | `security` | PASS | 462722 | v2_ok=true exec_after_update=true exec_after_hydrate=true |
| `39_partial_download_and_desktop_ini_ignores` | `ignore` | PASS | 302723 | synced=2 filtered=6 |
| `40_scale_10000_file_disk_sqlite_benchmark` | `benchmark` | PASS | 1240885 | files=10000 actions=135 scan=247ms db_write=325ms db_read=24ms plan=104ms total=700ms |
| `41_fod_cloud_only_sync_and_hydrate` | `files-on-demand` | PASS | 303714 | cloud_only_created=3 zero_deletes=true hydrated_ok=true others_cloud_only=true |
| `42_fod_lru_dehydration_budget` | `files-on-demand` | PASS | 751089 | before=16384 after=6144 freed=10240 evicted=3 remote_intact=true |
| `43_fod_lru_dirty_and_pinned_protection` | `files-on-demand` | PASS | 267796 | evicted=2 skipped_dirty=1 skipped_pinned=1 intact=true |
| `44_fod_hydrate_corrupted_stream_rejection` | `files-on-demand` | PASS | 226336 | rejected=true stayed_cloud_only=true retry_ok=true |
| `45_multi_drive_personal_and_sharepoint_isolation` | `multi-drive` | PASS | 541911 | drives=3 unique_delta_links=3 isolated=true idempotent=true |
| `46_multi_drive_sharepoint_discovery_and_sync_list` | `multi-drive` | PASS | 387793 | discovered=2 drive_a_filtered=true drive_b_filtered=true |
| `47_multi_drive_sqlite_v2_to_v3_migration` | `multi-drive` | PASS | 403634 | v3_ok=true preserved=2 isolated=true |
| `48_range_download_crash_resume` | `transfer-engine` | PASS | 175590 | part_offset=73728 resumed=1 range_reqs=1 bytes=196608 |
| `49_range_download_etag_mutation_restart` | `transfer-engine` | PASS | 10920 | 412_count=1 etag_restarted=true v2_len=147456 exact_match=true |
| `50_bandwidth_token_bucket_pacing` | `transfer-engine` | PASS | 6094 | virtual_ok=true upload_bytes=32768 download_bytes=32768 |
| `51_oauth2_401_single_flight_refresh` | `oauth2` | PASS | 48315 | workers=6 server_refreshes=1 coalesced=5 retry_401=6 persisted_0600=true |
| `52_oauth2_zero_token_leak_redaction` | `oauth2` | PASS | 148376 | checked_surfaces=8 zero_leaks=true |
| `53_oauth2_credential_store_0600_permissions` | `oauth2` | PASS | 13182 | roundtrip=true mode_0600=true insecure_0644_rejected=true |
| `54_concurrent_transfer_pool_multi_file_sync` | `transfer-engine` | PASS | 729275 | files=24 up_concurrent=24 down_concurrent=24 order_ok=true |
| `55_cli_hydrate_dehydrate_multi_drive_live` | `cli` | PASS | 327428 | cloud_only=true hydrated=true dehydrated=true |
| `56_adversarial_crash_race_2000_invariants` | `crash-safety` | PASS | 2456175 | rounds=8 oauth_refreshes=4 audit_clean=true invariants=true |
