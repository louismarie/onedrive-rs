# Parity Scoreboard — onedrive-rs

Upstream target: `Microsoft OneDrive Desktop Sync Client`

**Recorded Corpus Score:** `156/156` (100.0%)

| Case | Category | Status | Time (us) | Detail |
|---|---|---|---:|---|
| `01_clean_bidirectional_sync` | `sync-legacy` | PASS | 292 | actions=["upload:local_new.txt", "download:remote_new.txt"] |
| `02_edit_edit_conflict` | `sync-legacy` | PASS | 14 | actions=["conflict:budget.xlsx"] |
| `03_quickxorhash_vectors` | `quickxorhash` | PASS | 107 | verified 5 QuickXorHash vectors (single-shot + streaming) |
| `04_invalid_filename_chars_and_reserved` | `policy` | PASS | 260 | scanned=23 violations=22 collisions=0 |
| `05_utf16_path_limit_and_case_collisions` | `policy` | PASS | 124 | scanned=6 violations=1 collisions=2 |
| `06_rename_detection_hash_and_inode` | `rename-move` | PASS | 164 | actions=3 ignored=0 |
| `07_move_across_directories` | `rename-move` | PASS | 125 | actions=3 ignored=0 |
| `08_case_only_rename` | `rename-move` | PASS | 110 | actions=2 ignored=0 |
| `09_edit_edit_conflict_preservation` | `conflicts` | PASS | 126 | actions=2 ignored=0 |
| `10_edit_delete_conflict_protection` | `conflicts` | PASS | 104 | actions=4 ignored=0 |
| `11_ignore_rules_office_locks` | `ignore` | PASS | 127 | actions=2 ignored=4 |
| `12_cross_side_case_collision` | `conflicts` | PASS | 65 | actions=1 ignored=0 |
| `13_graph_delta_pagination_tombstones` | `graph-delta` | PASS | 189 | pages=3 nextLinks=2 active_files=2 |
| `14_chunked_upload_crash_resume` | `upload-session` | PASS | 123938 | total_chunks=4 crashed_after=2 resumed_chunks=2 qxh_ok=true |
| `15_multi_client_crash_convergence` | `crash-safety` | PASS | 2546 | converged=true no_loss=true idempotent=true crashes=2 recoveries=2 files=4 |
| `16_scale_5000_file_tree_plan` | `benchmark` | PASS | 148084 | files=5000 actions=135 (up=50, dl=50, ren=25, conf=10, ign=15) plan_ms=122 |
| `17_sqlite_wal_state_persistence` | `sqlite-wal` | PASS | 141966 | journal=wal items=3 delta_ok=true audit=1 |
| `18_sqlite_upload_session_crash_recovery` | `sqlite-wal` | PASS | 295770 | resumed_offset=983040 removed=true empty_after=true |
| `19_http_graph_delta_live_pagination` | `http-graph` | PASS | 5565 | init_pages=4 inc_pages=1 tombstones=1 active_files=3 |
| `20_http_graph_simple_upload_etag_412` | `http-graph` | PASS | 2575 | etag_changed=true rejected_412=true v2_intact=true |
| `21_http_graph_chunked_upload_live_resume` | `http-graph` | PASS | 903948 | pre_crash_chunks=2 offset=655360 resumed_chunks=3 srv_chunks=5 qxh_ok=true |
| `22_http_graph_rate_limit_429_503_backoff` | `http-graph` | PASS | 16496 | retries=3 (429=2, 503=1) retry_after_ok=true |
| `23_http_graph_rename_move_delete` | `http-graph` | PASS | 3887 | id_preserved=true moved_ok=true tombstones=1 |
| `24_http_graph_download_qxh_atomic` | `http-graph` | PASS | 17557 | rejected_corrupt=true intact_on_err=true v2_ok=true |
| `25_two_client_disk_unicode_binary_sync` | `live-disk-sync` | PASS | 1551767 | files=6 chunks=4 delta_pages_b=5 qxh_ok=true idempotent=true |
| `26_two_client_disk_edit_edit_conflict` | `live-disk-sync` | PASS | 829593 | converged=true conflict_copy=true zero_loss=true idempotent=true |
| `27_files_on_demand_placeholder_lifecycle` | `placeholders` | PASS | 767448 | no_delete=true meta_refresh=true hydrate_v2=true pin_guard=true |
| `28_onedriveignore_disk_live_sync` | `live-disk-sync` | PASS | 610959 | synced=2 filtered=4 |
| `29_watch_atomic_save_coalescing` | `watch-daemon` | PASS | 232 | raw_events=12 coalesced=2 (zero_tmp=true) |
| `30_watch_daemon_live_http_sync` | `watch-daemon` | PASS | 343385 | cycles=2 target_uploads=1 zero_tmp=true remote_pulled=true |
| `31_selective_sync_nested_and_negation` | `selective-sync` | PASS | 182 | verified 10 selective-sync rules |
| `32_selective_sync_toggle_no_remote_delete` | `selective-sync` | PASS | 510087 | evicted=3 remote_deletes=0 remote_files=3 restored=2 |
| `33_delta_410_gone_resync_recovery` | `resync-410` | PASS | 533676 | recovered=true silent_del=true dirty_kept=true conflict=true converged=true |
| `34_delta_resync_required_error_code` | `resync-410` | PASS | 327405 | status=400 recovered=true pages=4 converged=true |
| `35_security_malicious_graph_path_traversal` | `security` | PASS | 271816 | rejected=6/6 live_http_rejected=true |
| `36_security_cyclic_parent_reference_graph` | `security` | PASS | 153 | self_cycle_rejected=true multi_cycle_rejected=true |
| `37_security_symlink_escape_and_special_files` | `security` | PASS | 429465 | uploaded=1 skipped_specials=4 no_secret_leak=true |
| `38_security_executable_bit_preservation` | `security` | PASS | 636396 | v2_ok=true exec_after_update=true exec_after_hydrate=true |
| `39_partial_download_and_desktop_ini_ignores` | `ignore` | PASS | 653181 | synced=2 filtered=6 |
| `40_scale_10000_file_disk_sqlite_benchmark` | `benchmark` | PASS | 1509194 | files=10000 actions=135 scan=216ms db_write=577ms db_read=56ms plan=255ms total=1104ms |
| `41_fod_cloud_only_sync_and_hydrate` | `files-on-demand` | PASS | 454311 | cloud_only_created=3 zero_deletes=true hydrated_ok=true others_cloud_only=true |
| `42_fod_lru_dehydration_budget` | `files-on-demand` | PASS | 364044 | before=16384 after=6144 freed=10240 evicted=3 remote_intact=true |
| `43_fod_lru_dirty_and_pinned_protection` | `files-on-demand` | PASS | 343856 | evicted=2 skipped_dirty=1 skipped_pinned=1 intact=true |
| `44_fod_hydrate_corrupted_stream_rejection` | `files-on-demand` | PASS | 363752 | rejected=true stayed_cloud_only=true retry_ok=true |
| `45_multi_drive_personal_and_sharepoint_isolation` | `multi-drive` | PASS | 546641 | drives=3 unique_delta_links=3 isolated=true idempotent=true |
| `46_multi_drive_sharepoint_discovery_and_sync_list` | `multi-drive` | PASS | 337468 | discovered=2 drive_a_filtered=true drive_b_filtered=true |
| `47_multi_drive_sqlite_v2_to_v3_migration` | `multi-drive` | PASS | 639690 | v6_ok=true preserved=2 isolated=true |
| `48_range_download_crash_resume` | `transfer-engine` | PASS | 304908 | part_offset=73728 resumed=1 range_reqs=1 bytes=196608 |
| `49_range_download_etag_mutation_restart` | `transfer-engine` | PASS | 65120 | 412_count=1 etag_restarted=true v2_len=147456 exact_match=true |
| `50_bandwidth_token_bucket_pacing` | `transfer-engine` | PASS | 13670 | virtual_ok=true upload_bytes=32768 download_bytes=32768 |
| `51_oauth2_401_single_flight_refresh` | `oauth2` | PASS | 45719 | workers=6 server_refreshes=1 coalesced=5 retry_401=6 persisted_0600=true |
| `52_oauth2_zero_token_leak_redaction` | `oauth2` | PASS | 265342 | checked_surfaces=8 zero_leaks=true |
| `53_oauth2_credential_store_0600_permissions` | `oauth2` | PASS | 1324 | roundtrip=true mode_0600=true insecure_0644_rejected=true |
| `54_concurrent_transfer_pool_multi_file_sync` | `transfer-engine` | PASS | 845784 | files=24 up_concurrent=24 down_concurrent=24 order_ok=true |
| `55_cli_hydrate_dehydrate_multi_drive_live` | `cli` | PASS | 399369 | cloud_only=true hydrated=true dehydrated=true |
| `56_adversarial_crash_race_2000_invariants` | `crash-safety` | PASS | 2785002 | rounds=8 oauth_refreshes=4 audit_clean=true invariants=true |
| `57_three_client_chaos_convergence` | `chaos-convergence` | PASS | 1873775 | converged=true zero_loss=true idempotent=true resync_410=true/true files=6 |
| `58_three_client_chunked_crash_412_race` | `chaos-convergence` | PASS | 2025515 | up_resumed=1 dl_resumed=1 resync_410=true converged=true zero_loss=true |
| `59_conflict_resolve_keep_local` | `conflict-cli` | PASS | 827305 | strategy=keep-local before_conflicts=1 after_conflicts=0 files=1 converged=true |
| `60_conflict_resolve_keep_remote` | `conflict-cli` | PASS | 859006 | strategy=keep-remote before_conflicts=1 after_conflicts=0 files=1 converged=true |
| `61_conflict_resolve_keep_both` | `conflict-cli` | PASS | 787573 | strategy=keep-both before_conflicts=1 after_conflicts=0 files=2 converged=true |
| `62_vault_aes256gcm_nist_and_hmac_vectors` | `encrypted-vault` | PASS | 232866 | gcm_vectors=3 hmac_vectors=2 paths_ok=true stream_ok=true |
| `63_vault_two_client_zero_knowledge_sync` | `encrypted-vault` | PASS | 902057 | zero_knowledge=true converged=true idempotent=true files=3 |
| `64_vault_tamper_detection_rejection` | `encrypted-vault` | PASS | 857164 | tamper_modes_rejected=3/3 local_intact=true clean_recovery=true |
| `65_vault_key_rotation_live_reencrypt` | `encrypted-vault` | PASS | 1090771 | reencrypted=2 old_deleted=2 paths_rotated=true converged=true |
| `66_vault_zero_key_leak_redaction` | `encrypted-vault` | PASS | 410849 | no_hex_leak=true no_pass_leak=true redacted_marker=true |
| `67_observability_status_json_multi_drive` | `observability` | PASS | 435102 | drives=2 me_ok=true (hydrated=46B) sp_ok=true (cloud_only=104B) |
| `68_observability_doctor_integrity_and_orphan_part` | `observability` | PASS | 339594 | integrity=true orphans_removed=3 stale_dl_removed=1 broken_symlinks=1 policy_violations=1 active_part_kept=true |
| `69_observability_prometheus_metrics_exposition` | `observability` | PASS | 278283 | http_endpoints_ok=true required_metrics_ok=true count=7 |
| `70_cli_conflicts_resolve_status_doctor_metrics_live` | `cli` | PASS | 1010284 | vault_ok=true conflict=true resolved=true status=true doctor=true metrics=true |
| `71_vault_three_client_conflict_and_rename` | `encrypted-vault` | PASS | 2018512 | converged=true zero_loss=true zero_leak=true files=4 |
| `72_scale_20000_file_disk_sqlite_benchmark` | `benchmark` | PASS | 3189797 | files=20000 actions=270 scan=505ms db_write=1053ms db_read=119ms plan=645ms total=2322ms |
| `73_vfs_lookup_getattr_readdir_projection` | `vfs-posix` | PASS | 316436 | projected=7 root_children=["archive", "docs", "notes.txt"] cloud_only_gets=0 errnos_ok=true |
| `74_vfs_read_transparent_ondemand_hydration` | `vfs-posix` | PASS | 348738 | cloud_only=true slice_ok=true gets_1st=1 gets_2nd=1 hydrated=true |
| `75_vfs_create_write_truncate_writeback_roundtrip` | `vfs-posix` | PASS | 653458 | mkdirs=1 uploaded=1 server_ok=true client_b_ok=true |
| `76_vfs_rename_move_and_subtree_updates` | `vfs-posix` | PASS | 448765 | id_preserved=true cycle_einval=true renamed_ops=3 subtree_ok=true |
| `77_vfs_unlink_mkdir_rmdir_enotempty_eisdir` | `vfs-posix` | PASS | 355526 | enotempty=true eisdir=true enotdir=true deleted=2 server_empty=true |
| `78_vfs_errno_illegal_onedrive_names_einval` | `vfs-posix` | PASS | 269950 | rejected_einval=9/9 |
| `79_vfs_case_insensitive_eexist_and_lookup` | `vfs-posix` | PASS | 177546 | file_eexist=true dir_eexist=true case_lookup_ok=true |
| `80_vfs_dirty_writeback_survives_remote_delta_refresh` | `vfs-posix` | PASS | 455202 | dirty_preserved=1 remote_new_ok=true uploaded_ok=true |
| `81_vfs_concurrent_multithreaded_readers_and_writers` | `vfs-posix` | PASS | 873246 | workers=6 all_ok=true uploaded=6 server_match=true |
| `82_vfs_dehydrate_and_rehydrate_cycle` | `vfs-posix` | PASS | 321811 | dehydrated=true rehydrated_ok=true dirty_refused=true gets=2 |
| `83_vfs_encrypted_vault_transparent_read_write` | `vfs-vault` | PASS | 626369 | zero_knowledge=true decrypted_ok=true |
| `84_vfs_sqlite_wal_restart_persistence` | `vfs-posix` | PASS | 414824 | ino_preserved=true dirty_restored_ok=true flushed_after_restart=true |
| `85_cas_dual_hash_qxh_sha256_dedup_basics` | `cas-dedup` | PASS | 159800 | unique_blobs=2 refs=3 rc_a=2 savings=38.7% verified=2 |
| `86_cas_cross_drive_personal_and_sharepoint_savings` | `cas-dedup` | PASS | 1374705 | drives=3 refs=24 unique_blobs=8 logical=98304B physical=32768B savings=66.7% |
| `87_cas_copy_on_write_edit_isolation` | `cas-dedup` | PASS | 236958 | cow_isolated=true orig_rc=1 edited_rc=1 |
| `88_cas_gc_refcount_zero_and_orphan_safety` | `cas-dedup` | PASS | 280162 | blobs_removed=1 orphans_removed=1 reclaimed=55B live_intact=true |
| `89_cas_bitrot_corruption_detection` | `cas-dedup` | PASS | 278270 | read_rejected=true verify_flagged=true |
| `90_vfs_cas_dedup_cow_write_and_gc` | `cas-dedup` | PASS | 370385 | dedup_1blob=true b_intact=true gc_removed=1 gc_live=1 |
| `91_shared_with_me_discovery_and_permissions` | `shared-with-me` | PASS | 379355 | discovered=2 ro_ok=true rw_ok=true |
| `92_shared_with_me_readonly_vfs_eacces_enforcement` | `shared-with-me` | PASS | 309791 | read_ok=true all_7_eacces=true owner_intact=true |
| `93_shared_with_me_readwrite_vfs_roundtrip` | `shared-with-me` | PASS | 439955 | uploaded=2 updated_ok=true created_ok=true |
| `94_shared_with_me_disk_sync_ro_and_rw_mounts` | `shared-with-me` | PASS | 312776 | dl=2 ro_blocked=1 rw_up=1 ro_intact=true rw_updated=true |
| `95_shared_with_me_folder_tree_and_cas_dedup` | `shared-with-me` | PASS | 626479 | dedup_hits=5 unique_blobs=5 refs=10 savings=50.0% |
| `96_office_423_locked_upload_deferral_no_conflict_storm` | `office-423-lock` | PASS | 260461 | deferred=1 conflicts=0 local_intact=true unlocked_ok=true 423_count=1 |
| `97_office_423_locked_unlock_convergence` | `office-423-lock` | PASS | 765600 | locked_retries=3 recovered=1 conflicts=0 converged=true |
| `98_office_423_locked_rename_and_delete_deferral` | `office-423-lock` | PASS | 594877 | deferred=2 recovered=2 renamed_ok=true deleted_ok=true |
| `99_office_423_locked_unlock_then_412_coauthor_merge` | `office-423-lock` | PASS | 348792 | deferred=1 files_after=2 coauthor_kept=true local_kept=true |
| `100_vfs_423_locked_writeback_deferral_and_recovery` | `office-423-lock` | PASS | 406420 | deferred=1 dirty_intact=true uploaded_after_unlock=1 server_ok=true |
| `101_cli_cas_shared_locked_and_v4_to_v5_migration` | `cli` | PASS | 572784 | v6_ok=true cas_ok=true gc_ok=true shared_ok=true locked_ok=true |
| `102_vfs_randomized_posix_model_equivalence` | `vfs-posix` | PASS | 2060710 | ops=150 files=6 dirs=2 model_match=true readdir_match=true qxh_ok=true |
| `103_mass_delete_breaker_trips_local_wipe` | `mass-delete-safety` | PASS | 511658 | tripped=true remote_del_reqs=0 remote_intact=true audit=true |
| `104_mass_delete_breaker_trips_remote_wipe` | `mass-delete-safety` | PASS | 436547 | tripped=true all_local_intact=true audit=true |
| `105_mass_delete_breaker_min_threshold_and_boundary` | `mass-delete-safety` | PASS | 312 | below_min_ok=true exact_20pct_ok=true over_30pct_tripped=true |
| `106_mass_delete_breaker_allow_override` | `mass-delete-safety` | PASS | 645017 | tripped_first=true override_used=true remote_remaining=5 audit_override=true |
| `107_mass_delete_breaker_dry_run_preview` | `mass-delete-safety` | PASS | 333697 | dry_run_alert=true zero_mutations=true |
| `108_trash_list_and_restore_original_path` | `recycle-bin` | PASS | 803293 | listed=true restored='reports/q4-summary.md' disambiguated=false b_converged=true trash_empty=true |
| `109_trash_restore_collision_disambiguation` | `recycle-bin` | PASS | 569836 | r1='docs/budget-restored.xlsx' r2='docs/budget-restored-2.xlsx' occupant_intact=true |
| `110_trash_restore_missing_parent_dir` | `recycle-bin` | PASS | 488586 | restored='archive/2026/q1.csv' parent_recreated=true remote_ok=true |
| `111_trash_restore_vault_encrypted_item` | `recycle-bin` | PASS | 455412 | decrypted_ok=true zero_knowledge=true |
| `112_versions_list_multi_revision_order` | `version-history` | PASS | 478697 | versions=["3.0", "2.0", "1.0"] downloads_ok=true latest_intact=true |
| `113_versions_restore_point_in_time_and_convergence` | `version-history` | PASS | 772989 | restored_v=1.0 history_len=4 a_ok=true b_ok=true |
| `114_versions_restore_dirty_local_backup_protection` | `version-history` | PASS | 366400 | backup=Some("docs/contract-laptop-pre-restore.txt") backup_bytes_ok=true restored_v1_ok=true audit=true |
| `115_versions_restore_423_locked_graceful_error` | `version-history` | PASS | 407409 | locked_err=true dirty_untouched=true |
| `116_versions_download_and_restore_encrypted_vault` | `version-history` | PASS | 419379 | dl_v1_ok=true restored_ok=true zero_knowledge=true |
| `117_scrub_clean_hydrated_and_cloud_only_skip` | `integrity-scrub` | PASS | 405371 | scanned=2 ok=2 cloud_only_skipped=2 remote_checked=2 |
| `118_scrub_bitrot_detection_and_auto_repair` | `integrity-scrub` | PASS | 406319 | detected_bitrot=true repaired=true post_clean=true |
| `119_scrub_truncated_and_missing_prevents_bad_upload` | `integrity-scrub` | PASS | 450734 | repairs_applied=2 no_bad_uploads=true no_bad_deletes=true restored=true |
| `120_scrub_remote_drift_and_vault_integrity` | `integrity-scrub` | PASS | 376554 | vault_bitrot_repaired=true remote_drift_repaired=true healthy=true |
| `121_bandwidth_schedule_work_hours_vs_off_peak` | `bandwidth-schedule` | PASS | 102 | work=Some(262144)/Some(1048576) off_peak=None/None weekend=None/None |
| `122_bandwidth_schedule_overnight_midnight_wrap` | `bandwidth-schedule` | PASS | 105 | wrap_unlimited_ok=true day_throttled_ok=true invalid_rejected=true |
| `123_bandwidth_schedule_live_http_transfer_shaping` | `bandwidth-schedule` | PASS | 1578479 | peak_throttles=2 after_offpeak_throttles=2 bytes=655360 |
| `124_cli_mass_delete_trash_versions_scrub_v6_migration` | `cli` | PASS | 1097271 | v6_ok=true versions=true/true scrub=true/true breaker=true/true trash=true/true |
| `125_safety_governance_randomized_state_machine` | `governance` | PASS | 1834397 | steps=24 ver_restores=2 scrub_repairs=8 trash_restores=6 breaker_trips=6 final_clean=true |
| `126_scale_50000_files_three_way_plan_and_mass_delete` | `scale` | PASS | 2836009 | files=50000 actions=650 build=270ms plan=1466ms guard=26ms breaker_tripped=true |
| `127_fastcdc_chunk_size_bounds_and_determinism` | `fastcdc` | PASS | 150908 | verified 8 sizes (incl. 0-byte & boundaries), total_chunks=31 |
| `128_fastcdc_prepend_4kib_on_10mib_dedup_over_95pct` | `fastcdc` | PASS | 12401330 | size=10485760B chunks=136/137 reused (99.27% chunks, 99.55% bytes) lossless_qxh=true throughput=68.9 MiB/s |
| `129_fastcdc_middle_insert_and_delete_shift_invariance` | `fastcdc` | PASS | 4156159 | reused=58/60 (96.67% chunks, 96.98% bytes) lossless=true |
| `130_fastcdc_append_and_overwrite_delta_plan` | `fastcdc` | PASS | 5709742 | delta_reused=79/81 (97.53%) transfer_bytes=240827 total_bytes=6356992 |
| `131_fastcdc_streaming_file_roundtrip_and_reconstruct` | `fastcdc` | PASS | 1503506 | streamed=1572864B chunks=21 restored_exact=true |
| `132_fastcdc_cross_drive_chunk_dedup_and_gc_safety` | `fastcdc` | PASS | 1954677 | cross_drive_dedup_chunks=11 detached=13 gc_removed=3 surviving_exact=true |
| `133_fastcdc_corrupted_chunk_bitrot_rejection` | `fastcdc` | PASS | 549045 | rejected_mem=true rejected_file=true no_corrupt_out=true |
| `134_fastcdc_repeated_blocks_intra_file_dedup` | `fastcdc` | PASS | 590780 | total_chunks=15 unique_chunks=9 intra_dedup_chunks=6 lossless=true |
| `135_fastcdc_custom_config_and_invalid_config_rejection` | `fastcdc` | PASS | 10220 | custom_chunks=13 invalid_rejected=(true,true,true,true) |
| `136_fastcdc_update_rebind_and_obsolete_chunk_gc` | `fastcdc` | PASS | 1667697 | rebind_v3_dedup_chunks=10 gc_reclaimed_blobs=4 v3_exact=true |
| `137_unicode_nfc_nfd_latin_diacritics_roundtrip` | `unicode-normalization` | PASS | 2429 | verified 8 Latin/Vietnamese/Greek/Cyrillic NFC<->NFD pairs |
| `138_unicode_nfc_nfd_hangul_and_japanese_kana` | `unicode-normalization` | PASS | 714 | verified 3 Hangul & Japanese Kana NFC<->NFD pairs |
| `139_unicode_policy_detects_nfc_nfd_file_and_dir_collisions` | `unicode-normalization` | PASS | 342 | unicode_collisions=2 case_collisions=1 |
| `140_unicode_macos_nfd_vs_windows_nfc_zero_pingpong` | `unicode-normalization` | PASS | 1582 | cycles=10 total_pingpong_actions=0 |
| `141_unicode_macos_nfd_edit_propagates_to_nfc_without_rename` | `unicode-normalization` | PASS | 405 | local_nfd_upload_ok=true remote_nfc_download_ok=true |
| `142_unicode_macos_nfd_vs_windows_nfc_divergent_edit_conflict` | `unicode-normalization` | PASS | 445 | actions=[ResolveEditEditConflict { path: "notes/café.md", local_source_path: Some("notes/cafe\u{301}.md"), conflict_copy_path: "notes/café-macbook-conflict.md", local_hash: "qxh-mac", remote_hash: "qxh-win" }] |
| `143_unicode_two_distinct_local_nfc_nfd_files_preserved_safely` | `unicode-normalization` | PASS | 519 | preserved_nfd=true winner_upload=true actions=2 |
| `144_unicode_live_two_client_macos_nfd_windows_nfc_no_pingpong` | `unicode-normalization` | PASS | 948149 | win_v1=true idle_actions=0 mac_v2=true win_v3=true final_idle=0 |
| `145_unicode_live_two_colliding_files_disk_sync_preservation` | `unicode-normalization` | PASS | 509198 | preserved='café-linux-a-unicode-conflict.txt' both_files_on_a=(true,true) both_files_on_b=(true,true) settled=true |
| `146_unicode_directory_collision_and_case_folding_combined` | `unicode-normalization` | PASS | 684 | dir_unicode_collisions=1 preserved_nfd=true kept_nfc=true |
| `147_accounts_toml_parsing_and_validation` | `multi-account` | PASS | 354 | accounts=2 roundtrip_eq=true isolation_rejects=(true,true,true,true) |
| `148_multi_account_isolated_dbs_tokens_roots_live` | `multi-account` | PASS | 556737 | succeeded=3/3 dbs_isolated=true deterministic_order=true |
| `149_multi_account_fault_isolation_bad_creds_0644` | `multi-account` | PASS | 433311 | succeeded=2 failed=1 siblings_ok=(true,true) no_secret_leak=true |
| `150_multi_account_selective_conflict_policies` | `multi-account` | PASS | 568756 | local_won=true remote_won=true both_kept=true auto_resolved_all=true |
| `151_multi_account_selective_bandwidth_policies` | `multi-account` | PASS | 873622 | throttled_ms=869 unlimited_ms=355 |
| `152_multi_account_unified_status_all_json` | `multi-account` | PASS | 660159 | accounts=3 healthy=2 unhealthy=1 conflicts=1 hydrated_B=54 cloud_only_B=39 |
| `153_multi_account_shared_cas_and_fastcdc_dedup` | `multi-account` | PASS | 1668602 | sync_all_ok=true cdc_reused=6/7 (85.7%) |
| `154_cli_sync_all_status_all_and_cdc_e2e` | `cli` | PASS | 1367786 | sync_all=true status_all=true validate_unicode=true cdc_cli=true |
| `155_scale_100000_files_three_way_plan_and_mass_delete` | `scale` | PASS | 6030461 | files=100000 actions=1300 build=779ms plan=2998ms guard=64ms breaker_tripped=true |
| `156_pass8_randomized_cdc_unicode_multi_account_invariants` | `governance` | PASS | 3543974 | accounts=3 idempotent_cycle2_actions=0 cdc_reuse=96.4% all_healthy=true |
