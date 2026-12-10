# Parity Scoreboard — onedrive-rs

Upstream target: `Microsoft OneDrive Desktop Sync Client`

**Recorded Corpus Score:** `216/216` (100.0%)

| Case | Category | Status | Time (us) | Detail |
|---|---|---|---:|---|
| `01_clean_bidirectional_sync` | `sync-legacy` | PASS | 460 | actions=["upload:local_new.txt", "download:remote_new.txt"] |
| `02_edit_edit_conflict` | `sync-legacy` | PASS | 26 | actions=["conflict:budget.xlsx"] |
| `03_quickxorhash_vectors` | `quickxorhash` | PASS | 221 | verified 5 QuickXorHash vectors (single-shot + streaming) |
| `04_invalid_filename_chars_and_reserved` | `policy` | PASS | 469 | scanned=23 violations=22 collisions=0 |
| `05_utf16_path_limit_and_case_collisions` | `policy` | PASS | 194 | scanned=6 violations=1 collisions=2 |
| `06_rename_detection_hash_and_inode` | `rename-move` | PASS | 296 | actions=3 ignored=0 |
| `07_move_across_directories` | `rename-move` | PASS | 198 | actions=3 ignored=0 |
| `08_case_only_rename` | `rename-move` | PASS | 171 | actions=2 ignored=0 |
| `09_edit_edit_conflict_preservation` | `conflicts` | PASS | 217 | actions=2 ignored=0 |
| `10_edit_delete_conflict_protection` | `conflicts` | PASS | 171 | actions=4 ignored=0 |
| `11_ignore_rules_office_locks` | `ignore` | PASS | 202 | actions=2 ignored=4 |
| `12_cross_side_case_collision` | `conflicts` | PASS | 116 | actions=1 ignored=0 |
| `13_graph_delta_pagination_tombstones` | `graph-delta` | PASS | 326 | pages=3 nextLinks=2 active_files=2 |
| `14_chunked_upload_crash_resume` | `upload-session` | PASS | 186191 | total_chunks=4 crashed_after=2 resumed_chunks=2 qxh_ok=true |
| `15_multi_client_crash_convergence` | `crash-safety` | PASS | 6932 | converged=true no_loss=true idempotent=true crashes=2 recoveries=2 files=4 |
| `16_scale_5000_file_tree_plan` | `benchmark` | PASS | 234046 | files=5000 actions=135 (up=50, dl=50, ren=25, conf=10, ign=15) plan_ms=186 |
| `17_sqlite_wal_state_persistence` | `sqlite-wal` | PASS | 422853 | journal=wal items=3 delta_ok=true audit=1 |
| `18_sqlite_upload_session_crash_recovery` | `sqlite-wal` | PASS | 514182 | resumed_offset=983040 removed=true empty_after=true |
| `19_http_graph_delta_live_pagination` | `http-graph` | PASS | 5516 | init_pages=4 inc_pages=1 tombstones=1 active_files=3 |
| `20_http_graph_simple_upload_etag_412` | `http-graph` | PASS | 2628 | etag_changed=true rejected_412=true v2_intact=true |
| `21_http_graph_chunked_upload_live_resume` | `http-graph` | PASS | 1143619 | pre_crash_chunks=2 offset=655360 resumed_chunks=3 srv_chunks=5 qxh_ok=true |
| `22_http_graph_rate_limit_429_503_backoff` | `http-graph` | PASS | 17254 | retries=3 (429=2, 503=1) retry_after_ok=true |
| `23_http_graph_rename_move_delete` | `http-graph` | PASS | 5256 | id_preserved=true moved_ok=true tombstones=1 |
| `24_http_graph_download_qxh_atomic` | `http-graph` | PASS | 20307 | rejected_corrupt=true intact_on_err=true v2_ok=true |
| `25_two_client_disk_unicode_binary_sync` | `live-disk-sync` | PASS | 2161708 | files=6 chunks=4 delta_pages_b=5 qxh_ok=true idempotent=true |
| `26_two_client_disk_edit_edit_conflict` | `live-disk-sync` | PASS | 1060622 | converged=true conflict_copy=true zero_loss=true idempotent=true |
| `27_files_on_demand_placeholder_lifecycle` | `placeholders` | PASS | 964538 | no_delete=true meta_refresh=true hydrate_v2=true pin_guard=true |
| `28_onedriveignore_disk_live_sync` | `live-disk-sync` | PASS | 804955 | synced=2 filtered=4 |
| `29_watch_atomic_save_coalescing` | `watch-daemon` | PASS | 302 | raw_events=12 coalesced=2 (zero_tmp=true) |
| `30_watch_daemon_live_http_sync` | `watch-daemon` | PASS | 586699 | cycles=2 target_uploads=1 zero_tmp=true remote_pulled=true |
| `31_selective_sync_nested_and_negation` | `selective-sync` | PASS | 384 | verified 10 selective-sync rules |
| `32_selective_sync_toggle_no_remote_delete` | `selective-sync` | PASS | 595184 | evicted=3 remote_deletes=0 remote_files=3 restored=2 |
| `33_delta_410_gone_resync_recovery` | `resync-410` | PASS | 600624 | recovered=true silent_del=true dirty_kept=true conflict=true converged=true |
| `34_delta_resync_required_error_code` | `resync-410` | PASS | 506317 | status=400 recovered=true pages=4 converged=true |
| `35_security_malicious_graph_path_traversal` | `security` | PASS | 356041 | rejected=6/6 live_http_rejected=true |
| `36_security_cyclic_parent_reference_graph` | `security` | PASS | 149 | self_cycle_rejected=true multi_cycle_rejected=true |
| `37_security_symlink_escape_and_special_files` | `security` | PASS | 329486 | uploaded=1 skipped_specials=4 no_secret_leak=true |
| `38_security_executable_bit_preservation` | `security` | PASS | 964769 | v2_ok=true exec_after_update=true exec_after_hydrate=true |
| `39_partial_download_and_desktop_ini_ignores` | `ignore` | PASS | 828993 | synced=2 filtered=6 |
| `40_scale_10000_file_disk_sqlite_benchmark` | `benchmark` | PASS | 1834880 | files=10000 actions=135 scan=220ms db_write=828ms db_read=57ms plan=298ms total=1403ms |
| `41_fod_cloud_only_sync_and_hydrate` | `files-on-demand` | PASS | 523196 | cloud_only_created=3 zero_deletes=true hydrated_ok=true others_cloud_only=true |
| `42_fod_lru_dehydration_budget` | `files-on-demand` | PASS | 628735 | before=16384 after=6144 freed=10240 evicted=3 remote_intact=true |
| `43_fod_lru_dirty_and_pinned_protection` | `files-on-demand` | PASS | 408051 | evicted=2 skipped_dirty=1 skipped_pinned=1 intact=true |
| `44_fod_hydrate_corrupted_stream_rejection` | `files-on-demand` | PASS | 370945 | rejected=true stayed_cloud_only=true retry_ok=true |
| `45_multi_drive_personal_and_sharepoint_isolation` | `multi-drive` | PASS | 936348 | drives=3 unique_delta_links=3 isolated=true idempotent=true |
| `46_multi_drive_sharepoint_discovery_and_sync_list` | `multi-drive` | PASS | 541761 | discovered=2 drive_a_filtered=true drive_b_filtered=true |
| `47_multi_drive_sqlite_v2_to_v3_migration` | `multi-drive` | PASS | 517469 | v8_ok=true preserved=2 isolated=true |
| `48_range_download_crash_resume` | `transfer-engine` | PASS | 570779 | part_offset=73728 resumed=1 range_reqs=1 bytes=196608 |
| `49_range_download_etag_mutation_restart` | `transfer-engine` | PASS | 87472 | 412_count=1 etag_restarted=true v2_len=147456 exact_match=true |
| `50_bandwidth_token_bucket_pacing` | `transfer-engine` | PASS | 17373 | virtual_ok=true upload_bytes=32768 download_bytes=32768 |
| `51_oauth2_401_single_flight_refresh` | `oauth2` | PASS | 52147 | workers=6 server_refreshes=1 coalesced=5 retry_401=6 persisted_0600=true |
| `52_oauth2_zero_token_leak_redaction` | `oauth2` | PASS | 270535 | checked_surfaces=8 zero_leaks=true |
| `53_oauth2_credential_store_0600_permissions` | `oauth2` | PASS | 6514 | roundtrip=true mode_0600=true insecure_0644_rejected=true |
| `54_concurrent_transfer_pool_multi_file_sync` | `transfer-engine` | PASS | 1245681 | files=24 up_concurrent=24 down_concurrent=24 order_ok=true |
| `55_cli_hydrate_dehydrate_multi_drive_live` | `cli` | PASS | 571353 | cloud_only=true hydrated=true dehydrated=true |
| `56_adversarial_crash_race_2000_invariants` | `crash-safety` | PASS | 4462922 | rounds=8 oauth_refreshes=4 audit_clean=true invariants=true |
| `57_three_client_chaos_convergence` | `chaos-convergence` | PASS | 4119624 | converged=true zero_loss=true idempotent=true resync_410=true/true files=6 |
| `58_three_client_chunked_crash_412_race` | `chaos-convergence` | PASS | 17678837 | up_resumed=1 dl_resumed=1 resync_410=true converged=true zero_loss=true |
| `59_conflict_resolve_keep_local` | `conflict-cli` | PASS | 2089534 | strategy=keep-local before_conflicts=1 after_conflicts=0 files=1 converged=true |
| `60_conflict_resolve_keep_remote` | `conflict-cli` | PASS | 21350378 | strategy=keep-remote before_conflicts=1 after_conflicts=0 files=1 converged=true |
| `61_conflict_resolve_keep_both` | `conflict-cli` | PASS | 32407396 | strategy=keep-both before_conflicts=1 after_conflicts=0 files=2 converged=true |
| `62_vault_aes256gcm_nist_and_hmac_vectors` | `encrypted-vault` | PASS | 336592 | gcm_vectors=3 hmac_vectors=2 paths_ok=true stream_ok=true |
| `63_vault_two_client_zero_knowledge_sync` | `encrypted-vault` | PASS | 2592287 | zero_knowledge=true converged=true idempotent=true files=3 |
| `64_vault_tamper_detection_rejection` | `encrypted-vault` | PASS | 1403818 | tamper_modes_rejected=3/3 local_intact=true clean_recovery=true |
| `65_vault_key_rotation_live_reencrypt` | `encrypted-vault` | PASS | 5309045 | reencrypted=2 old_deleted=2 paths_rotated=true converged=true |
| `66_vault_zero_key_leak_redaction` | `encrypted-vault` | PASS | 594352 | no_hex_leak=true no_pass_leak=true redacted_marker=true |
| `67_observability_status_json_multi_drive` | `observability` | PASS | 629846 | drives=2 me_ok=true (hydrated=46B) sp_ok=true (cloud_only=104B) |
| `68_observability_doctor_integrity_and_orphan_part` | `observability` | PASS | 311891 | integrity=true orphans_removed=3 stale_dl_removed=1 broken_symlinks=1 policy_violations=1 active_part_kept=true |
| `69_observability_prometheus_metrics_exposition` | `observability` | PASS | 542736 | http_endpoints_ok=true required_metrics_ok=true count=7 |
| `70_cli_conflicts_resolve_status_doctor_metrics_live` | `cli` | PASS | 1613917 | vault_ok=true conflict=true resolved=true status=true doctor=true metrics=true |
| `71_vault_three_client_conflict_and_rename` | `encrypted-vault` | PASS | 3616125 | converged=true zero_loss=true zero_leak=true files=4 |
| `72_scale_20000_file_disk_sqlite_benchmark` | `benchmark` | PASS | 6088624 | files=20000 actions=270 scan=1030ms db_write=2637ms db_read=205ms plan=910ms total=4782ms |
| `73_vfs_lookup_getattr_readdir_projection` | `vfs-posix` | PASS | 524176 | projected=7 root_children=["archive", "docs", "notes.txt"] cloud_only_gets=0 errnos_ok=true |
| `74_vfs_read_transparent_ondemand_hydration` | `vfs-posix` | PASS | 575290 | cloud_only=true slice_ok=true gets_1st=1 gets_2nd=1 hydrated=true |
| `75_vfs_create_write_truncate_writeback_roundtrip` | `vfs-posix` | PASS | 876266 | mkdirs=1 uploaded=1 server_ok=true client_b_ok=true |
| `76_vfs_rename_move_and_subtree_updates` | `vfs-posix` | PASS | 805879 | id_preserved=true cycle_einval=true renamed_ops=3 subtree_ok=true |
| `77_vfs_unlink_mkdir_rmdir_enotempty_eisdir` | `vfs-posix` | PASS | 1532757 | enotempty=true eisdir=true enotdir=true deleted=2 server_empty=true |
| `78_vfs_errno_illegal_onedrive_names_einval` | `vfs-posix` | PASS | 545240 | rejected_einval=9/9 |
| `79_vfs_case_insensitive_eexist_and_lookup` | `vfs-posix` | PASS | 463602 | file_eexist=true dir_eexist=true case_lookup_ok=true |
| `80_vfs_dirty_writeback_survives_remote_delta_refresh` | `vfs-posix` | PASS | 513775 | dirty_preserved=1 remote_new_ok=true uploaded_ok=true |
| `81_vfs_concurrent_multithreaded_readers_and_writers` | `vfs-posix` | PASS | 1918287 | workers=6 all_ok=true uploaded=6 server_match=true |
| `82_vfs_dehydrate_and_rehydrate_cycle` | `vfs-posix` | PASS | 710486 | dehydrated=true rehydrated_ok=true dirty_refused=true gets=2 |
| `83_vfs_encrypted_vault_transparent_read_write` | `vfs-vault` | PASS | 52550898 | zero_knowledge=true decrypted_ok=true |
| `84_vfs_sqlite_wal_restart_persistence` | `vfs-posix` | PASS | 678550 | ino_preserved=true dirty_restored_ok=true flushed_after_restart=true |
| `85_cas_dual_hash_qxh_sha256_dedup_basics` | `cas-dedup` | PASS | 544233 | unique_blobs=2 refs=3 rc_a=2 savings=38.7% verified=2 |
| `86_cas_cross_drive_personal_and_sharepoint_savings` | `cas-dedup` | PASS | 2486227 | drives=3 refs=24 unique_blobs=8 logical=98304B physical=32768B savings=66.7% |
| `87_cas_copy_on_write_edit_isolation` | `cas-dedup` | PASS | 566592 | cow_isolated=true orig_rc=1 edited_rc=1 |
| `88_cas_gc_refcount_zero_and_orphan_safety` | `cas-dedup` | PASS | 424069 | blobs_removed=1 orphans_removed=1 reclaimed=55B live_intact=true |
| `89_cas_bitrot_corruption_detection` | `cas-dedup` | PASS | 348093 | read_rejected=true verify_flagged=true |
| `90_vfs_cas_dedup_cow_write_and_gc` | `cas-dedup` | PASS | 743750 | dedup_1blob=true b_intact=true gc_removed=1 gc_live=1 |
| `91_shared_with_me_discovery_and_permissions` | `shared-with-me` | PASS | 457998 | discovered=2 ro_ok=true rw_ok=true |
| `92_shared_with_me_readonly_vfs_eacces_enforcement` | `shared-with-me` | PASS | 1295773 | read_ok=true all_7_eacces=true owner_intact=true |
| `93_shared_with_me_readwrite_vfs_roundtrip` | `shared-with-me` | PASS | 549743 | uploaded=2 updated_ok=true created_ok=true |
| `94_shared_with_me_disk_sync_ro_and_rw_mounts` | `shared-with-me` | PASS | 499234 | dl=2 ro_blocked=1 rw_up=1 ro_intact=true rw_updated=true |
| `95_shared_with_me_folder_tree_and_cas_dedup` | `shared-with-me` | PASS | 732971 | dedup_hits=5 unique_blobs=5 refs=10 savings=50.0% |
| `96_office_423_locked_upload_deferral_no_conflict_storm` | `office-423-lock` | PASS | 561851 | deferred=1 conflicts=0 local_intact=true unlocked_ok=true 423_count=1 |
| `97_office_423_locked_unlock_convergence` | `office-423-lock` | PASS | 1093038 | locked_retries=3 recovered=1 conflicts=0 converged=true |
| `98_office_423_locked_rename_and_delete_deferral` | `office-423-lock` | PASS | 554989 | deferred=2 recovered=2 renamed_ok=true deleted_ok=true |
| `99_office_423_locked_unlock_then_412_coauthor_merge` | `office-423-lock` | PASS | 671473 | deferred=1 files_after=2 coauthor_kept=true local_kept=true |
| `100_vfs_423_locked_writeback_deferral_and_recovery` | `office-423-lock` | PASS | 434067 | deferred=1 dirty_intact=true uploaded_after_unlock=1 server_ok=true |
| `101_cli_cas_shared_locked_and_v4_to_v5_migration` | `cli` | PASS | 830154 | v8_ok=true cas_ok=true gc_ok=true shared_ok=true locked_ok=true |
| `102_vfs_randomized_posix_model_equivalence` | `vfs-posix` | PASS | 2125093 | ops=150 files=6 dirs=2 model_match=true readdir_match=true qxh_ok=true |
| `103_mass_delete_breaker_trips_local_wipe` | `mass-delete-safety` | PASS | 528977 | tripped=true remote_del_reqs=0 remote_intact=true audit=true |
| `104_mass_delete_breaker_trips_remote_wipe` | `mass-delete-safety` | PASS | 627729 | tripped=true all_local_intact=true audit=true |
| `105_mass_delete_breaker_min_threshold_and_boundary` | `mass-delete-safety` | PASS | 664 | below_min_ok=true exact_20pct_ok=true over_30pct_tripped=true |
| `106_mass_delete_breaker_allow_override` | `mass-delete-safety` | PASS | 763332 | tripped_first=true override_used=true remote_remaining=5 audit_override=true |
| `107_mass_delete_breaker_dry_run_preview` | `mass-delete-safety` | PASS | 515992 | dry_run_alert=true zero_mutations=true |
| `108_trash_list_and_restore_original_path` | `recycle-bin` | PASS | 1030931 | listed=true restored='reports/q4-summary.md' disambiguated=false b_converged=true trash_empty=true |
| `109_trash_restore_collision_disambiguation` | `recycle-bin` | PASS | 706623 | r1='docs/budget-restored.xlsx' r2='docs/budget-restored-2.xlsx' occupant_intact=true |
| `110_trash_restore_missing_parent_dir` | `recycle-bin` | PASS | 645382 | restored='archive/2026/q1.csv' parent_recreated=true remote_ok=true |
| `111_trash_restore_vault_encrypted_item` | `recycle-bin` | PASS | 652785 | decrypted_ok=true zero_knowledge=true |
| `112_versions_list_multi_revision_order` | `version-history` | PASS | 625246 | versions=["3.0", "2.0", "1.0"] downloads_ok=true latest_intact=true |
| `113_versions_restore_point_in_time_and_convergence` | `version-history` | PASS | 1097130 | restored_v=1.0 history_len=4 a_ok=true b_ok=true |
| `114_versions_restore_dirty_local_backup_protection` | `version-history` | PASS | 641133 | backup=Some("docs/contract-laptop-pre-restore.txt") backup_bytes_ok=true restored_v1_ok=true audit=true |
| `115_versions_restore_423_locked_graceful_error` | `version-history` | PASS | 535484 | locked_err=true dirty_untouched=true |
| `116_versions_download_and_restore_encrypted_vault` | `version-history` | PASS | 567575 | dl_v1_ok=true restored_ok=true zero_knowledge=true |
| `117_scrub_clean_hydrated_and_cloud_only_skip` | `integrity-scrub` | PASS | 477355 | scanned=2 ok=2 cloud_only_skipped=2 remote_checked=2 |
| `118_scrub_bitrot_detection_and_auto_repair` | `integrity-scrub` | PASS | 470531 | detected_bitrot=true repaired=true post_clean=true |
| `119_scrub_truncated_and_missing_prevents_bad_upload` | `integrity-scrub` | PASS | 1064388 | repairs_applied=2 no_bad_uploads=true no_bad_deletes=true restored=true |
| `120_scrub_remote_drift_and_vault_integrity` | `integrity-scrub` | PASS | 574268 | vault_bitrot_repaired=true remote_drift_repaired=true healthy=true |
| `121_bandwidth_schedule_work_hours_vs_off_peak` | `bandwidth-schedule` | PASS | 103 | work=Some(262144)/Some(1048576) off_peak=None/None weekend=None/None |
| `122_bandwidth_schedule_overnight_midnight_wrap` | `bandwidth-schedule` | PASS | 85 | wrap_unlimited_ok=true day_throttled_ok=true invalid_rejected=true |
| `123_bandwidth_schedule_live_http_transfer_shaping` | `bandwidth-schedule` | PASS | 1617423 | peak_throttles=2 after_offpeak_throttles=2 bytes=655360 |
| `124_cli_mass_delete_trash_versions_scrub_v6_migration` | `cli` | PASS | 1811576 | v8_ok=true versions=true/true scrub=true/true breaker=true/true trash=true/true |
| `125_safety_governance_randomized_state_machine` | `governance` | PASS | 3657741 | steps=24 ver_restores=2 scrub_repairs=8 trash_restores=6 breaker_trips=6 final_clean=true |
| `126_scale_50000_files_three_way_plan_and_mass_delete` | `scale` | PASS | 5409559 | files=50000 actions=650 build=743ms plan=2976ms guard=25ms breaker_tripped=true |
| `127_fastcdc_chunk_size_bounds_and_determinism` | `fastcdc` | PASS | 221483 | verified 8 sizes (incl. 0-byte & boundaries), total_chunks=31 |
| `128_fastcdc_prepend_4kib_on_10mib_dedup_over_95pct` | `fastcdc` | PASS | 54060656 | size=10485760B chunks=136/137 reused (99.27% chunks, 99.55% bytes) lossless_qxh=true throughput=34.8 MiB/s |
| `129_fastcdc_middle_insert_and_delete_shift_invariance` | `fastcdc` | PASS | 16745734 | reused=58/60 (96.67% chunks, 96.98% bytes) lossless=true |
| `130_fastcdc_append_and_overwrite_delta_plan` | `fastcdc` | PASS | 15094686 | delta_reused=79/81 (97.53%) transfer_bytes=240827 total_bytes=6356992 |
| `131_fastcdc_streaming_file_roundtrip_and_reconstruct` | `fastcdc` | PASS | 5332049 | streamed=1572864B chunks=21 restored_exact=true |
| `132_fastcdc_cross_drive_chunk_dedup_and_gc_safety` | `fastcdc` | PASS | 6845920 | cross_drive_dedup_chunks=11 detached=13 gc_removed=3 surviving_exact=true |
| `133_fastcdc_corrupted_chunk_bitrot_rejection` | `fastcdc` | PASS | 1478478 | rejected_mem=true rejected_file=true no_corrupt_out=true |
| `134_fastcdc_repeated_blocks_intra_file_dedup` | `fastcdc` | PASS | 2114970 | total_chunks=15 unique_chunks=9 intra_dedup_chunks=6 lossless=true |
| `135_fastcdc_custom_config_and_invalid_config_rejection` | `fastcdc` | PASS | 59981 | custom_chunks=13 invalid_rejected=(true,true,true,true) |
| `136_fastcdc_update_rebind_and_obsolete_chunk_gc` | `fastcdc` | PASS | 4635636 | rebind_v3_dedup_chunks=10 gc_reclaimed_blobs=4 v3_exact=true |
| `137_unicode_nfc_nfd_latin_diacritics_roundtrip` | `unicode-normalization` | PASS | 6962 | verified 8 Latin/Vietnamese/Greek/Cyrillic NFC<->NFD pairs |
| `138_unicode_nfc_nfd_hangul_and_japanese_kana` | `unicode-normalization` | PASS | 1285 | verified 3 Hangul & Japanese Kana NFC<->NFD pairs |
| `139_unicode_policy_detects_nfc_nfd_file_and_dir_collisions` | `unicode-normalization` | PASS | 825 | unicode_collisions=2 case_collisions=1 |
| `140_unicode_macos_nfd_vs_windows_nfc_zero_pingpong` | `unicode-normalization` | PASS | 3498 | cycles=10 total_pingpong_actions=0 |
| `141_unicode_macos_nfd_edit_propagates_to_nfc_without_rename` | `unicode-normalization` | PASS | 984 | local_nfd_upload_ok=true remote_nfc_download_ok=true |
| `142_unicode_macos_nfd_vs_windows_nfc_divergent_edit_conflict` | `unicode-normalization` | PASS | 1667 | actions=[ResolveEditEditConflict { path: "notes/café.md", local_source_path: Some("notes/cafe\u{301}.md"), conflict_copy_path: "notes/café-macbook-conflict.md", local_hash: "qxh-mac", remote_hash: "qxh-win" }] |
| `143_unicode_two_distinct_local_nfc_nfd_files_preserved_safely` | `unicode-normalization` | PASS | 1385 | preserved_nfd=true winner_upload=true actions=2 |
| `144_unicode_live_two_client_macos_nfd_windows_nfc_no_pingpong` | `unicode-normalization` | PASS | 1774936 | win_v1=true idle_actions=0 mac_v2=true win_v3=true final_idle=0 |
| `145_unicode_live_two_colliding_files_disk_sync_preservation` | `unicode-normalization` | PASS | 1052346 | preserved='café-linux-a-unicode-conflict.txt' both_files_on_a=(true,true) both_files_on_b=(true,true) settled=true |
| `146_unicode_directory_collision_and_case_folding_combined` | `unicode-normalization` | PASS | 1291 | dir_unicode_collisions=1 preserved_nfd=true kept_nfc=true |
| `147_accounts_toml_parsing_and_validation` | `multi-account` | PASS | 3860 | accounts=2 roundtrip_eq=true isolation_rejects=(true,true,true,true) |
| `148_multi_account_isolated_dbs_tokens_roots_live` | `multi-account` | PASS | 1018924 | succeeded=3/3 dbs_isolated=true deterministic_order=true |
| `149_multi_account_fault_isolation_bad_creds_0644` | `multi-account` | PASS | 744312 | succeeded=2 failed=1 siblings_ok=(true,true) no_secret_leak=true |
| `150_multi_account_selective_conflict_policies` | `multi-account` | PASS | 974487 | local_won=true remote_won=true both_kept=true auto_resolved_all=true |
| `151_multi_account_selective_bandwidth_policies` | `multi-account` | PASS | 1280590 | throttled_ms=1271 unlimited_ms=731 |
| `152_multi_account_unified_status_all_json` | `multi-account` | PASS | 2508603 | accounts=3 healthy=2 unhealthy=1 conflicts=1 hydrated_B=54 cloud_only_B=39 |
| `153_multi_account_shared_cas_and_fastcdc_dedup` | `multi-account` | PASS | 3220979 | sync_all_ok=true cdc_reused=6/7 (85.7%) |
| `154_cli_sync_all_status_all_and_cdc_e2e` | `cli` | PASS | 3379081 | sync_all=true status_all=true validate_unicode=true cdc_cli=true |
| `155_scale_100000_files_three_way_plan_and_mass_delete` | `scale` | PASS | 13772415 | files=100000 actions=1300 build=1627ms plan=6557ms guard=116ms breaker_tripped=true |
| `156_pass8_randomized_cdc_unicode_multi_account_invariants` | `governance` | PASS | 11045395 | accounts=3 idempotent_cycle2_actions=0 cdc_reuse=96.4% all_healthy=true |
| `157_semantic_merge_json_non_overlapping_nested` | `conflict-merge` | PASS | 1491 | format=json det=true eq=true qxh=true local_edits=3 remote_edits=3 converged=1 |
| `158_semantic_merge_json_overlapping_conflict_reported` | `conflict-merge` | PASS | 154 | conflicts=["/app/theme", "/keep_or_drop"] expected=["/app/theme", "/keep_or_drop"] |
| `159_semantic_merge_csv_primary_key_rfc4180_merge` | `conflict-merge` | PASS | 384 | rows=4 count_ok=true cells_ok=true deleted_ok=true local=4 remote=3 |
| `160_semantic_merge_csv_overlapping_cell_and_delete_conflict` | `conflict-merge` | PASS | 101 | conflicts=["row[id=1].status", "row[id=2]"] expected=["row[id=1].status", "row[id=2]"] |
| `161_semantic_merge_markdown_lcs_non_overlapping` | `conflict-merge` | PASS | 128 | eq=true local_hunks=2 remote_hunks=1 converged=0 |
| `162_semantic_merge_markdown_overlapping_conflict_reported` | `conflict-merge` | PASS | 74 | conflicts=1 locs=["lines 3..3"] |
| `163_live_disk_sync_semantic_merge_zero_conflict_spam` | `conflict-merge` | PASS | 2351901 | semantic_merges=3 zero_spam=true json=true csv=true md=true |
| `164_live_disk_sync_semantic_conflict_fallback_preserves_copy` | `conflict-merge` | PASS | 3276708 | semantic_merges=0 conflict_copy=true active_conflicts=1 |
| `165_office_lock_file_deferral_word_excel_ppt_libreoffice` | `conflict-merge` | PASS | 753 | pairs=true tmp=true active=true deferred=6 zero_uploads=true |
| `166_live_office_lock_grace_deferral_and_post_unlock_sync` | `conflict-merge` | PASS | 937931 | deferred_ok=true unlocked_ok=true |
| `167_migrate_mirror_to_ondemand_fastcdc_cas_stubs` | `migration` | PASS | 1364818 | dehydrated=2 reclaimed=49152B chunks=0 remote_deletes=0 |
| `168_migrate_mirror_to_ondemand_pin_folders_preserved` | `migration` | PASS | 2699494 | pinned=2 dehydrated=1 states_ok=true |
| `169_migrate_mirror_to_ondemand_max_cache_lru_eviction` | `migration` | PASS | 1051635 | evicted_lru=2 dehydrated=["a_oldest.bin", "b_middle.bin"] |
| `170_migrate_mirror_to_ondemand_dirty_files_never_evicted` | `migration` | PASS | 679305 | skipped_dirty=["dirty.txt"] dehydrated=["clean.txt"] |
| `171_migrate_ondemand_to_mirror_fastcdc_hash_verified` | `migration` | PASS | 3308803 | hydrated=2 (cas=1, remote=1) verified=2 |
| `172_migrate_mirror_to_ondemand_crash_recovery_replay` | `migration` | PASS | 828693 | crashed=true resumed=true replayed=2 done=true |
| `173_migrate_ondemand_to_mirror_crash_recovery_replay` | `migration` | PASS | 1027805 | crashed=true resumed=true replayed=2 all_exact=true |
| `174_migrate_roundtrip_mirror_ondemand_mirror_bit_exact` | `migration` | PASS | 3476572 | sha_eq=true qxh_eq=true exec_ok=true |
| `175_migrate_ondemand_to_mirror_tampered_cas_rejected` | `migration` | PASS | 475093 | rejected=true target_clean=true |
| `176_sharepoint_multi_library_org_binding_and_isolation` | `sharepoint-governance` | PASS | 599237 | libraries=2 overlap_rejected=true |
| `177_sharepoint_checkout_blocks_other_user_overwrite` | `sharepoint-governance` | PASS | 487044 | blocked=["spec.docx"] zero_puts=true remote_intact=true |
| `178_sharepoint_checkout_allows_same_user_upload_and_checkin` | `sharepoint-governance` | PASS | 549937 | mine_up=true blocked=true converged=true |
| `179_sharepoint_checkout_blocks_remote_delete_and_rename` | `sharepoint-governance` | PASS | 560774 | blocked=["locked_del.docx", "locked_ren.docx"] zero_deletes=true intact=true |
| `180_sharepoint_retention_label_blocks_delete_and_purge` | `sharepoint-governance` | PASS | 3316592 | has_action=true zero_deletes=true remote_safe=true |
| `181_sharepoint_record_lock_blocks_overwrite_and_delete` | `sharepoint-governance` | PASS | 464447 | record_safe=true sibling_synced=true |
| `182_sharepoint_server_403_retention_race_protection` | `sharepoint-governance` | PASS | 773600 | retention_locked=["hold.pdf"] server_403_blocks=1 |
| `183_sharepoint_multi_library_mixed_governance_live` | `sharepoint-governance` | PASS | 1656370 | libs=3 ret=1 co=1 sem_merges=1 |
| `184_sharepoint_sqlite_v6_to_v7_non_destructive_migration` | `sharepoint-governance` | PASS | 424881 | v8_ok=true preserved=true v7_tables=true |
| `185_cli_migrate_mode_semantic_merge_sharepoint_e2e` | `cli` | PASS | 1181027 | sync=true fod=true mir=true merge=true sp=true |
| `186_pass9_combined_enterprise_governance_invariants` | `governance` | PASS | 4453 | merge_ok=true office_ok=true gov_ok=true |
| `187_crypt_overlay_chunked_aead_roundtrip_and_zero_plaintext` | `crypt-overlay` | PASS | 442738 | verified=16 chunked ODC1 Fixed+FastCDC roundtrips with zero plaintext leak |
| `188_crypt_overlay_deterministic_urlsafe_filenames` | `crypt-overlay` | PASS | 20790 | paths=4 url_safe=true case_collision_free=true |
| `189_crypt_overlay_wrong_passphrase_rejected` | `crypt-overlay` | PASS | 73158 | rejected=5 attempts=5 zero_leak=true |
| `190_crypt_overlay_tamper_single_bit_and_tag_rejected` | `crypt-overlay` | PASS | 1203384 | rejected all 34 single-bit flips across header/chunk/tag/trailer |
| `191_crypt_overlay_truncation_reorder_duplicate_pathswap_rejected` | `crypt-overlay` | PASS | 915714 | chunks=6 trunc=true/true/true reorder=true dup=true trail=true pathswap=true |
| `192_crypt_overlay_fastcdc_cas_dedup_and_qxh_verify` | `crypt-overlay` | PASS | 7945842 | dedup=83.63% (26/31 chunks) cas_zero_plaintext=true exact_roundtrip=true |
| `193_crypt_overlay_corrupt_cas_ciphertext_qxh_rejected` | `crypt-overlay` | PASS | 458107 | recon_rejected=true verify_failed=true failures=1 |
| `194_crypt_overlay_two_client_live_zero_knowledge_sync` | `crypt-overlay` | PASS | 1563018 | encrypted_remote_files=2 zero_leak=true client_b_converged=true |
| `195_crypt_overlay_multi_folder_scope_and_zero_key_leak` | `crypt-overlay` | PASS | 13517 | root_visible=true case_scope=true outside_plain=true zero_leak=true |
| `196_crypt_overlay_session_key_0600_and_lock_wipe` | `crypt-overlay` | PASS | 476076 | created=true mode_0600=true wiped_on_lock=true insecure_0644_rejected=true |
| `197_personal_vault_init_lock_unlock_state_machine` | `personal-vault` | PASS | 38906 | init_locked=true wrong_rej=true refused_locked=true roundtrip_ok=true |
| `198_personal_vault_inactivity_autolock_enforcement` | `personal-vault` | PASS | 19114 | timeout=300s before_ok=true autolock_refused=true reason_ok=true |
| `199_personal_vault_activity_heartbeat_extends_window` | `personal-vault` | PASS | 15468 | sliding_ops=true/true/true remaining_200s=true locked_after_idle=true |
| `200_personal_vault_locked_refuses_live_disk_sync` | `personal-vault` | PASS | 589164 | refused=true zero_uploaded_while_locked=true synced_after_unlock=true |
| `201_personal_vault_verify_clean_and_tampered_detection` | `personal-vault` | PASS | 627950 | clean=true locked_refused=true tamper_detected=true |
| `202_personal_vault_restart_persistence_and_clock_rollback_safety` | `personal-vault` | PASS | 347666 | rollback_safe=true expired_across_restart=true |
| `203_throttle_daytime_vs_offpeak_schedule_windows` | `bandwidth-throttle` | PASS | 82 | daytime_ok=true offpeak_ok=true weekend_ok=true |
| `204_throttle_midnight_wrap_and_burst_preservation` | `bandwidth-throttle` | PASS | 67 | wrap_ok=true burst_500ms_ok=true transitions=2 total_bytes=102400 |
| `205_throttle_pause_resume_persists_across_daemon_restart` | `bandwidth-throttle` | PASS | 573345 | paused_refused=true zero_sent=true synced_after_resume=true |
| `206_throttle_timed_pause_auto_resume_window` | `bandwidth-throttle` | PASS | 415244 | paused_before_expiry=true auto_resumed=true persisted=true |
| `207_throttle_live_http_upload_download_shaping` | `bandwidth-throttle` | PASS | 1750915 | throttled=1234ms events=1 offpeak=167ms total_up=262144B |
| `208_throttle_invalid_config_and_schedule_rejection` | `bandwidth-throttle` | PASS | 171 | bad_schedules_rejected=6/6 bad_burst_rejected=3/3 |
| `209_metrics_bytes_uploaded_and_downloaded_accuracy` | `prometheus-metrics` | PASS | 1187448 | uploaded=353000B downloaded=353000B expected=353000B |
| `210_metrics_conflicts_auto_merged_accuracy` | `prometheus-metrics` | PASS | 1400977 | conflicts_auto_merged_total=3 |
| `211_metrics_sharepoint_retention_blocked_accuracy` | `prometheus-metrics` | PASS | 332628 | sharepoint_retention_blocked_total=2 |
| `212_metrics_cas_dedup_ratio_accuracy` | `prometheus-metrics` | PASS | 1773565 | empty=0.00 1x=0.00 2x=0.50 3x=0.666667 fastcdc_2rev=0.4138 |
| `213_metrics_sync_errors_total_and_vault_throttle_gauges` | `prometheus-metrics` | PASS | 357681 | errors=true paused_1_to_0=true/true locked_1_to_0=true/true |
| `214_metrics_prometheus_http_endpoint_grammar_strict` | `prometheus-metrics` | PASS | 576922 | http_ok=true families=33 samples=33 required_ok=true |
| `215_sqlite_v7_to_v8_migration_and_cli_pass10_e2e` | `cli` | PASS | 2355990 | v8_ok=true cli_e2e_ok=true prom_ok=true |
| `216_pass10_combined_security_throttle_metrics_invariants` | `security-observability` | PASS | 2522367 | up=49362B merged=1 ret=1 cas_ratio=0.1640 errs=1 vault_locked=1 |
