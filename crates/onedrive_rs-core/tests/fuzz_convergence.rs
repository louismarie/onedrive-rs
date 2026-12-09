use onedrive_rs_core::{
    plan_sync, quickxorhash_base64, quickxorhash_bytes, validate_path, MockClient, MockGraphServer,
    PathViolationKind, QuickXorHash, SyncState, ONEDRIVE_MAX_PATH_UTF16,
};
use proptest::prelude::*;
use std::collections::{BTreeMap, BTreeSet};

fn microsoft_reference_quickxorhash(data: &[u8]) -> [u8; 20] {
    let mut cells = [0u64; 3];
    let mut shift_so_far: usize = 0;

    for &b in data {
        let vector_idx = shift_so_far / 64;
        let vector_off = shift_so_far % 64;
        let is_last = vector_idx == 2;
        let bits_in_cell = if is_last { 32 } else { 64 };

        if vector_off <= bits_in_cell - 8 {
            cells[vector_idx] ^= u64::from(b) << vector_off;
        } else {
            let next_idx = if is_last { 0 } else { vector_idx + 1 };
            let low = bits_in_cell - vector_off;
            cells[vector_idx] ^= u64::from(b) << vector_off;
            cells[next_idx] ^= u64::from(b) >> low;
        }
        shift_so_far = (shift_so_far + 11) % 160;
    }

    let mut out = [0u8; 20];
    out[0..8].copy_from_slice(&cells[0].to_le_bytes());
    out[8..16].copy_from_slice(&cells[1].to_le_bytes());
    out[16..20].copy_from_slice(&cells[2].to_le_bytes()[0..4]);

    let len_bytes = (data.len() as u64).to_le_bytes();
    for i in 0..8 {
        out[12 + i] ^= len_bytes[i];
    }
    out
}

#[derive(Debug, Clone)]
enum FuzzOp {
    WriteFile {
        client: u8,
        slot: u8,
        dir: u8,
        salt: u16,
    },
    DeleteFile {
        client: u8,
        slot: u8,
        dir: u8,
    },
    RenameOrMove {
        client: u8,
        from_slot: u8,
        from_dir: u8,
        to_slot: u8,
        to_dir: u8,
    },
    CaseOnlyRename {
        client: u8,
        slot: u8,
        dir: u8,
    },
    WriteIgnoredLock {
        client: u8,
        slot: u8,
    },
    SyncClean {
        client: u8,
        page_size: u8,
    },
    SyncCrash {
        client: u8,
        page_size: u8,
        crash_after: u8,
    },
}

fn slot_path(dir: u8, slot: u8, upper: bool) -> String {
    let base = match slot % 5 {
        0 => "alpha.txt",
        1 => "budget.xlsx",
        2 => "notes.md",
        3 => "spec.json",
        _ => "readme.txt",
    };
    let name = if upper {
        base.to_ascii_uppercase()
    } else {
        base.to_string()
    };
    match dir % 3 {
        0 => name,
        1 => format!("docs/{name}"),
        _ => format!("archive/{name}"),
    }
}

fn arb_fuzz_op() -> impl Strategy<Value = FuzzOp> {
    prop_oneof![
        4 => (0u8..2, 0u8..5, 0u8..3, any::<u16>()).prop_map(|(client, slot, dir, salt)| {
            FuzzOp::WriteFile { client, slot, dir, salt }
        }),
        2 => (0u8..2, 0u8..5, 0u8..3).prop_map(|(client, slot, dir)| {
            FuzzOp::DeleteFile { client, slot, dir }
        }),
        2 => (0u8..2, 0u8..5, 0u8..3, 0u8..5, 0u8..3).prop_map(
            |(client, from_slot, from_dir, to_slot, to_dir)| FuzzOp::RenameOrMove {
                client,
                from_slot,
                from_dir,
                to_slot,
                to_dir,
            }
        ),
        1 => (0u8..2, 0u8..5, 0u8..3).prop_map(|(client, slot, dir)| {
            FuzzOp::CaseOnlyRename { client, slot, dir }
        }),
        1 => (0u8..2, 0u8..4).prop_map(|(client, slot)| FuzzOp::WriteIgnoredLock { client, slot }),
        4 => (0u8..2, 1u8..4).prop_map(|(client, page_size)| FuzzOp::SyncClean {
            client,
            page_size,
        }),
        3 => (0u8..2, 1u8..4, 0u8..4).prop_map(|(client, page_size, crash_after)| {
            FuzzOp::SyncCrash {
                client,
                page_size,
                crash_after,
            }
        }),
    ]
}

fn find_local_case_folded(client: &MockClient, target_lower: &str) -> Option<String> {
    client
        .synced_files()
        .keys()
        .find(|p| p.to_lowercase() == target_lower)
        .cloned()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn quickxorhash_matches_microsoft_reference_and_streaming(
        data in prop::collection::vec(any::<u8>(), 0..1024),
        split_at in 0usize..1024
    ) {
        let fast = quickxorhash_bytes(&data);
        let reference = microsoft_reference_quickxorhash(&data);
        prop_assert_eq!(fast, reference);

        let cut = split_at.min(data.len());
        let mut h = QuickXorHash::new();
        h.update(&data[..cut]);
        h.update(&data[cut..]);
        prop_assert_eq!(h.finalize(), fast);
    }

    #[test]
    fn legacy_divergent_edits_never_delete_silently(
        b in "[a-z]{1,4}",
        l in "[a-z]{1,4}",
        r in "[a-z]{1,4}"
    ) {
        prop_assume!(l != b && r != b && l != r);
        let st = SyncState {
            baseline: BTreeMap::from([("f.txt".into(), b)]),
            local: BTreeMap::from([("f.txt".into(), l)]),
            remote: BTreeMap::from([("f.txt".into(), r)]),
        };
        prop_assert_eq!(plan_sync(&st), vec!["conflict:f.txt"]);
    }

    #[test]
    fn validator_never_panics_and_respects_utf16_limit(path in "\\PC{0,450}") {
        let issues = validate_path(&path);
        let utf16_len = path.encode_utf16().count();
        let has_too_long = issues
            .iter()
            .any(|v| matches!(v.violation, PathViolationKind::PathTooLong { .. }));
        prop_assert_eq!(has_too_long, utf16_len > ONEDRIVE_MAX_PATH_UTF16);
    }
}

fn run_multi_client_trace(ops: &[FuzzOp]) -> Result<(), TestCaseError> {
    let mut server = MockGraphServer::new();
    let mut clients = [MockClient::new("host-a"), MockClient::new("host-b")];

    // Causal oracle: tracks QuickXorHashes of user-written content that has NEVER
    // been explicitly overwritten or deleted by a client holding that exact version.
    let mut live_hashes: BTreeSet<String> = BTreeSet::new();
    let mut write_seq: u64 = 0;

    for op in ops {
        match *op {
            FuzzOp::WriteFile {
                client,
                slot,
                dir,
                salt,
            } => {
                let c = &mut clients[usize::from(client % 2)];
                let base_path = slot_path(dir, slot, false);
                // On OneDrive case-insensitive namespaces, avoid creating two sibling
                // case-colliding files on the same local client.
                let path =
                    find_local_case_folded(c, &base_path.to_lowercase()).unwrap_or(base_path);

                // If this client already holds a version at `path`, user intentionally supersedes it.
                if let Some(prev_bytes) = c.synced_files().get(&path) {
                    let prev_hash = quickxorhash_base64(prev_bytes);
                    live_hashes.remove(&prev_hash);
                }

                write_seq += 1;
                let payload = format!("c{client}-seq{write_seq}-salt{salt}").into_bytes();
                let new_hash = quickxorhash_base64(&payload);
                c.write_file(&path, payload);
                live_hashes.insert(new_hash);
            }
            FuzzOp::DeleteFile { client, slot, dir } => {
                let c = &mut clients[usize::from(client % 2)];
                let target_lower = slot_path(dir, slot, false).to_lowercase();
                if let Some(existing_path) = find_local_case_folded(c, &target_lower) {
                    if let Some(prev_bytes) = c.synced_files().get(&existing_path) {
                        let prev_hash = quickxorhash_base64(prev_bytes);
                        live_hashes.remove(&prev_hash);
                    }
                    c.delete_path(&existing_path);
                }
            }
            FuzzOp::RenameOrMove {
                client,
                from_slot,
                from_dir,
                to_slot,
                to_dir,
            } => {
                let c = &mut clients[usize::from(client % 2)];
                let from_lower = slot_path(from_dir, from_slot, false).to_lowercase();
                let to_path = slot_path(to_dir, to_slot, false);
                let to_lower = to_path.to_lowercase();
                if from_lower == to_lower {
                    continue;
                }
                if let Some(actual_from) = find_local_case_folded(c, &from_lower) {
                    // Avoid local case-collision on target
                    if let Some(existing_to) = find_local_case_folded(c, &to_lower) {
                        if let Some(prev_bytes) = c.synced_files().get(&existing_to) {
                            live_hashes.remove(&quickxorhash_base64(prev_bytes));
                        }
                        c.delete_path(&existing_to);
                    }
                    c.rename_or_move(&actual_from, &to_path);
                }
            }
            FuzzOp::CaseOnlyRename { client, slot, dir } => {
                let c = &mut clients[usize::from(client % 2)];
                let lower_path = slot_path(dir, slot, false);
                let upper_path = slot_path(dir, slot, true);
                if let Some(actual) = find_local_case_folded(c, &lower_path.to_lowercase()) {
                    let flipped = if actual == lower_path {
                        upper_path
                    } else {
                        lower_path
                    };
                    c.rename_or_move(&actual, &flipped);
                }
            }
            FuzzOp::WriteIgnoredLock { client, slot } => {
                let c = &mut clients[usize::from(client % 2)];
                let lock_path = format!("~$lock-{slot}.docx");
                c.write_file(&lock_path, b"office-temp-lock".to_vec());
            }
            FuzzOp::SyncClean { client, page_size } => {
                let c = &mut clients[usize::from(client % 2)];
                let res = c.sync_once(&mut server, usize::from(page_size), None);
                prop_assert!(res.is_ok(), "clean sync failed: {:?}", res.err());
            }
            FuzzOp::SyncCrash {
                client,
                page_size,
                crash_after,
            } => {
                let c = &mut clients[usize::from(client % 2)];
                let res = c.sync_once(
                    &mut server,
                    usize::from(page_size),
                    Some(usize::from(crash_after)),
                );
                prop_assert!(res.is_ok(), "crash sync failed: {:?}", res.err());
            }
        }
    }

    // Recovery & convergence rounds: A -> B -> A -> B
    for _ in 0..2 {
        for client in &mut clients {
            let res = client.sync_once(&mut server, 2, None);
            prop_assert!(res.is_ok(), "convergence sync failed: {:?}", res.err());
        }
    }

    // Invariant 1: Exact convergence across both clients and server
    let server_files = server.active_files();
    prop_assert_eq!(clients[0].synced_files(), server_files.clone());
    prop_assert_eq!(clients[1].synced_files(), server_files.clone());

    // Invariant 2: Zero silent data loss
    let converged_hashes: BTreeSet<String> = server_files
        .values()
        .map(|bytes| quickxorhash_base64(bytes))
        .collect();
    for required_hash in &live_hashes {
        prop_assert!(
            converged_hashes.contains(required_hash),
            "SILENT DATA LOSS detected! Missing hash {required_hash}; server keys: {:?}",
            server_files.keys().collect::<Vec<_>>()
        );
    }

    // Invariant 3: Ignored Office lock files never leaked to server
    for key in server_files.keys() {
        prop_assert!(!key.starts_with("~$"), "ignored lock file leaked: {key}");
    }

    // Invariant 4: Idempotency (no-op sync after convergence)
    for client in &mut clients {
        let noop = client
            .sync_once(&mut server, 2, None)
            .expect("idempotent sync");
        prop_assert!(
            noop.plan.is_empty(),
            "expected empty plan after convergence, got: {:?}",
            noop.plan.actions
        );
    }

    Ok(())
}

#[test]
fn regression_write_crash_rename_crash_preserves_edited_data() {
    let ops = vec![
        FuzzOp::WriteFile {
            client: 1,
            slot: 4,
            dir: 0,
            salt: 0,
        },
        FuzzOp::SyncCrash {
            client: 1,
            page_size: 1,
            crash_after: 1,
        },
        FuzzOp::WriteFile {
            client: 1,
            slot: 4,
            dir: 0,
            salt: 0,
        },
        FuzzOp::RenameOrMove {
            client: 1,
            from_slot: 4,
            from_dir: 0,
            to_slot: 0,
            to_dir: 0,
        },
        FuzzOp::SyncCrash {
            client: 1,
            page_size: 1,
            crash_after: 1,
        },
    ];
    run_multi_client_trace(&ops).expect("write-crash-rename-crash must never lose data");
}

#[test]
fn regression_remote_case_rename_with_local_edit_and_crash_preserves_edited_data() {
    // Symmetric bug check for RenameLocal: client 0 case-renames remotely while client 1 edits
    // locally, then client 1 crashes right after RenameLocal (before the follow-up Upload).
    let ops = vec![
        FuzzOp::WriteFile {
            client: 0,
            slot: 0,
            dir: 0,
            salt: 1,
        },
        FuzzOp::SyncClean {
            client: 0,
            page_size: 2,
        },
        FuzzOp::SyncClean {
            client: 1,
            page_size: 2,
        },
        FuzzOp::CaseOnlyRename {
            client: 0,
            slot: 0,
            dir: 0,
        },
        FuzzOp::SyncClean {
            client: 0,
            page_size: 2,
        },
        FuzzOp::WriteFile {
            client: 1,
            slot: 0,
            dir: 0,
            salt: 2,
        },
        FuzzOp::SyncCrash {
            client: 1,
            page_size: 1,
            crash_after: 1,
        },
    ];
    run_multi_client_trace(&ops)
        .expect("remote case-rename + local edit + crash must never lose data");
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1000))]

    /// Intensive 1,000-trace randomized two-client state-machine fuzzer proving:
    /// 1. Eventual convergence: `client_a == client_b == server` after recovery rounds.
    /// 2. Zero silent data loss: every user-written version not explicitly overwritten or
    ///    deleted by a client already holding that exact version survives in the converged tree.
    /// 3. Idempotency: clean sync after convergence produces zero actions.
    /// 4. Ignored Office lock files never leak to the remote server.
    #[test]
    fn multi_client_crash_fuzz_proves_convergence_and_zero_data_loss(
        ops in prop::collection::vec(arb_fuzz_op(), 4..18)
    ) {
        run_multi_client_trace(&ops)?;
    }
}
