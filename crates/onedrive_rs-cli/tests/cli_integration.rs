use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_onedrive-rs"))
}

fn temp_dir(name: &str) -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let idx = N.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "onedrive-rs-cli-test-{name}-{}-{idx}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).expect("create temp dir");
    p
}

#[test]
fn cli_hash_prints_official_quickxorhash() {
    let dir = temp_dir("hash");
    let file = dir.join("hello.txt");
    fs::write(&file, b"hello world").expect("write");

    let out = Command::new(bin())
        .args(["hash", file.to_str().expect("utf8")])
        .output()
        .expect("run hash");
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).expect("utf8");
    assert_eq!(stdout.trim(), "aCgDG9jwBhDc4Q1yawMZAAAAAAA=");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_validate_tree_reports_violations_and_collisions() {
    let dir = temp_dir("validate");
    fs::write(dir.join("CON.txt"), b"x").expect("write");
    fs::write(dir.join("Readme.md"), b"1").expect("write");
    fs::write(dir.join("README.md"), b"2").expect("write");

    let out = Command::new(bin())
        .args(["validate-tree", dir.to_str().expect("utf8"), "--json"])
        .output()
        .expect("run validate-tree");
    assert!(
        !out.status.success(),
        "expected exit code 1 on invalid tree"
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid json");
    assert!(!json["violations"].as_array().expect("arr").is_empty());
    assert!(!json["case_collisions"].as_array().expect("arr").is_empty());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_sync_dry_run_and_apply_json() {
    let dir = temp_dir("sync");
    let local = dir.join("local");
    let remote = dir.join("remote");
    fs::create_dir_all(&local).expect("mkdir");
    fs::create_dir_all(&remote).expect("mkdir");

    fs::write(local.join("a.txt"), b"local-a").expect("write");
    fs::write(remote.join("b.txt"), b"remote-b").expect("write");

    let dry = Command::new(bin())
        .args([
            "sync",
            "--local",
            local.to_str().expect("utf8"),
            "--mock-remote",
            remote.to_str().expect("utf8"),
            "--dry-run",
            "--json",
        ])
        .output()
        .expect("run dry-run");
    assert!(dry.status.success());
    let dry_json: serde_json::Value = serde_json::from_slice(&dry.stdout).expect("json");
    assert_eq!(dry_json["dry_run"], true);
    assert_eq!(
        dry_json["plan"]["actions"].as_array().expect("arr").len(),
        2
    );
    assert!(!remote.join("a.txt").exists());

    let apply = Command::new(bin())
        .args([
            "sync",
            "--local",
            local.to_str().expect("utf8"),
            "--mock-remote",
            remote.to_str().expect("utf8"),
            "--json",
        ])
        .output()
        .expect("run apply");
    assert!(apply.status.success());
    let apply_json: serde_json::Value = serde_json::from_slice(&apply.stdout).expect("json");
    assert_eq!(apply_json["dry_run"], false);
    assert_eq!(apply_json["applied_actions"], 2);
    assert_eq!(fs::read(remote.join("a.txt")).expect("read"), b"local-a");
    assert_eq!(fs::read(local.join("b.txt")).expect("read"), b"remote-b");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_sync_exposes_graph_url_and_requires_target() {
    let help = Command::new(bin())
        .args(["sync", "--help"])
        .output()
        .expect("run sync --help");
    assert!(help.status.success());
    let help_text = String::from_utf8(help.stdout).expect("utf8");
    assert!(help_text.contains("--graph-url"));
    assert!(help_text.contains("--token"));
    assert!(help_text.contains("--db"));

    let dir = temp_dir("sync-no-target");
    let err = Command::new(bin())
        .args(["sync", "--local", dir.to_str().expect("utf8")])
        .output()
        .expect("run sync missing target");
    assert!(!err.status.success());
    let stderr = String::from_utf8(err.stderr).expect("utf8");
    assert!(stderr.contains("--mock-remote") && stderr.contains("--graph-url"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_watch_help_and_sync_list_filtering() {
    let help = Command::new(bin())
        .args(["watch", "--help"])
        .output()
        .expect("run watch --help");
    assert!(help.status.success());
    let help_text = String::from_utf8(help.stdout).expect("utf8");
    assert!(help_text.contains("--local"));
    assert!(help_text.contains("--graph-url"));
    assert!(help_text.contains("--debounce-ms"));
    assert!(help_text.contains("--poll-interval-ms"));
    assert!(help_text.contains("--sync-list"));
    assert!(help_text.contains("--max-cycles"));
    assert!(help_text.contains("--poll-fallback"));

    // Test `--sync-list` selective sync filtering on `onedrive-rs sync`
    let dir = temp_dir("sync-list-cli");
    let local = dir.join("local");
    let remote = dir.join("remote");
    fs::create_dir_all(local.join("Projects/Active")).expect("mkdir");
    fs::create_dir_all(local.join("Projects/Archive")).expect("mkdir");
    fs::create_dir_all(&remote).expect("mkdir");

    fs::write(local.join("Projects/Active/spec.md"), b"active").expect("write");
    fs::write(local.join("Projects/Active/draft.pdf"), b"pdf").expect("write");
    fs::write(local.join("Projects/Archive/old.txt"), b"archive").expect("write");
    let sl_path = dir.join("custom_sync_list");
    fs::write(&sl_path, "/Projects/Active/*\n!*.pdf\n").expect("write sync_list");

    let out = Command::new(bin())
        .args([
            "sync",
            "--local",
            local.to_str().expect("utf8"),
            "--mock-remote",
            remote.to_str().expect("utf8"),
            "--sync-list",
            sl_path.to_str().expect("utf8"),
            "--json",
        ])
        .output()
        .expect("run sync with sync-list");
    assert!(out.status.success());
    assert!(remote.join("Projects/Active/spec.md").is_file());
    assert!(!remote.join("Projects/Active/draft.pdf").exists());
    assert!(!remote.join("Projects/Archive/old.txt").exists());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_exposes_hydrate_dehydrate_bandwidth_and_multi_drive_flags() {
    let sync_help = Command::new(bin())
        .args(["sync", "--help"])
        .output()
        .expect("sync help");
    assert!(sync_help.status.success());
    let s_txt = String::from_utf8(sync_help.stdout).expect("utf8");
    for flag in [
        "--drive-id",
        "--site-id",
        "--files-on-demand",
        "--max-upload-bps",
        "--max-download-bps",
        "--max-concurrent",
        "--credentials",
    ] {
        assert!(s_txt.contains(flag), "missing sync flag {flag}");
    }

    let hyd_help = Command::new(bin())
        .args(["hydrate", "--help"])
        .output()
        .expect("hydrate help");
    assert!(hyd_help.status.success());
    let h_txt = String::from_utf8(hyd_help.stdout).expect("utf8");
    assert!(h_txt.contains("--local"));
    assert!(h_txt.contains("--graph-url"));
    assert!(h_txt.contains("--drive-id"));

    let deh_help = Command::new(bin())
        .args(["dehydrate", "--help"])
        .output()
        .expect("dehydrate help");
    assert!(deh_help.status.success());
    let d_txt = String::from_utf8(deh_help.stdout).expect("utf8");
    assert!(d_txt.contains("--max-cache-bytes"));
    assert!(d_txt.contains("--drive-id"));
}

#[test]
fn cli_exposes_vault_conflicts_resolve_status_doctor_and_metrics() {
    let sync_help = Command::new(bin())
        .args(["sync", "--help"])
        .output()
        .expect("sync help");
    assert!(sync_help.status.success());
    let s_txt = String::from_utf8(sync_help.stdout).expect("utf8");
    assert!(s_txt.contains("--vault-key"));
    assert!(s_txt.contains("--vault-folder"));

    let resolve_help = Command::new(bin())
        .args(["resolve", "--help"])
        .output()
        .expect("resolve help");
    assert!(resolve_help.status.success());
    let r_txt = String::from_utf8(resolve_help.stdout).expect("utf8");
    assert!(r_txt.contains("--strategy"));
    assert!(r_txt.contains("--vault-key"));

    let dir = temp_dir("obs-cli");
    fs::create_dir_all(&dir).expect("mkdir");
    fs::write(dir.join("stale.part"), b"orphan").expect("write orphan");

    // Initialize empty SQLite DB via `status --json`, clean orphan via `doctor --json`, and check `metrics` + `conflicts --json`
    let st = Command::new(bin())
        .args(["status", "--local", dir.to_str().expect("utf8"), "--json"])
        .output()
        .expect("status");
    assert!(st.status.success());
    let st_json: serde_json::Value = serde_json::from_slice(&st.stdout).expect("status json");
    assert_eq!(st_json["healthy"].as_bool(), Some(true));

    let cf = Command::new(bin())
        .args([
            "conflicts",
            "--local",
            dir.to_str().expect("utf8"),
            "--json",
        ])
        .output()
        .expect("conflicts");
    assert!(cf.status.success());
    let cf_json: serde_json::Value = serde_json::from_slice(&cf.stdout).expect("conflicts json");
    assert_eq!(cf_json.as_array().map(Vec::len), Some(0));

    let doc = Command::new(bin())
        .args(["doctor", "--local", dir.to_str().expect("utf8"), "--json"])
        .output()
        .expect("doctor");
    assert!(doc.status.success());
    let doc_json: serde_json::Value = serde_json::from_slice(&doc.stdout).expect("doctor json");
    assert_eq!(doc_json["sqlite_integrity_ok"].as_bool(), Some(true));
    assert_eq!(
        doc_json["orphan_part_files_removed"]
            .as_array()
            .map(Vec::len),
        Some(1)
    );
    assert!(!dir.join("stale.part").exists());

    let met = Command::new(bin())
        .args(["metrics", "--local", dir.to_str().expect("utf8")])
        .output()
        .expect("metrics");
    assert!(met.status.success());
    let m_txt = String::from_utf8(met.stdout).expect("utf8");
    assert!(m_txt.contains("onedrive_rs_up 1"));
    assert!(m_txt.contains("onedrive_rs_active_conflicts{drive_id=\"me\"} 0"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_exposes_mass_delete_trash_versions_scrub_and_bandwidth_schedule() {
    let sync_help = Command::new(bin())
        .args(["sync", "--help"])
        .output()
        .expect("sync help");
    assert!(sync_help.status.success());
    let s_txt = String::from_utf8(sync_help.stdout).expect("utf8");
    for flag in [
        "--max-delete-percent",
        "--mass-delete-min-files",
        "--allow-mass-delete",
        "--bandwidth-schedule",
    ] {
        assert!(s_txt.contains(flag), "missing sync flag {flag}");
    }

    let trash_help = Command::new(bin())
        .args(["trash", "--help"])
        .output()
        .expect("trash help");
    assert!(trash_help.status.success());
    let t_txt = String::from_utf8(trash_help.stdout).expect("utf8");
    assert!(t_txt.contains("list"));
    assert!(t_txt.contains("restore"));

    let ver_help = Command::new(bin())
        .args(["versions", "--help"])
        .output()
        .expect("versions help");
    assert!(ver_help.status.success());
    let v_txt = String::from_utf8(ver_help.stdout).expect("utf8");
    assert!(v_txt.contains("list"));
    assert!(v_txt.contains("download"));
    assert!(v_txt.contains("restore"));

    let dir = temp_dir("scrub-cli");
    fs::create_dir_all(&dir).expect("mkdir");
    let sc = Command::new(bin())
        .args(["scrub", "--local", dir.to_str().expect("utf8"), "--json"])
        .output()
        .expect("scrub");
    assert!(sc.status.success());
    let sc_json: serde_json::Value = serde_json::from_slice(&sc.stdout).expect("scrub json");
    assert_eq!(sc_json["corrupted_count"].as_u64(), Some(0));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_exposes_sync_all_status_all_cdc_and_unicode_validation() {
    let sa_help = Command::new(bin())
        .args(["sync-all", "--help"])
        .output()
        .expect("sync-all help");
    assert!(sa_help.status.success());
    let sa_txt = String::from_utf8(sa_help.stdout).expect("utf8");
    for flag in [
        "--config",
        "--account",
        "--max-concurrent-accounts",
        "--dry-run",
        "--allow-mass-delete",
        "--json",
    ] {
        assert!(sa_txt.contains(flag), "missing sync-all flag {flag}");
    }

    let st_help = Command::new(bin())
        .args(["status", "--help"])
        .output()
        .expect("status help");
    assert!(st_help.status.success());
    let st_txt = String::from_utf8(st_help.stdout).expect("utf8");
    assert!(st_txt.contains("--all"));
    assert!(st_txt.contains("--config"));

    // Test cdc-store + cdc-reconstruct end-to-end via CLI binary.
    let dir = temp_dir("pass8-cli");
    fs::create_dir_all(&dir).expect("mkdir");
    let src = dir.join("sample.bin");
    let out = dir.join("restored.bin");
    let cas_dir = dir.join("cas");
    let data: Vec<u8> = (0usize..(128 * 1024))
        .map(|i| (i.wrapping_mul(31) & 0xFF) as u8)
        .collect();
    fs::write(&src, &data).expect("write src");

    let store = Command::new(bin())
        .arg("cdc-store")
        .arg(&src)
        .args(["--logical-path", "archive/sample.bin", "--cas-dir"])
        .arg(&cas_dir)
        .arg("--json")
        .output()
        .expect("cdc-store");
    assert!(store.status.success());

    let rec = Command::new(bin())
        .args(["cdc-reconstruct", "archive/sample.bin", "--output"])
        .arg(&out)
        .arg("--cas-dir")
        .arg(&cas_dir)
        .arg("--json")
        .output()
        .expect("cdc-reconstruct");
    assert!(rec.status.success());
    assert_eq!(fs::read(&out).expect("read restored"), data);

    // Test validate-tree detecting NFC vs NFD Unicode normalization collision.
    let uni_dir = dir.join("unicode");
    fs::create_dir_all(&uni_dir).expect("mkdir unicode");
    fs::write(uni_dir.join("caf\u{00e9}.txt"), b"nfc").expect("write nfc");
    fs::write(uni_dir.join("cafe\u{0301}.txt"), b"nfd").expect("write nfd");
    let val = Command::new(bin())
        .arg("validate-tree")
        .arg(&uni_dir)
        .arg("--json")
        .output()
        .expect("validate-tree");
    assert!(!val.status.success());
    let val_json: serde_json::Value = serde_json::from_slice(&val.stdout).expect("val json");
    assert_eq!(
        val_json["unicode_collisions"]
            .as_array()
            .map(std::vec::Vec::len),
        Some(1)
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_exposes_vault_lifecycle_pause_resume_throttle_and_prometheus_metrics() {
    let dir = temp_dir("pass10-cli");
    fs::create_dir_all(&dir).expect("mkdir");
    let dir_str = dir.to_str().expect("utf8");

    // 1. vault-init -> vault-verify -> vault-lock -> vault-verify (fails locked) -> vault-unlock (wrong fails, right succeeds) -> vault-verify (ok)
    let init = Command::new(bin())
        .args([
            "vault-init",
            "--local",
            dir_str,
            "--folder",
            "Personal Vault",
            "--passphrase",
            "cli-pass-10",
            "--kdf-iterations",
            "64",
            "--auto-lock-secs",
            "600",
            "--json",
        ])
        .output()
        .expect("vault-init");
    assert!(
        init.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&init.stderr)
    );
    let init_json: serde_json::Value = serde_json::from_slice(&init.stdout).expect("init json");
    assert_eq!(init_json["is_locked"].as_bool(), Some(false));

    let v1 = Command::new(bin())
        .args(["vault-verify", "--local", dir_str, "--json"])
        .output()
        .expect("vault-verify 1");
    assert!(v1.status.success());

    let lk = Command::new(bin())
        .args(["vault-lock", "--local", dir_str, "--json"])
        .output()
        .expect("vault-lock");
    assert!(lk.status.success());
    let lk_json: serde_json::Value = serde_json::from_slice(&lk.stdout).expect("lock json");
    assert_eq!(lk_json["is_locked"].as_bool(), Some(true));

    // Locked vault-verify must refuse with non-zero exit code.
    let v_locked = Command::new(bin())
        .args(["vault-verify", "--local", dir_str, "--json"])
        .output()
        .expect("vault-verify locked");
    assert!(!v_locked.status.success());

    // Wrong passphrase rejected.
    let bad_unlk = Command::new(bin())
        .args([
            "vault-unlock",
            "--local",
            dir_str,
            "--passphrase",
            "wrong-pass",
        ])
        .output()
        .expect("vault-unlock bad");
    assert!(!bad_unlk.status.success());

    // Correct passphrase unlocks.
    let ok_unlk = Command::new(bin())
        .args([
            "vault-unlock",
            "--local",
            dir_str,
            "--passphrase",
            "cli-pass-10",
            "--json",
        ])
        .output()
        .expect("vault-unlock ok");
    assert!(ok_unlk.status.success());
    let unlk_json: serde_json::Value = serde_json::from_slice(&ok_unlk.stdout).expect("unlk json");
    assert_eq!(unlk_json["is_locked"].as_bool(), Some(false));

    // 2. throttle + pause + resume persistence
    let th = Command::new(bin())
        .args([
            "throttle",
            "--local",
            dir_str,
            "--schedule",
            "mon-fri@09:00-18:00=256K/1M;default=unlimited",
            "--json",
        ])
        .output()
        .expect("throttle");
    assert!(th.status.success());

    let p = Command::new(bin())
        .args([
            "pause",
            "--local",
            dir_str,
            "--reason",
            "video-call",
            "--json",
        ])
        .output()
        .expect("pause");
    assert!(p.status.success());
    let p_json: serde_json::Value = serde_json::from_slice(&p.stdout).expect("pause json");
    assert_eq!(p_json["paused"].as_bool(), Some(true));

    // 3. metrics contains all 5 Pass 10 required Prometheus metric names + paused=1
    let met = Command::new(bin())
        .args(["metrics", "--local", dir_str])
        .output()
        .expect("metrics");
    assert!(met.status.success());
    let m_txt = String::from_utf8(met.stdout).expect("utf8");
    for required in [
        "onedrive_sync_bytes_uploaded_total",
        "onedrive_sync_conflicts_auto_merged_total",
        "onedrive_sharepoint_retention_blocked_total",
        "onedrive_cas_dedup_ratio",
        "onedrive_sync_errors_total",
        "onedrive_throttle_paused{drive_id=\"me\"} 1",
    ] {
        assert!(m_txt.contains(required), "missing metric '{required}'");
    }

    let r = Command::new(bin())
        .args(["resume", "--local", dir_str, "--json"])
        .output()
        .expect("resume");
    assert!(r.status.success());
    let r_json: serde_json::Value = serde_json::from_slice(&r.stdout).expect("resume json");
    assert_eq!(r_json["paused"].as_bool(), Some(false));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_exposes_lan_serve_lan_pull_audit_log_and_verify_chain() {
    let dir = temp_dir("pass11-cli");
    let peer_a = dir.join("peer-a");
    let peer_b = dir.join("peer-b");
    let cas_a = peer_a.join("cas");
    let cas_b = peer_b.join("cas");
    fs::create_dir_all(&peer_a).expect("mkdir a");
    fs::create_dir_all(&peer_b).expect("mkdir b");

    let src_file = peer_a.join("payload.bin");
    let mut payload = vec![0u8; 192 * 1024];
    for (i, b) in payload.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(17) ^ (i >> 4)) & 0xFF) as u8;
    }
    fs::write(&src_file, &payload).expect("write payload");

    // 1. Store file via FastCDC into Peer A's CAS.
    let cdc = Command::new(bin())
        .args([
            "cdc-store",
            src_file.to_str().expect("utf8"),
            "--logical-path",
            "shared/payload.bin",
            "--cas-dir",
            cas_a.to_str().expect("utf8"),
            "--json",
        ])
        .output()
        .expect("cdc-store");
    assert!(
        cdc.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&cdc.stderr)
    );

    // 2. Spawn `onedrive-rs lan-serve` on ephemeral port expecting 2 connections (1 wrong key + 1 valid pull).
    let port_file = dir.join("lan.port");
    let srv_child = Command::new(bin())
        .args([
            "lan-serve",
            "--listen",
            "127.0.0.1:0",
            "--cas-dir",
            cas_a.to_str().expect("utf8"),
            "--workspace-id",
            "cli-lan-ws",
            "--psk",
            "correct-cli-psk-11",
            "--max-requests",
            "2",
            "--port-file",
            port_file.to_str().expect("utf8"),
            "--json",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn lan-serve");

    let mut peer_addr = String::new();
    for _ in 0..200 {
        if let Ok(s) = fs::read_to_string(&port_file) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                peer_addr = trimmed.to_string();
                break;
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(!peer_addr.is_empty(), "lan-serve did not publish port file");

    let out_file = peer_b.join("pulled.bin");
    let db_b = peer_b.join(".onedrive-rs-state.db");

    // 3. Wrong PSK must fail with non-zero exit code!
    let bad_pull = Command::new(bin())
        .args([
            "lan-pull",
            "--peer",
            &peer_addr,
            "--logical-path",
            "shared/payload.bin",
            "--cas-dir",
            cas_b.to_str().expect("utf8"),
            "--db",
            db_b.to_str().expect("utf8"),
            "--output",
            out_file.to_str().expect("utf8"),
            "--workspace-id",
            "cli-lan-ws",
            "--psk",
            "wrong-cli-psk",
        ])
        .output()
        .expect("bad lan-pull");
    assert!(!bad_pull.status.success());
    assert!(!out_file.exists());

    // 4. Valid PSK pulls 100% of file over LAN TCP and records compliance `lan_peer_pull`!
    let ok_pull = Command::new(bin())
        .args([
            "lan-pull",
            "--peer",
            &peer_addr,
            "--logical-path",
            "shared/payload.bin",
            "--cas-dir",
            cas_b.to_str().expect("utf8"),
            "--db",
            db_b.to_str().expect("utf8"),
            "--output",
            out_file.to_str().expect("utf8"),
            "--workspace-id",
            "cli-lan-ws",
            "--psk",
            "correct-cli-psk-11",
            "--actor",
            "bob@example.com",
            "--json",
        ])
        .output()
        .expect("ok lan-pull");
    assert!(
        ok_pull.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&ok_pull.stderr)
    );
    assert_eq!(fs::read(&out_file).expect("read pulled"), payload);

    let srv_out = srv_child.wait_with_output().expect("wait lan-serve");
    assert!(srv_out.status.success());

    // 5. Query compliance audit-log in jsonl and csv formats and run verify-chain!
    let al_jsonl = Command::new(bin())
        .args([
            "audit-log",
            "--db",
            db_b.to_str().expect("utf8"),
            "--action",
            "lan_peer_pull",
            "--export",
            "jsonl",
        ])
        .output()
        .expect("audit-log jsonl");
    assert!(al_jsonl.status.success());
    let jsonl_txt = String::from_utf8(al_jsonl.stdout).expect("utf8");
    assert_eq!(jsonl_txt.lines().count(), 1);
    assert!(jsonl_txt.contains("\"action\":\"lan_peer_pull\""));

    let al_csv = Command::new(bin())
        .args([
            "audit-log",
            "--db",
            db_b.to_str().expect("utf8"),
            "--export",
            "csv",
        ])
        .output()
        .expect("audit-log csv");
    assert!(al_csv.status.success());
    let csv_txt = String::from_utf8(al_csv.stdout).expect("utf8");
    assert!(csv_txt.starts_with("seq,timestamp_ns,timestamp_rfc3339,"));
    assert!(csv_txt.contains("lan_peer_pull"));

    let vc_ok = Command::new(bin())
        .args([
            "verify-chain",
            "--db",
            db_b.to_str().expect("utf8"),
            "--json",
        ])
        .output()
        .expect("verify-chain");
    assert!(vc_ok.status.success());
    let vc_json: serde_json::Value = serde_json::from_slice(&vc_ok.stdout).expect("vc json");
    assert_eq!(vc_json["valid"].as_bool(), Some(true));

    let _ = fs::remove_dir_all(&dir);
}
