use onedrive_rs_core::{
    BandwidthSchedule, CoreError, DiskSyncClient, DiskSyncConfig, ScrubIssueKind, ScrubOptions,
    SyncRunOptions, Weekday, UPLOAD_CHUNK_ALIGNMENT,
};
use onedrive_rs_parity::LiveMockGraphServer;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let idx = N.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "onedrive-rs-pass7-live-{label}-{}-{idx}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).expect("create temp dir");
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fast_config(root: PathBuf, host: &str, base_url: &str) -> DiskSyncConfig {
    let mut cfg = DiskSyncConfig::new(root, host, base_url);
    cfg.graph_config.initial_backoff_ms = 2;
    cfg.graph_config.max_backoff_ms = 15;
    cfg.graph_config.retry_after_cap_ms = Some(10);
    cfg.graph_config.simple_upload_max_bytes = 256 * 1024;
    cfg.graph_config.upload_chunk_size = UPLOAD_CHUNK_ALIGNMENT;
    cfg
}

#[test]
fn live_mass_delete_breaker_halts_and_allows_override() {
    let server = LiveMockGraphServer::start().expect("start server");
    let g = TempDirGuard::new("mass-del");
    let dir = g.path().join("local");

    for i in 0..10 {
        server.put_file_direct(
            &format!("proj/f_{i:02}.txt"),
            format!("payload-{i}").into_bytes(),
        );
    }

    let cfg = fast_config(dir.clone(), "host-a", server.base_url()).with_mass_delete_policy(20, 5);
    let mut client = DiskSyncClient::open(cfg).expect("open");
    client.sync_once().expect("initial sync");

    for i in 0..4 {
        fs::remove_file(dir.join(format!("proj/f_{i:02}.txt"))).expect("rm");
    }

    let err = client.sync_once().expect_err("must trip");
    assert!(matches!(err, CoreError::MassDeleteTripped { .. }));
    assert_eq!(server.delete_request_count(), 0);
    assert_eq!(server.active_files().len(), 10);

    let rep = client
        .sync_once_with_options(SyncRunOptions {
            allow_mass_delete: true,
            ..SyncRunOptions::default()
        })
        .expect("override succeeds");
    assert!(rep.mass_delete_override_used);
    assert_eq!(server.active_files().len(), 6);
}

#[test]
fn live_trash_restore_with_collision_disambiguation() {
    let server = LiveMockGraphServer::start().expect("start server");
    let g = TempDirGuard::new("trash-coll");
    let dir = g.path().join("local");

    let item = server
        .put_file_direct("docs/plan.md", b"original-plan".to_vec())
        .expect("seed");
    let mut client =
        DiskSyncClient::open(fast_config(dir.clone(), "host-a", server.base_url())).expect("open");
    client.sync_once().expect("sync 1");

    fs::remove_file(dir.join("docs/plan.md")).expect("rm");
    client.sync_once().expect("sync delete");

    fs::write(dir.join("docs/plan.md"), b"new-occupant").expect("write occupant");
    client.sync_once().expect("sync occupant");

    let rep = client
        .restore_trash_item(&item.id, None)
        .expect("restore with disambiguation");
    assert!(rep.disambiguated);
    assert_eq!(rep.restored_path, "docs/plan-restored.md");
    assert_eq!(
        fs::read(dir.join("docs/plan.md")).expect("read occupant"),
        b"new-occupant"
    );
    assert_eq!(
        fs::read(dir.join("docs/plan-restored.md")).expect("read restored"),
        b"original-plan"
    );
}

#[test]
fn live_version_history_restore_backs_up_dirty_edits() {
    let server = LiveMockGraphServer::start().expect("start server");
    let g = TempDirGuard::new("ver-dirty");
    let dir = g.path().join("local");

    let mut client =
        DiskSyncClient::open(fast_config(dir.clone(), "workstation", server.base_url()))
            .expect("open");
    fs::create_dir_all(dir.join("specs")).expect("mkdir");
    fs::write(dir.join("specs/rfc.md"), b"rfc-v1").expect("w1");
    client.sync_once().expect("s1");
    fs::write(dir.join("specs/rfc.md"), b"rfc-v2").expect("w2");
    client.sync_once().expect("s2");

    let versions = client.list_versions("specs/rfc.md").expect("list versions");
    assert_eq!(versions.len(), 2);
    assert_eq!(versions[0].id, "2.0");
    assert_eq!(versions[1].id, "1.0");

    // Local dirty edit before point-in-time restore
    fs::write(dir.join("specs/rfc.md"), b"unsynced-local-draft").expect("w dirty");
    let rep = client
        .restore_version("specs/rfc.md", "1.0")
        .expect("restore v1");
    assert_eq!(
        rep.dirty_local_backup_path.as_deref(),
        Some("specs/rfc-workstation-pre-restore.md")
    );
    assert_eq!(
        fs::read(dir.join("specs/rfc.md")).expect("read restored"),
        b"rfc-v1"
    );
    assert_eq!(
        fs::read(dir.join("specs/rfc-workstation-pre-restore.md")).expect("read backup"),
        b"unsynced-local-draft"
    );
}

#[test]
fn live_scrub_bitrot_and_bandwidth_schedule() {
    let server = LiveMockGraphServer::start().expect("start server");
    let g = TempDirGuard::new("scrub-bw");
    let dir = g.path().join("local");

    server.put_file_direct("bin/data.bin", vec![0x7Au8; 4096]);
    let mut cfg = fast_config(dir.clone(), "host-a", server.base_url());
    cfg.graph_config.bandwidth_schedule = Some(
        BandwidthSchedule::parse("mon-fri@09:00-18:00=512K/1M;default=unlimited")
            .expect("parse schedule"),
    );
    let mut client = DiskSyncClient::open(cfg).expect("open");

    let work = client
        .apply_bandwidth_schedule_at(Weekday::Tue, 11 * 60)
        .expect("work limit");
    assert_eq!(work.upload_bps, Some(512 * 1024));
    assert_eq!(work.download_bps, Some(1024 * 1024));
    let off = client
        .apply_bandwidth_schedule_at(Weekday::Sun, 22 * 60)
        .expect("off limit");
    assert_eq!(off.upload_bps, None);
    assert_eq!(off.download_bps, None);

    client.sync_once().expect("sync");

    // Corrupt a single byte in place
    let p = dir.join("bin/data.bin");
    let mut bytes = fs::read(&p).expect("read");
    bytes[100] ^= 0x01;
    fs::write(&p, &bytes).expect("write corrupt");

    let det = client
        .scrub(ScrubOptions {
            verify_remote: true,
            repair: false,
        })
        .expect("scrub detect");
    assert!(!det.is_healthy());
    assert_eq!(det.findings.len(), 1);
    assert_eq!(det.findings[0].issue, ScrubIssueKind::BitRot);

    // Sync honors scrub repair queue and restores pristine file without uploading bit-rot
    let srep = client.sync_once().expect("sync repair");
    assert_eq!(srep.scrub_repairs_applied, 1);
    assert_eq!(fs::read(&p).expect("read repaired"), vec![0x7Au8; 4096]);
}
