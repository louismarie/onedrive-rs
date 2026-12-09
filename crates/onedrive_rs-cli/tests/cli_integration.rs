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
