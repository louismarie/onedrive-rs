#![forbid(unsafe_code)]

use clap::Parser;

#[derive(Debug, Parser)]
#[command(
    name = "onedrive-rs",
    version,
    about = "Low-RAM native Rust OneDrive sync engine using Microsoft Graph delta queries and a verified sync state machine."
)]
struct Cli {
    /// Print target upstream compatibility info
    #[arg(long)]
    info: bool,
}

fn main() {
    let cli = Cli::parse();
    if cli.info {
        println!("onedrive-rs targeting compatibility with Microsoft OneDrive Desktop Sync Client");
    } else {
        println!("onedrive-rs v0.1.0 — run `cargo run -p onedrive_rs-parity -- verify` for the differential parity harness.");
    }
}
