# onedrive-rs — OneDrive and SharePoint file sync in Rust

[![CI and parity checks](https://github.com/louismarie/onedrive-rs/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/louismarie/onedrive-rs/actions/workflows/ci.yml) · [CLI reference](REFERENCE.md) · [Compatibility report](PARITY.md) · [MIT license](LICENSE)

Check local files before a OneDrive sync, compute Microsoft QuickXorHash checksums and resolve conflicting edits. The sync engine tracks Microsoft Graph changes and stores its state in SQLite.

**Hash a 128 MiB file in 91.75 ms** on a GitHub Actions runner. Median of nine runs with the release binary.

[![QuickXorHash file checksum benchmark. 1 MiB in 1.73 ms, 16 MiB in 11.85 ms, 128 MiB in 91.75 ms.](benchmarks/latency.svg)](benchmarks/samples.json)

## Verify a OneDrive checksum offline

With stable Rust and Cargo installed, run these commands in a POSIX shell.

```sh
git clone https://github.com/louismarie/onedrive-rs.git
cd onedrive-rs
cargo build --locked --release --bin onedrive-rs
printf 'hello world' > target/hello.txt
./target/release/onedrive-rs hash target/hello.txt
```

The QuickXorHash of `hello world` without a trailing newline is `aCgDG9jwBhDc4Q1yawMZAAAAAAA=`. This example needs no Microsoft account.

[Test inputs](parity/fixtures/) · [More commands and examples](REFERENCE.md)

## Performance benchmark

The CLI reads a repeated byte sequence from disk and prints its Base64 digest. An independent Python calculation verifies the result. The OS may cache file data. Upload time is excluded.

| Input | Median | Min–max |
|:---|---:|---:|
| 1 MiB | 1.73 ms | 1.71–1.87 ms |
| 16 MiB | 11.85 ms | 11.77–12.23 ms |
| 128 MiB | 91.75 ms | 90.95–94.85 ms |

[GitHub Actions run](https://github.com/louismarie/onedrive-rs/actions/runs/49000217286) · [Raw timings](benchmarks/samples.json) · [Benchmark script](scripts/benchmark.py) · [Source at measurement](https://github.com/louismarie/onedrive-rs/tree/f9b093dcf50bde08c766108c875964a1cd406841)

Measured on 2026-12-12 with Intel(R) Xeon(R) 6975P-C, Linux x86_64 and Rust 1.100.1. Each size gets one warm-up and nine timed processes. Elapsed time includes CLI startup, file I/O and output. Compilation, input generation and result checks happen outside the timer. Runner load and filesystem caching can affect results.

To repeat after building, use Python 3.9+ or [run the workflow](https://github.com/louismarie/onedrive-rs/actions/workflows/benchmark.yml).

```sh
python3 scripts/benchmark.py
```

The script saves `samples.json` and `latency.svg` under `target/benchmark/`.

## Compatibility and limits

246 recorded cases cover hashing, delta planning, conflicts and local storage. SharePoint policy, tenant-specific behavior and native Files On-Demand integration need live environment checks.

[Browse test cases](parity/manifest.json) · [Read the results](PARITY.md) · [Verification script](scripts/verify-parity.sh)

This independent project has no affiliation with the upstream developers or trademark owners.
