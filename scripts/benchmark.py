#!/usr/bin/env python3
"""Measure a release CLI with synthetic local inputs. Requires Python 3.9+."""

import argparse
import base64
import json
import platform
import statistics
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from html import escape
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
NAME = "onedrive-rs"
SIZES = (1, 16, 128)
RUNS = 9


def prepare(root, n):
    with (root / "data.bin").open("wb") as stream:
        block = bytes(range(256)) * 4096
        for _ in range(n):
            stream.write(block)
    return ["hash", "data.bin"]


def valid(root, n, output):
    # The byte stream and the 160-bit rotation repeat every lcm(256, 160) bytes.
    size = n * 1024 * 1024
    value = size << 96
    for i in range(size % 2560):
        value ^= (i % 256) << ((11 * i) % 160)
    value = (value ^ (value >> 160)) & ((1 << 160) - 1)
    return base64.b64decode(output.strip(), validate=True) == value.to_bytes(20, "little")


def measure(binary, n, smoke):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        args = prepare(root, n)
        samples = []
        for trial in range(1 if smoke else RUNS + 1):
            start = time.perf_counter_ns()
            output = subprocess.check_output([binary, *args], cwd=root)
            elapsed = time.perf_counter_ns() - start
            if not valid(root, n, output):
                raise ValueError(f"Incorrect result at size {n} on run {trial}")
            if trial:
                samples.append(elapsed)
        return {"size": n, "args": args, "wall_ns": samples}


def plot(report):
    rows = report["results"]
    medians = [statistics.median(row["wall_ns"]) / 1e6 for row in rows]
    svg = [
        '<svg xmlns="http://www.w3.org/2000/svg" width="880" height="304" '
        'viewBox="0 0 880 304" font-family="Arial, sans-serif">',
        '<title>QuickXorHash file checksum — median elapsed time in milliseconds</title>',
        '<rect width="880" height="304" rx="14" fill="#101c2c"/>',
        '<g fill="#f3f8ff" font-size="18">',
        '<text x="28" y="42" font-size="24" font-weight="bold">QuickXorHash file checksum</text>',
        '<text x="852" y="41" text-anchor="end" fill="#73e8cd">Median · ms</text>',
        '<path d="M28 64 H852 M28 244 H852" stroke="#344659"/>',
    ]
    for i, (row, ms) in enumerate(zip(rows, medians)):
        y = 100 + 55 * i
        width = 490 * ms / max(medians)
        svg.extend([
            f'<text x="28" y="{y+6}">{row["size"]:,} MiB</text>',
            f'<rect x="208" y="{y-11}" width="490" height="22" rx="3" fill="#24374e"/>',
            f'<rect x="208" y="{y-11}" width="{width:.3f}" height="22" fill="#63dac1"/>',
            f'<text x="852" y="{y+6}" text-anchor="end" font-weight="bold">{ms:,.2f} ms</text>',
        ])
    footer = f'{report["cpu"]}  ·  {report["system"]}  ·  release  ·  {report["runs"]} runs per size'
    svg.extend([
        f'<text x="28" y="281" font-size="16" fill="#b9c9de">{escape(footer)}</text>',
        '</g></svg>',
    ])
    return "\n".join(svg) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=REPO / "target/release" / NAME)
    parser.add_argument("--smoke", action="store_true", help="Check small input without recording")
    parser.add_argument("--out", type=Path, default=REPO / "target/benchmark")
    parser.add_argument("--redraw", type=Path, help="Render an existing JSON report")
    args = parser.parse_args()
    if args.smoke:
        measure(args.binary.resolve(), SIZES[0], True)
        return
    if args.redraw:
        report = json.loads(args.redraw.read_text())
    else:
        cpu = platform.machine()
        if platform.system() == "Linux" and Path("/proc/cpuinfo").is_file():
            lines = Path("/proc/cpuinfo").read_text().splitlines()
            cpu = next((s.partition(":")[2].strip() for s in lines if s.startswith("model name")), cpu)
        if platform.system() == "Darwin":
            cpu = subprocess.check_output(["sysctl", "-n", "machdep.cpu.brand_string"], text=True).strip()
        report = {
            "program": NAME, "workload": "QuickXorHash file checksum", "unit": "MiB",
            "utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "source": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=REPO, text=True).strip(),
            "rustc": subprocess.check_output(["rustc", "-V"], cwd=REPO, text=True).strip(),
            "system": "macOS " + platform.mac_ver()[0] if platform.system() == "Darwin" else platform.system(),
            "cpu": cpu, "arch": platform.machine(), "kernel": platform.release(),
            "runs": RUNS, "warmups": 1,
            "results": [measure(args.binary.resolve(), n, False) for n in SIZES],
        }
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "latency.svg").write_text(plot(report), encoding="utf-8")
    if not args.redraw:
        (args.out / "samples.json").write_text(json.dumps(report, indent=2) + "\n")
    for row in report["results"]:
        times = [value / 1e6 for value in row["wall_ns"]]
        print(f'{row["size"]:,} MiB  {statistics.median(times):.2f} ms  '
              f'(min {min(times):.2f}, max {max(times):.2f})')


if __name__ == "__main__":
    main()
