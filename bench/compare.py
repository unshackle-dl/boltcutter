"""Compare boltcutter binaries on the bench rows, interleaved: each round runs every binary on a row in turn, so a slow
minute of the machine falls on all of them.

usage: compare.py [--rounds R] [--runs N] [--json FILE] BINARY [BINARY ...]

For each row it prints each binary's median MB/s, its range and its CPU seconds per GB, and the change of each binary
against the first. A change whose ranges overlap is printed as within noise.
"""

import argparse
import json
import os
import sys

from bench import BenchError, median, runs_of

ROWS = [
    ("h1 256x4M", "http://127.0.0.1:18080", 256, 4194304, {}),
    ("tls-h2 chrome 256x4M", "https://127.0.0.1:18443", 256, 4194304, {"emulation": "chrome_131"}),
    ("tls-h1 256x4M", "https://127.0.0.1:18443", 256, 4194304, {"http1_only": True}),
    ("h1 2000x256K", "http://127.0.0.1:18081", 2000, 262144, {}),
    ("tls 50ms 512x1M", "https://127.0.0.1:18082", 512, 1048576, {"emulation": "chrome_131"}),
    ("tls ranged 1x512M", "https://127.0.0.1:18083", 1, 536870912, {"emulation": "chrome_131"}),
]
WORKERS = 16


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--rounds", type=int, default=2)
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--json", help="also write every run to this file")
    parser.add_argument("binaries", nargs="+")
    args = parser.parse_args()
    result = dict(workers=WORKERS, rounds=args.rounds, runs=args.runs, binaries=args.binaries, rows={})
    names = "  |  ".join(os.path.basename(b) for b in args.binaries)
    print(f"{'workload':<22} {names}: MB/s median (range, CPU s/GB median), change", flush=True)
    for name, base, n, size, extra in ROWS:
        rates: dict[str, list] = {b: [] for b in args.binaries}
        cpus: dict[str, list] = {b: [] for b in args.binaries}
        for _ in range(args.rounds):
            for binary in args.binaries:
                try:
                    r, c = runs_of(binary, base, n, size, WORKERS, args.runs, extra)
                except BenchError as e:
                    sys.exit(f"{name}, {binary}: {e}")
                rates[binary] += r
                cpus[binary] += c
        row = {}
        for binary in args.binaries:
            low, high = min(rates[binary]), max(rates[binary])
            row[binary] = dict(median=round(median(rates[binary])), low=round(low), high=round(high),
                               cpu_s_per_gb=round(median(cpus[binary]), 2), runs=[round(r) for r in rates[binary]],
                               cpu_runs=[round(c, 3) for c in cpus[binary]])  # fmt: skip
        first = row[args.binaries[0]]
        cells = []
        for binary in args.binaries:
            b = row[binary]
            cell = f"{b['median']:>6} ({b['low']}-{b['high']}, {b['cpu_s_per_gb']:.2f})"
            if binary != args.binaries[0]:
                change = (b["median"] / first["median"] - 1) * 100
                noise = b["low"] <= first["high"] and first["low"] <= b["high"]
                b["change"], b["noise"] = round(change, 1), noise
                cell += f" {change:+.0f}%" + (", within noise" if noise else "")
            cells.append(cell)
        print(f"{name:<22} " + "  |  ".join(cells), flush=True)
        result["rows"][name] = row
    if args.json:
        with open(args.json, "w") as f:
            json.dump(result, f, indent=1)


if __name__ == "__main__":
    main()
