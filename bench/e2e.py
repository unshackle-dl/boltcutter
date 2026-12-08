"""Time segment batches through the requests() downloader of an unshackle checkout: the Python downloader, or boltcutter.

usage: e2e.py py|bc requests|rnet BINARY URL_BASE SEGMENTS SIZE WORKERS [RUNS] | e2e.py table BINARY [OLD_BINARY OLD_CHECKOUT]

Run it with the Python of an unshackle environment, for example uv run python in the checkout. The first form prints one
JSON line: the median MB/s and each run. The table form runs every row on the origins of bench/run.sh, in rounds that
take the Python downloader, OLD_BINARY through the unshackle checkout OLD_CHECKOUT and BINARY in turn, and prints the
median and range of each cell. ROUNDS (3) and RUNS (3) set the rounds and the runs per round, JSON=FILE also writes
every run. Each checkout must speak the job protocol of its binary.
"""

import json
import logging
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from bench import BenchError, median, reachable

ROWS = [
    ("h1 256x4M", "http://127.0.0.1:18080", 256, 4194304),
    ("tls-h2 256x4M", "https://127.0.0.1:18443", 256, 4194304),
    ("h1 2000x256K", "http://127.0.0.1:18081", 2000, 262144),
    ("tls 50ms 512x1M", "https://127.0.0.1:18082", 512, 1048576),
]
WORKERS = 16


def usage() -> str:
    return __doc__.strip().splitlines()[2]


def session_of(kind: str):
    if kind == "rnet":
        import rnet

        from unshackle.core.session import RnetSession

        return RnetSession(impersonate=rnet.Impersonate.Chrome131, verify=False)
    import requests
    import urllib3

    urllib3.disable_warnings()
    session = requests.Session()
    session.verify = False
    return session


def rates_of(mode: str, kind: str, binary: str, base: str, n: int, size: int, workers: int, runs: int) -> list[float]:
    """MB/s of each run of one batch; a first run opens the connections and is not counted."""
    reachable(base)
    from unshackle.core.downloaders import helper
    from unshackle.core.downloaders.requests import requests as batch

    # the stale-binary warning of unshackle says what the BenchError below says
    logging.getLogger("boltcutter").setLevel(logging.ERROR)
    helper.locate = lambda: Path(binary)
    helper.set_enabled(mode == "bc")
    if mode == "bc" and helper.binary() is None:
        raise BenchError(f"{binary} does not speak job protocol {helper.PROTOCOL}")
    session = session_of(kind)
    root = Path(os.environ.get("BENCH_DIR") or tempfile.mkdtemp(prefix="boltcutter-e2e-"))
    rates = []
    try:
        for run in range(runs + 1):
            out = root / f"e{run}"
            shutil.rmtree(out, ignore_errors=True)
            urls = [f"{base}/seg{i}.mp4" for i in range(n)]
            t0 = time.perf_counter()
            events = batch(urls if n > 1 else urls[0], out, "{i:05}.mp4", session=session, max_workers=workers)
            files = sum("file_downloaded" in event for event in events)
            seconds = time.perf_counter() - t0
            total = sum(p.stat().st_size for p in out.iterdir())
            if files != n or total != n * size:
                raise BenchError(f"run {run}: {files} of {n} files, {total} of {n * size} bytes (each origin serves one file size)")
            shutil.rmtree(out, ignore_errors=True)
            if run:
                rates.append(total / seconds / 1e6)
    finally:
        if not os.environ.get("BENCH_DIR"):
            shutil.rmtree(root, ignore_errors=True)
    return rates


def cell(mode: str, kind: str, binary: str, checkout: str, row: tuple, runs: int) -> list[float]:
    """The runs of one cell, in a Python process of its own whose unshackle is the one in checkout."""
    name, base, n, size = row
    args = [sys.executable, os.path.abspath(__file__), mode, kind, binary, base, str(n), str(size), str(WORKERS), str(runs)]
    env = dict(os.environ, PYTHONPATH=checkout)
    done = subprocess.run(args, cwd=checkout, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace")
    last = (done.stdout.strip().splitlines() or done.stderr.strip().splitlines() or ["no output"])[-1]
    if done.returncode:
        raise BenchError(f"{name}, {kind}, {mode} {binary}: {last}")
    return json.loads(last)["runs"]


def label(binary: str) -> str:
    try:
        out = subprocess.run([binary, "--version"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return os.path.basename(binary)
    words = out.stdout.split()
    return words[1] if out.returncode == 0 and len(words) > 1 and words[0] == "boltcutter" else os.path.basename(binary)


def span(xs: list[float]) -> str:
    return f"{median(xs):>6.0f} ({min(xs):.0f}-{max(xs):.0f})"


def table(binary: str, old: tuple[str, str] | None) -> None:
    rounds, runs = int(os.environ.get("ROUNDS") or 3), int(os.environ.get("RUNS") or 3)
    here = os.getcwd()
    columns = [("py", "Python", "py", binary, here)]
    if old:
        columns.append(("base", label(old[0]), "bc", old[0], os.path.abspath(old[1])))
    columns.append(("new", label(binary), "bc", binary, here))
    result = dict(workers=WORKERS, rounds=rounds, runs=runs, labels={key: name for key, name, *_ in columns}, rows={})
    print(f"{'workload, HTTP session':<28}" + "".join(f"{name:>22}" for _, name, *_ in columns) + "  speed-up", flush=True)
    print(f"{'':<28}" + f"{'MB/s median (range)':>22}" * len(columns), flush=True)
    for row in ROWS:
        for kind in ("requests", "rnet"):
            got: dict[str, list[float]] = {key: [] for key, *_ in columns}
            for _ in range(rounds):
                for key, _name, mode, b, checkout in columns:
                    got[key] += cell(mode, kind, b, checkout, row, runs)
            ratio = median(got["new"]) / median(got["py"])
            line = "".join(f"{span(got[key]):>22}" for key, *_ in columns)
            print(f"{row[0] + ', ' + kind:<28}{line}  {ratio:>7.1f}x", flush=True)
            result["rows"][f"{row[0]} {kind}"] = {key: [round(r) for r in v] for key, v in got.items()}
    if os.environ.get("JSON"):
        Path(os.environ["JSON"]).write_text(json.dumps(result, indent=1))


def main() -> None:
    args = sys.argv[1:]
    if args[:1] in (["-h"], ["--help"]):
        print(__doc__.strip())
        return
    try:
        if args[:1] == ["table"] and len(args) in (2, 4):
            table(args[1], (args[2], args[3]) if len(args) == 4 else None)
            return
        if len(args) < 7 or args[0] not in ("py", "bc") or args[1] not in ("requests", "rnet"):
            sys.exit(usage())
        mode, kind, binary, base = args[:4]
        n, size, workers = int(args[4]), int(args[5]), int(args[6])
        runs = int(args[7]) if len(args) > 7 else 3
        rates = rates_of(mode, kind, binary, base, n, size, workers, runs)
    except ValueError as e:
        sys.exit(f"bad argument: {e}")
    except ModuleNotFoundError as e:
        sys.exit(f"{e.name} is missing: run e2e.py with the Python of an unshackle environment")
    except BenchError as e:
        sys.exit(str(e))
    print(json.dumps(dict(median=round(median(rates)), runs=sorted(round(r) for r in rates))))


if __name__ == "__main__":
    main()
