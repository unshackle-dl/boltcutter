"""Run one boltcutter job against the bench origin, time it to its done event and check the bytes.

usage: bench.py BINARY URL_BASE SEGMENTS SIZE WORKERS [runs] [extra-job-json]

Prints one JSON line: the median MB/s, each run, and the median CPU seconds of the binary per GB. Linux only: the CPU
time comes from /proc.
"""

import contextlib
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

TUNING = {
    "max_attempts": 5, "outage_attempts": 9, "retry_wait": 2, "max_backoff": 60, "max_resumes": 50,
    "min_resume_progress": 1048576, "request_chunk_size": 4194304, "min_request_chunk": 262144, "connect_timeout": 10,
    "read_timeout": 30, "progress_window": 2, "range_parallel_min_size": 67108864,
    "range_parallel_min_part_size": 4194304, "range_parallel_part_size": 16777216, "probe_drain_limit": 4096,
    "hedge_factor": 3, "hedge_min_wait": 5, "submission_window": 2, "speed_window": 10, "adaptive_tick": 4,
    "adaptive_step": 2, "adaptive_min": 2, "adaptive_error_burst": 3, "adaptive_plateau_gain": 1.1,
    "tail_boost_max_per_cycle": 4, "tail_boost_min_segment_size": 8388608, "tail_boost_part_size": 4194304,
}  # fmt: skip


class BenchError(Exception):
    """A run that did not give the whole batch: one line that names what went wrong."""


def cpu_seconds(pid: int) -> float:
    """User plus system CPU time of a process, from /proc/<pid>/stat."""
    fields = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


def median(values: list[float]) -> float:
    """The middle value; the mean of the two middle values of an even count."""
    s = sorted(values)
    return (s[len(s) // 2] + s[(len(s) - 1) // 2]) / 2


def reachable(base: str) -> None:
    """Fail at once when nothing listens at the origin, where boltcutter would retry for minutes."""
    url = urlsplit(base)
    port = url.port or (443 if url.scheme == "https" else 80)
    try:
        socket.create_connection((url.hostname, port), timeout=2).close()
    except OSError as e:
        raise BenchError(f"nothing answers at {url.hostname}:{port}: {e.strerror or e}") from None


def runs_of(binary: str, base: str, n: int, size: int, workers: int, runs: int, extra: dict) -> tuple[list, list]:
    """MB/s and CPU seconds per GB of each run of one job; a first run opens the connections and is not counted."""
    reachable(base)
    try:
        proc = subprocess.Popen([binary], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    except OSError as e:
        raise BenchError(f"cannot start {binary}: {e.strerror or e}") from None
    keep = bool(os.environ.get("BENCH_DIR"))
    root = os.environ.get("BENCH_DIR") or tempfile.mkdtemp(prefix="boltcutter-bench-")
    rates, cpus = [], []
    try:
        for run in range(runs + 1):
            out = os.path.join(root, f"r{run}")
            shutil.rmtree(out, ignore_errors=True)
            os.makedirs(out)
            paths = [f"{out}/{i:05}.mp4" for i in range(n)]
            segments = [dict(index=i, url=f"{base}/seg{i}.mp4", path=p, headers=[]) for i, p in enumerate(paths)]
            job = dict(
                workers=workers, segmented=n > 1, ranged=n == 1, tuning=TUNING, segments=segments, verify=False,
                headers=[["User-Agent", "bench"]], **extra,
            )  # fmt: skip
            cpu0, t0 = cpu_seconds(proc.pid), time.perf_counter()
            try:
                proc.stdin.write((json.dumps(dict(id=run + 1, job=job)) + "\n").encode())
                proc.stdin.flush()
            except BrokenPipeError:
                raise BenchError(f"{binary} closed its stdin: not a boltcutter binary?") from None
            files = 0
            for line in proc.stdout:
                event = json.loads(line)
                if event["ev"] == "file":
                    files += 1
                elif event["ev"] in ("error", "fatal") or event["ev"] == "done" and not event["ok"]:
                    raise BenchError(f"run {run}: {event.get('message') or event.get('error') or event}")
                elif event["ev"] == "done":
                    break
            else:
                raise BenchError(f"run {run}: {binary} exited with code {proc.wait()}")
            seconds, cpu = time.perf_counter() - t0, cpu_seconds(proc.pid) - cpu0
            total = sum(os.path.getsize(p) for p in paths)
            if files != n or total != n * size:
                raise BenchError(f"run {run}: {files} of {n} files, {total} of {n * size} bytes (each origin serves one file size)")
            stray = [f for f in os.listdir(out) if f.endswith(".!dev")]
            if stray:
                raise BenchError(f"run {run}: {len(stray)} partial files left, such as {stray[0]}")
            shutil.rmtree(out, ignore_errors=True)
            if run:
                rates.append(total / seconds / 1e6)
                cpus.append(cpu / (total / 1e9))
    finally:
        with contextlib.suppress(BrokenPipeError):
            proc.stdin.close()
        proc.kill()
        proc.wait()
        if not keep:
            shutil.rmtree(root, ignore_errors=True)
    return rates, cpus


def main() -> None:
    if sys.argv[1:2] in (["-h"], ["--help"]):
        print(__doc__.strip())
        return
    if len(sys.argv) < 6:
        sys.exit(__doc__.strip().splitlines()[2])
    try:
        binary, base = sys.argv[1], sys.argv[2]
        n, size, workers = int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5])
        runs = int(sys.argv[6]) if len(sys.argv) > 6 else 3
        extra = json.loads(sys.argv[7]) if len(sys.argv) > 7 else {}
    except ValueError as e:
        sys.exit(f"bad argument: {e}")
    try:
        rates, cpus = runs_of(binary, base, n, size, workers, runs, extra)
    except BenchError as e:
        sys.exit(str(e))
    print(json.dumps(dict(median=round(median(rates)), runs=sorted(round(r) for r in rates), cpu_s_per_gb=round(median(cpus), 2))))


if __name__ == "__main__":
    main()
