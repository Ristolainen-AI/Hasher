#!/usr/bin/env python3
"""Benchmark harness for Hasher: in-memory and end-to-end throughput.

The script builds the release CLI (`target/release/hasher`) and the library's
`throughput` example, creates its input files in a temporary directory outside
the repository, reads them once to warm the page cache, and measures:

  memory  the example's in-memory numbers, `Hasher::update` with no I/O
          (sizes 64 B, 4 KiB, 1 MiB and 64 MiB, best of 5);
  large   `hasher hash -a <name> <large file>` per algorithm, best of N runs
          (default 3) of the whole process, startup included;
  small   `hasher hash -a <name>` over every small file in one invocation,
          best of N runs;
  (`--statistic median` reports the median of the N runs instead of the best)
  read    a plain read of the large file in 1 MiB pieces, the I/O ceiling.

It prints a table. With `--json FILE` it also writes the results with an
environment block (date, git revision and dirty flag, rustc version, OS,
architecture, logical CPU count). With `--compare FILE` it prints, per row,
the ratio of this run's MiB/s to the saved run's (above 1 is faster). The
temporary files are deleted on exit.

Run it from anywhere inside the repository, with Python 3 and the pinned Rust
toolchain installed:

    python3 scripts/bench.py                          # everything, table only
    python3 scripts/bench.py --json docs/benchmarks/baseline-<rev>.json
    python3 scripts/bench.py --compare docs/benchmarks/baseline-<rev>.json
    python3 scripts/bench.py --cases large --algorithms xxh3-64,sha256
    python3 scripts/bench.py --hasher-args "--jobs 4"  # extra `hasher hash` options
    python3 scripts/bench.py --statistic median       # median of --runs, not best

Sizes are adjustable: `--large-mib` (default 256), `--small-count` (default
2000) and `--small-kib` (default 16). A full run takes several minutes; the
memory case is the slowest part. The numbers depend on the machine and on the
page cache: they are comparable only between runs on the same machine.

It uses only the Python standard library.
"""

import argparse
import datetime
import json
import os
import platform
import shlex
import statistics
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True

CASES = ("memory", "large", "small", "read")
MIB = 1024 * 1024
PATTERN = bytes(i % 251 for i in range(251))


def repo_root():
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.dirname(here)


def run_text(args, cwd):
    """Runs a command and returns its stdout, or None if it cannot run."""
    try:
        result = subprocess.run(
            args, cwd=cwd, capture_output=True, text=True, check=True,
            env=dict(os.environ, GIT_OPTIONAL_LOCKS="0"),
        )
    except (OSError, subprocess.CalledProcessError):
        return None
    return result.stdout.strip()


def build(root):
    """Builds the release CLI and example; returns their paths."""
    for args in (
        ["cargo", "build", "--release", "--locked", "-p", "hasher-cli"],
        ["cargo", "build", "--release", "--locked", "-p", "hasher-lib",
         "--example", "throughput"],
    ):
        print("+ " + " ".join(args), file=sys.stderr, flush=True)
        subprocess.run(args, cwd=root, check=True)
    metadata = json.loads(run_text(
        ["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"],
        root))
    target = os.path.join(metadata["target_directory"], "release")
    exe = ".exe" if os.name == "nt" else ""
    return (os.path.join(target, "hasher" + exe),
            os.path.join(target, "examples", "throughput" + exe))


def algorithm_names(cli):
    """The canonical names from `hasher list`, in its (alphabetical) order."""
    lines = run_text([cli, "list"], None).splitlines()
    # The first line is the column header.
    return [line.split()[0] for line in lines[1:] if line.strip()]


def environment(root):
    status = run_text(["git", "status", "--porcelain"], root)
    return {
        "date": datetime.datetime.now(datetime.timezone.utc)
        .isoformat(timespec="seconds"),
        "git_revision": run_text(["git", "rev-parse", "--short", "HEAD"], root),
        "git_dirty": None if status is None else bool(status),
        "rustc": run_text(["rustc", "--version"], root),
        "os": platform.platform(),
        "architecture": platform.machine(),
        "logical_cpus": os.cpu_count(),
        "python": platform.python_version(),
    }


def write_pattern(path, size):
    block = PATTERN * (MIB // len(PATTERN) + 1)
    with open(path, "wb") as handle:
        remaining = size
        offset = 0
        while remaining:
            # Keep the i % 251 pattern continuous across writes.
            start = offset % len(PATTERN)
            piece = block[start:start + min(remaining, MIB)]
            handle.write(piece)
            remaining -= len(piece)
            offset += len(piece)


def read_all(paths):
    buffer = bytearray(MIB)
    view = memoryview(buffer)
    total = 0
    for path in paths:
        with open(path, "rb", buffering=0) as handle:
            while True:
                count = handle.readinto(view)
                if not count:
                    break
                total += count
    return total


STATISTICS = ("best", "median")


def timed(function, runs, statistic):
    """Runs `function` `runs` times; returns the best or the median seconds."""
    times = []
    for _ in range(runs):
        start = time.perf_counter()
        function()
        times.append(time.perf_counter() - start)
    if statistic == "median":
        return statistics.median(times)
    return min(times)


def time_cli(cli, name, files, cwd, extra, runs, statistic):
    args = [cli, "hash", "-a", name] + extra + files

    def once():
        subprocess.run(args, cwd=cwd, stdout=subprocess.DEVNULL, check=True)

    return timed(once, runs, statistic)


def row(case, algorithm, size, seconds, files=1):
    return {
        "case": case,
        "algorithm": algorithm,
        "bytes": size,
        "files": files,
        "seconds": seconds,
        "mib_per_s": size / seconds / MIB if seconds > 0 else None,
    }


def row_key(entry):
    return (entry["case"], entry["algorithm"], entry["bytes"], entry["files"])


def measure_memory(example, algorithms, example_args):
    args = [example] + example_args + algorithms
    print("+ " + " ".join(args), file=sys.stderr, flush=True)
    output = subprocess.run(args, capture_output=True, text=True, check=True)
    lines = output.stdout.strip().splitlines()
    rows = []
    for line in lines[1:]:
        name, size, seconds, _ = line.split("\t")
        rows.append(row("memory", name, int(size), float(seconds)))
    return rows


def main():
    parser = argparse.ArgumentParser(
        description=__doc__.split("\n\n")[0],
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--json", metavar="FILE",
                        help="write the results and environment as JSON")
    parser.add_argument("--compare", metavar="FILE",
                        help="print ratios against a saved --json file")
    parser.add_argument("--cases", default=",".join(CASES),
                        help="comma-separated subset of: " + ", ".join(CASES))
    parser.add_argument("--algorithms",
                        help="comma-separated canonical names (default: all)")
    parser.add_argument("--large-mib", type=int, default=256,
                        help="size of the large file in MiB (default 256)")
    parser.add_argument("--small-count", type=int, default=2000,
                        help="number of small files (default 2000)")
    parser.add_argument("--small-kib", type=int, default=16,
                        help="size of each small file in KiB (default 16)")
    parser.add_argument("--runs", type=int, default=3,
                        help="best-of count for CLI and read runs (default 3)")
    parser.add_argument("--statistic", choices=STATISTICS, default="best",
                        help="report the best (default) or the median of "
                             "--runs for the CLI and read cases")
    parser.add_argument("--hasher-args", default="",
                        help="extra options for `hasher hash`, one string")
    parser.add_argument("--example-args", default="",
                        help="extra options for the throughput example")
    parser.add_argument("--no-build", action="store_true",
                        help="use the binaries already in target/release")
    options = parser.parse_args()

    cases = [case.strip() for case in options.cases.split(",") if case.strip()]
    unknown = sorted(set(cases) - set(CASES))
    if unknown:
        parser.error("unknown case(s): " + ", ".join(unknown))
    if options.runs < 1:
        parser.error("--runs must be at least 1")
    saved = None
    if options.compare:
        with open(options.compare, encoding="utf-8") as handle:
            saved = json.load(handle)

    root = repo_root()
    if options.no_build:
        target = os.path.join(root, "target", "release")
        cli = os.path.join(target, "hasher")
        example = os.path.join(target, "examples", "throughput")
    else:
        cli, example = build(root)
    available = algorithm_names(cli)
    if options.algorithms:
        algorithms = [name.strip() for name in options.algorithms.split(",")]
        missing = [name for name in algorithms if name not in available]
        if missing:
            parser.error("unknown algorithm(s): " + ", ".join(missing))
    else:
        algorithms = available
    extra = shlex.split(options.hasher_args)

    large_size = options.large_mib * MIB
    small_size = options.small_kib * 1024
    rows = []
    started = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="hasher-bench-") as work:
        if os.path.commonpath([os.path.realpath(work), root]) == root:
            sys.exit("bench.py: the temporary directory is inside the "
                     "repository; set TMPDIR elsewhere")
        large = os.path.join(work, "large.bin")
        small_dir = os.path.join(work, "small")
        small_names = []
        if {"large", "read"} & set(cases):
            print(f"creating {options.large_mib} MiB file", file=sys.stderr)
            write_pattern(large, large_size)
            read_all([large])
        if "small" in cases:
            print(f"creating {options.small_count} files of "
                  f"{options.small_kib} KiB", file=sys.stderr)
            os.mkdir(small_dir)
            for index in range(options.small_count):
                name = os.path.join("small", f"{index:05}.bin")
                small_names.append(name)
                write_pattern(os.path.join(work, name), small_size)
            read_all(os.path.join(work, name) for name in small_names)

        if "memory" in cases:
            rows += measure_memory(example, algorithms,
                                   shlex.split(options.example_args))
        if "read" in cases:
            seconds = timed(lambda: read_all([large]), options.runs,
                            options.statistic)
            rows.append(row("read", "-", large_size, seconds))
        for name in algorithms:
            if "large" in cases:
                print(f"large {name}", file=sys.stderr, flush=True)
                seconds = time_cli(cli, name, ["large.bin"], work, extra,
                                   options.runs, options.statistic)
                rows.append(row("large", name, large_size, seconds))
            if "small" in cases:
                print(f"small {name}", file=sys.stderr, flush=True)
                seconds = time_cli(cli, name, small_names, work, extra,
                                   options.runs, options.statistic)
                rows.append(row("small", name, small_size * len(small_names),
                                seconds, files=len(small_names)))
    elapsed = time.perf_counter() - started

    saved_rows = {}
    if saved:
        saved_rows = {row_key(entry): entry for entry in saved["results"]}
    header = ["case", "algorithm", "bytes", "files", "seconds", "MiB/s"]
    if saved:
        header.append("ratio")
    table = [header]
    for entry in rows:
        line = [entry["case"], entry["algorithm"], str(entry["bytes"]),
                str(entry["files"]), f"{entry['seconds']:.4g}",
                f"{entry['mib_per_s']:.1f}"]
        if saved:
            old = saved_rows.get(row_key(entry))
            if old and old.get("mib_per_s") and entry["mib_per_s"]:
                line.append(f"{entry['mib_per_s'] / old['mib_per_s']:.3f}")
            else:
                line.append("-")
        table.append(line)
    widths = [max(len(line[i]) for line in table) for i in range(len(header))]
    for line in table:
        print("  ".join(cell.ljust(widths[i]) if i < 2 else cell.rjust(widths[i])
                        for i, cell in enumerate(line)))
    print(f"\nmeasured in {elapsed:.0f} s", file=sys.stderr)
    if saved:
        env = saved.get("environment", {})
        print(f"ratio = this run / {options.compare} "
              f"(revision {env.get('git_revision')}, {env.get('date')})",
              file=sys.stderr)

    if options.json:
        document = {
            "environment": environment(root),
            "settings": {
                "cases": cases,
                "large_bytes": large_size,
                "small_files": options.small_count,
                "small_bytes": small_size,
                "runs": options.runs,
                "statistic": options.statistic,
                "hasher_args": extra,
                "example_args": shlex.split(options.example_args),
                "seconds_elapsed": round(elapsed, 1),
            },
            "results": rows,
        }
        with open(options.json, "w", encoding="utf-8") as handle:
            json.dump(document, handle, indent=2)
            handle.write("\n")
        print(f"wrote {options.json}", file=sys.stderr)


if __name__ == "__main__":
    main()
