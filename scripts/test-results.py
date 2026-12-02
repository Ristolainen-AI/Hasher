#!/usr/bin/env python3
"""Generate the per-algorithm test-results pages under docs/test-results/.

For every algorithm feature of the `hasher-lib` package (every feature except
`default` and `all`, as reported by `cargo metadata`), this script runs

  * the library tests with that feature alone:
      cargo test --locked -p hasher-lib --no-default-features --features <name>
  * the CLI integration tests whose names carry the algorithm's prefix:
      cargo test --locked -p hasher-cli --test cli <prefix>

parses cargo's per-test lines (`test <name> ... ok|FAILED|ignored`) and writes
docs/test-results/<name>.md plus the index docs/test-results/README.md.

A run that fails to build, exits non-zero or reports no result is written as
such, never as passing. The script exits 1 if any test failed or any run
failed or was missing, and 0 otherwise.

Run it from anywhere inside the repository, with Python 3 and the pinned Rust
toolchain installed:

    python3 scripts/test-results.py

It uses only the Python standard library.
"""

import datetime
import json
import platform
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "docs" / "test-results"
VECTORS_DIR = ROOT / "tests" / "vectors"
SCRIPT_PATH = "scripts/test-results.py"

TEST_LINE = re.compile(r"^test (.+?) \.\.\. (ok|FAILED|ignored)\b")
RESULT_LINE = re.compile(
    r"^test result: (\w+)\. (\d+) passed; (\d+) failed; (\d+) ignored;"
)
RUNNING_LINE = re.compile(r"^\s*Running (.+?)(?: \(.*\))?$")
DOCTEST_LINE = re.compile(r"^\s*Doc-tests (\S+)")


def run(cmd):
    """Run a command in the repository root; return (exit code, stdout+stderr)."""
    proc = subprocess.run(
        cmd,
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    return proc.returncode, proc.stdout


def output_of(cmd):
    code, out = run(cmd)
    return out.strip() if code == 0 else f"unavailable ({' '.join(cmd)} exited {code})"


def algorithm_features():
    code, out = run(["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"])
    if code != 0:
        sys.exit(f"cargo metadata failed:\n{out}")
    meta = json.loads(out)
    for package in meta["packages"]:
        if package["name"] == "hasher-lib":
            # `simd` selects accelerated back ends; it is not an algorithm.
            features = [k for k in package["features"] if k not in ("default", "all", "simd")]
            # The order of the `all` feature (the README order), then any others by name.
            order = package["features"].get("all", [])
            return sorted(features, key=lambda k: (order.index(k) if k in order else len(order), k))
    sys.exit("package `hasher-lib` not found in cargo metadata")


def display_names():
    """Map `--algorithm` names to the display names in the README table."""
    names = {}
    for line in (ROOT / "README.md").read_text(encoding="utf-8").splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) >= 3:
            match = re.fullmatch(r"`([^`]+)`", cells[2])
            if match:
                names[match.group(1)] = cells[1]
    return names


def cli_test_names():
    code, out = run(["cargo", "test", "--locked", "-p", "hasher-cli", "--test", "cli", "--", "--list"])
    if code != 0:
        sys.exit(f"listing the CLI tests failed:\n{out}")
    return [line[: -len(": test")] for line in out.splitlines() if line.endswith(": test")]


def cli_prefix(feature, names):
    """The CLI test-name prefix for a feature, such as `sha3_256_` or `blake2b512_`.

    The prefix is the feature name with hyphens turned into underscores, or with
    hyphens removed, followed by an underscore; the first form that some CLI
    test name starts with wins. Returns None if neither form matches.
    """
    for candidate in (feature.replace("-", "_") + "_", feature.replace("-", "") + "_"):
        if any(name.startswith(candidate) for name in names):
            return candidate
    return None


def parse_cargo_test(output):
    """Split cargo test output into targets: [{label, tests: {name: result}, summary}]."""
    targets = []
    current = None
    for line in output.splitlines():
        running = RUNNING_LINE.match(line)
        doctest = DOCTEST_LINE.match(line)
        if running or doctest:
            current = {
                "source": running.group(1) if running else f"doc-tests {doctest.group(1)}",
                "tests": {},
                "summary": None,
            }
            targets.append(current)
            continue
        if current is None:
            continue
        test = TEST_LINE.match(line)
        if test:
            current["tests"][test.group(1)] = test.group(2)
            continue
        result = RESULT_LINE.match(line)
        if result:
            current["summary"] = tuple(int(result.group(i)) for i in (2, 3, 4))
    return targets


def target_label(source, feature):
    if source.startswith("unittests"):
        return "Library unit tests"
    if source.startswith("doc-tests"):
        return "Documentation tests"
    if source == "tests/conformance.rs":
        return "Conformance tests"
    if source == f"tests/public_{feature}.rs":
        return "Public suite"
    if source == "tests/cli.rs":
        return "CLI tests"
    return source


LABEL_ORDER = ["Library unit tests", "Documentation tests", "Conformance tests", "Public suite",
               "CLI tests"]


def shown_targets(suite):
    """Targets to tabulate: every known kind, plus any other target that ran a test.

    Other algorithms' public suites are compiled but empty with this feature
    alone; they are counted, not tabulated.
    """
    shown = [t for t in suite["targets"] if t["label"] in LABEL_ORDER or t["tests"]]
    rank = {label: i for i, label in enumerate(LABEL_ORDER)}
    return sorted(shown, key=lambda t: (rank.get(t["label"], len(LABEL_ORDER)), t["source"]))


def count_results(tests):
    values = list(tests.values())
    return values.count("ok"), values.count("FAILED"), values.count("ignored")


def run_suite(cmd, feature, expect_target=None):
    """Run one cargo test command; return a dict describing the outcome."""
    code, out = run(cmd)
    targets = parse_cargo_test(out)
    problems = []
    if code != 0:
        problems.append(f"`{' '.join(cmd)}` exited with status {code}.")
    if not targets:
        problems.append("The run produced no test target output (the build may have failed).")
    for target in targets:
        if target["summary"] is None:
            problems.append(f"Target `{target['source']}` printed no `test result` line.")
        elif target["summary"] != count_results(target["tests"]):
            problems.append(
                f"Target `{target['source']}` reported {target['summary']} "
                f"(passed, failed, ignored) but {count_results(target['tests'])} test lines were parsed."
            )
    if expect_target and not any(t["source"] == expect_target for t in targets):
        problems.append(f"Expected test target `{expect_target}` did not run.")
    tail = "\n".join(out.splitlines()[-30:]) if problems else ""
    for target in targets:
        target["label"] = target_label(target["source"], feature)
    return {"cmd": cmd, "targets": targets, "problems": problems, "tail": tail}


def count_data_lines(path):
    text = path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    if path.suffix == ".rsp":
        lens = sum(1 for l in lines if l.startswith("Len ="))
        if lens:
            return f"{lens} `Len =` records"
        counts = sum(1 for l in lines if l.startswith("COUNT ="))
        return f"{counts} `COUNT =` records"
    if path.suffix == ".tsv":
        data = sum(1 for l in lines if l.strip() and not l.startswith("#"))
        return f"{data} data lines"
    return None


def material_section(feature):
    lines = ["## Test material", ""]
    base = VECTORS_DIR / feature
    files = sorted(p for p in base.rglob("*") if p.is_file()) if base.is_dir() else []
    if not files:
        lines.append(f"- No files under `tests/vectors/{feature}/`.")
    for path in files:
        rel = path.relative_to(ROOT).as_posix()
        detail = count_data_lines(path)
        entry = f"- [`{rel}`](../../{rel})"
        lines.append(f"{entry}: {detail}" if detail else entry)
    lines += [
        "",
        f"Where this material comes from, and which tests load it, is recorded in "
        f"[docs/{feature}.md](../{feature}.md).",
        "",
    ]
    return lines


def environment():
    status_code, status = run(
        ["git", "--no-optional-locks", "status", "--porcelain", "--", ".",
         ":(exclude)docs/test-results"]
    )
    if status_code != 0:
        dirty = "unknown"
    elif status.strip():
        dirty = "yes (uncommitted or untracked changes outside docs/test-results/)"
    else:
        dirty = "no"
    return [
        f"- Date (UTC): {datetime.datetime.now(datetime.timezone.utc).date().isoformat()}",
        f"- Git revision: `{output_of(['git', 'rev-parse', '--short', 'HEAD'])}`",
        f"- Uncommitted changes: {dirty}",
        f"- Compiler: `{output_of(['rustc', '--version'])}`",
        f"- OS and architecture: {platform.system()} {platform.release()}, {platform.machine()}",
    ]


def write_page(feature, display, env, suites):
    passed = failed = ignored = 0
    for suite in suites:
        for target in suite["targets"]:
            p, f, i = count_results(target["tests"])
            passed, failed, ignored = passed + p, failed + f, ignored + i
    problems = [p for s in suites for p in s["problems"]]
    status = "FAILED" if failed or problems else "passed"

    lines = [f"# {display} test results", ""]
    summary = f"**Summary:** {passed} passed, {failed} failed, {ignored} ignored."
    if problems:
        summary += " **The run did not complete cleanly; see Problems below.**"
    lines += [summary, ""]
    lines += ["## Environment", ""] + env + [""]
    lines += ["## Commands", "", "```sh"] + [" ".join(s["cmd"]) for s in suites] + ["```", ""]
    if problems:
        lines += ["## Problems", ""] + [f"- {p}" for p in problems] + [""]
        for suite in suites:
            if suite["tail"]:
                lines += [f"Last lines of output from `{' '.join(suite['cmd'])}`:", "", "```text",
                          suite["tail"], "```", ""]
    for suite in suites:
        hidden = len(suite["targets"]) - len(shown_targets(suite))
        if hidden:
            lines += [f"`{' '.join(suite['cmd'])}` also ran {hidden} test targets with no tests "
                      "(the public suites of other algorithms, which are empty with this feature "
                      "alone).", ""]
        for target in shown_targets(suite):
            p, f, i = count_results(target["tests"])
            lines += [f"## {target['label']}", "",
                      f"Target `{target['source']}`: {p} passed, {f} failed, {i} ignored.", ""]
            if target["tests"]:
                lines += ["| Test | Result |", "| --- | --- |"]
                lines += [f"| `{n}` | {r} |" for n, r in sorted(target["tests"].items())]
            else:
                lines.append("No tests in this target.")
            lines.append("")
    lines += material_section(feature)
    lines += [
        "---",
        "",
        f"This page is generated by [`{SCRIPT_PATH}`](../../{SCRIPT_PATH}); do not edit it by hand. "
        "It reflects one run on one machine, not CI.",
        "",
    ]
    (OUT_DIR / f"{feature}.md").write_text("\n".join(lines), encoding="utf-8")
    return {"feature": feature, "display": display, "passed": passed, "failed": failed,
            "ignored": ignored, "status": status}


def name_key(display):
    """Sort key for algorithm names, as in the README table.

    Lowercase, every character that is not a letter or digit replaced by a
    space, runs of spaces collapsed, and leading and trailing spaces trimmed.
    """
    text = "".join(c if c.isalnum() else " " for c in display.lower())
    return " ".join(text.split()), display


def write_index(rows):
    lines = [
        "# Test results",
        "",
        "One page per supported algorithm, generated from a local test run by "
        f"[`{SCRIPT_PATH}`](../../{SCRIPT_PATH}). Each page records its environment and the "
        "commands that were run. The pages reflect one run on one machine, not CI.",
        "",
        "| Algorithm | Passed | Failed | Ignored | Status | Results |",
        "| --- | ---: | ---: | ---: | --- | --- |",
    ]
    for r in sorted(rows, key=lambda r: name_key(r["display"])):
        lines.append(
            f"| {r['display']} | {r['passed']} | {r['failed']} | {r['ignored']} | {r['status']} "
            f"| [{r['feature']}.md]({r['feature']}.md) |"
        )
    lines.append("")
    (OUT_DIR / "README.md").write_text("\n".join(lines), encoding="utf-8")


def main():
    features = algorithm_features()
    names = display_names()
    cli_names = cli_test_names()
    env = environment()
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    rows = []
    for feature in features:
        print(f"testing {feature} ...", file=sys.stderr, flush=True)
        lib_cmd = ["cargo", "test", "--locked", "-p", "hasher-lib", "--no-default-features",
                   "--features", feature]
        suites = [run_suite(lib_cmd, feature, expect_target="unittests src/lib.rs")]
        prefix = cli_prefix(feature, cli_names)
        if prefix is None:
            suites.append({"cmd": ["cargo", "test", "--locked", "-p", "hasher-cli", "--test", "cli"],
                           "targets": [], "tail": "",
                           "problems": [f"No CLI test name starts with a prefix for `{feature}`; "
                                        "no CLI tests were run."]})
        else:
            cli_cmd = ["cargo", "test", "--locked", "-p", "hasher-cli", "--test", "cli", prefix]
            suites.append(run_suite(cli_cmd, feature, expect_target="tests/cli.rs"))
        row = write_page(feature, names.get(feature, feature), env, suites)
        print(f"  {row['status']}: {row['passed']} passed, {row['failed']} failed, "
              f"{row['ignored']} ignored", file=sys.stderr)
        rows.append(row)
    write_index(rows)
    return 1 if any(r["status"] != "passed" for r in rows) else 0


if __name__ == "__main__":
    sys.exit(main())
