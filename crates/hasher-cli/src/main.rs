#![forbid(unsafe_code)]

mod base64;
mod benchmark;
mod check;
mod cli;
mod expect;
mod hash;
mod label;
// The man pages describe the default build: without the `simd` feature
// `--simd` is hidden from the help, so they are generated and checked only
// with it.
#[cfg(all(test, feature = "simd"))]
mod man;
mod schedule;

use clap::{Parser, ValueEnum};
use cli::{AlgorithmName, Cli, Command};
use std::{
    env,
    ffi::OsString,
    io::{self, IsTerminal, Read, Write},
    iter,
    process::ExitCode,
};

/// The exit status of a run whose standard output was closed by its reader,
/// as in `hasher hash * | head -1`: 128 + 13 (SIGPIPE), the status a shell
/// reports for a process that SIGPIPE killed. Rust ignores SIGPIPE, so the
/// write fails with `BrokenPipe` instead; the same number is used on every
/// platform.
const BROKEN_PIPE_STATUS: u8 = 141;

/// Parses `args` (without the program name), runs the selected command and
/// flushes `output`. A `BrokenPipe` from `output` stops the run with
/// [`BROKEN_PIPE_STATUS`] and nothing on `errors`; any other failure to write
/// or flush `output` is reported on `errors` as `hasher: {error}` with exit
/// status 1. A `BrokenPipe` from `errors` is ignored. Only another failure of
/// `errors`, or an error that did not arise in `output`, is returned as `Err`.
fn run(
    args: impl IntoIterator<Item = OsString>,
    stdin_is_terminal: bool,
    input: impl Read,
    output: impl Write,
    errors: impl Write,
) -> io::Result<u8> {
    let mut output = Output {
        inner: output,
        failed: false,
    };
    let mut errors = Diagnostics(errors);
    let result = dispatch(args, stdin_is_terminal, input, &mut output, &mut errors)
        .and_then(|code| output.flush().map(|()| code));
    match result {
        // Told apart by where the error arose, not by its kind alone: a read
        // error never sets `failed`.
        Err(error) if output.failed => {
            if error.kind() == io::ErrorKind::BrokenPipe {
                Ok(BROKEN_PIPE_STATUS)
            } else {
                writeln!(errors, "hasher: {error}")?;
                errors.flush()?;
                Ok(1)
            }
        }
        result => result,
    }
}

/// Standard output, which records whether a write or flush failed.
struct Output<W> {
    inner: W,
    failed: bool,
}

impl<W: Write> Write for Output<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.inner
            .write(bytes)
            .inspect_err(|error| self.record(error))
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush().inspect_err(|error| self.record(error))
    }
}

impl<W> Output<W> {
    /// `write_all` retries an interrupted write, so that is no failure.
    fn record(&mut self, error: &io::Error) {
        if error.kind() != io::ErrorKind::Interrupted {
            self.failed = true;
        }
    }
}

/// Standard error, on which a `BrokenPipe` is ignored: a diagnostic that
/// cannot be delivered does not change the run or its exit status.
struct Diagnostics<W>(W);

impl<W: Write> Write for Diagnostics<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        match self.0.write(bytes) {
            Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(bytes.len()),
            result => result,
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self.0.flush() {
            Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(()),
            result => result,
        }
    }
}

/// Parses `args` and runs the selected command.
fn dispatch(
    args: impl IntoIterator<Item = OsString>,
    stdin_is_terminal: bool,
    mut input: impl Read,
    mut output: impl Write,
    mut errors: impl Write,
) -> io::Result<u8> {
    let cli = match Cli::try_parse_from(iter::once(OsString::from("hasher")).chain(args)) {
        Ok(cli) => cli,
        Err(error) => return cli::report(&error, &mut output, &mut errors),
    };
    match cli.command {
        Command::Hash(args) => hash::run(
            args,
            stdin_is_terminal,
            &mut input,
            &mut output,
            &mut errors,
        ),
        Command::Check(args) => check::run(
            args,
            stdin_is_terminal,
            &mut input,
            &mut output,
            &mut errors,
        ),
        Command::Benchmark(args) => benchmark::run(args, &mut output, &mut errors),
        Command::Algorithms(args) => {
            match args.name {
                None => list(&mut output)?,
                Some(name) => output.write_all(details(name).as_bytes())?,
            }
            output.flush()?;
            Ok(0)
        }
    }
}

/// Prints the algorithm table, generated from the `--algorithm` value definitions
/// and the library's `Algorithm::parameters` and `Algorithm::accelerated`, sorted
/// alphabetically by canonical name. `SIMD` is `yes` where `--simd` would use an
/// accelerated back end on this CPU, `-` otherwise, and `n/a` in every row of a
/// build without the `simd` feature.
fn list(output: &mut impl Write) -> io::Result<()> {
    let mut rows = vec![[
        "NAME".to_owned(),
        "ALIASES".to_owned(),
        "BITS".to_owned(),
        "CLASS".to_owned(),
        "PARAMETERS".to_owned(),
        "SIMD".to_owned(),
    ]];
    for &algorithm in AlgorithmName::value_variants() {
        let names = algorithm.names();
        let aliases = if names.len() > 1 {
            names[1..].join(", ")
        } else {
            "-".to_owned()
        };
        let parameters = algorithm.algorithm().parameters();
        let parameters = if parameters.is_empty() {
            "-".to_owned()
        } else {
            parameters
                .iter()
                .map(|parameter| parameter.name())
                .collect::<Vec<_>>()
                .join(", ")
        };
        rows.push([
            names[0].clone(),
            aliases,
            algorithm.bits().to_string(),
            algorithm.class().to_owned(),
            parameters,
            simd_cell(algorithm.algorithm()).to_owned(),
        ]);
    }
    // Rows are printed by canonical name, byte-wise ascending, after the header.
    rows[1..].sort_by(|left, right| left[0].cmp(&right[0]));
    let widths = column_widths(&rows);
    for row in &rows {
        output.write_all(table_line(row, &widths, &[Align::Left; 6]).as_bytes())?;
    }
    Ok(())
}

/// The `hasher algorithms NAME` text: one `key: value` line per field, in a
/// fixed order. The names, sizes and class come from [`AlgorithmName`], the
/// parameters from `Algorithm::parameters` and their ranges and defaults from
/// [`AlgorithmName::parameter_specs`], and `supports_parallel` and `simd` from
/// the library. `simd` is `yes`, `no` or `not built`, as the `SIMD` column of
/// [`list`] is `yes`, `-` or `n/a`.
fn details(name: AlgorithmName) -> String {
    let algorithm = name.algorithm();
    let names = name.names();
    let specs = name.parameter_specs();
    let variable = specs
        .iter()
        .any(|spec| matches!(spec, cli::ParameterSpec::OutputLength { .. }));
    let mut fields = vec![
        ("name", names[0].clone()),
        (
            "aliases",
            if names.len() > 1 {
                names[1..].join(", ")
            } else {
                "-".to_owned()
            },
        ),
        ("class", name.class().to_owned()),
        (
            "digest",
            format!(
                "{} bits ({} bytes){}",
                name.bits(),
                name.bits() / 8,
                if variable {
                    " by default; variable, set with --output-length"
                } else {
                    ""
                }
            ),
        ),
        (
            "parameters",
            if specs.is_empty() {
                "-".to_owned()
            } else {
                specs
                    .iter()
                    .map(|spec| spec.parameter().name())
                    .collect::<Vec<_>>()
                    .join(", ")
            },
        ),
    ];
    let mut example = format!("hasher hash -a {}", names[0]);
    for &spec in specs {
        let (key, text) = match spec {
            cli::ParameterSpec::Seed { max, zero_is_unset } => {
                example.push_str(" --seed 42");
                let bits = if max == u64::from(u32::MAX) {
                    "32-bit"
                } else {
                    "64-bit"
                };
                let default = if zero_is_unset {
                    "default 0"
                } else {
                    "no default: without --seed the unseeded function, with one (0 included) \
                     the seeded function, so seed 0 gives another digest"
                };
                let exclusive = if specs
                    .iter()
                    .any(|spec| matches!(spec, cli::ParameterSpec::Key { .. }))
                {
                    "; cannot be combined with --key"
                } else {
                    ""
                };
                (
                    "seed",
                    format!(
                        "--seed N, an unsigned {bits} integer in decimal or after 0x in hex, \
                         0 to {max} (0x{max:x}); {default}{exclusive}"
                    ),
                )
            }
            cli::ParameterSpec::Seed0 { max, unset_value } => {
                example.push_str(" --seed0 7");
                (
                    "seed0",
                    format!(
                        "--seed0 N, an unsigned 64-bit integer in decimal or after 0x in hex, \
                         0 to {max} (0x{max:x}); only together with --seed, which is then the \
                         second seed of the two-seed function; no default: without --seed0 \
                         the one-seed function, which equals --seed0 0x{unset_value:x}"
                    ),
                )
            }
            cli::ParameterSpec::Key {
                min,
                max,
                zero_is_unset,
            } => {
                // Bytes 00 01 02 .. of the shortest key (for SipHash its
                // reference key), so the example runs as pasted into a shell.
                // An algorithm with a seed as well drops it from the example,
                // since the two cannot be combined.
                let key = (0..min)
                    .map(|byte| format!("{:02x}", byte % 256))
                    .collect::<String>();
                if let Some(start) = example.find(" --seed 42") {
                    example.replace_range(start..start + " --seed 42".len(), "");
                }
                example.push_str(&format!(" --key {key}"));
                let length = if min == max {
                    format!("exactly {min} bytes ({} hex digits)", 2 * min)
                } else {
                    format!(
                        "a custom secret of {min} to {max} bytes ({} to {} hex digits)",
                        2 * min,
                        2 * max
                    )
                };
                let default = if zero_is_unset {
                    "default the all-zero key, which makes the digest a checksum, not a MAC"
                } else {
                    "used in place of the default secret; no default key"
                };
                let has_seed = specs
                    .iter()
                    .any(|spec| matches!(spec, cli::ParameterSpec::Seed { .. }));
                let exclusive = if has_seed {
                    "; cannot be combined with --seed"
                } else {
                    ""
                };
                (
                    "key",
                    format!(
                        "--key HEX, {length}, optionally after 0x; {default}{exclusive}; \
                         other users of this machine can see a key given on the command line \
                         in the process list"
                    ),
                )
            }
            cli::ParameterSpec::OutputLength { min, max, default } => {
                example.push_str(" --output-length 32");
                (
                    "output-length",
                    format!("--output-length BYTES, {min} to {max} bytes; default {default}"),
                )
            }
        };
        fields.push((key, text));
    }
    example.push_str(" FILE");
    let yes_no = |value: bool| if value { "yes" } else { "no" };
    fields.push((
        "supports_parallel",
        yes_no(algorithm.supports_parallel()).to_owned(),
    ));
    let simd = if hasher::simd_compiled() {
        yes_no(algorithm.accelerated())
    } else {
        "not built"
    };
    fields.push(("simd", simd.to_owned()));
    fields.push(("example", example));
    fields
        .iter()
        .map(|(key, value)| format!("{key}: {value}\n"))
        .collect()
}

/// How the cells of a table column are padded to its width.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Align {
    Left,
    Right,
}

/// The width of each column of `rows`: the length of its longest cell.
fn column_widths<R: AsRef<[S]>, S: AsRef<str>>(rows: &[R]) -> Vec<usize> {
    let mut widths = Vec::new();
    for row in rows {
        for (index, cell) in row.as_ref().iter().enumerate() {
            if widths.len() <= index {
                widths.push(0);
            }
            widths[index] = widths[index].max(cell.as_ref().len());
        }
    }
    widths
}

/// One table line, ending in a newline: the cells separated by two spaces,
/// each padded to its column's width on the side `align` gives. A
/// left-aligned last cell is not padded, so no line ends in spaces. The
/// tables of `list` and `benchmark` are written with it.
fn table_line<S: AsRef<str>>(cells: &[S], widths: &[usize], align: &[Align]) -> String {
    let mut line = String::new();
    for (index, cell) in cells.iter().enumerate() {
        let cell = cell.as_ref();
        if index > 0 {
            line.push_str("  ");
        }
        let width = widths.get(index).copied().unwrap_or(0);
        let padding = " ".repeat(width.saturating_sub(cell.len()));
        match align.get(index).copied().unwrap_or(Align::Left) {
            Align::Left if index + 1 == cells.len() => line.push_str(cell),
            Align::Left => {
                line.push_str(cell);
                line.push_str(&padding);
            }
            Align::Right => {
                line.push_str(&padding);
                line.push_str(cell);
            }
        }
    }
    line.push('\n');
    line
}

/// The `SIMD` cell of `list`: `n/a` when the library was built without the
/// `simd` feature, otherwise `yes` where `--simd` would use an accelerated
/// back end on this CPU and `-` where it would not.
fn simd_cell(algorithm: hasher::Algorithm) -> &'static str {
    if !hasher::simd_compiled() {
        "n/a"
    } else if algorithm.accelerated() {
        "yes"
    } else {
        "-"
    }
}

fn main() -> ExitCode {
    match run(
        env::args_os().skip(1),
        io::stdin().is_terminal(),
        io::stdin().lock(),
        io::stdout().lock(),
        io::stderr().lock(),
    ) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            let _ = writeln!(io::stderr(), "hasher: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        cell::{Cell, RefCell},
        rc::Rc,
    };

    fn args(list: &[&str]) -> Vec<OsString> {
        list.iter().map(OsString::from).collect()
    }

    /// Fails every write, or only flushes, with an error of `kind`.
    struct FaultyOutput {
        fail_on_flush: bool,
        kind: io::ErrorKind,
    }

    impl Write for FaultyOutput {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if self.fail_on_flush {
                Ok(bytes.len())
            } else {
                Err(io::Error::new(self.kind, "test failure"))
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::new(self.kind, "test failure"))
        }
    }

    /// The error kinds the output tests inject: a closed pipe and another.
    const OUTPUT_FAILURES: [io::ErrorKind; 2] = [io::ErrorKind::BrokenPipe, io::ErrorKind::Other];

    /// Checks the result of a run whose output failed with `kind`: a closed
    /// pipe ends it with status 141 and no diagnostic, another error with
    /// status 1 and `hasher: {error}`.
    fn assert_output_failure(
        command: &[&str],
        input: impl Read,
        output: impl Write,
        kind: io::ErrorKind,
    ) {
        let mut errors = Vec::new();
        let status = run(args(command), false, input, output, &mut errors).unwrap();
        let errors = String::from_utf8(errors).unwrap();
        if kind == io::ErrorKind::BrokenPipe {
            assert_eq!(
                (status, errors.as_str()),
                (BROKEN_PIPE_STATUS, ""),
                "{command:?}"
            );
        } else {
            assert_eq!(status, 1, "{command:?}");
            assert!(
                errors.ends_with("hasher: test failure\n"),
                "{command:?}: {errors}"
            );
        }
    }

    #[test]
    fn reports_write_and_flush_failures() {
        let benchmark = ["benchmark", "--size", "1", "--min-time", "0", "-a", "crc32"];
        for command in [
            &["hash"][..],
            &["list"][..],
            &["algorithms", "sha256"][..],
            &["--help"][..],
            &["--version"][..],
            &benchmark[..],
        ] {
            for fail_on_flush in [false, true] {
                for kind in OUTPUT_FAILURES {
                    let output = FaultyOutput {
                        fail_on_flush,
                        kind,
                    };
                    assert_output_failure(command, &b"abc"[..], output, kind);
                }
            }
        }
    }

    /// A read error of kind `BrokenPipe` is a failed input, not a closed
    /// output: it is reported and the run goes on.
    #[test]
    fn a_broken_pipe_on_input_is_a_read_error() {
        struct BrokenInput;
        impl Read for BrokenInput {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "input pipe"))
            }
        }
        let (status, output, errors) = run_text(&["hash", "-"], false, BrokenInput);
        assert_eq!(
            (status, output.as_str(), errors.as_str()),
            (1, "", "hasher: -: input pipe\n")
        );
    }

    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    /// A sumfile line naming this crate's manifest, verified or not by `digest`.
    fn manifest_line(digest: &str) -> Vec<u8> {
        let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        format!("{}\n", label::digest_line(digest, manifest.as_os_str())).into_bytes()
    }

    #[test]
    fn reports_write_and_flush_failures_for_check_and_expect() {
        let zeros = "0".repeat(64);
        let cases: [(&[&str], Vec<u8>); 8] = [
            (&["hash", "--expect", ABC], b"abc".to_vec()),
            (&["hash", "--expect", &zeros], b"abc".to_vec()),
            (&["check", "-"], manifest_line(&zeros)),
            (&["check", "--quiet", "-"], manifest_line(&zeros)),
            (&["check"], manifest_line(&zeros)),
            (&["check", "--expect", ABC, "-"], b"abc".to_vec()),
            (&["check", "--expect", &zeros, "-"], b"abc".to_vec()),
            (&["check", "-q", "--expect", ABC, "-"], b"abc".to_vec()),
        ];
        for (command, input) in &cases {
            for fail_on_flush in [false, true] {
                for kind in OUTPUT_FAILURES {
                    let output = FaultyOutput {
                        fail_on_flush,
                        kind,
                    };
                    assert_output_failure(command, &input[..], output, kind);
                }
            }
        }
    }

    #[test]
    fn reports_error_stream_failures() {
        let cases: [(&[&str], &[u8], u8); 4] = [
            (&["hash", "missing-file"], b"", 1),
            (&["hash", "-", "-"], b"", 2),
            (&["check", "-"], b"not a digest line\n", 1),
            (&["check", "-"], b"", 1),
        ];
        for (command, input, status) in cases {
            for fail_on_flush in [false, true] {
                let error = run(
                    args(command),
                    false,
                    input,
                    io::sink(),
                    FaultyOutput {
                        fail_on_flush,
                        kind: io::ErrorKind::Other,
                    },
                )
                .expect_err("error stream failure");
                assert_eq!(error.kind(), io::ErrorKind::Other, "{command:?}");
                // A closed stderr is ignored: the run ends as it would have.
                let result = run(
                    args(command),
                    false,
                    input,
                    io::sink(),
                    FaultyOutput {
                        fail_on_flush,
                        kind: io::ErrorKind::BrokenPipe,
                    },
                );
                assert_eq!(result.unwrap(), status, "{command:?}");
            }
        }
    }

    struct FailingReader;

    impl Read for FailingReader {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "read failure",
            ))
        }
    }

    #[test]
    fn discards_digest_after_partial_read() {
        let failing_reader = (&b"prefix"[..]).chain(FailingReader);
        let mut output = Vec::new();
        let mut errors = Vec::new();
        assert_eq!(
            run(
                args(&["hash"]),
                false,
                failing_reader,
                &mut output,
                &mut errors
            )
            .unwrap(),
            1
        );
        assert!(output.is_empty());
        assert_eq!(errors, b"hasher: -: read failure\n");
    }

    #[test]
    fn hash_without_files_at_a_terminal_prints_help() {
        let mut output = Vec::new();
        let mut errors = Vec::new();
        assert_eq!(
            run(args(&["hash"]), true, &b"abc"[..], &mut output, &mut errors).unwrap(),
            2
        );
        assert!(output.is_empty());
        let errors = String::from_utf8(errors).unwrap();
        assert!(errors.contains("Usage: hasher hash"), "{errors}");
    }

    #[test]
    fn hash_without_files_and_piped_stdin_hashes_stdin() {
        let mut output = Vec::new();
        let mut errors = Vec::new();
        assert_eq!(
            run(
                args(&["hash"]),
                false,
                &b"abc"[..],
                &mut output,
                &mut errors
            )
            .unwrap(),
            0
        );
        assert_eq!(
            output,
            b"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  -\n"
        );
        assert!(errors.is_empty());
    }

    /// Runs `command` and returns its exit status, stdout and stderr.
    fn run_text(command: &[&str], terminal: bool, input: impl Read) -> (u8, String, String) {
        let mut output = Vec::new();
        let mut errors = Vec::new();
        let status = run(args(command), terminal, input, &mut output, &mut errors).unwrap();
        (
            status,
            String::from_utf8(output).unwrap(),
            String::from_utf8(errors).unwrap(),
        )
    }

    #[test]
    fn check_without_operands_at_a_terminal_prints_usage() {
        let reads = Rc::new(Cell::new(0));
        let (status, output, errors) =
            run_text(&["check"], true, CountingReader(Rc::clone(&reads)));
        assert_eq!(status, 2);
        assert!(output.is_empty());
        assert!(errors.contains("Usage: hasher check"), "{errors}");
        assert_eq!(reads.get(), 0);
    }

    #[test]
    fn check_without_operands_and_piped_stdin_reads_the_list() {
        let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        let contents = std::fs::read(&manifest).unwrap();
        let digest = hasher::hash_bytes(hasher::Algorithm::Sha256, &contents)
            .unwrap()
            .to_hex();
        let label = label::path_label(manifest.as_os_str());
        let (status, output, errors) = run_text(&["check"], false, &manifest_line(&digest)[..]);
        assert_eq!(
            (status, output, errors),
            (0, format!("{label}: OK\n"), String::new())
        );
        let (status, output, _) = run_text(&["check", "-q"], false, &manifest_line(&digest)[..]);
        assert_eq!((status, output), (0, String::new()));
        // An explicit `-` reads stdin also at a terminal, as before.
        let (status, output, _) = run_text(&["check", "-"], true, &manifest_line(&digest)[..]);
        assert_eq!((status, output), (0, format!("{label}: OK\n")));
    }

    #[test]
    fn check_expect_operand_count_is_checked_before_stdin_is_read() {
        for command in [
            &["check", "--expect", ABC][..],
            &["check", "-q", "--expect", ABC][..],
            &["check", "--expect", ABC, "-", "Cargo.toml"][..],
            &["check", "--expect", "abc", "-"][..],
        ] {
            for terminal in [false, true] {
                let reads = Rc::new(Cell::new(0));
                let (status, output, errors) =
                    run_text(command, terminal, CountingReader(Rc::clone(&reads)));
                assert_eq!(status, 2, "{command:?}");
                assert!(output.is_empty(), "{command:?}");
                assert!(errors.contains("Usage: hasher check"), "{errors}");
                assert_eq!(reads.get(), 0, "{command:?}");
            }
        }
        let (status, output, _) = run_text(&["check", "--expect", ABC, "-"], true, &b"abc"[..]);
        assert_eq!((status, output.as_str()), (0, "-: OK\n"));
        let (status, output, _) = run_text(&["check", "--expect", ABC, "-"], false, &b"abd"[..]);
        assert_eq!((status, output.as_str()), (1, "-: FAILED\n"));
        let (status, output, _) = run_text(&["hash", "--expect", ABC, "-"], false, &b"abd"[..]);
        assert_eq!((status, output.as_str()), (1, "-: MISMATCH\n"));
    }

    #[test]
    fn algorithms_is_list_and_describes_one_algorithm() {
        let mut table = Vec::new();
        list(&mut table).unwrap();
        let table = String::from_utf8(table).unwrap();
        for command in [&["algorithms"][..], &["list"][..]] {
            assert_eq!(
                run_text(command, true, io::empty()),
                (0, table.clone(), String::new())
            );
        }
        for &name in AlgorithmName::value_variants() {
            let text = details(name);
            for alias in name.names() {
                for command in ["algorithms", "list"] {
                    assert_eq!(
                        run_text(&[command, &alias], false, io::empty()),
                        (0, text.clone(), String::new())
                    );
                }
            }
            let specs = name.parameter_specs();
            let lines = text.lines().collect::<Vec<_>>();
            assert_eq!(lines.len(), 8 + specs.len(), "{text}");
            assert_eq!(lines[0], format!("name: {}", name.names()[0]));
            for (line, spec) in lines[5..].iter().zip(specs) {
                let parameter = spec.parameter().name();
                assert!(
                    line.starts_with(&format!("{parameter}: --{parameter} ")),
                    "{line}"
                );
            }
            let simd = match simd_cell(name.algorithm()) {
                "yes" => "yes",
                "-" => "no",
                _ => "not built",
            };
            assert!(text.contains(&format!("\nsimd: {simd}\n")), "{text}");
            let parallel = if name.algorithm().supports_parallel() {
                "yes"
            } else {
                "no"
            };
            assert!(
                text.contains(&format!("\nsupports_parallel: {parallel}\n")),
                "{text}"
            );
        }
        assert_eq!(
            run_text(&["algorithms", "sha-257"], false, io::empty()).0,
            2
        );
    }

    #[test]
    fn list_rows_follow_the_algorithm_table() {
        let mut output = Vec::new();
        list(&mut output).unwrap();
        // Without the `simd` feature every row shows `n/a`. With it, SHA-256,
        // SHA-224 and SHA-1 show `yes` where this CPU runs their SHA-2
        // instruction back end, CRC-32 and CRC-32C where it runs their CRC32
        // one, SHA-512 and SHA-384 where it runs their SHA-512 one,
        // CRC-64/NVME and CRC-64/XZ where they run their PMULL one, BLAKE3, XXH3-128 and
        // XXH3-64 where they run their NEON ones, and every other algorithm,
        // which has none, shows `-`. On x86-64 CRC-32 and the CRC-64s
        // (PCLMULQDQ), CRC-32C (SSE4.2) and BLAKE3, XXH3-128 and XXH3-64
        // (SSE2) can show `yes`.
        let cell = |accelerated: bool| match (hasher::simd_compiled(), accelerated) {
            (false, _) => "n/a",
            (true, true) => "yes",
            (true, false) => "-",
        };
        let sha2 = cell(hasher::Algorithm::Sha256.accelerated());
        let crc = cell(hasher::Algorithm::Crc32.accelerated());
        // On x86-64 the two CRC-32s need different CPU features (PCLMULQDQ and
        // SSE4.2), so each row has its own cell.
        let crc32c = cell(hasher::Algorithm::Crc32c.accelerated());
        let sha512 = cell(hasher::Algorithm::Sha512.accelerated());
        let pmull = cell(hasher::Algorithm::Crc64Nvme.accelerated());
        // BLAKE3 and XXH3 use one token on each architecture, NEON on AArch64
        // and SSE2 on x86-64, so their rows share a cell.
        let vector = cell(hasher::Algorithm::Blake3.accelerated());
        let other = cell(false);
        assert_eq!(hasher::simd_compiled(), cfg!(feature = "simd"));
        assert_eq!(
            hasher::Algorithm::Xxh3_128.accelerated(),
            hasher::Algorithm::Xxh3_64.accelerated()
        );
        assert_eq!(
            hasher::Algorithm::Xxh3_64.accelerated(),
            hasher::Algorithm::Blake3.accelerated()
        );
        for algorithm in [hasher::Algorithm::Sha224, hasher::Algorithm::Sha1] {
            assert_eq!(
                algorithm.accelerated(),
                hasher::Algorithm::Sha256.accelerated()
            );
        }
        if cfg!(target_arch = "aarch64") {
            assert_eq!(
                hasher::Algorithm::Crc32c.accelerated(),
                hasher::Algorithm::Crc32.accelerated()
            );
        }
        assert_eq!(
            hasher::Algorithm::Crc64Xz.accelerated(),
            hasher::Algorithm::Crc64Nvme.accelerated()
        );
        for algorithm in [
            hasher::Algorithm::Sha384,
            hasher::Algorithm::Sha512_256,
            hasher::Algorithm::Sha512_224,
        ] {
            assert_eq!(
                algorithm.accelerated(),
                hasher::Algorithm::Sha512.accelerated()
            );
        }
        assert_eq!(
            String::from_utf8(output).unwrap(),
            format!(
                "NAME                    ALIASES                                  BITS  CLASS              PARAMETERS     SIMD\n\
                 adler32                 adler-32                                 32    checksum           -              {other}\n\
                 blake2b-512             blake2b512                               512   cryptographic      -              {other}\n\
                 blake2s-256             blake2s256                               256   cryptographic      -              {other}\n\
                 blake2sp-256            blake2sp256                              256   cryptographic      -              {other}\n\
                 blake3                  b3                                       256   cryptographic      -              {vector}\n\
                 cityhash64              city64                                   64    non-cryptographic  seed, seed0    {other}\n\
                 crc16-modbus            crc16modbus                              16    checksum           -              {other}\n\
                 crc16-xmodem            crc16xmodem                              16    checksum           -              {other}\n\
                 crc32                   crc-32                                   32    checksum           -              {crc}\n\
                 crc32-cksum             cksum, crc32-posix                       32    checksum           -              {other}\n\
                 crc32c                  crc-32c                                  32    checksum           -              {crc32c}\n\
                 crc64-nvme              crc64nvme                                64    checksum           -              {pmull}\n\
                 crc64-xz                crc64xz                                  64    checksum           -              {pmull}\n\
                 farmhash-fingerprint64  farmhashfingerprint64                    64    non-cryptographic  -              {other}\n\
                 fnv1a-32                fnv1a32, fnv-1a-32                       32    non-cryptographic  -              {other}\n\
                 fnv1a-64                fnv1a64, fnv-1a-64                       64    non-cryptographic  -              {other}\n\
                 keccak-256              keccak256                                256   cryptographic      -              {other}\n\
                 kt128                   kangarootwelve, k12                      256   cryptographic      output-length  {other}\n\
                 md4                     -                                        128   legacy             -              {other}\n\
                 md5                     -                                        128   legacy             -              {other}\n\
                 murmur2                 murmurhash2                              32    non-cryptographic  seed           {other}\n\
                 murmur3-x64-128         murmurhash3-x64-128, mmh3-128            128   non-cryptographic  seed           {other}\n\
                 murmur3-x86-32          murmurhash3-x86-32, mmh3-32, murmur3-32  32    non-cryptographic  seed           {other}\n\
                 quickxorhash            quickxor                                 160   checksum           -              {other}\n\
                 rapidhash-v3            rapidhashv3                              64    non-cryptographic  seed           {other}\n\
                 ripemd160               ripemd-160, rmd160                       160   legacy             -              {other}\n\
                 sha1                    sha-1                                    160   legacy             -              {sha2}\n\
                 sha224                  sha-224                                  224   cryptographic      -              {sha2}\n\
                 sha256                  sha-256                                  256   cryptographic      -              {sha2}\n\
                 sha3-224                sha3_224                                 224   cryptographic      -              {other}\n\
                 sha3-256                sha3_256                                 256   cryptographic      -              {other}\n\
                 sha3-384                sha3_384                                 384   cryptographic      -              {other}\n\
                 sha3-512                sha3_512                                 512   cryptographic      -              {other}\n\
                 sha384                  sha-384                                  384   cryptographic      -              {sha512}\n\
                 sha512                  sha-512                                  512   cryptographic      -              {sha512}\n\
                 sha512-224              sha512/224, sha-512/224, sha512_224      224   cryptographic      -              {sha512}\n\
                 sha512-256              sha512/256, sha-512/256, sha512_256      256   cryptographic      -              {sha512}\n\
                 shake128                shake-128                                256   cryptographic      output-length  {other}\n\
                 shake256                shake-256                                512   cryptographic      output-length  {other}\n\
                 siphash-1-3             siphash13                                64    keyed              key            {other}\n\
                 siphash-2-4             siphash24                                64    keyed              key            {other}\n\
                 sm3                     -                                        256   cryptographic      -              {other}\n\
                 streebog-256            streebog256, gost12-256                  256   cryptographic      -              {other}\n\
                 sum-bsd                 bsd, sumbsd                              16    checksum           -              {other}\n\
                 sum-sysv                sysv, sumsysv                            16    checksum           -              {other}\n\
                 whirlpool               -                                        512   cryptographic      -              {other}\n\
                 wyhash                  -                                        64    non-cryptographic  seed           {other}\n\
                 xxh3-128                xxh128, xxh3_128                         128   checksum           seed, key      {vector}\n\
                 xxh3-64                 xxh3, xxh3_64                            64    checksum           seed, key      {vector}\n\
                 xxh32                   xxhash32                                 32    checksum           seed           {other}\n\
                 xxh64                   xxhash64                                 64    checksum           seed           {other}\n"
            )
        );
    }

    /// Canonical names in `hasher list` order, read from the printed table.
    fn listed_names() -> Vec<String> {
        let mut output = Vec::new();
        list(&mut output).unwrap();
        String::from_utf8(output)
            .unwrap()
            .lines()
            .skip(1)
            .map(|line| line.split_whitespace().next().unwrap().to_owned())
            .collect()
    }

    #[test]
    fn list_names_are_sorted() {
        let names = listed_names();
        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(names, sorted);
    }

    #[test]
    fn list_covers_exactly_the_library_algorithms() {
        let mut library = hasher::Algorithm::all()
            .iter()
            .map(|algorithm| algorithm.name().to_owned())
            .collect::<Vec<_>>();
        library.sort();
        let mut listed = listed_names();
        listed.sort();
        assert_eq!(listed, library);
        let mut table = AlgorithmName::value_variants()
            .iter()
            .map(|algorithm| algorithm.names()[0].clone())
            .collect::<Vec<_>>();
        table.sort();
        assert_eq!(table, library);
        for &algorithm in AlgorithmName::value_variants() {
            assert_eq!(algorithm.algorithm().name(), algorithm.names()[0]);
        }
    }

    #[test]
    fn algorithm_table_matches_library_digest_lengths() {
        for &algorithm in AlgorithmName::value_variants() {
            let digest = hasher::hash_bytes(algorithm.algorithm(), b"").unwrap();
            assert_eq!(digest.as_bytes().len() * 8, algorithm.bits());
            assert_eq!(digest.to_hex().len(), algorithm.hex_digits());
        }
    }

    /// Runs `command` and returns its exit status, its stdout, and the number of
    /// pools it built on this thread.
    fn pools_built(command: &[&str], input: &[u8]) -> (u8, Vec<u8>, usize) {
        schedule::POOLS_BUILT.with(|built| built.set(0));
        let mut output = Vec::new();
        let status = run(args(command), false, input, &mut output, io::sink()).unwrap();
        (
            status,
            output,
            schedule::POOLS_BUILT.with(|built| built.get()),
        )
    }

    #[test]
    fn sequential_runs_build_no_pool_and_batches_build_one() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let files = ["Cargo.toml", "README.md", "src/main.rs", "src/hash.rs"]
            .map(|name| dir.join(name).into_os_string().into_string().unwrap());
        let files = files.iter().map(String::as_str).collect::<Vec<_>>();
        let with = |head: &[&'static str]| [head, &files[..]].concat();

        let (status, sequential, pools) = pools_built(&with(&["hash", "--jobs", "1"]), b"");
        assert_eq!((status, pools), (0, 0));
        let (status, parallel, pools) = pools_built(&with(&["hash", "--jobs", "3"]), b"");
        assert_eq!((status, pools), (0, 1));
        assert_eq!(parallel, sequential);
        // Stdin in the middle splits the batch, and both halves share the pool.
        let mut middle = with(&["hash", "--jobs", "8"]);
        middle.insert(4, "-");
        assert_eq!(pools_built(&middle, b"abc").2, 1);
        // One file operand, with or without stdin: no pool.
        assert_eq!(pools_built(&["hash", "-j", "8", files[0], "-"], b"").2, 0);
        assert_eq!(pools_built(&["hash", "-j", "8", "-", files[0]], b"").2, 0);
        assert_eq!(pools_built(&["hash", "-j", "8", files[0]], b"").2, 0);
        // Two file operands around stdin: a pool of 2.
        let split = ["hash", "-j", "8", files[0], "-", files[1]];
        assert_eq!(pools_built(&split, b"abc").2, 1);
        // A non-regular file is still a file operand.
        #[cfg(unix)]
        assert_eq!(
            pools_built(&["hash", "-j", "8", files[0], "/dev/null"], b"").2,
            1
        );
        // `--expect` takes one input; even a plan built for it builds no pool.
        let (status, _, pools) = pools_built(&["hash", "-j", "8", "--expect", ABC, "-"], b"abc");
        assert_eq!((status, pools), (0, 0));

        // Two sumfiles, one pool for the whole invocation.
        let sumfile = String::from_utf8(sequential).unwrap();
        let sandbox = std::env::temp_dir().join(format!("hasher-pools-{}", std::process::id()));
        std::fs::write(&sandbox, &sumfile).unwrap();
        let sandbox_path = sandbox.to_str().unwrap();
        let (status, _, pools) =
            pools_built(&["check", "-j", "4", sandbox_path, "-"], sumfile.as_bytes());
        assert_eq!((status, pools), (0, 1));
        let (status, _, pools) =
            pools_built(&["check", "-j", "1", sandbox_path, "-"], sumfile.as_bytes());
        assert_eq!((status, pools), (0, 0));
        std::fs::remove_file(&sandbox).unwrap();
    }

    #[test]
    fn reports_output_failures_from_a_pool() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let manifest = dir
            .join("Cargo.toml")
            .into_os_string()
            .into_string()
            .unwrap();
        let readme = dir
            .join("README.md")
            .into_os_string()
            .into_string()
            .unwrap();
        let sumfile = [manifest_line(ABC), manifest_line(ABC)].concat();
        let cases: [(&[&str], &[u8]); 3] = [
            (&["hash", "-j", "2", &manifest, &readme, &manifest], b""),
            (&["hash", "-j", "2", &manifest, "-", &readme], b"abc"),
            (&["check", "-j", "2", "-"], &sumfile),
        ];
        for (command, input) in cases {
            for fail_on_flush in [false, true] {
                for kind in OUTPUT_FAILURES {
                    let output = FaultyOutput {
                        fail_on_flush,
                        kind,
                    };
                    assert_output_failure(command, input, output, kind);
                }
            }
        }
    }

    /// A stdin reader that records, on its first read, whether `output` already
    /// holds `expected`.
    struct ObservingReader {
        output: Rc<RefCell<Vec<u8>>>,
        expected: String,
        observed: Rc<Cell<Option<bool>>>,
        contents: io::Cursor<Vec<u8>>,
    }

    impl Read for ObservingReader {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if self.observed.get().is_none() {
                let written = String::from_utf8(self.output.borrow().clone()).unwrap();
                self.observed.set(Some(written.contains(&self.expected)));
            }
            self.contents.read(buffer)
        }
    }

    struct SharedOutput(Rc<RefCell<Vec<u8>>>);

    impl Write for SharedOutput {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.borrow_mut().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn check_writes_a_sumfile_verdicts_before_reading_the_next() {
        let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        let label = label::path_label(manifest.as_os_str());
        let line = String::from_utf8(manifest_line(&"0".repeat(64))).unwrap();
        let sumfile = std::env::temp_dir().join(format!("hasher-stream-{}", std::process::id()));
        std::fs::write(&sumfile, line.repeat(3)).unwrap();
        let sumfile_arg = sumfile.to_str().unwrap();
        for jobs in ["1", "4"] {
            let output = Rc::new(RefCell::new(Vec::new()));
            let observed = Rc::new(Cell::new(None));
            let reader = ObservingReader {
                output: Rc::clone(&output),
                expected: format!("{label}: FAILED\n").repeat(3),
                observed: Rc::clone(&observed),
                contents: io::Cursor::new(line.clone().into_bytes()),
            };
            let status = run(
                args(&["check", "-j", jobs, sumfile_arg, "-"]),
                false,
                reader,
                SharedOutput(Rc::clone(&output)),
                io::sink(),
            )
            .unwrap();
            assert_eq!(status, 1);
            assert_eq!(observed.get(), Some(true), "--jobs {jobs}");
            assert_eq!(
                String::from_utf8(output.borrow().clone()).unwrap(),
                format!("{label}: FAILED\n").repeat(4)
            );
        }
        std::fs::remove_file(&sumfile).unwrap();
    }

    /// Accepts `lines` lines, then fails every write.
    struct FailAfterLines {
        lines: usize,
    }

    impl Write for FailAfterLines {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if self.lines == 0 {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            self.lines -= bytes
                .iter()
                .filter(|&&byte| byte == b'\n')
                .count()
                .min(self.lines);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// A stdin reader that counts its reads.
    struct CountingReader(Rc<Cell<usize>>);

    impl Read for CountingReader {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            self.0.set(self.0.get() + 1);
            Ok(0)
        }
    }

    #[test]
    fn an_output_failure_in_a_later_window_stops_further_work() {
        let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        let manifest = manifest.to_str().unwrap();
        // With two jobs a window holds 8 files; the failure comes in the third.
        let mut hash_args = vec!["hash", "-j", "2"];
        hash_args.extend([manifest; 30]);
        hash_args.push("-");
        let sumfile = std::env::temp_dir().join(format!("hasher-later-{}", std::process::id()));
        std::fs::write(&sumfile, manifest_line(&"0".repeat(64)).repeat(30)).unwrap();
        let check_args = ["check", "-j", "2", sumfile.to_str().unwrap(), "-"];
        for command in [&hash_args[..], &check_args[..]] {
            let reads = Rc::new(Cell::new(0));
            let status = run(
                args(command),
                false,
                CountingReader(Rc::clone(&reads)),
                FailAfterLines { lines: 20 },
                io::sink(),
            )
            .unwrap();
            assert_eq!(status, BROKEN_PIPE_STATUS, "{command:?}");
            // Stdin comes after every window, so it is never read.
            assert_eq!(reads.get(), 0, "{command:?}");
        }
        std::fs::remove_file(&sumfile).unwrap();
    }

    #[test]
    fn benchmark_prints_the_header_and_one_row_per_algorithm() {
        let mut output = Vec::new();
        let mut errors = Vec::new();
        let status = run(
            args(&[
                "benchmark",
                "--size",
                "1",
                "--min-time",
                "0",
                "-a",
                "sha256",
                "-a",
                "crc32",
                "-a",
                "sha-256",
            ]),
            false,
            &b""[..],
            &mut output,
            &mut errors,
        )
        .unwrap();
        assert_eq!(status, 0);
        assert!(errors.is_empty(), "{:?}", String::from_utf8_lossy(&errors));
        let text = String::from_utf8(output).unwrap();
        let (header, table) = text.split_once("\n\n").expect("a blank line");
        let keys = header
            .lines()
            .map(|line| line.split_once(": ").expect("key: value").0)
            .collect::<Vec<_>>();
        assert_eq!(
            keys,
            [
                "hasher",
                "arch",
                "os",
                "cpus",
                "simd",
                "jobs",
                "large input",
                "small input",
                "figures"
            ]
        );
        assert!(header.contains(&format!("hasher: {}\n", env!("CARGO_PKG_VERSION"))));
        assert!(header.contains("\nlarge input: 1 MiB\n"), "{header}");
        assert!(header.contains("\nsmall input: 64 B\n"), "{header}");
        let simd = if cfg!(feature = "simd") {
            "built"
        } else {
            "not built"
        };
        assert!(header.contains(&format!("\nsimd: {simd}\n")), "{header}");
        let jobs = schedule::default_jobs();
        assert!(header.contains(&format!("\njobs: {jobs}\n")), "{header}");

        let mut lines = table.lines();
        assert_eq!(
            lines.next().unwrap().split_whitespace().collect::<Vec<_>>(),
            [
                "NAME",
                "SMALL",
                "LARGE",
                "SIMD",
                "JOBS",
                "SIMD+JOBS",
                "RATIO"
            ]
        );
        // A noisy cell ends in ` ±N%`; drop that word.
        let rows = lines
            .map(|line| {
                line.split_whitespace()
                    .filter(|word| !word.starts_with('±'))
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>();
        assert_eq!(rows.len(), 2, "{table}");
        assert_eq!((rows[0][0], rows[1][0]), ("crc32", "sha256"));
        let rate = |cell: &str| {
            let rate = cell.parse::<f64>().unwrap_or_else(|_| panic!("{cell:?}"));
            assert!(rate > 0.0 && rate.is_finite(), "{cell}");
        };
        for row in &rows {
            assert_eq!(row.len(), 7, "{row:?}");
            rate(row[1]);
            rate(row[2]);
            assert!(row[6].ends_with('x'), "{row:?}");
        }
        let simd_cell = |algorithm: hasher::Algorithm, row: &[&str]| {
            if !cfg!(feature = "simd") {
                assert_eq!(row[3], "n/a");
            } else if algorithm.accelerated() {
                rate(row[3]);
            } else {
                assert_eq!(row[3], "-");
            }
        };
        simd_cell(hasher::Algorithm::Crc32, &rows[0]);
        simd_cell(hasher::Algorithm::Sha256, &rows[1]);
        // SHA-256 is never split across threads.
        assert_eq!(rows[1][4], "-");
        let not_simd = if cfg!(feature = "simd") { "-" } else { "n/a" };
        assert_eq!(rows[1][5], not_simd);
        if jobs > 1 {
            rate(rows[0][4]);
        } else {
            assert_eq!(rows[0][4], "-");
        }
    }

    #[test]
    fn command_definition_is_valid() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }
}
