use crate::{
    cli::{self, AlgorithmName, CheckArgs},
    expect::{self, DigestForm, Verdicts},
    label::{self, path_label, unescape_borrowed},
    schedule::{self, Executor, Outcome},
};
use clap::{ValueEnum, error::ErrorKind};
use std::{
    borrow::Cow,
    ffi::OsStr,
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

/// Runs `hasher check`: with `--expect`, verifies its one operand against
/// that digest; otherwise verifies the files named in each sumfile, or in
/// stdin when no sumfile is given and stdin is not a terminal.
pub(crate) fn run(
    args: CheckArgs,
    stdin_is_terminal: bool,
    input: &mut impl Read,
    output: &mut impl Write,
    errors: &mut impl Write,
) -> io::Result<u8> {
    let params = match args.parameters.params("check", args.algorithm) {
        Ok(params) => params,
        Err(error) => return cli::report(&error, output, errors),
    };
    let execution = match cli::execution("check", args.performance.simd) {
        Ok(execution) => execution,
        Err(error) => return cli::report(&error, output, errors),
    };
    let jobs = cli::jobs(args.performance.jobs);
    let form = DigestForm::from_flag(args.base64);
    if let Some(expected) = &args.expect {
        // The operand is the file to hash; there is no implicit stdin.
        let (path, expected) =
            match expect::one_input("check", &args.operands, expected).and_then(|path| {
                expect::validate("check", args.algorithm, &params, expected, form)
                    .map(|bytes| (path, bytes))
            }) {
                Ok(checked) => checked,
                Err(error) => return cli::report(&error, output, errors),
            };
        let verdicts = Verdicts {
            mismatch: "FAILED",
            quiet: args.quiet,
        };
        return expect::verify(
            &path,
            &expected,
            args.algorithm,
            &params,
            &execution,
            jobs,
            verdicts,
            input,
            output,
            errors,
        );
    }
    let stdin = OsStr::new("-");
    let sumfiles = if args.operands.is_empty() {
        if stdin_is_terminal {
            let help = cli::subcommand("check").render_help().to_string();
            errors.write_all(help.as_bytes())?;
            errors.flush()?;
            return Ok(2);
        }
        vec![PathBuf::from(stdin)]
    } else {
        args.operands
    };
    if sumfiles
        .iter()
        .filter(|path| path.as_os_str() == stdin)
        .count()
        > 1
    {
        let error = cli::usage_error(
            "check",
            ErrorKind::ArgumentConflict,
            "stdin may appear only once",
        );
        return cli::report(&error, output, errors);
    }

    // One sumfile at a time: read it on this thread, verify its lines through
    // the scheduler as they are parsed, write its verdicts, then drop it.
    let algorithm = args.algorithm.algorithm();
    // The digest length a line must have, from this command line alone.
    let hex_digits = cli::digest_hex_digits(args.algorithm, &params);
    // The shortest hex field that could be a digest of another algorithm or
    // length; a shorter one is a malformed line, not a wrong length.
    let plausible = min_plausible_digits(args.algorithm);
    let executor = Executor::deferred(jobs);
    let sequential = executor.is_sequential();
    // The pool has `jobs` threads, so every target gets one library thread,
    // also in a window with a single digest line that runs on this thread.
    // Kept simple on purpose: a window's size is not known when its targets
    // are hashed.
    let threads = schedule::inner_threads(jobs, executor.threads());
    let mut failed = false;
    for sumfile in &sumfiles {
        let sumfile_label = path_label(sumfile.as_os_str());
        let contents = if sumfile.as_os_str() == stdin {
            let mut contents = Vec::new();
            input.read_to_end(&mut contents).map(|_| contents)
        } else {
            fs::read(sumfile)
        };
        let contents = match contents {
            Ok(contents) => contents,
            Err(error) => {
                writeln!(errors, "hasher: {sumfile_label}: {error}")?;
                failed = true;
                continue;
            }
        };
        let contents = contents.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&contents);
        let mut lines_seen = false;
        let entries = contents
            .split(|&byte| byte == b'\n')
            .enumerate()
            .filter_map(|(index, line)| {
                let line = line.strip_suffix(b"\r").unwrap_or(line);
                if line.is_empty() {
                    return None;
                }
                lines_seen = true;
                Some(
                    match parse_line(line, args.algorithm, hex_digits, plausible, form) {
                        Ok((expected, label, path)) => Entry::Verify {
                            expected,
                            label,
                            path,
                        },
                        Err(LineError::Malformed) => Entry::Malformed { line: index + 1 },
                        Err(LineError::WrongLength { digits }) => Entry::WrongLength {
                            line: index + 1,
                            digits,
                        },
                        Err(LineError::OtherAlgorithm { algorithm }) => Entry::OtherAlgorithm {
                            line: index + 1,
                            algorithm,
                        },
                    },
                )
            });
        // Every digest line goes to `work`, which hashes a regular file and
        // returns any other open handle unread, for the sink to read here.
        schedule::run(
            entries,
            &executor,
            |entry| matches!(entry, Entry::Verify { .. }),
            |entry| match entry {
                Entry::Verify { path, .. } => {
                    schedule::open_regular(Path::new(path), sequential, |file| {
                        cli::digest_reader(algorithm, &params, &execution, file, threads)
                    })
                }
                Entry::Malformed { .. }
                | Entry::WrongLength { .. }
                | Entry::OtherAlgorithm { .. } => Outcome::Local,
            },
            |entry, outcome| {
                let result = match outcome {
                    Outcome::Done(result) => Some(result),
                    Outcome::Deferred(file) => Some(cli::digest_reader(
                        algorithm, &params, &execution, file, threads,
                    )),
                    Outcome::Local => None,
                };
                match (entry, result) {
                    (
                        Entry::Verify {
                            expected, label, ..
                        },
                        Some(result),
                    ) => match result {
                        Ok(digest)
                            if expect::decode_digest(expected, hex_digits / 2, form).as_deref()
                                == Some(digest.as_bytes()) =>
                        {
                            if !args.quiet {
                                writeln!(output, "{label}: OK")?;
                            }
                        }
                        Ok(_) => {
                            writeln!(output, "{label}: FAILED")?;
                            failed = true;
                        }
                        Err(error) => {
                            writeln!(errors, "hasher: {label}: {error}")?;
                            failed = true;
                        }
                    },
                    (Entry::Malformed { line }, _) => {
                        writeln!(errors, "hasher: {sumfile_label}:{line}: malformed line")?;
                        failed = true;
                    }
                    (Entry::WrongLength { line, digits }, _) => {
                        writeln!(
                            errors,
                            "hasher: {sumfile_label}:{line}: {}",
                            wrong_length(args.algorithm, &params, hex_digits, digits)
                        )?;
                        failed = true;
                    }
                    (Entry::OtherAlgorithm { line, algorithm }, _) => {
                        let tag = &algorithm.names()[0];
                        let selected = &args.algorithm.names()[0];
                        writeln!(
                            errors,
                            "hasher: {sumfile_label}:{line}: line is for {tag}, not {selected}; \
                             use -a {tag}"
                        )?;
                        failed = true;
                    }
                    (Entry::Verify { .. }, None) => {
                        unreachable!("every digest line is given to work")
                    }
                }
                Ok::<_, io::Error>(())
            },
        )?;
        if !lines_seen {
            writeln!(errors, "hasher: {sumfile_label}: no digest lines found")?;
            failed = true;
        }
    }
    output.flush()?;
    errors.flush()?;
    Ok(u8::from(failed))
}

/// One non-empty line of a sumfile, borrowed from the sumfile's contents.
enum Entry<'a> {
    /// A line that is not a digest line, numbered from 1.
    Malformed { line: usize },
    /// A digest line whose digest has `digits` hex digits, not the number the
    /// selected algorithm and output length give; numbered from 1.
    WrongLength { line: usize, digits: usize },
    /// A tagged digest line whose tag names `algorithm`, not the selected
    /// one; numbered from 1.
    OtherAlgorithm {
        line: usize,
        algorithm: AlgorithmName,
    },
    /// A digest line, whose file is opened by the scheduler's `work`;
    /// `expected` is the digest as written, hex or base64, and `label` the
    /// escaped name for status lines and diagnostics.
    Verify {
        expected: &'a str,
        label: Cow<'a, str>,
        path: Cow<'a, OsStr>,
    },
}

/// Why [`parse_line`] rejected a line.
#[derive(Debug, PartialEq, Eq)]
enum LineError {
    /// Not a digest line at all.
    Malformed,
    /// A digest line in every respect but the digest's length: `digits` hex
    /// digits instead of the selected algorithm's.
    WrongLength { digits: usize },
    /// A tagged line for another algorithm than the selected one.
    OtherAlgorithm { algorithm: AlgorithmName },
}

/// A digest line parsed by [`parse_line`]: the digest as written, the label
/// for status lines and diagnostics, and the path to open.
type Parsed<'a> = (&'a str, Cow<'a, str>, Cow<'a, OsStr>);

/// Parses one sumfile line into the digest as written, the label for status
/// lines and diagnostics, and the path. Three forms are read, each optionally
/// preceded by one backslash: `{digest}  {name}` (text mode), `{digest}
/// *{name}` (the GNU binary-mode marker, which has no other effect) and the
/// BSD tagged form `{TAG} ({name}) = {digest}`, split at the first ` (` and
/// the last `) = `. After a leading backslash the name is unescaped (`\\`,
/// `\n`, `\r`, `\xhh`; see [`label::unescape`]); without one it is taken
/// literally (the GNU rule). A tag is resolved by [`resolve_tag`]: one that
/// names no algorithm is malformed, and one that names another algorithm than
/// `selected` is [`LineError::OtherAlgorithm`], checked before the digest.
///
/// The digest is hex or base64, told apart as [`expect::decode_digest`] does
/// with `form`: by default a field made only of hex digits is hex, and any
/// other field must be the canonical padded base64 of a digest of
/// `hex_digits / 2` bytes; with [`DigestForm::Base64`] every field must be
/// that base64, and a field that is not is malformed, never a wrong length.
/// Rejects a malformed line, including an empty digest, a field that is
/// neither form, an empty name, the name `-`, and any raw byte outside `0x20`
/// to `0x7E`. A line that is well formed but whose hex digest is not
/// `hex_digits` hex digits is [`LineError::WrongLength`] only when the digest
/// is plausible, an even number of at least `plausible` hex digits (see
/// [`min_plausible_digits`]); any other width is malformed. Base64 of another
/// length is malformed.
fn parse_line(
    line: &[u8],
    selected: AlgorithmName,
    hex_digits: usize,
    plausible: usize,
    form: DigestForm,
) -> Result<Parsed<'_>, LineError> {
    let line = std::str::from_utf8(line).map_err(|_| LineError::Malformed)?;
    let (escaped, line) = match line.strip_prefix('\\') {
        Some(rest) => (true, rest),
        None => (false, line),
    };
    let plain = line.split_once(' ').and_then(|(digest, rest)| {
        rest.strip_prefix([' ', '*'])
            .map(|name| (None, digest, name))
    });
    let (tag, digest, name) = match plain {
        Some(plain) => plain,
        None => {
            let (tag, rest) = line.split_once(" (").ok_or(LineError::Malformed)?;
            let (name, digest) = rest.rsplit_once(") = ").ok_or(LineError::Malformed)?;
            (Some(tag), digest, name)
        }
    };
    if name.is_empty() || name == "-" {
        return Err(LineError::Malformed);
    }
    let (label, path) = if escaped {
        (
            Cow::Borrowed(name),
            unescape_borrowed(name).ok_or(LineError::Malformed)?,
        )
    } else {
        label::literal(name).ok_or(LineError::Malformed)?
    };
    if let Some(tag) = tag {
        let algorithm = resolve_tag(tag).ok_or(LineError::Malformed)?;
        if algorithm != selected {
            return Err(LineError::OtherAlgorithm { algorithm });
        }
    }
    let hex = form == DigestForm::Detect && digest.bytes().all(|byte| byte.is_ascii_hexdigit());
    if digest.is_empty() || (!hex && expect::decode_digest(digest, hex_digits / 2, form).is_none())
    {
        return Err(LineError::Malformed);
    }
    if hex && digest.len() != hex_digits {
        if digest.len() % 2 == 0 && digest.len() >= plausible {
            return Err(LineError::WrongLength {
                digits: digest.len(),
            });
        }
        return Err(LineError::Malformed);
    }
    Ok((digest, label, path))
}

/// The algorithm a BSD tag names: the tag lowercased, with `/` and `_`
/// replaced by `-`, equal to a canonical name or alias of [`AlgorithmName`]
/// treated the same way, so `SHA256`, `SHA512/256` and `SHA3_256` resolve.
fn resolve_tag(tag: &str) -> Option<AlgorithmName> {
    let normalize = |name: &str| name.to_ascii_lowercase().replace(['/', '_'], "-");
    let tag = normalize(tag);
    AlgorithmName::value_variants()
        .iter()
        .copied()
        .find(|algorithm| algorithm.names().iter().any(|name| normalize(name) == tag))
}

/// The fewest hex digits a digest field may have to count as a digest of the
/// wrong length when `algorithm` is selected: 2 (one byte) for an algorithm
/// that takes `--output-length`, otherwise the shortest default digest of any
/// algorithm in the table (4, for the 16-bit `sum` checksums).
fn min_plausible_digits(algorithm: AlgorithmName) -> usize {
    if takes_output_length(algorithm) {
        2
    } else {
        AlgorithmName::value_variants()
            .iter()
            .map(|name| name.hex_digits())
            .min()
            .unwrap_or(2)
    }
}

/// Whether `algorithm` accepts `--output-length`.
fn takes_output_length(algorithm: AlgorithmName) -> bool {
    algorithm
        .algorithm()
        .parameters()
        .contains(&hasher::Parameter::OutputLength)
}

/// The diagnostic for a digest of `digits` hex digits where `algorithm` with
/// `params` gives `expected`. It never guesses the algorithm from the width;
/// it names the options that select another one.
fn wrong_length(
    algorithm: AlgorithmName,
    params: &hasher::Params,
    expected: usize,
    digits: usize,
) -> String {
    let name = &algorithm.names()[0];
    let selected = match params.get_output_length() {
        Some(bytes) => format!("{name} with --output-length {bytes}"),
        None => name.clone(),
    };
    let hint = if takes_output_length(algorithm) {
        "select the list's algorithm with -a, or its digest length in bytes with --output-length"
    } else {
        "select the list's algorithm with -a"
    };
    format!(
        "wrong digest length for {selected}: expected {expected} hex digits, found {digits}; {hint}"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    /// [`super::parse_line`] with SHA-256 selected, for lines without a tag.
    fn parse_line(
        line: &[u8],
        hex_digits: usize,
        plausible: usize,
        form: DigestForm,
    ) -> Result<Parsed<'_>, LineError> {
        super::parse_line(line, AlgorithmName::Sha256, hex_digits, plausible, form)
    }

    #[test]
    fn parse_line_rejects_empty_and_stdin_labels() {
        for label in ["", "-"] {
            let line = format!("{ABC}  {label}");
            assert_eq!(
                parse_line(
                    line.as_bytes(),
                    AlgorithmName::Sha256.hex_digits(),
                    8,
                    DigestForm::Detect
                ),
                Err(LineError::Malformed)
            );
        }
    }

    #[test]
    fn parse_line_reports_a_wrong_length_only_for_well_formed_lines() {
        let digits = AlgorithmName::Sha256.hex_digits();
        for (line, digits_found) in [(&ABC[..60], 60), (&format!("{ABC}{ABC}")[..], 128)] {
            let line = format!("{line}  file");
            assert_eq!(
                parse_line(line.as_bytes(), digits, 8, DigestForm::Detect),
                Err(LineError::WrongLength {
                    digits: digits_found
                })
            );
        }
        let short = &ABC[..60];
        for line in [
            format!("{short} file"),
            format!("{short}  "),
            format!("{short}  -"),
            format!("\\{short}  bad\\escape"),
            format!("{}  file", "z".repeat(60)),
            "  file".to_owned(),
        ] {
            assert_eq!(
                parse_line(line.as_bytes(), digits, 8, DigestForm::Detect),
                Err(LineError::Malformed),
                "{line:?}"
            );
        }
    }

    #[test]
    fn only_plausible_widths_are_wrong_lengths() {
        assert_eq!(min_plausible_digits(AlgorithmName::Sha256), 4);
        assert_eq!(min_plausible_digits(AlgorithmName::Crc32), 4);
        assert_eq!(min_plausible_digits(AlgorithmName::SumBsd), 4);
        assert_eq!(min_plausible_digits(AlgorithmName::SumSysv), 4);
        assert_eq!(min_plausible_digits(AlgorithmName::Shake256), 2);
        assert_eq!(min_plausible_digits(AlgorithmName::Shake128), 2);
        let plausible = min_plausible_digits(AlgorithmName::Sha256);
        let sha256 =
            |line: &str| parse_line(line.as_bytes(), 64, plausible, DigestForm::Detect).err();
        let long_odd = format!("{}  file", "a".repeat(1001));
        for line in [
            "de  facto standard",
            "ab  cd  one.bin",
            &format!("{}  file", &ABC[..63]),
            "a  file",
            "ab  file",
            "abcde  file",
            &long_odd,
        ] {
            assert_eq!(sha256(line), Some(LineError::Malformed), "{line:?}");
        }
        for (digits, line) in [
            (4, "40ac  file".to_owned()),
            (6, "abcdef  file".to_owned()),
            (8, "cbf43926  file".to_owned()),
            (40, format!("{}  file", &ABC[..40])),
            (128, format!("{ABC}{ABC}  file")),
            (1000, format!("{}  file", "a".repeat(1000))),
        ] {
            assert_eq!(sha256(&line), Some(LineError::WrongLength { digits }));
        }
        // Under an algorithm with --output-length, one byte is plausible.
        assert_eq!(
            parse_line(b"ab  file", 128, 2, DigestForm::Detect),
            Err(LineError::WrongLength { digits: 2 })
        );
        assert_eq!(
            parse_line(b"abc  file", 128, 2, DigestForm::Detect),
            Err(LineError::Malformed)
        );
    }

    #[test]
    fn wrong_length_names_the_options_that_select_another_algorithm() {
        let none = hasher::Params::new();
        assert_eq!(
            wrong_length(AlgorithmName::Sha512, &none, 128, 64),
            "wrong digest length for sha512: expected 128 hex digits, found 64; \
             select the list's algorithm with -a"
        );
        assert_eq!(
            wrong_length(AlgorithmName::Shake128, &none, 64, 32),
            "wrong digest length for shake128: expected 64 hex digits, found 32; \
             select the list's algorithm with -a, or its digest length in bytes with --output-length"
        );
        let sixteen = hasher::Params::new().output_length(16);
        assert!(
            wrong_length(AlgorithmName::Shake256, &sixteen, 32, 64)
                .starts_with("wrong digest length for shake256 with --output-length 16: ")
        );
    }

    #[test]
    fn parse_line_accepts_base64_of_the_selected_length_only() {
        const ABC64: &str = "ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=";
        let line = format!("{ABC64}  file");
        let (digest, label, _) = parse_line(line.as_bytes(), 64, 4, DigestForm::Detect).unwrap();
        assert_eq!((digest, label.as_ref()), (ABC64, "file"));
        // CRC-16/XMODEM and CRC-32, where hex and base64 have the same length.
        assert_eq!(
            parse_line(b"ndY=  f", 4, 4, DigestForm::Detect).unwrap().0,
            "ndY="
        );
        assert_eq!(
            parse_line(b"9dd6  f", 4, 4, DigestForm::Detect).unwrap().0,
            "9dd6"
        );
        assert_eq!(
            parse_line(b"NSRBwg==  f", 8, 4, DigestForm::Detect)
                .unwrap()
                .0,
            "NSRBwg=="
        );
        for line in [
            format!("{}  file", &ABC64[..43]),
            format!("{}==  file", &ABC64[..42]),
            format!("{}1=  file", &ABC64[..42]),
            format!("{}  file", ABC64.replace('+', "-")),
            format!("{ABC64}  -"),
            format!("{ABC64}  "),
            "Zm9vYg==  file".to_owned(),
        ] {
            assert_eq!(
                parse_line(line.as_bytes(), 64, 4, DigestForm::Detect),
                Err(LineError::Malformed),
                "{line:?}"
            );
        }
        // Wrong-length handling stays hex-only.
        assert_eq!(
            parse_line(b"ndY=  f", 8, 4, DigestForm::Detect),
            Err(LineError::Malformed)
        );
        assert_eq!(
            parse_line(b"9dd6  f", 8, 4, DigestForm::Detect),
            Err(LineError::WrongLength { digits: 4 })
        );
    }

    #[test]
    fn parse_line_reads_only_base64_when_forced() {
        let base64 = DigestForm::Base64;
        assert_eq!(parse_line(b"669c  f", 6, 2, base64).unwrap().0, "669c");
        assert_eq!(parse_line(b"ndY=  f", 4, 4, base64).unwrap().0, "ndY=");
        // Hex is malformed, never a wrong length; a hex field that is also
        // base64 of the right length is a digest, which then fails.
        for line in [&b"ebaf5c  f"[..], b"ab  f", b"669c  -", b"669c  "] {
            assert_eq!(
                parse_line(line, 6, 2, base64).err(),
                Some(LineError::Malformed),
                "{line:?}"
            );
        }
        assert_eq!(parse_line(b"abcd  f", 6, 2, base64).unwrap().0, "abcd");
        // Four base64 characters without padding are three bytes, not two.
        assert_eq!(
            parse_line(b"9dd6  f", 4, 4, base64),
            Err(LineError::Malformed)
        );
    }

    #[test]
    fn parse_line_keeps_label_spaces() {
        let line = format!("{ABC}   two  spaces ");
        let (hex, label, path) = parse_line(
            line.as_bytes(),
            AlgorithmName::Sha256.hex_digits(),
            8,
            DigestForm::Detect,
        )
        .unwrap();
        assert_eq!((hex, label.as_ref()), (ABC, " two  spaces "));
        assert_eq!(path, OsStr::new(" two  spaces "));
    }

    #[test]
    fn parse_line_reads_the_binary_marker() {
        let line = format!("{ABC} *a.txt");
        let (_, label, path) = parse_line(line.as_bytes(), 64, 4, DigestForm::Detect).unwrap();
        assert_eq!(
            (label.as_ref(), path.as_ref()),
            ("a.txt", OsStr::new("a.txt"))
        );
        let line = format!("{ABC}  *a.txt");
        let (_, _, path) = parse_line(line.as_bytes(), 64, 4, DigestForm::Detect).unwrap();
        assert_eq!(path, OsStr::new("*a.txt"));
        for line in [format!("{ABC} *"), format!("{ABC} -a"), format!("{ABC} *-")] {
            assert_eq!(
                parse_line(line.as_bytes(), 64, 4, DigestForm::Detect).err(),
                Some(LineError::Malformed),
                "{line:?}"
            );
        }
    }

    #[test]
    fn parse_line_unescapes_only_after_a_leading_backslash() {
        let line = format!("\\{ABC}  a\\\\b\\nc\\rd\\x09");
        let (digest, label, path) = parse_line(line.as_bytes(), 64, 4, DigestForm::Detect).unwrap();
        assert_eq!((digest, label.as_ref()), (ABC, "a\\\\b\\nc\\rd\\x09"));
        assert_eq!(path, OsStr::new("a\\b\nc\rd\t"));
        let line = format!("{ABC}  a\\\\b\\n");
        let (_, label, path) = parse_line(line.as_bytes(), 64, 4, DigestForm::Detect).unwrap();
        assert_eq!(path, OsStr::new("a\\\\b\\n"));
        assert_eq!(label, "a\\\\\\\\b\\\\n");
        for line in [
            format!("\\{ABC}  a\\tb"),
            format!("\\{ABC}  a\\"),
            format!("\\\\{ABC}  a"),
        ] {
            assert_eq!(
                parse_line(line.as_bytes(), 64, 4, DigestForm::Detect).err(),
                Some(LineError::Malformed),
                "{line:?}"
            );
        }
    }

    #[test]
    fn parse_line_reads_tagged_lines() {
        fn parse(
            line: &str,
            selected: AlgorithmName,
        ) -> Result<(String, String, std::ffi::OsString), LineError> {
            super::parse_line(line.as_bytes(), selected, 64, 4, DigestForm::Detect).map(
                |(digest, label, path)| (digest.to_owned(), label.into_owned(), path.into_owned()),
            )
        }
        let sha256 = AlgorithmName::Sha256;
        let (digest, label, path) = parse(&format!("SHA256 (a.txt) = {ABC}"), sha256).unwrap();
        assert_eq!(
            (digest.as_str(), label.as_str(), path.as_os_str()),
            (ABC, "a.txt", OsStr::new("a.txt"))
        );
        let (_, _, path) = parse(&format!("SHA256 (x) = y) = {ABC}"), sha256).unwrap();
        assert_eq!(path, OsStr::new("x) = y"));
        let (_, _, path) = parse(&format!("\\SHA256 (a\\nb) = {ABC}"), sha256).unwrap();
        assert_eq!(path, OsStr::new("a\nb"));
        let (_, _, path) = parse(
            &format!("SHA512/256 (f) = {ABC}"),
            AlgorithmName::Sha512_256,
        )
        .unwrap();
        assert_eq!(path, OsStr::new("f"));
        // The tag is checked before the digest's length.
        assert_eq!(
            parse(&format!("SHA512 (f) = {ABC}{ABC}"), sha256).err(),
            Some(LineError::OtherAlgorithm {
                algorithm: AlgorithmName::Sha512
            })
        );
        assert_eq!(
            parse(&format!("SHA256 (f) = {}", &ABC[..60]), sha256).err(),
            Some(LineError::WrongLength { digits: 60 })
        );
        for line in [
            format!("NOPE (f) = {ABC}"),
            format!("SHA256 (f)= {ABC}"),
            format!("SHA256 () = {ABC}"),
            format!("SHA256 (-) = {ABC}"),
            format!(" (f) = {ABC}"),
        ] {
            assert_eq!(
                parse(&line, sha256).err(),
                Some(LineError::Malformed),
                "{line:?}"
            );
        }
    }

    #[test]
    fn tags_resolve_to_canonical_names_and_aliases() {
        for (tag, algorithm) in [
            ("SHA256", AlgorithmName::Sha256),
            ("SHA-256", AlgorithmName::Sha256),
            ("SHA512/256", AlgorithmName::Sha512_256),
            ("SHA512_224", AlgorithmName::Sha512_224),
            ("SHA3-256", AlgorithmName::Sha3_256),
            ("SHA3_256", AlgorithmName::Sha3_256),
            ("MD5", AlgorithmName::Md5),
            ("BLAKE3", AlgorithmName::Blake3),
        ] {
            assert_eq!(resolve_tag(tag), Some(algorithm), "{tag}");
        }
        for tag in ["BLAKE2b", "SHA", "", "sha256 "] {
            assert_eq!(resolve_tag(tag), None, "{tag}");
        }
    }
}
