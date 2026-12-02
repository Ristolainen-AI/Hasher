//! Verification of one input against one expected digest, shared by
//! `hasher hash --expect` and `hasher check --expect`.

use crate::{
    base64,
    cli::{self, AlgorithmName},
    label::path_label,
    schedule::{self, Executor, Outcome},
};
use clap::error::ErrorKind;
use hasher::{Execution, Params};
use std::{
    ffi::OsStr,
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

/// How a command words its verdict.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Verdicts {
    /// Printed after `<label>: ` when the digests differ: `MISMATCH` for
    /// `hash`, `FAILED` for `check`.
    pub(crate) mismatch: &'static str,
    /// Leave out the `<label>: OK` line of a match.
    pub(crate) quiet: bool,
}

/// Returns the one input of `--expect HEX` in `command`, or a usage error if
/// `inputs` does not hold exactly one. With none, the message says that HEX
/// is the option's value and shows it, since the usual cause is a forgotten
/// digest that made the file name the value (`--expect one.bin`). `hash`
/// never has zero inputs here: it reads stdin or prints its help instead.
pub(crate) fn one_input(
    command: &str,
    inputs: &[PathBuf],
    expected: &str,
) -> Result<PathBuf, clap::Error> {
    match inputs {
        [input] => Ok(input.clone()),
        [] => Err(cli::usage_error(
            command,
            ErrorKind::TooFewValues,
            format!(
                "--expect takes the digest as its value and one FILE after it; \
                 no FILE was given (--expect {expected})"
            ),
        )),
        _ => Err(cli::usage_error(
            command,
            ErrorKind::TooManyValues,
            "--expect requires exactly one input",
        )),
    }
}

/// How a digest given on input (`--expect` or a sumfile line) is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DigestForm {
    /// Hex or base64, hex first (see [`decode_digest`]): the default.
    Detect,
    /// Base64 only, never hex: `--base64` on `check`, or on `hash` with
    /// `--expect`. It reads a base64 digest made only of hex-digit
    /// characters, which [`DigestForm::Detect`] takes for hex.
    Base64,
}

impl DigestForm {
    /// [`DigestForm::Base64`] when `--base64` was given.
    pub(crate) fn from_flag(base64: bool) -> Self {
        if base64 { Self::Base64 } else { Self::Detect }
    }
}

/// The digest bytes that `token` stands for when the digest is `bytes` bytes
/// long and is read as `form`, or `None` if it is not such a digest. With
/// [`DigestForm::Base64`], the token must be the canonical padded standard
/// base64 of `bytes` bytes. With [`DigestForm::Detect`], a token made only of hex digits is
/// hex and must have exactly `2 * bytes` digits, in either case. Any other
/// token is base64 and must be the canonical padded standard encoding of
/// `bytes` bytes, [`base64::encoded_len`] characters. Hex is tried first
/// because the two lengths coincide for 2 and 4 bytes, where the base64 form
/// always ends with `=`; a base64 digest made only of hex-digit characters,
/// possible only without padding (a multiple of 3 bytes), is read as hex.
pub(crate) fn decode_digest(token: &str, bytes: usize, form: DigestForm) -> Option<Vec<u8>> {
    if form == DigestForm::Detect && token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        if token.len() != 2 * bytes {
            return None;
        }
        let digits = token.as_bytes();
        Some(
            digits
                .chunks(2)
                .map(|pair| {
                    let pair = std::str::from_utf8(pair).expect("ASCII hex digits");
                    u8::from_str_radix(pair, 16).expect("two hex digits")
                })
                .collect(),
        )
    } else if token.len() == base64::encoded_len(bytes) {
        // The padding must match too: `0x9d` is four base64 characters, but
        // three bytes, not a two-byte digest.
        base64::decode(token).filter(|decoded| decoded.len() == bytes)
    } else {
        None
    }
}

/// Checks that `expected` is a digest of `algorithm` with `params` read as
/// `form` (see [`decode_digest`]), and returns its bytes. The digest length
/// is [`cli::digest_hex_digits`] halved. Anything else is a usage error of
/// `command`, which names only base64 with [`DigestForm::Base64`].
pub(crate) fn validate(
    command: &str,
    algorithm: AlgorithmName,
    params: &Params,
    expected: &str,
    form: DigestForm,
) -> Result<Vec<u8>, clap::Error> {
    let digits = cli::digest_hex_digits(algorithm, params);
    decode_digest(expected, digits / 2, form).ok_or_else(|| {
        let name = &algorithm.names()[0];
        let characters = base64::encoded_len(digits / 2);
        let message = match form {
            DigestForm::Detect => format!(
                "--expect needs {digits} hex digits for {name}, \
                 or {characters} characters of padded base64"
            ),
            DigestForm::Base64 => format!(
                "--expect needs {characters} characters of padded base64 for {name} with --base64"
            ),
        };
        cli::usage_error(command, ErrorKind::ValueValidation, message)
    })
}

/// Hashes `path` (`-` reads `input`) and compares its digest bytes with
/// `expected`, the bytes [`validate`] returned. Writes
/// `<label>: OK` (unless quiet) or `<label>: <mismatch>` to `output`, or a
/// read error to `errors`, and returns the exit status: 0 for a match, 1
/// otherwise. The input runs on the calling thread with every job of the
/// `--jobs` limit `jobs` available to the library.
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify(
    path: &Path,
    expected: &[u8],
    algorithm: AlgorithmName,
    params: &Params,
    execution: &Execution,
    jobs: usize,
    verdicts: Verdicts,
    input: &mut impl Read,
    output: &mut impl Write,
    errors: &mut impl Write,
) -> io::Result<u8> {
    let algorithm = algorithm.algorithm();
    let stdin = path.as_os_str() == OsStr::new("-");
    let files = usize::from(!stdin);
    let executor = Executor::new(schedule::plan(jobs, files, true));
    let sequential = executor.is_sequential();
    let threads = schedule::inner_threads(jobs, executor.threads());
    let mut exit_code = 0;
    schedule::run(
        [path],
        &executor,
        |_| !stdin,
        |path| {
            schedule::open_regular(path, sequential, |file| {
                cli::digest_reader(algorithm, params, execution, file, threads)
            })
        },
        |path, outcome| {
            let result = match outcome {
                Outcome::Done(result) => result,
                Outcome::Deferred(file) => {
                    cli::digest_reader(algorithm, params, execution, file, threads)
                }
                Outcome::Local => {
                    cli::digest_reader(algorithm, params, execution, &mut *input, threads)
                }
            };
            let label = path_label(path.as_os_str());
            match result {
                Ok(digest) if digest.as_bytes() == expected => {
                    if !verdicts.quiet {
                        writeln!(output, "{label}: OK")?;
                    }
                }
                Ok(_) => {
                    writeln!(output, "{label}: {}", verdicts.mismatch)?;
                    exit_code = 1;
                }
                Err(error) => {
                    writeln!(errors, "hasher: {label}: {error}")?;
                    exit_code = 1;
                }
            }
            Ok::<_, io::Error>(())
        },
    )?;
    output.flush()?;
    errors.flush()?;
    Ok(exit_code)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The hex and base64 forms of an `n`-byte digest never share a text:
    /// their lengths differ for every `n` except 2 and 4, and there the
    /// base64 form ends with `=`, which is not a hex digit.
    #[test]
    fn hex_and_base64_digests_cannot_be_confused() {
        for bytes in 1..=65536usize {
            let hex = 2 * bytes;
            let base64 = base64::encoded_len(bytes);
            if hex == base64 {
                assert!([2, 4].contains(&bytes), "{bytes}");
                assert!(!bytes.is_multiple_of(3), "{bytes}: base64 is padded");
            }
        }
        assert_eq!(base64::encoded_len(2), 4);
        assert_eq!(base64::encoded_len(4), 8);
        for bytes in [1, 2, 3, 4, 5, 16, 20, 32, 48, 64] {
            let digest: Vec<u8> = (0..bytes).map(|byte| byte as u8 ^ 0xa5).collect();
            let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
            let encoded = base64::encode(&digest);
            assert_eq!(
                decode_digest(&hex, bytes, DigestForm::Detect).as_deref(),
                Some(&digest[..])
            );
            let upper = hex.to_ascii_uppercase();
            assert_eq!(
                decode_digest(&upper, bytes, DigestForm::Detect).as_deref(),
                Some(&digest[..])
            );
            assert_eq!(
                decode_digest(&encoded, bytes, DigestForm::Detect).as_deref(),
                Some(&digest[..])
            );
            // Either form of another length is no digest of this one.
            assert_eq!(decode_digest(&hex, bytes + 1, DigestForm::Detect), None);
            assert_eq!(decode_digest(&encoded, bytes + 3, DigestForm::Detect), None);
        }
    }

    #[test]
    fn decode_digest_tells_the_forms_apart_where_their_lengths_coincide() {
        // CRC-16/XMODEM and CRC-32 of `abc`.
        assert_eq!(
            decode_digest("9dd6", 2, DigestForm::Detect),
            Some(vec![0x9d, 0xd6])
        );
        assert_eq!(
            decode_digest("ndY=", 2, DigestForm::Detect),
            Some(vec![0x9d, 0xd6])
        );
        assert_eq!(
            decode_digest("352441c2", 4, DigestForm::Detect),
            Some(vec![0x35, 0x24, 0x41, 0xc2])
        );
        assert_eq!(
            decode_digest("NSRBwg==", 4, DigestForm::Detect),
            Some(vec![0x35, 0x24, 0x41, 0xc2])
        );
        // Non-canonical or malformed base64 of the right length.
        for token in ["ndZ=", "nd==", "nd Y", "nd-=", "=ndY", "ndY"] {
            assert_eq!(
                decode_digest(token, 2, DigestForm::Detect),
                None,
                "{token:?}"
            );
        }
        assert_eq!(decode_digest("", 1, DigestForm::Detect), None);
        // Hex first: `669c` is the base64 of three bytes, but only hex digits,
        // so it is a two-byte hex digest and no three-byte digest at all.
        assert_eq!(decode_digest("669c", 3, DigestForm::Detect), None);
        assert_eq!(
            decode_digest("669c", 2, DigestForm::Detect),
            Some(vec![0x66, 0x9c])
        );
        assert_eq!(decode_digest("0x9d", 2, DigestForm::Detect), None);
    }

    #[test]
    fn decode_digest_reads_only_base64_when_forced() {
        let base64 = DigestForm::Base64;
        // The base64 of SHAKE128 of `1` with three output bytes, `ebaf5c`.
        assert_eq!(
            decode_digest("669c", 3, base64),
            Some(vec![0xeb, 0xaf, 0x5c])
        );
        assert_eq!(decode_digest("669c", 2, base64), None);
        assert_eq!(decode_digest("ebaf5c", 3, base64), None);
        assert_eq!(decode_digest("ndY=", 2, base64), Some(vec![0x9d, 0xd6]));
        assert_eq!(decode_digest("9dd6", 2, base64), None);
        assert_eq!(
            decode_digest("NSRBwg==", 4, base64),
            Some(vec![0x35, 0x24, 0x41, 0xc2])
        );
        assert_eq!(decode_digest("352441c2", 4, base64), None);
        for token in ["ndZ=", "nd==", "ndY", ""] {
            assert_eq!(decode_digest(token, 2, base64), None, "{token:?}");
        }
        assert_eq!(DigestForm::from_flag(true), base64);
        assert_eq!(DigestForm::from_flag(false), DigestForm::Detect);
    }
}
