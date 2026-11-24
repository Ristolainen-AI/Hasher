#![forbid(unsafe_code)]

use hasher::{hash_reader, Algorithm};
use std::{
    env,
    ffi::{OsStr, OsString},
    fs::File,
    io::{self, Read, Write},
    process::ExitCode,
};

const HELP: &str = "Usage: hasher [--algorithm sha256|sha512|md5|sha1|crc32] [--] [FILE ...]\n\
                    Hash files in argument order. Use - or omit FILE to read stdin.\n";

enum Command {
    Help,
    Hash {
        algorithm: Algorithm,
        paths: Vec<OsString>,
    },
}

fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Command, String> {
    let mut args = args.into_iter();
    let mut options = true;
    let mut paths = Vec::new();
    let mut algorithm = Algorithm::default();
    let mut stdin_seen = false;
    while let Some(arg) = args.next() {
        if options && arg == "--" {
            options = false;
        } else if options && (arg == "--help" || arg == "-h") {
            return Ok(Command::Help);
        } else if options && (arg == "--algorithm" || arg == "-a") {
            algorithm = match args.next().as_deref().and_then(OsStr::to_str) {
                Some("sha256" | "sha-256") => Algorithm::Sha256,
                Some("sha512" | "sha-512") => Algorithm::Sha512,
                Some("md5") => Algorithm::Md5,
                Some("sha1" | "sha-1") => Algorithm::Sha1,
                Some("crc32" | "crc-32") => Algorithm::Crc32,
                Some(name) => {
                    return Err(format!(
                        "unsupported algorithm: {}",
                        path_label(OsStr::new(name))
                    ))
                }
                None => return Err("--algorithm requires a supported name".into()),
            };
        } else {
            if arg == "-" {
                if stdin_seen {
                    return Err("stdin may appear only once".into());
                }
                stdin_seen = true;
            } else if options && arg.as_encoded_bytes().starts_with(b"-") {
                return Err(format!("unknown option: {}", path_label(&arg)));
            }
            paths.push(arg);
        }
    }
    if paths.is_empty() {
        paths.push("-".into());
    }
    Ok(Command::Hash { algorithm, paths })
}

fn path_label(path: &OsStr) -> String {
    use std::fmt::Write as _;

    let mut label = String::new();
    for &byte in path.as_encoded_bytes() {
        match byte {
            b'\\' => label.push_str("\\\\"),
            b' '..=b'~' => label.push(char::from(byte)),
            _ => write!(&mut label, "\\x{byte:02x}").expect("writing to a String"),
        }
    }
    label
}

fn run(
    args: impl IntoIterator<Item = OsString>,
    mut input: impl Read,
    mut output: impl Write,
    mut errors: impl Write,
) -> io::Result<u8> {
    let (algorithm, paths) = match parse(args) {
        Ok(Command::Help) => {
            output.write_all(HELP.as_bytes())?;
            output.flush()?;
            return Ok(0);
        }
        Ok(Command::Hash { algorithm, paths }) => (algorithm, paths),
        Err(message) => {
            writeln!(errors, "hasher: {message}")?;
            errors.flush()?;
            return Ok(2);
        }
    };

    let mut exit_code = 0;
    for path in paths {
        let result = if path == "-" {
            hash_reader(algorithm, &mut input)
        } else {
            File::open(&path).and_then(|file| hash_reader(algorithm, file))
        };
        let label = path_label(&path);
        match result {
            Ok(digest) => writeln!(output, "{digest}  {label}")?,
            Err(error) => {
                writeln!(errors, "hasher: {label}: {error}")?;
                exit_code = 1;
            }
        }
    }
    output.flush()?;
    errors.flush()?;
    Ok(exit_code)
}

fn main() -> ExitCode {
    match run(
        env::args_os().skip(1),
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

    #[cfg(unix)]
    #[test]
    fn escapes_non_utf8_path_bytes() {
        use std::os::unix::ffi::OsStrExt;
        assert_eq!(path_label(OsStr::from_bytes(b"\xff")), "\\xff");
    }

    struct FaultyOutput {
        fail_on_flush: bool,
    }

    impl Write for FaultyOutput {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if self.fail_on_flush {
                Ok(bytes.len())
            } else {
                Err(io::ErrorKind::BrokenPipe.into())
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
    }

    #[test]
    fn reports_write_and_flush_failures() {
        for fail_on_flush in [false, true] {
            let error = run([], &b"abc"[..], FaultyOutput { fail_on_flush }, io::sink())
                .expect_err("output failure");
            assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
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
            run([], failing_reader, &mut output, &mut errors).unwrap(),
            1
        );
        assert!(output.is_empty());
        assert_eq!(errors, b"hasher: -: read failure\n");
    }
}
