use std::{
    fs,
    io::{self, Write},
    path::PathBuf,
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicUsize, Ordering},
};

const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const SHA512_ABC: &str = "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f";
const EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const SHA1_ABC: &str = "a9993e364706816aba3e25717850c26c9cd0d89d";
const MD5_ABC: &str = "900150983cd24fb0d6963f7d28e17f72";
const ALL_BYTES: &str = "40aff2e9d2d8922e47afd4648e6967497158785fbd1da870e7110266bf944880";

struct Sandbox(PathBuf);

impl Sandbox {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        loop {
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!("hasher-cli-{}-{id}", std::process::id()));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("could not create test directory: {error}"),
            }
        }
    }

    fn cli(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_hasher"));
        command.current_dir(&self.0);
        command
    }

    fn pipe(&self, args: &[&str], input: &[u8]) -> Output {
        let mut child = self
            .cli()
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        child.wait_with_output().unwrap()
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn assert_success(output: Output, expected: &str) {
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stdout, expected.as_bytes());
    assert!(output.stderr.is_empty(), "{:?}", output.stderr);
}

#[test]
fn sha256_hashes_binary_and_empty_files_in_argument_order() {
    let sandbox = Sandbox::new();
    fs::write(sandbox.0.join("binary"), (0..=255u8).collect::<Vec<_>>()).unwrap();
    fs::write(sandbox.0.join("empty"), []).unwrap();
    for prefix in [
        &[][..],
        &["--algorithm", "sha256"][..],
        &["-a", "sha-256"][..],
    ] {
        assert_success(
            sandbox
                .cli()
                .args(prefix)
                .args(["binary", "empty"])
                .output()
                .unwrap(),
            &format!("{ALL_BYTES}  binary\n{EMPTY}  empty\n"),
        );
    }
}

#[test]
fn sha256_hashes_explicit_and_implicit_stdin() {
    let sandbox = Sandbox::new();
    assert_success(sandbox.pipe(&[], b"abc"), &format!("{ABC}  -\n"));
    assert_success(sandbox.pipe(&["-"], b""), &format!("{EMPTY}  -\n"));
    fs::write(sandbox.0.join("empty"), []).unwrap();
    assert_success(
        sandbox.pipe(&["empty", "-"], b"abc"),
        &format!("{EMPTY}  empty\n{ABC}  -\n"),
    );
}

#[test]
fn sha256_skips_failed_files_and_reports_failure() {
    let sandbox = Sandbox::new();
    fs::write(sandbox.0.join("valid"), b"abc").unwrap();
    let output = sandbox.cli().args(["missing", "valid"]).output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stdout, format!("{ABC}  valid\n").as_bytes());
    assert!(output.stderr.starts_with(b"hasher: missing: "));
}

#[test]
fn sha256_cli_rejects_invalid_arguments_before_hashing() {
    let sandbox = Sandbox::new();
    fs::write(sandbox.0.join("valid"), b"abc").unwrap();
    for (args, message) in [
        (&["valid", "-", "-"][..], "stdin may appear only once"),
        (
            &["valid", "-a", "blake3"][..],
            "unsupported algorithm: blake3",
        ),
        (
            &["valid", "-a"][..],
            "--algorithm requires a supported name",
        ),
        (&["valid", "--bogus"][..], "unknown option: --bogus"),
    ] {
        let output = sandbox.cli().args(args).output().unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert_eq!(output.stderr, format!("hasher: {message}\n").as_bytes());
    }
}

#[test]
fn sha256_cli_handles_dash_prefixed_paths_and_help() {
    let sandbox = Sandbox::new();
    fs::write(sandbox.0.join("-input"), b"abc").unwrap();
    assert_success(
        sandbox.cli().args(["--", "-input"]).output().unwrap(),
        &format!("{ABC}  -input\n"),
    );
    let output = sandbox.cli().arg("--help").output().unwrap();
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stdout.starts_with(b"Usage: hasher"));
    assert!(output.stderr.is_empty());
}

#[cfg(unix)]
#[test]
fn sha256_cli_escapes_line_break_and_backslash() {
    let sandbox = Sandbox::new();
    let path = "line\n\\";
    fs::write(sandbox.0.join(path), b"abc").unwrap();
    assert_success(
        sandbox.cli().arg(path).output().unwrap(),
        &format!("{ABC}  line\\x0a\\\\\n"),
    );
}

#[test]
fn sha512_is_available_for_stdin_and_files() {
    let sandbox = Sandbox::new();
    fs::write(sandbox.0.join("abc"), b"abc").unwrap();
    assert_success(
        sandbox.pipe(&["--algorithm", "sha512"], b"abc"),
        &format!("{SHA512_ABC}  -\n"),
    );
    assert_success(
        sandbox
            .cli()
            .args(["-a", "sha-512", "abc"])
            .output()
            .unwrap(),
        &format!("{SHA512_ABC}  abc\n"),
    );
}

#[test]
fn md5_is_available_for_stdin_and_files() {
    let sandbox = Sandbox::new();
    fs::write(sandbox.0.join("abc"), b"abc").unwrap();
    assert_success(
        sandbox.pipe(&["--algorithm", "md5"], b"abc"),
        &format!("{MD5_ABC}  -\n"),
    );
    assert_success(
        sandbox.cli().args(["-a", "md5", "abc"]).output().unwrap(),
        &format!("{MD5_ABC}  abc\n"),
    );
}

#[test]
fn sha1_is_available_for_stdin_and_files() {
    let sandbox = Sandbox::new();
    fs::write(sandbox.0.join("abc"), b"abc").unwrap();
    assert_success(
        sandbox.pipe(&["--algorithm", "sha1"], b"abc"),
        &format!("{SHA1_ABC}  -\n"),
    );
    assert_success(
        sandbox.cli().args(["-a", "sha-1", "abc"]).output().unwrap(),
        &format!("{SHA1_ABC}  abc\n"),
    );
}

#[test]
fn crc32_is_available_for_stdin_and_files() {
    let sandbox = Sandbox::new();
    fs::write(sandbox.0.join("check"), b"123456789").unwrap();
    assert_success(
        sandbox.pipe(&["--algorithm", "crc32"], b"123456789"),
        "cbf43926  -\n",
    );
    assert_success(
        sandbox
            .cli()
            .args(["-a", "crc-32", "check"])
            .output()
            .unwrap(),
        "cbf43926  check\n",
    );
    fs::write(sandbox.0.join("empty"), []).unwrap();
    assert_success(
        sandbox
            .cli()
            .args(["-a", "crc32", "empty"])
            .output()
            .unwrap(),
        "00000000  empty\n",
    );
}
