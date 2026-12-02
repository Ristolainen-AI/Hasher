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
        // A command that rejects its arguments exits without reading stdin. The write
        // then races with that exit and can fail with a broken pipe, which is expected
        // and not an error in the command. Any other write error is a real failure.
        match child.stdin.take().unwrap().write_all(input) {
            Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => {}
            result => result.unwrap(),
        }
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

impl Sandbox {
    fn run(&self, args: &[&str]) -> Output {
        self.cli().args(args).output().unwrap()
    }

    fn write(&self, name: &str, contents: &[u8]) {
        fs::write(self.0.join(name), contents).unwrap();
    }
}

fn assert_usage_error(output: &Output, message: &str) {
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty(), "{:?}", output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(message), "{stderr}");
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

/// Checks `hash` from a file and from piped stdin with every spelling of `names`.
fn assert_hashes(names: &[&str], input: &[u8], expected: &str) {
    let sandbox = Sandbox::new();
    sandbox.write("input", input);
    for name in names {
        for flag in ["-a", "--algorithm"] {
            assert_success(
                sandbox.run(&["hash", flag, name, "input"]),
                &format!("{expected}  input\n"),
            );
            assert_success(
                sandbox.pipe(&["hash", flag, name], input),
                &format!("{expected}  -\n"),
            );
        }
    }
}

#[test]
fn sha256_hashes_files_and_stdin() {
    assert_hashes(&["sha256", "sha-256"], b"abc", ABC);
}

#[test]
fn sha512_hashes_files_and_stdin() {
    assert_hashes(&["sha512", "sha-512"], b"abc", SHA512_ABC);
}

#[test]
fn md5_hashes_files_and_stdin() {
    assert_hashes(&["md5"], b"abc", MD5_ABC);
}

#[test]
fn sha1_hashes_files_and_stdin() {
    assert_hashes(&["sha1", "sha-1"], b"abc", SHA1_ABC);
}

#[test]
fn crc32_hashes_files_and_stdin() {
    assert_hashes(&["crc32", "crc-32"], b"123456789", "cbf43926");
    assert_hashes(&["crc32"], b"", "00000000");
}

#[test]
fn crc32c_hashes_files_and_stdin() {
    assert_hashes(&["crc32c", "crc-32c"], b"123456789", "e3069283");
    assert_hashes(&["crc32c"], b"", "00000000");
}

#[test]
fn sha384_hashes_files_and_stdin() {
    assert_hashes(
        &["sha384", "sha-384"],
        b"abc",
        "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
    );
}

#[test]
fn xxh64_hashes_files_and_stdin() {
    assert_hashes(&["xxh64", "xxhash64"], b"abc", "44bc2cf5ad770999");
    assert_hashes(&["xxh64"], b"", "ef46db3751d8e999");
    assert_hashes(&["xxhash64"], b"123456789", "8cb841db40e6ae83");
}

#[test]
fn blake2b512_hashes_files_and_stdin() {
    // RFC 7693 Appendix A.
    assert_hashes(
        &["blake2b-512", "blake2b512"],
        b"abc",
        "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923",
    );
    // Python 3.14.8 hashlib.blake2b, cross-checked with openssl dgst -blake2b512.
    assert_hashes(
        &["blake2b512"],
        b"",
        "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce",
    );
}

#[test]
fn blake2b512_check_verifies_hash_output() {
    let sandbox = Sandbox::new();
    sandbox.write("input", b"abc");
    let digests = sandbox.run(&["hash", "-a", "blake2b512", "input"]);
    assert_eq!(digests.status.code(), Some(0));
    sandbox.write("SUMS", &digests.stdout);
    assert_success(
        sandbox.run(&["check", "-a", "blake2b-512", "SUMS"]),
        "input: OK\n",
    );
}

#[test]
fn blake2b512_bare_blake2b_is_not_an_alias() {
    let sandbox = Sandbox::new();
    sandbox.write("input", b"abc");
    assert_usage_error(
        &sandbox.run(&["hash", "-a", "blake2b", "input"]),
        "invalid value 'blake2b'",
    );
}

#[test]
fn sha3_256_hashes_files_and_stdin() {
    // Python 3.14.8 hashlib.sha3_256, cross-checked with openssl dgst -sha3-256.
    assert_hashes(
        &["sha3-256", "sha3_256"],
        b"abc",
        "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
    );
    assert_hashes(
        &["sha3-256"],
        b"",
        "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a",
    );
}

#[test]
fn sha3_256_check_verifies_hash_output() {
    let sandbox = Sandbox::new();
    sandbox.write("input", b"abc");
    let digests = sandbox.run(&["hash", "-a", "sha3_256", "input"]);
    assert_eq!(digests.status.code(), Some(0));
    sandbox.write("SUMS", &digests.stdout);
    assert_success(
        sandbox.run(&["check", "-a", "sha3-256", "SUMS"]),
        "input: OK\n",
    );
}

#[test]
fn blake3_hashes_files_and_stdin() {
    // Official BLAKE3 C implementation (portable), cross-checked with its reference_impl.rs.
    assert_hashes(
        &["blake3", "b3"],
        b"abc",
        "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85",
    );
    // Also the first 32 bytes of the input_len 0 case of the official test_vectors.json.
    assert_hashes(
        &["b3"],
        b"",
        "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
    );
}

#[test]
fn blake3_check_verifies_hash_output() {
    let sandbox = Sandbox::new();
    sandbox.write("input", b"abc");
    let digests = sandbox.run(&["hash", "-a", "b3", "input"]);
    assert_eq!(digests.status.code(), Some(0));
    sandbox.write("SUMS", &digests.stdout);
    assert_success(
        sandbox.run(&["check", "-a", "blake3", "SUMS"]),
        "input: OK\n",
    );
}

#[test]
fn xxh3_64_hashes_files_and_stdin() {
    // xxhash.h 0.8.5 XXH3_64bits, cross-checked with xxhsum -H3 from the same commit.
    assert_hashes(&["xxh3-64", "xxh3", "xxh3_64"], b"abc", "78af5f94892f3950");
    assert_hashes(&["xxh3"], b"", "2d06800538d394c2");
}

#[test]
fn xxh3_64_check_verifies_hash_output() {
    let sandbox = Sandbox::new();
    sandbox.write("input", b"abc");
    let digests = sandbox.run(&["hash", "-a", "xxh3", "input"]);
    assert_eq!(digests.status.code(), Some(0));
    sandbox.write("SUMS", &digests.stdout);
    assert_success(
        sandbox.run(&["check", "-a", "xxh3-64", "SUMS"]),
        "input: OK\n",
    );
}

#[test]
fn xxh3_128_hashes_files_and_stdin() {
    // xxhash.h 0.8.5 XXH3_128bits, cross-checked with xxhsum -H128 from the same commit.
    assert_hashes(
        &["xxh3-128", "xxh128", "xxh3_128"],
        b"abc",
        "06b05ab6733a618578af5f94892f3950",
    );
    assert_hashes(&["xxh128"], b"", "99aa06d3014798d86001c324468d497f");
}

#[test]
fn xxh3_128_check_verifies_hash_output() {
    let sandbox = Sandbox::new();
    sandbox.write("input", b"abc");
    let digests = sandbox.run(&["hash", "-a", "xxh128", "input"]);
    assert_eq!(digests.status.code(), Some(0));
    sandbox.write("SUMS", &digests.stdout);
    assert_success(
        sandbox.run(&["check", "-a", "xxh3-128", "SUMS"]),
        "input: OK\n",
    );
}

#[test]
fn crc64_nvme_hashes_files_and_stdin() {
    // CRC RevEng catalogue, CRC-64/NVME check value; sixteen digits including leading zeroes.
    assert_hashes(
        &["crc64-nvme", "crc64nvme"],
        b"123456789",
        "ae8b14860a799888",
    );
    assert_hashes(&["crc64-nvme"], b"", "0000000000000000");
    assert_hashes(&["crc64nvme"], b"abc", "05e5cabb3fc1faeb");
}

#[test]
fn crc64_nvme_check_verifies_hash_output() {
    let sandbox = Sandbox::new();
    sandbox.write("input", b"123456789");
    let digests = sandbox.run(&["hash", "-a", "crc64nvme", "input"]);
    assert_eq!(digests.status.code(), Some(0));
    assert_eq!(stdout(&digests), "ae8b14860a799888  input\n");
    sandbox.write("SUMS", &digests.stdout);
    assert_success(
        sandbox.run(&["check", "-a", "crc64-nvme", "SUMS"]),
        "input: OK\n",
    );
}

#[test]
fn crc64_nvme_with_a_seed_is_a_usage_error() {
    let output = Sandbox::new().run(&["hash", "-a", "crc64-nvme", "--seed", "0", "-"]);
    assert_usage_error(
        &output,
        "--seed: crc64-nvme does not support the seed parameter",
    );
}

// The POSIX `cksum` CRC. CLI tests use the prefix `crc32cksum_`, so that the
// `crc32_` filter of the CRC-32 tests does not select them.

#[test]
fn crc32cksum_hashes_files_and_stdin() {
    // `cksum` prints 930766865 and 4294967295: the same numbers in decimal.
    assert_hashes(
        &["crc32-cksum", "cksum", "crc32-posix"],
        b"123456789",
        "377a6011",
    );
    assert_hashes(&["crc32-cksum"], b"", "ffffffff");
    assert_hashes(&["cksum"], b"abc", "48aa78a2");
    // Eight digits with the leading zero: `cksum` prints 58267076 for bytes 0 to 8.
    let leading_zero = (0..9).collect::<Vec<u8>>();
    assert_hashes(&["crc32-posix"], &leading_zero, "037915c4");
}

#[test]
fn crc32cksum_check_verifies_hash_output() {
    let sandbox = Sandbox::new();
    sandbox.write("input", b"123456789");
    sandbox.write("empty", b"");
    let digests = sandbox.run(&["hash", "-a", "cksum", "input", "empty"]);
    assert_eq!(digests.status.code(), Some(0));
    assert_eq!(stdout(&digests), "377a6011  input\nffffffff  empty\n");
    sandbox.write("SUMS", &digests.stdout);
    assert_success(
        sandbox.run(&["check", "-a", "crc32-cksum", "SUMS"]),
        "input: OK\nempty: OK\n",
    );
    // The CRC-32 digest of the same input does not verify.
    sandbox.write("CRC32", b"cbf43926  input\n");
    let output = sandbox.run(&["check", "-a", "crc32-cksum", "CRC32"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stdout(&output), "input: FAILED\n");
}

#[test]
fn crc32cksum_with_a_seed_is_a_usage_error() {
    let output = Sandbox::new().run(&["hash", "-a", "cksum", "--seed", "0", "-"]);
    assert_usage_error(
        &output,
        "--seed: crc32-cksum does not support the seed parameter",
    );
}

#[test]
fn adler32_hashes_files_and_stdin() {
    // Values from Python's zlib.adler32; eight digits including leading zeroes.
    assert_hashes(&["adler32", "adler-32"], b"", "00000001");
    assert_hashes(&["adler32", "adler-32"], b"Wikipedia", "11e60398");
    assert_hashes(&["adler-32"], b"abc", "024d0127");
}

#[test]
fn adler32_check_verifies_hash_output() {
    let sandbox = Sandbox::new();
    sandbox.write("input", b"Wikipedia");
    let digests = sandbox.run(&["hash", "-a", "adler-32", "input"]);
    assert_eq!(digests.status.code(), Some(0));
    assert_eq!(stdout(&digests), "11e60398  input\n");
    sandbox.write("SUMS", &digests.stdout);
    assert_success(
        sandbox.run(&["check", "-a", "adler32", "SUMS"]),
        "input: OK\n",
    );
}

#[test]
fn adler32_with_a_seed_is_a_usage_error() {
    let output = Sandbox::new().run(&["hash", "-a", "adler32", "--seed", "1", "-"]);
    assert_usage_error(
        &output,
        "--seed: adler32 does not support the seed parameter",
    );
}

#[test]
fn sha224_hashes_files_and_stdin() {
    // NIST FIPS 180-4 example values, from Python's hashlib.sha224.
    assert_hashes(
        &["sha224", "sha-224"],
        b"abc",
        "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7",
    );
    assert_hashes(
        &["sha-224"],
        b"",
        "d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f",
    );
}

#[test]
fn sha224_check_verifies_hash_output() {
    let sandbox = Sandbox::new();
    sandbox.write("input", b"abc");
    let digests = sandbox.run(&["hash", "-a", "sha-224", "input"]);
    assert_eq!(digests.status.code(), Some(0));
    assert_eq!(
        stdout(&digests),
        "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7  input\n"
    );
    sandbox.write("SUMS", &digests.stdout);
    assert_success(
        sandbox.run(&["check", "-a", "sha224", "SUMS"]),
        "input: OK\n",
    );
}

#[test]
fn sha3_512_hashes_files_and_stdin() {
    // Python 3.14.8 hashlib.sha3_512, cross-checked with openssl dgst -sha3-512.
    assert_hashes(
        &["sha3-512", "sha3_512"],
        b"abc",
        "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e\
         10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0",
    );
    assert_hashes(
        &["sha3-512"],
        b"",
        "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6\
         15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26",
    );
}

#[test]
fn sha3_512_check_verifies_hash_output() {
    let sandbox = Sandbox::new();
    sandbox.write("input", b"abc");
    let digests = sandbox.run(&["hash", "-a", "sha3_512", "input"]);
    assert_eq!(digests.status.code(), Some(0));
    sandbox.write("SUMS", &digests.stdout);
    assert_success(
        sandbox.run(&["check", "-a", "sha3-512", "SUMS"]),
        "input: OK\n",
    );
}

#[test]
fn sha3_384_hashes_files_and_stdin() {
    // Python 3.14.8 hashlib.sha3_384, cross-checked with openssl dgst -sha3-384.
    assert_hashes(
        &["sha3-384", "sha3_384"],
        b"abc",
        "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b2\
         98d88cea927ac7f539f1edf228376d25",
    );
    assert_hashes(
        &["sha3-384"],
        b"",
        "0c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bbee983a2a\
         c3713831264adb47fb6bd1e058d5f004",
    );
}

#[test]
fn sha3_384_check_verifies_hash_output() {
    let sandbox = Sandbox::new();
    sandbox.write("input", b"abc");
    let digests = sandbox.run(&["hash", "-a", "sha3_384", "input"]);
    assert_eq!(digests.status.code(), Some(0));
    sandbox.write("SUMS", &digests.stdout);
    assert_success(
        sandbox.run(&["check", "-a", "sha3-384", "SUMS"]),
        "input: OK\n",
    );
}

#[test]
fn sha3_224_hashes_files_and_stdin() {
    // Python 3.14.8 hashlib.sha3_224, cross-checked with openssl dgst -sha3-224.
    assert_hashes(
        &["sha3-224", "sha3_224"],
        b"abc",
        "e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf",
    );
    assert_hashes(
        &["sha3-224"],
        b"",
        "6b4e03423667dbb73b6e15454f0eb1abd4597f9a1b078e3f5b5a6bc7",
    );
}

#[test]
fn sha3_224_check_verifies_hash_output() {
    let sandbox = Sandbox::new();
    sandbox.write("input", b"abc");
    let digests = sandbox.run(&["hash", "-a", "sha3_224", "input"]);
    assert_eq!(digests.status.code(), Some(0));
    assert_eq!(
        stdout(&digests),
        "e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf  input\n"
    );
    sandbox.write("SUMS", &digests.stdout);
    assert_success(
        sandbox.run(&["check", "-a", "sha3-224", "SUMS"]),
        "input: OK\n",
    );
}

#[test]
fn keccak256_hashes_files_and_stdin() {
    // openssl dgst -keccak-256 (OpenSSL 4.1.0).
    assert_hashes(
        &["keccak-256", "keccak256"],
        b"abc",
        "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45",
    );
    assert_hashes(
        &["keccak-256"],
        b"",
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
    );
}

#[test]
fn keccak256_check_verifies_hash_output() {
    let sandbox = Sandbox::new();
    sandbox.write("input", b"abc");
    let digests = sandbox.run(&["hash", "-a", "keccak256", "input"]);
    assert_eq!(digests.status.code(), Some(0));
    sandbox.write("SUMS", &digests.stdout);
    assert_success(
        sandbox.run(&["check", "-a", "keccak-256", "SUMS"]),
        "input: OK\n",
    );
}

#[test]
fn no_arguments_prints_help_to_stderr_with_status_2() {
    let output = Sandbox::new().run(&[]);
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8(output.stderr).unwrap();
    for text in ["Usage:", "hash", "check", "list"] {
        assert!(stderr.contains(text), "{stderr}");
    }
}

#[test]
fn help_and_version_go_to_stdout_with_status_0() {
    let sandbox = Sandbox::new();
    for args in [
        &["--help"][..],
        &["-h"][..],
        &["help"][..],
        &["help", "hash"][..],
        &["hash", "--help"][..],
        &["check", "-h"][..],
        &["list", "--help"][..],
    ] {
        let output = sandbox.run(args);
        assert_eq!(output.status.code(), Some(0), "{args:?}");
        assert!(stdout(&output).contains("Usage: hasher"), "{args:?}");
        assert!(output.stderr.is_empty());
    }
    let output = sandbox.run(&["--version"]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        stdout(&output),
        format!("hasher {}\n", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn sha256_is_the_default_algorithm() {
    let sandbox = Sandbox::new();
    sandbox.write("binary", &(0..=255u8).collect::<Vec<_>>());
    sandbox.write("empty", b"");
    let expected = format!("{ALL_BYTES}  binary\n{EMPTY}  empty\n");
    let default = sandbox.run(&["hash", "binary", "empty"]);
    assert_eq!(
        default.stdout,
        sandbox
            .run(&["hash", "-a", "sha256", "binary", "empty"])
            .stdout
    );
    assert_success(default, &expected);
}

#[test]
fn sha256_hashes_stdin_in_argument_order() {
    let sandbox = Sandbox::new();
    sandbox.write("empty", b"");
    assert_success(sandbox.pipe(&["hash"], b"abc"), &format!("{ABC}  -\n"));
    assert_success(sandbox.pipe(&["hash", "-"], b""), &format!("{EMPTY}  -\n"));
    assert_success(
        sandbox.pipe(&["hash", "empty", "-"], b"abc"),
        &format!("{EMPTY}  empty\n{ABC}  -\n"),
    );
}

#[test]
fn sha256_hashes_dash_prefixed_paths_after_double_dash() {
    let sandbox = Sandbox::new();
    sandbox.write("-input", b"abc");
    assert_success(
        sandbox.run(&["hash", "--", "-input"]),
        &format!("{ABC}  -input\n"),
    );
}

#[test]
fn sha256_skips_failed_files_and_reports_failure() {
    let sandbox = Sandbox::new();
    sandbox.write("valid", b"abc");
    sandbox.write("empty", b"");
    let output = sandbox.run(&["hash", "valid", "missing", "empty"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stdout(&output), format!("{ABC}  valid\n{EMPTY}  empty\n"));
    assert!(output.stderr.starts_with(b"hasher: missing: "));
    assert!(output.stderr.ends_with(b"\n"));
}

#[cfg(unix)]
#[test]
fn sha256_escapes_line_break_and_backslash() {
    let sandbox = Sandbox::new();
    let path = "line\n\\\r";
    sandbox.write(path, b"abc");
    assert_success(
        sandbox.cli().arg("hash").arg(path).output().unwrap(),
        &format!("\\{ABC}  line\\n\\\\\\r\n"),
    );
}

/// Splits a `hasher list` row into its cells. Columns are separated by at least
/// two spaces, and a cell with several aliases joins them with ", ".
fn columns(line: &str) -> Vec<&str> {
    line.split("  ")
        .map(str::trim)
        .filter(|cell| !cell.is_empty())
        .collect()
}

/// The rate in a `benchmark` table cell, without the ` ±N%` spread suffix
/// that a noisy measurement gets.
fn benchmark_rate(cell: &str) -> f64 {
    let rate = cell.split_once(" ±").map_or(cell, |(rate, _)| rate);
    rate.parse::<f64>()
        .unwrap_or_else(|_| panic!("not a rate: {cell:?}"))
}

#[test]
fn list_shows_every_algorithm_class_and_parameter() {
    let output = Sandbox::new().run(&["list"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    let text = stdout(&output);
    let mut lines = text.lines();
    let header = columns(lines.next().unwrap());
    assert_eq!(
        header,
        ["NAME", "ALIASES", "BITS", "CLASS", "PARAMETERS", "SIMD"]
    );
    let rows: Vec<Vec<&str>> = lines.map(columns).collect();
    // Without the `simd` feature every row shows `n/a`. With it, SHA-256,
    // SHA-224 and SHA-1 show `yes` where this CPU runs their SHA-2
    // instruction back end, CRC-32 and CRC-32C where it runs their CRC32 one
    // (the library reports both), SHA-512, SHA-384, SHA-512/256 and
    // SHA-512/224 where it runs their SHA-512 one, CRC-64/NVME and CRC-64/XZ
    // where it runs their PMULL one, BLAKE3, XXH3-128 and XXH3-64 where they
    // run their NEON ones, and every other algorithm shows `-`. On x86-64
    // CRC-32 and the CRC-64s (PCLMULQDQ), CRC-32C (SSE4.2) and BLAKE3, XXH3-128
    // and XXH3-64 (SSE2) can show `yes`.
    let cell = |accelerated: bool| match (cfg!(feature = "simd"), accelerated) {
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
        rows,
        [
            ["adler32", "adler-32", "32", "checksum", "-", other],
            [
                "blake2b-512",
                "blake2b512",
                "512",
                "cryptographic",
                "-",
                other
            ],
            [
                "blake2s-256",
                "blake2s256",
                "256",
                "cryptographic",
                "-",
                other
            ],
            [
                "blake2sp-256",
                "blake2sp256",
                "256",
                "cryptographic",
                "-",
                other
            ],
            ["blake3", "b3", "256", "cryptographic", "-", vector],
            [
                "cityhash64",
                "city64",
                "64",
                "non-cryptographic",
                "seed, seed0",
                other
            ],
            ["crc16-modbus", "crc16modbus", "16", "checksum", "-", other],
            ["crc16-xmodem", "crc16xmodem", "16", "checksum", "-", other],
            ["crc32", "crc-32", "32", "checksum", "-", crc],
            [
                "crc32-cksum",
                "cksum, crc32-posix",
                "32",
                "checksum",
                "-",
                other
            ],
            ["crc32c", "crc-32c", "32", "checksum", "-", crc32c],
            ["crc64-nvme", "crc64nvme", "64", "checksum", "-", pmull],
            ["crc64-xz", "crc64xz", "64", "checksum", "-", pmull],
            [
                "farmhash-fingerprint64",
                "farmhashfingerprint64",
                "64",
                "non-cryptographic",
                "-",
                other
            ],
            [
                "fnv1a-32",
                "fnv1a32, fnv-1a-32",
                "32",
                "non-cryptographic",
                "-",
                other
            ],
            [
                "fnv1a-64",
                "fnv1a64, fnv-1a-64",
                "64",
                "non-cryptographic",
                "-",
                other
            ],
            [
                "keccak-256",
                "keccak256",
                "256",
                "cryptographic",
                "-",
                other
            ],
            [
                "kt128",
                "kangarootwelve, k12",
                "256",
                "cryptographic",
                "output-length",
                other
            ],
            ["md4", "-", "128", "legacy", "-", other],
            ["md5", "-", "128", "legacy", "-", other],
            [
                "murmur2",
                "murmurhash2",
                "32",
                "non-cryptographic",
                "seed",
                other
            ],
            [
                "murmur3-x64-128",
                "murmurhash3-x64-128, mmh3-128",
                "128",
                "non-cryptographic",
                "seed",
                other
            ],
            [
                "murmur3-x86-32",
                "murmurhash3-x86-32, mmh3-32, murmur3-32",
                "32",
                "non-cryptographic",
                "seed",
                other
            ],
            ["quickxorhash", "quickxor", "160", "checksum", "-", other],
            [
                "rapidhash-v3",
                "rapidhashv3",
                "64",
                "non-cryptographic",
                "seed",
                other
            ],
            [
                "ripemd160",
                "ripemd-160, rmd160",
                "160",
                "legacy",
                "-",
                other
            ],
            ["sha1", "sha-1", "160", "legacy", "-", sha2],
            ["sha224", "sha-224", "224", "cryptographic", "-", sha2],
            ["sha256", "sha-256", "256", "cryptographic", "-", sha2],
            ["sha3-224", "sha3_224", "224", "cryptographic", "-", other],
            ["sha3-256", "sha3_256", "256", "cryptographic", "-", other],
            ["sha3-384", "sha3_384", "384", "cryptographic", "-", other],
            ["sha3-512", "sha3_512", "512", "cryptographic", "-", other],
            ["sha384", "sha-384", "384", "cryptographic", "-", sha512],
            ["sha512", "sha-512", "512", "cryptographic", "-", sha512],
            [
                "sha512-224",
                "sha512/224, sha-512/224, sha512_224",
                "224",
                "cryptographic",
                "-",
                sha512
            ],
            [
                "sha512-256",
                "sha512/256, sha-512/256, sha512_256",
                "256",
                "cryptographic",
                "-",
                sha512
            ],
            [
                "shake128",
                "shake-128",
                "256",
                "cryptographic",
                "output-length",
                other
            ],
            [
                "shake256",
                "shake-256",
                "512",
                "cryptographic",
                "output-length",
                other
            ],
            ["siphash-1-3", "siphash13", "64", "keyed", "key", other],
            ["siphash-2-4", "siphash24", "64", "keyed", "key", other],
            ["sm3", "-", "256", "cryptographic", "-", other],
            [
                "streebog-256",
                "streebog256, gost12-256",
                "256",
                "cryptographic",
                "-",
                other
            ],
            ["sum-bsd", "bsd, sumbsd", "16", "checksum", "-", other],
            ["sum-sysv", "sysv, sumsysv", "16", "checksum", "-", other],
            ["whirlpool", "-", "512", "cryptographic", "-", other],
            ["wyhash", "-", "64", "non-cryptographic", "seed", other],
            [
                "xxh3-128",
                "xxh128, xxh3_128",
                "128",
                "checksum",
                "seed, key",
                vector
            ],
            [
                "xxh3-64",
                "xxh3, xxh3_64",
                "64",
                "checksum",
                "seed, key",
                vector
            ],
            ["xxh32", "xxhash32", "32", "checksum", "seed", other],
            ["xxh64", "xxhash64", "64", "checksum", "seed", other],
        ]
    );
    let names: Vec<&str> = rows.iter().map(|row| row[0]).collect();
    let mut sorted = names.clone();
    sorted.sort_unstable();
    assert_eq!(names, sorted, "rows must be sorted by name");
}

#[test]
fn every_listed_name_is_accepted_by_hash() {
    let sandbox = Sandbox::new();
    let text = stdout(&sandbox.run(&["list"]));
    for line in text.lines().skip(1) {
        let fields = columns(line);
        let digits = fields[2].parse::<usize>().unwrap() / 4;
        let mut names = vec![fields[0]];
        if fields[1] != "-" {
            names.extend(
                fields[1]
                    .split(',')
                    .map(str::trim)
                    .filter(|n| !n.is_empty()),
            );
        }
        for name in names {
            let output = sandbox.pipe(&["hash", "-a", name], b"abc");
            assert_eq!(output.status.code(), Some(0), "{name}");
            let line = stdout(&output);
            let (hex, label) = line.trim_end().split_once("  ").unwrap();
            assert_eq!((hex.len(), label), (digits, "-"), "{name}");
        }
    }
}

#[test]
fn benchmark_measures_every_listed_algorithm() {
    let sandbox = Sandbox::new();
    let listed: Vec<String> = stdout(&sandbox.run(&["list"]))
        .lines()
        .skip(1)
        .map(|line| columns(line)[0].to_owned())
        .collect();
    let output = sandbox.run(&["benchmark", "--size", "1", "--min-time", "0", "-j", "2"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty(), "{:?}", output.stderr);
    let text = stdout(&output);
    let (header, table) = text.split_once("\n\n").unwrap();
    let simd = if cfg!(feature = "simd") {
        "built"
    } else {
        "not built"
    };
    assert!(header.contains(&format!("\nsimd: {simd}\n")), "{header}");
    assert!(header.contains("\njobs: 2\n"), "{header}");
    let mut lines = table.lines();
    assert_eq!(
        columns(lines.next().unwrap()),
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
    let rows: Vec<Vec<&str>> = lines.map(columns).collect();
    let names: Vec<&str> = rows.iter().map(|row| row[0]).collect();
    assert_eq!(names, listed);
    for row in &rows {
        assert_eq!(row.len(), 7, "{row:?}");
        for cell in &row[1..3] {
            assert!(benchmark_rate(cell) > 0.0, "{row:?}");
        }
        if !cfg!(feature = "simd") {
            assert_eq!((row[3], row[5]), ("n/a", "n/a"), "{row:?}");
        }
    }
}

#[test]
fn benchmark_rejects_operands_and_unknown_algorithms() {
    let sandbox = Sandbox::new();
    sandbox.write("input", b"abc");
    assert_usage_error(
        &sandbox.run(&["benchmark", "--size", "1", "--min-time", "0", "input"]),
        "unexpected argument 'input'",
    );
    assert_usage_error(
        &sandbox.run(&["benchmark", "-a", "sha-257"]),
        "invalid value 'sha-257'",
    );
    for (option, value) in [
        ("--size", "0"),
        ("--size", "1025"),
        ("--min-time", "10001"),
        ("--jobs", "0"),
    ] {
        assert_usage_error(
            &sandbox.run(&["benchmark", option, value]),
            &format!("invalid value '{value}'"),
        );
    }
}

#[test]
fn benchmark_rejects_invalid_jobs_values() {
    let sandbox = Sandbox::new();
    for value in ["0", "33", "2,33", "2,,4", "2,", ",2", "x", "2;4"] {
        let output = sandbox.run(&[
            "benchmark",
            "--size",
            "1",
            "--min-time",
            "0",
            "-a",
            "crc32",
            "-j",
            value,
        ]);
        assert_usage_error(&output, "invalid value");
    }
}

#[test]
fn benchmark_several_jobs_get_a_column_pair_each() {
    let sandbox = Sandbox::new();
    let output = sandbox.run(&[
        "benchmark",
        "--size",
        "1",
        "--min-time",
        "0",
        "-a",
        "crc32",
        "-a",
        "sha256",
        "-j",
        "4,2",
        "--jobs",
        "2",
    ]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty(), "{:?}", output.stderr);
    let text = stdout(&output);
    let (header, table) = text.split_once("\n\n").unwrap();
    assert!(header.contains("\njobs: 2,4\n"), "{header}");
    let mut lines = table.lines();
    assert_eq!(
        columns(lines.next().unwrap()),
        [
            "NAME",
            "SMALL",
            "LARGE",
            "SIMD",
            "JOBS=2",
            "SIMD+JOBS=2",
            "JOBS=4",
            "SIMD+JOBS=4",
            "RATIO"
        ]
    );
    let rows: Vec<Vec<&str>> = lines.map(columns).collect();
    assert_eq!(rows.len(), 2, "{table}");
    assert_eq!((rows[0][0], rows[1][0]), ("crc32", "sha256"));
    for row in &rows {
        assert_eq!(row.len(), 9, "{row:?}");
        let ratio = row[8].strip_suffix('x').unwrap();
        assert!(ratio.parse::<f64>().unwrap() >= 1.0, "{row:?}");
    }
    // CRC-32 is split across threads at both counts; SHA-256 never is.
    assert!(benchmark_rate(rows[0][4]) > 0.0, "{:?}", rows[0]);
    assert!(benchmark_rate(rows[0][6]) > 0.0, "{:?}", rows[0]);
    assert_eq!((rows[1][4], rows[1][6]), ("-", "-"), "{:?}", rows[1]);
}

/// The text after `"key":` at the first occurrence of that key in `text`, up
/// to the next `,`, `}` or `]`.
fn json_value<'a>(text: &'a str, key: &str) -> &'a str {
    let start = text
        .find(&format!("\"{key}\":"))
        .unwrap_or_else(|| panic!("no {key} in {text}"))
        + key.len()
        + 3;
    let rest = &text[start..];
    let end = rest.find([',', '}', ']']).unwrap_or(rest.len());
    &rest[..end]
}

#[test]
fn benchmark_json_is_one_document() {
    let sandbox = Sandbox::new();
    let output = sandbox.run(&[
        "benchmark",
        "--size",
        "1",
        "--min-time",
        "0",
        "-a",
        "crc32",
        "-a",
        "sha256",
        "-j",
        "2,4",
        "--json",
    ]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty(), "{:?}", output.stderr);
    let text = stdout(&output);
    let document = text.strip_suffix('\n').expect("a final newline");
    assert!(
        document.starts_with('{') && document.ends_with('}'),
        "{text}"
    );
    // Brackets balance outside strings, and nothing follows the document.
    let mut depth = 0_i32;
    let mut in_string = false;
    let mut escaped = false;
    for (index, character) in document.char_indices() {
        if in_string {
            match character {
                _ if escaped => escaped = false,
                '\\' => escaped = true,
                '"' => in_string = false,
                _ => {}
            }
            continue;
        }
        match character {
            '"' => in_string = true,
            '{' | '[' => depth += 1,
            '}' | ']' => {
                depth -= 1;
                assert!(depth >= 0, "{text}");
                if depth == 0 {
                    assert_eq!(index + 1, document.len(), "{text}");
                }
            }
            _ => {}
        }
    }
    assert_eq!((depth, in_string), (0, false), "{text}");
    assert_eq!(json_value(document, "version"), "1");
    assert_eq!(json_value(document, "size_mib"), "1");
    assert_eq!(json_value(document, "min_time_ms"), "0");
    assert_eq!(json_value(document, "rounds"), "3");
    assert_eq!(json_value(document, "small_bytes"), "64");
    let simd = if cfg!(feature = "simd") {
        "true"
    } else {
        "false"
    };
    assert_eq!(json_value(document, "simd_compiled"), simd);
    assert!(document.contains("\"jobs\":[2,4],"), "{text}");
    for key in ["hasher_version", "arch", "os", "cpus", "algorithms"] {
        json_value(document, key);
    }
    let crc32 = document.find("{\"name\":\"crc32\",").expect("crc32");
    let sha256 = document.find("{\"name\":\"sha256\",").expect("sha256");
    assert!(crc32 < sha256, "{text}");
    let (crc32, sha256) = (&document[crc32..sha256], &document[sha256..]);
    for row in [crc32, sha256] {
        for key in ["small", "large"] {
            let cell = &row[row.find(&format!("\"{key}\":{{")).unwrap()..];
            assert!(json_value(cell, "mib_per_s").parse::<f64>().unwrap() > 0.0);
            assert!(json_value(cell, "spread_percent").parse::<f64>().unwrap() >= 0.0);
        }
        assert!(
            json_value(row, "ratio").parse::<f64>().unwrap() >= 1.0,
            "{row}"
        );
        assert!(row.contains("{\"threads\":2,"), "{row}");
        assert!(row.contains("{\"threads\":4,"), "{row}");
    }
    assert!(
        sha256.contains("{\"threads\":2,\"portable\":null,\"simd\":null}"),
        "{sha256}"
    );
    assert!(
        crc32.contains("{\"threads\":2,\"portable\":{\"mib_per_s\":"),
        "{crc32}"
    );
    if !cfg!(feature = "simd") {
        assert_eq!(json_value(crc32, "simd"), "null");
    }
}

#[test]
fn benchmark_help_mentions_each_option() {
    let output = Sandbox::new().run(&["benchmark", "--help"]);
    assert_eq!(output.status.code(), Some(0));
    let help = stdout(&output);
    for option in ["--algorithm", "--jobs", "--size", "--min-time", "--json"] {
        assert!(help.contains(option), "{help}");
    }
}

#[test]
fn sha256_check_verifies_hash_output() {
    let sandbox = Sandbox::new();
    let mut names = vec!["one", "two words", "-dash", "empty"];
    if cfg!(unix) {
        names.push("back\\slash\nnewline");
    }
    for name in &names {
        sandbox.write(name, name.as_bytes());
    }
    let mut hash = sandbox.cli();
    hash.args(["hash", "--"]).args(&names);
    let digests = hash.output().unwrap();
    assert_eq!(digests.status.code(), Some(0));
    sandbox.write("SUMS", &digests.stdout);

    let output = sandbox.run(&["check", "SUMS"]);
    let labels: Vec<_> = stdout(&digests)
        .lines()
        .map(|line| line.split_once("  ").unwrap().1.to_owned())
        .collect();
    if cfg!(unix) {
        assert_eq!(labels[4], "back\\\\slash\\nnewline");
        assert!(stdout(&digests).lines().nth(4).unwrap().starts_with('\\'));
    }
    let expected: String = labels
        .iter()
        .map(|label| format!("{label}: OK\n"))
        .collect();
    assert_success(output, &expected);
}

#[test]
fn sha256_check_reports_modified_missing_and_malformed_lines() {
    let sandbox = Sandbox::new();
    sandbox.write("good", b"abc");
    sandbox.write("changed", b"abd");
    sandbox.write(
        "SUMS",
        format!(
            "{ABC}  good\n\
             {ABC}  changed\n\
             \n\
             {ABC}  missing\n\
             {ABC} one-space\n\
             {}  short\n\
             {}  nothex\n\
             \\{ABC}  bad\\escape\n\
             {ABC}  -\n\
             {}  good\r\n",
            &ABC[..60],
            "z".repeat(64),
            ABC.to_uppercase(),
        )
        .as_bytes(),
    );
    let output = sandbox.run(&["check", "SUMS"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stdout(&output), "good: OK\nchanged: FAILED\ngood: OK\n");
    let stderr = String::from_utf8(output.stderr).unwrap();
    let lines: Vec<_> = stderr.lines().collect();
    assert_eq!(lines.len(), 6, "{stderr}");
    assert!(lines[0].starts_with("hasher: missing: "), "{stderr}");
    for (line, number) in [lines[1], lines[3], lines[4], lines[5]]
        .iter()
        .zip([5, 7, 8, 9])
    {
        assert_eq!(*line, format!("hasher: SUMS:{number}: malformed line"));
    }
    // A well-formed line with a digest of the wrong length has its own message.
    assert_eq!(
        lines[2],
        "hasher: SUMS:6: wrong digest length for sha256: expected 64 hex digits, found 60; \
         select the list's algorithm with -a"
    );
}

#[test]
fn sha256_check_quiet_prints_only_failures() {
    let sandbox = Sandbox::new();
    sandbox.write("good", b"abc");
    sandbox.write("changed", b"abd");
    sandbox.write("SUMS", format!("{ABC}  good\n{ABC}  changed\n").as_bytes());
    let output = sandbox.run(&["check", "--quiet", "SUMS"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stdout(&output), "changed: FAILED\n");
    sandbox.write("SUMS", format!("{ABC}  good\n").as_bytes());
    assert_success(sandbox.run(&["check", "-q", "SUMS"]), "");
}

#[test]
fn sha256_check_reads_sumfile_from_stdin() {
    let sandbox = Sandbox::new();
    sandbox.write("good", b"abc");
    sandbox.write("SUMS", format!("{EMPTY}  good\n").as_bytes());
    assert_success(
        sandbox.pipe(&["check", "-"], format!("{ABC}  good\n").as_bytes()),
        "good: OK\n",
    );
    let output = sandbox.pipe(
        &["check", "-", "missing-sums", "SUMS"],
        format!("{ABC}  good\n").as_bytes(),
    );
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stdout(&output), "good: OK\ngood: FAILED\n");
    assert!(output.stderr.starts_with(b"hasher: missing-sums: "));
}

#[test]
fn md5_check_uses_the_selected_algorithm() {
    let sandbox = Sandbox::new();
    sandbox.write("abc", b"abc");
    sandbox.write("SUMS", format!("{MD5_ABC}  abc\n").as_bytes());
    assert_success(sandbox.run(&["check", "-a", "md5", "SUMS"]), "abc: OK\n");
    let output = sandbox.run(&["check", "SUMS"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        String::from_utf8(output.stderr).unwrap(),
        "hasher: SUMS:1: wrong digest length for sha256: expected 64 hex digits, found 32; \
         select the list's algorithm with -a\n"
    );
}

#[test]
fn sha256_expect_reports_match_and_mismatch() {
    let sandbox = Sandbox::new();
    sandbox.write("abc", b"abc");
    assert_success(sandbox.run(&["hash", "--expect", ABC, "abc"]), "abc: OK\n");
    assert_success(
        sandbox.run(&["hash", "--expect", &ABC.to_uppercase(), "abc"]),
        "abc: OK\n",
    );
    assert_success(sandbox.pipe(&["hash", "--expect", ABC], b"abc"), "-: OK\n");
    let output = sandbox.run(&["hash", "--expect", EMPTY, "abc"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stdout, b"abc: MISMATCH\n");
    assert!(output.stderr.is_empty());
    let output = sandbox.run(&["hash", "--expect", ABC, "missing"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(output.stderr.starts_with(b"hasher: missing: "));
}

#[test]
fn crc32_expect_checks_the_digest_length() {
    let sandbox = Sandbox::new();
    sandbox.write("check", b"123456789");
    assert_success(
        sandbox.run(&["hash", "-a", "crc32", "--expect", "CBF43926", "check"]),
        "check: OK\n",
    );
    for value in ["cbf4392", "cbf439260", "cbf4392g"] {
        assert_usage_error(
            &sandbox.run(&["hash", "-a", "crc32", "--expect", value, "check"]),
            "8 hex digits",
        );
    }
}

#[test]
fn sha256_expect_rejects_wrong_length_and_two_inputs() {
    let sandbox = Sandbox::new();
    sandbox.write("abc", b"abc");
    assert_usage_error(
        &sandbox.run(&["hash", "--expect", &ABC[..63], "abc"]),
        "64 hex digits",
    );
    assert_usage_error(
        &sandbox.run(&["hash", "--expect", ABC, "abc", "abc"]),
        "exactly one input",
    );
}

#[test]
fn usage_errors_exit_with_status_2() {
    let sandbox = Sandbox::new();
    sandbox.write("valid", b"abc");
    assert_usage_error(&sandbox.run(&["bogus"]), "unrecognized subcommand");
    assert_usage_error(&sandbox.run(&["valid"]), "unrecognized subcommand");
    assert_usage_error(
        &sandbox.run(&["hash", "-a", "sha265", "valid"]),
        "a similar value exists: 'sha256'",
    );
    assert_usage_error(
        &sandbox.run(&["hash", "-a", "not-a-hash", "valid"]),
        "not-a-hash",
    );
    assert_usage_error(&sandbox.run(&["hash", "valid", "-a"]), "--algorithm");
    assert_usage_error(&sandbox.run(&["hash", "--bogus", "valid"]), "--bogus");
    assert_usage_error(
        &sandbox.run(&["hash", "valid", "-", "-"]),
        "stdin may appear only once",
    );
    assert_usage_error(
        &sandbox.run(&["check", "-", "-"]),
        "stdin may appear only once",
    );
    assert_usage_error(
        &sandbox.run(&["check", "--expect", ABC]),
        "no FILE was given",
    );
    assert_usage_error(&sandbox.run(&["list", "extra"]), "extra");
}

#[test]
fn sha256_check_round_trips_names_with_spaces() {
    let sandbox = Sandbox::new();
    let names = ["two  spaces", " leading", "trailing "];
    for name in names {
        sandbox.write(name, name.as_bytes());
    }
    let digests = sandbox.run(&["hash", "--", names[0], names[1], names[2]]);
    assert_eq!(digests.status.code(), Some(0));
    sandbox.write("SUMS", &digests.stdout);
    assert_success(
        sandbox.run(&["check", "SUMS"]),
        "two  spaces: OK\n leading: OK\ntrailing : OK\n",
    );
}

#[test]
fn sha256_check_accepts_crlf_lines_and_utf8_bom() {
    let sandbox = Sandbox::new();
    sandbox.write("one", b"abc");
    sandbox.write("two", b"");
    sandbox.write(
        "CRLF",
        format!("{ABC}  one\r\n\r\n{EMPTY}  two\r\n").as_bytes(),
    );
    assert_success(sandbox.run(&["check", "CRLF"]), "one: OK\ntwo: OK\n");
    sandbox.write(
        "BOM",
        format!("\u{feff}{ABC}  one\n{EMPTY}  two\n").as_bytes(),
    );
    assert_success(sandbox.run(&["check", "BOM"]), "one: OK\ntwo: OK\n");
}

#[test]
fn sha256_check_fails_a_sumfile_without_digest_lines() {
    let sandbox = Sandbox::new();
    sandbox.write("EMPTY", b"");
    sandbox.write("BLANK", b"\n\r\n\n");
    for name in ["EMPTY", "BLANK"] {
        let output = sandbox.run(&["check", name]);
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert_eq!(
            output.stderr,
            format!("hasher: {name}: no digest lines found\n").as_bytes()
        );
    }
    let output = sandbox.pipe(&["check", "-"], b"");
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stderr, b"hasher: -: no digest lines found\n");
    sandbox.write("BAD", b"garbage\n");
    let output = sandbox.run(&["check", "BAD"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stderr, b"hasher: BAD:1: malformed line\n");
}

#[test]
fn sha256_check_rejects_empty_labels_and_raw_control_bytes() {
    let sandbox = Sandbox::new();
    sandbox.write("good", b"abc");
    let mut sums = Vec::new();
    sums.extend_from_slice(format!("{ABC}  \n").as_bytes());
    sums.extend_from_slice(format!("{ABC}  go\rod\n").as_bytes());
    sums.extend_from_slice(format!("{ABC}  \x1b[2Jgood\n").as_bytes());
    sums.extend_from_slice(format!("{ABC}  go\x00od\n").as_bytes());
    sums.extend_from_slice(format!("{ABC}  g\u{f6}od\n").as_bytes());
    sums.extend_from_slice(format!("{ABC}  ").as_bytes());
    sums.extend_from_slice(b"\xff\xfe\n");
    sums.extend_from_slice(format!("{ABC}  good\n").as_bytes());
    sandbox.write("SUMS", &sums);
    let output = sandbox.run(&["check", "SUMS"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stdout(&output), "good: OK\n");
    let expected: String = (1..=6)
        .map(|number| format!("hasher: SUMS:{number}: malformed line\n"))
        .collect();
    assert_eq!(String::from_utf8(output.stderr).unwrap(), expected);
}

#[test]
fn sha256_expect_rejects_repeated_stdin() {
    let output = Sandbox::new().pipe(&["hash", "--expect", ABC, "-", "-"], b"abc");
    assert_usage_error(&output, "stdin may appear only once");
}

#[test]
fn md5_repeated_algorithm_option_is_a_usage_error() {
    let sandbox = Sandbox::new();
    sandbox.write("abc", b"abc");
    assert_usage_error(
        &sandbox.run(&["hash", "-a", "md5", "-a", "sha1", "abc"]),
        "cannot be used multiple times",
    );
    sandbox.write("SUMS", format!("{MD5_ABC}  abc\n").as_bytes());
    assert_usage_error(
        &sandbox.run(&["check", "-q", "-q", "SUMS"]),
        "cannot be used multiple times",
    );
}

/// `abc` with seed 0x9E3779B185EBCA8D, from the reference `xxhash.h` 0.8.5.
const XXH64_ABC_SEEDED: &str = "7e49c9d7e85a4ab6";
const XXH3_64_ABC_SEEDED: &str = "e279ab87437fe1d8";
const XXH3_128_ABC_SEEDED: &str = "da60ca51845482c2e279ab87437fe1d8";
const SEED_DECIMAL: &str = "11400714785074694797";
const SEED_HEX: &str = "0x9E3779B185EBCA8D";

/// Checks `hash --seed` in decimal and hex, from a file and from stdin.
fn assert_seeded_hashes(name: &str, expected: &str) {
    let sandbox = Sandbox::new();
    sandbox.write("abc.txt", b"abc");
    for seed in [SEED_DECIMAL, SEED_HEX, &SEED_HEX.to_ascii_lowercase()] {
        assert_success(
            sandbox.run(&["hash", "-a", name, "--seed", seed, "abc.txt"]),
            &format!("{expected}  abc.txt\n"),
        );
        assert_success(
            sandbox.pipe(&["hash", "--seed", seed, "-a", name], b"abc"),
            &format!("{expected}  -\n"),
        );
    }
}

/// `--seed 0` gives the unseeded digest, and a seeded digest differs from it.
fn assert_seed_zero_is_the_default(name: &str, seeded: &str) {
    let sandbox = Sandbox::new();
    let unseeded = stdout(&sandbox.pipe(&["hash", "-a", name], b"abc"));
    for seed in ["0", "0x0", "0x0000000000000000"] {
        assert_success(
            sandbox.pipe(&["hash", "-a", name, "--seed", seed], b"abc"),
            &unseeded,
        );
    }
    assert_ne!(unseeded, format!("{seeded}  -\n"));
}

/// A seeded `hash` line verifies with `check --seed` and fails without it.
fn assert_seeded_check(name: &str) {
    let sandbox = Sandbox::new();
    sandbox.write("abc.txt", b"abc");
    sandbox.write("long.bin", &[7; 1000]);
    let sums = sandbox.run(&[
        "hash", "-a", name, "--seed", SEED_HEX, "abc.txt", "long.bin",
    ]);
    assert_eq!(sums.status.code(), Some(0));
    sandbox.write("sums", &sums.stdout);
    assert_success(
        sandbox.run(&["check", "-a", name, "--seed", SEED_DECIMAL, "sums"]),
        "abc.txt: OK\nlong.bin: OK\n",
    );
    for args in [
        &["check", "-a", name, "sums"][..],
        &["check", "-a", name, "--seed", "0", "sums"][..],
        &["check", "-a", name, "--seed", "0x9E3779B185EBCA8C", "sums"][..],
    ] {
        let output = sandbox.run(args);
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        assert_eq!(
            output.stdout, b"abc.txt: FAILED\nlong.bin: FAILED\n",
            "{args:?}"
        );
    }
}

/// `--expect` compares against the seeded digest.
fn assert_seeded_expect(name: &str, seeded: &str) {
    let sandbox = Sandbox::new();
    assert_success(
        sandbox.pipe(
            &["hash", "-a", name, "--seed", SEED_HEX, "--expect", seeded],
            b"abc",
        ),
        "-: OK\n",
    );
    let unseeded = stdout(&sandbox.pipe(&["hash", "-a", name], b"abc"));
    let unseeded = unseeded.split_whitespace().next().unwrap();
    let output = sandbox.pipe(
        &["hash", "-a", name, "--seed", SEED_HEX, "--expect", unseeded],
        b"abc",
    );
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stdout, b"-: MISMATCH\n");
    let output = sandbox.pipe(&["hash", "-a", name, "--expect", seeded], b"abc");
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stdout, b"-: MISMATCH\n");
}

#[test]
fn xxh64_seed_in_decimal_and_hex() {
    assert_seeded_hashes("xxh64", XXH64_ABC_SEEDED);
    assert_seeded_hashes("xxhash64", XXH64_ABC_SEEDED);
}

#[test]
fn xxh3_64_seed_in_decimal_and_hex() {
    assert_seeded_hashes("xxh3-64", XXH3_64_ABC_SEEDED);
    assert_seeded_hashes("xxh3", XXH3_64_ABC_SEEDED);
}

#[test]
fn xxh3_128_seed_in_decimal_and_hex() {
    assert_seeded_hashes("xxh3-128", XXH3_128_ABC_SEEDED);
    assert_seeded_hashes("xxh128", XXH3_128_ABC_SEEDED);
}

#[test]
fn xxh64_seed_0_is_the_default() {
    assert_seed_zero_is_the_default("xxh64", XXH64_ABC_SEEDED);
}

#[test]
fn xxh3_64_seed_0_is_the_default() {
    assert_seed_zero_is_the_default("xxh3-64", XXH3_64_ABC_SEEDED);
}

#[test]
fn xxh3_128_seed_0_is_the_default() {
    assert_seed_zero_is_the_default("xxh3-128", XXH3_128_ABC_SEEDED);
}

#[test]
fn xxh64_check_uses_the_seed() {
    assert_seeded_check("xxh64");
}

#[test]
fn xxh3_64_check_uses_the_seed() {
    assert_seeded_check("xxh3-64");
}

#[test]
fn xxh3_128_check_uses_the_seed() {
    assert_seeded_check("xxh3-128");
}

#[test]
fn xxh64_expect_with_seed() {
    assert_seeded_expect("xxh64", XXH64_ABC_SEEDED);
}

#[test]
fn xxh3_64_expect_with_seed() {
    assert_seeded_expect("xxh3-64", XXH3_64_ABC_SEEDED);
}

#[test]
fn xxh3_128_expect_with_seed() {
    assert_seeded_expect("xxh3-128", XXH3_128_ABC_SEEDED);
}

#[test]
fn sha256_rejects_a_seed_before_reading_input() {
    let sandbox = Sandbox::new();
    sandbox.write("abc.txt", b"abc");
    // A missing file would fail with status 1 if any input were opened.
    for args in [
        &["hash", "--seed", "1", "-a", "sha256", "missing.txt"][..],
        &["hash", "--seed", "0", "abc.txt"][..],
        &["hash", "--seed", "1", "--expect", ABC, "abc.txt"][..],
        &["check", "--seed", "1", "-a", "sha256", "missing.sums"][..],
        &["check", "-a", "sha-256", "--seed", "0", "-"][..],
    ] {
        let output = sandbox.pipe(args, b"abc");
        assert_usage_error(
            &output,
            "--seed: sha256 does not support the seed parameter",
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!stderr.contains("missing"), "{stderr}");
    }
    let output = sandbox.pipe(&["hash", "-a", "md5", "--seed", "1"], b"abc");
    assert_usage_error(&output, "--seed: md5 does not support the seed parameter");
}

#[test]
fn xxh64_rejects_malformed_seeds() {
    let sandbox = Sandbox::new();
    sandbox.write("abc.txt", b"abc");
    for command in ["hash", "check"] {
        for seed in [
            "-1",
            "0x",
            "abc",
            "18446744073709551616",
            "0x10000000000000000",
            "+1",
            "",
            "1.5",
        ] {
            let flag = format!("--seed={seed}");
            let output = sandbox.run(&[command, "-a", "xxh64", &flag, "abc.txt"]);
            assert_usage_error(&output, "--seed <N>");
        }
        // As a separate argument, clap takes `-1` for an option and rejects it
        // before the value parser runs; attached with `=`, the parser rejects it.
        let output = sandbox.run(&[command, "-a", "xxh64", "--seed", "-1", "abc.txt"]);
        assert_usage_error(&output, "error: unexpected argument '-1' found");
        let output = sandbox.run(&[command, "-a", "xxh64", "--seed=-1", "abc.txt"]);
        assert_usage_error(
            &output,
            "error: invalid value '-1' for '--seed <N>': \
             expected a decimal integer or 0x followed by hex digits",
        );
    }
}

#[test]
fn sha256_seed_error_leaves_stdin_unread() {
    use std::time::{Duration, Instant};
    let sandbox = Sandbox::new();
    for args in [
        &["hash", "-a", "sha256", "--seed", "1"][..],
        &["hash", "-a", "sha256", "--seed", "1", "-"][..],
        &["check", "-a", "sha256", "--seed", "1", "-"][..],
    ] {
        // Stdin is a pipe that is never written to or closed while the child
        // runs, so a read would block until the timeout below.
        let mut child = sandbox
            .cli()
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let deadline = Instant::now() + Duration::from_secs(60);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("{args:?} blocked reading stdin");
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        drop(stdin);
        let output = child.wait_with_output().unwrap();
        assert_eq!(status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("--seed: sha256 does not support the seed parameter"),
            "{stderr}"
        );
    }
}

/// Job counts compared against `--jobs 1`; `None` is the default.
/// 3 and 5 give window sizes (12 and 20) that are not powers of two.
const JOB_COUNTS: [Option<&str>; 7] = [
    Some("1"),
    Some("2"),
    Some("3"),
    Some("5"),
    Some("8"),
    Some("32"),
    None,
];

/// Writes about 100 small files and one file over 256 KiB, and returns their
/// names in argument order with three missing names among them.
fn job_inputs(sandbox: &Sandbox) -> Vec<String> {
    let mut names = Vec::new();
    for index in 0..100 {
        let name = format!("f{index:03}");
        sandbox.write(&name, format!("file {index}\n").repeat(index).as_bytes());
        names.push(name);
        if index % 37 == 5 {
            names.push(format!("missing{index}"));
        }
    }
    let large = (0..700 * 1024)
        .map(|index| (index % 251) as u8)
        .collect::<Vec<_>>();
    sandbox.write("large.bin", &large);
    names.insert(50, "large.bin".to_owned());
    names
}

/// Runs `args` with `--jobs` set to each of [`JOB_COUNTS`] after the command
/// name and asserts that stdout, stderr and the exit status equal `--jobs 1`.
fn assert_same_for_every_job_count(sandbox: &Sandbox, args: &[&str], input: &[u8]) -> Output {
    let with_jobs = |jobs: Option<&str>| {
        let mut full = vec![args[0]];
        if let Some(jobs) = jobs {
            full.extend(["--jobs", jobs]);
        }
        full.extend(&args[1..]);
        sandbox.pipe(&full, input)
    };
    let sequential = with_jobs(Some("1"));
    for jobs in JOB_COUNTS {
        let output = with_jobs(jobs);
        assert_eq!(output.stdout, sequential.stdout, "--jobs {jobs:?}");
        assert_eq!(output.stderr, sequential.stderr, "--jobs {jobs:?}");
        assert_eq!(
            output.status.code(),
            sequential.status.code(),
            "--jobs {jobs:?}"
        );
    }
    sequential
}

#[test]
fn sha256_hash_output_is_identical_for_every_job_count() {
    let sandbox = Sandbox::new();
    let names = job_inputs(&sandbox);
    let mut args = vec!["hash"];
    args.extend(names.iter().map(String::as_str));
    let output = assert_same_for_every_job_count(&sandbox, &args, b"");
    assert_eq!(output.status.code(), Some(1));
    let stdout = stdout(&output);
    let labels = stdout
        .lines()
        .map(|line| line.split_once("  ").unwrap().1)
        .collect::<Vec<_>>();
    let present = names
        .iter()
        .filter(|name| !name.starts_with("missing"))
        .collect::<Vec<_>>();
    assert_eq!(labels, present);
    assert!(stdout.starts_with(&format!("{EMPTY}  f000\n")));
    let stderr = String::from_utf8(output.stderr).unwrap();
    let missing = stderr
        .lines()
        .map(|line| line.split(':').nth(1).unwrap().trim())
        .collect::<Vec<_>>();
    assert_eq!(missing, ["missing5", "missing42", "missing79"]);
}

#[test]
fn sha256_hash_with_stdin_in_the_middle_is_identical_for_every_job_count() {
    let sandbox = Sandbox::new();
    let mut names = job_inputs(&sandbox);
    names.insert(40, "-".to_owned());
    let mut args = vec!["hash"];
    args.extend(names.iter().map(String::as_str));
    let output = assert_same_for_every_job_count(&sandbox, &args, b"abc");
    assert_eq!(output.status.code(), Some(1));
    let stdout = stdout(&output);
    let lines = stdout.lines().collect::<Vec<_>>();
    // 40 names come before stdin, one of them missing.
    assert_eq!(lines[39], format!("{ABC}  -"));
}

#[test]
fn sha256_check_output_is_identical_for_every_job_count() {
    let sandbox = Sandbox::new();
    let names = job_inputs(&sandbox);
    let present = names
        .iter()
        .filter(|name| !name.starts_with("missing"))
        .map(String::as_str)
        .collect::<Vec<_>>();
    let mut args = vec!["hash"];
    args.extend(&present);
    let hashed = sandbox.run(&args);
    assert_eq!(hashed.status.code(), Some(0));
    let mut lines = stdout(&hashed)
        .lines()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    lines.insert(10, "not a digest line".to_owned());
    lines.insert(60, format!("{ABC}  gone"));
    sandbox.write("first.sums", lines[..70].join("\n").as_bytes());
    sandbox.write("second.sums", (lines[70..].join("\n") + "\n").as_bytes());
    sandbox.write("f020", b"modified");
    sandbox.write("f080", b"modified");
    for quiet in [false, true] {
        let mut args = vec!["check"];
        if quiet {
            args.push("--quiet");
        }
        args.extend(["first.sums", "missing.sums", "second.sums"]);
        let output = assert_same_for_every_job_count(&sandbox, &args, b"");
        assert_eq!(output.status.code(), Some(1));
        let stdout = stdout(&output);
        assert!(stdout.contains("f020: FAILED\n"), "{stdout}");
        assert!(stdout.contains("f080: FAILED\n"), "{stdout}");
        assert_eq!(stdout.contains("f000: OK\n"), !quiet);
        let stderr = String::from_utf8(output.stderr).unwrap();
        let stderr = stderr.lines().collect::<Vec<_>>();
        assert_eq!(stderr.len(), 3, "{stderr:?}");
        assert_eq!(stderr[0], "hasher: first.sums:11: malformed line");
        assert!(stderr[1].starts_with("hasher: gone: "), "{stderr:?}");
        assert!(
            stderr[2].starts_with("hasher: missing.sums: "),
            "{stderr:?}"
        );
    }
    // The sumfile can also come from stdin.
    let sums = fs::read(sandbox.0.join("second.sums")).unwrap();
    let output = assert_same_for_every_job_count(&sandbox, &["check", "-"], &sums);
    assert_eq!(output.status.code(), Some(1));
}

/// Runs `args` as given and with `--simd` after the command name, and asserts
/// that stdout, stderr and the exit status are the same. Returns the output.
#[cfg(feature = "simd")]
fn assert_same_with_simd(sandbox: &Sandbox, args: &[&str], input: &[u8]) -> Output {
    let plain = sandbox.pipe(args, input);
    let mut with_simd = vec![args[0], "--simd"];
    with_simd.extend(&args[1..]);
    let simd = sandbox.pipe(&with_simd, input);
    assert_eq!(simd.stdout, plain.stdout, "{args:?}");
    assert_eq!(simd.stderr, plain.stderr, "{args:?}");
    assert_eq!(simd.status.code(), plain.status.code(), "{args:?}");
    plain
}

/// Deterministic pseudo-random bytes, so the large input is not periodic.
#[cfg(feature = "simd")]
fn random_bytes(len: usize) -> Vec<u8> {
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 24) as u8
        })
        .collect()
}

/// `--simd` gives the plain output for a small file, stdin, a multi-MiB file,
/// `--expect`, `check`, and every job count.
#[cfg(feature = "simd")]
fn assert_simd_matches_plain(algorithm: &str, abc: &str) {
    let sandbox = Sandbox::new();
    sandbox.write("abc.txt", b"abc");
    sandbox.write("large.bin", &random_bytes(5 * 1024 * 1024 + 13));
    let output = assert_same_with_simd(&sandbox, &["hash", "-a", algorithm, "abc.txt"], b"");
    assert_eq!(stdout(&output), format!("{abc}  abc.txt\n"));
    let output = assert_same_with_simd(&sandbox, &["hash", "-a", algorithm], b"abc");
    assert_eq!(stdout(&output), format!("{abc}  -\n"));
    let output = assert_same_with_simd(
        &sandbox,
        &["hash", "-a", algorithm, "--expect", abc, "abc.txt"],
        b"",
    );
    assert_eq!(stdout(&output), "abc.txt: OK\n");
    let output = assert_same_with_simd(
        &sandbox,
        &[
            "hash",
            "-a",
            algorithm,
            "large.bin",
            "-",
            "abc.txt",
            "missing",
        ],
        b"abc",
    );
    assert_eq!(output.status.code(), Some(1));
    let sums = assert_same_with_simd(
        &sandbox,
        &["hash", "-a", algorithm, "abc.txt", "large.bin"],
        b"",
    )
    .stdout;
    sandbox.write("good.sums", &sums);
    let output = assert_same_with_simd(&sandbox, &["check", "-a", algorithm, "good.sums"], b"");
    assert_eq!(stdout(&output), "abc.txt: OK\nlarge.bin: OK\n");
    let output = assert_same_with_simd(&sandbox, &["check", "-a", algorithm, "-"], &sums);
    assert_eq!(output.status.code(), Some(0));
    sandbox.write("bad.sums", format!("{abc}  large.bin\n").as_bytes());
    let output = assert_same_with_simd(&sandbox, &["check", "-a", algorithm, "bad.sums"], b"");
    assert_eq!(stdout(&output), "large.bin: FAILED\n");

    // With `--simd`, every job count gives the `--jobs 1` output without it.
    let mut names = job_inputs(&sandbox);
    names.insert(20, "-".to_owned());
    let mut args = vec!["hash", "-a", algorithm];
    args.extend(names.iter().map(String::as_str));
    let plain = sandbox.pipe(&[&["hash", "--jobs", "1"][..], &args[1..]].concat(), b"abc");
    let mut simd_args = vec!["hash", "--simd"];
    simd_args.extend(&args[1..]);
    let simd = assert_same_for_every_job_count(&sandbox, &simd_args, b"abc");
    assert_eq!(simd.stdout, plain.stdout);
    assert_eq!(simd.stderr, plain.stderr);
    assert_eq!(simd.status.code(), plain.status.code());
    let simd_sums = sandbox.run(&["hash", "--simd", "-a", algorithm, "large.bin", "f050"]);
    sandbox.write("jobs.sums", &simd_sums.stdout);
    let output = assert_same_for_every_job_count(
        &sandbox,
        &["check", "--simd", "-a", algorithm, "jobs.sums"],
        b"",
    );
    assert_eq!(stdout(&output), "large.bin: OK\nf050: OK\n");

    // One file of about 3 MiB, which `--jobs` above 1 can split across
    // threads for the algorithms that support it.
    sandbox.write("three.bin", &random_bytes(3 * 1024 * 1024 + 5));
    let plain = sandbox.run(&["hash", "--jobs", "1", "-a", algorithm, "three.bin"]);
    assert_eq!(plain.status.code(), Some(0));
    for jobs in ["1", "2", "3", "4", "9"] {
        for simd in [&["--simd"][..], &[]] {
            let args = [
                &["hash", "--jobs", jobs][..],
                simd,
                &["-a", algorithm, "three.bin"],
            ]
            .concat();
            let output = sandbox.run(&args);
            assert_eq!(output.stdout, plain.stdout, "{args:?}");
            assert_eq!(output.stderr, plain.stderr, "{args:?}");
            assert_eq!(output.status.code(), Some(0), "{args:?}");
        }
    }
}

#[cfg(feature = "simd")]
#[test]
fn sha256_simd_output_equals_plain_output() {
    assert_simd_matches_plain("sha256", ABC);
}

#[cfg(feature = "simd")]
#[test]
fn sha224_simd_output_equals_plain_output() {
    assert_simd_matches_plain(
        "sha224",
        "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7",
    );
}

#[cfg(feature = "simd")]
#[test]
fn sha1_simd_output_equals_plain_output() {
    assert_simd_matches_plain("sha1", SHA1_ABC);
}

#[cfg(feature = "simd")]
#[test]
fn crc32_simd_output_equals_plain_output() {
    assert_simd_matches_plain("crc32", "352441c2");
}

#[cfg(feature = "simd")]
#[test]
fn crc32c_simd_output_equals_plain_output() {
    assert_simd_matches_plain("crc32c", "364b3fb7");
}

#[cfg(feature = "simd")]
#[test]
fn crc64_nvme_simd_output_equals_plain_output() {
    assert_simd_matches_plain("crc64-nvme", "05e5cabb3fc1faeb");
}

/// BLAKE3 with NEON: small inputs, and the file of about 3 MiB that several
/// `--jobs` split into subtrees for the library's worker threads.
#[cfg(feature = "simd")]
#[test]
fn blake3_simd_output_equals_plain_output() {
    assert_simd_matches_plain(
        "blake3",
        "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85",
    );
}

/// XXH3-64 and XXH3-128 with NEON: inputs longer than 240 bytes reach the
/// back end, with the default secret and, through `--seed`, a derived one.
#[cfg(feature = "simd")]
fn assert_xxh3_simd_matches_plain(algorithm: &str, abc: &str) {
    assert_simd_matches_plain(algorithm, abc);
    let sandbox = Sandbox::new();
    sandbox.write("large.bin", &random_bytes(3 * 1024 * 1024 + 7));
    sandbox.write("medium.bin", &random_bytes(4097));
    for seed in ["1", "0x9e3779b185ebca8d"] {
        let output = assert_same_with_simd(
            &sandbox,
            &[
                "hash",
                "-a",
                algorithm,
                "--seed",
                seed,
                "large.bin",
                "medium.bin",
            ],
            b"",
        );
        assert_eq!(output.status.code(), Some(0));
        sandbox.write("seeded.sums", &output.stdout);
        let output = assert_same_with_simd(
            &sandbox,
            &["check", "-a", algorithm, "--seed", seed, "seeded.sums"],
            b"",
        );
        assert_eq!(stdout(&output), "large.bin: OK\nmedium.bin: OK\n");
    }
}

#[cfg(feature = "simd")]
#[test]
fn xxh3_64_simd_output_equals_plain_output() {
    assert_xxh3_simd_matches_plain("xxh3-64", "78af5f94892f3950");
}

#[cfg(feature = "simd")]
#[test]
fn xxh3_128_simd_output_equals_plain_output() {
    assert_xxh3_simd_matches_plain("xxh3-128", "06b05ab6733a618578af5f94892f3950");
}

#[cfg(feature = "simd")]
#[test]
fn sha512_simd_output_equals_plain_output() {
    assert_simd_matches_plain("sha512", SHA512_ABC);
}

#[cfg(feature = "simd")]
#[test]
fn sha384_simd_output_equals_plain_output() {
    assert_simd_matches_plain(
        "sha384",
        "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed\
         8086072ba1e7cc2358baeca134c825a7",
    );
}

/// `--simd` is accepted for an algorithm without an accelerated back end and
/// changes nothing.
#[cfg(feature = "simd")]
#[test]
fn md5_simd_is_accepted_and_changes_nothing() {
    let sandbox = Sandbox::new();
    let output = assert_same_with_simd(&sandbox, &["hash", "-a", "md5"], b"abc");
    assert_eq!(stdout(&output), format!("{MD5_ABC}  -\n"));
}

/// The POSIX `cksum` CRC has no accelerated back end: `--simd` is accepted
/// and gives the plain output, also for a multi-MiB file on several jobs.
#[cfg(feature = "simd")]
#[test]
fn crc32cksum_simd_output_equals_plain_output() {
    assert_simd_matches_plain("crc32-cksum", "48aa78a2");
}

/// Built without the `simd` feature, `--simd` is a usage error before any
/// input is opened or read.
#[cfg(not(feature = "simd"))]
#[test]
fn sha256_simd_without_the_feature_is_a_usage_error() {
    let sandbox = Sandbox::new();
    for args in [
        &["hash", "--simd", "missing.txt"][..],
        &["hash", "--simd", "-a", "sha224"][..],
        &["hash", "-a", "md5", "--simd", "-"][..],
        &["check", "--simd", "missing.sums"][..],
        &["check", "--simd", "-"][..],
        &["check", "--simd", "--expect", ABC, "missing.txt"][..],
        &["check", "--simd", "--expect", ABC, "-"][..],
    ] {
        let output = sandbox.pipe(args, b"abc");
        assert_usage_error(
            &output,
            "--simd: this hasher was built without the simd feature",
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!stderr.contains("missing"), "{stderr}");
    }
}

/// `--simd` appears in the help of `hash` and `check` only in a build with
/// the `simd` feature; without it the flag is hidden but still rejected.
#[test]
fn sha256_simd_help_follows_the_build() {
    let sandbox = Sandbox::new();
    for command in ["hash", "check"] {
        let output = sandbox.run(&[command, "--help"]);
        assert_eq!(output.status.code(), Some(0));
        let help = stdout(&output);
        assert_eq!(help.contains("--simd"), cfg!(feature = "simd"), "{help}");
        assert!(help.contains("--jobs"), "{help}");
    }
}

#[test]
fn sha256_jobs_out_of_range_is_a_usage_error_before_reading_input() {
    use std::time::{Duration, Instant};
    let sandbox = Sandbox::new();
    sandbox.write("abc.txt", b"abc");
    for command in ["hash", "check"] {
        for (value, message) in [
            ("--jobs=0", "invalid value '0' for '--jobs <N>'"),
            ("--jobs=33", "invalid value '33' for '--jobs <N>'"),
            ("--jobs=x", "invalid value 'x' for '--jobs <N>'"),
            ("--jobs=-1", "invalid value '-1' for '--jobs <N>'"),
            ("--jobs=+4", "invalid value '+4' for '--jobs <N>'"),
            ("--jobs=4.0", "invalid value '4.0' for '--jobs <N>'"),
            ("-j0", "invalid value '0' for '--jobs <N>'"),
        ] {
            let args = [command, value, "missing.txt", "-"];
            // Stdin is a pipe that is never written to or closed while the
            // child runs, so a read would block until the timeout below.
            let mut child = sandbox
                .cli()
                .args(args)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let stdin = child.stdin.take().unwrap();
            let deadline = Instant::now() + Duration::from_secs(60);
            while child.try_wait().unwrap().is_none() {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("{args:?} blocked reading stdin");
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            drop(stdin);
            let output = child.wait_with_output().unwrap();
            assert_usage_error(&output, message);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(!stderr.contains("missing"), "{stderr}");
        }
        for value in ["0", "+4", "33"] {
            let output = sandbox.run(&[command, "--jobs", value, "abc.txt"]);
            assert_usage_error(
                &output,
                &format!(
                    "invalid value '{value}' for '--jobs <N>': expected an integer from 1 to 32"
                ),
            );
        }
        // Leading zeros are accepted.
        if command == "hash" {
            assert_success(
                sandbox.run(&[command, "--jobs", "04", "abc.txt"]),
                &format!("{ABC}  abc.txt\n"),
            );
        }
    }
}

#[test]
fn sha256_expect_works_with_jobs() {
    let sandbox = Sandbox::new();
    sandbox.write("abc.txt", b"abc");
    for args in [
        &["hash", "--jobs", "8", "--expect", ABC, "abc.txt"][..],
        &["hash", "-j", "8", "--expect", ABC],
    ] {
        let output = sandbox.pipe(args, b"abc");
        let label = if args.len() == 6 { "abc.txt" } else { "-" };
        assert_success(output, &format!("{label}: OK\n"));
    }
    let output = sandbox.run(&["hash", "-j", "8", "--expect", EMPTY, "abc.txt"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stdout(&output), "abc.txt: MISMATCH\n");
}

#[test]
fn sha256_check_with_stdin_between_sumfiles_is_identical_for_every_job_count() {
    let sandbox = Sandbox::new();
    let names = job_inputs(&sandbox);
    let present = names
        .iter()
        .filter(|name| !name.starts_with("missing"))
        .map(String::as_str)
        .collect::<Vec<_>>();
    let mut args = vec!["hash"];
    args.extend(&present);
    let lines = stdout(&sandbox.run(&args))
        .lines()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    sandbox.write(
        "first.sums",
        (lines[..30].join("\n") + "\nbad line\n").as_bytes(),
    );
    sandbox.write("third.sums", (lines[60..].join("\n") + "\n").as_bytes());
    let stdin = lines[30..60].join("\n") + &format!("\n{ABC}  gone\n");
    sandbox.write("f010", b"modified");
    let output = assert_same_for_every_job_count(
        &sandbox,
        &["check", "first.sums", "-", "third.sums"],
        stdin.as_bytes(),
    );
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8(output.stderr.clone()).unwrap();
    assert!(stderr.starts_with("hasher: first.sums:31: malformed line\nhasher: gone: "));
    assert!(stdout(&output).contains("f010: FAILED\n"));
}

#[cfg(unix)]
#[test]
fn sha256_non_regular_files_are_read_in_order() {
    let sandbox = Sandbox::new();
    let mut names = job_inputs(&sandbox);
    fs::create_dir(sandbox.0.join("directory")).unwrap();
    names.insert(20, "directory".to_owned());
    names.insert(30, "/dev/null".to_owned());
    names.insert(31, "/dev/null".to_owned());
    names.insert(70, "-".to_owned());
    let mut args = vec!["hash"];
    args.extend(names.iter().map(String::as_str));
    let output = assert_same_for_every_job_count(&sandbox, &args, b"abc");
    assert_eq!(output.status.code(), Some(1));
    let hashed = stdout(&output);
    assert_eq!(hashed.matches(&format!("{EMPTY}  /dev/null\n")).count(), 2);
    assert!(hashed.contains(&format!("{ABC}  -\n")));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("hasher: directory: "), "{stderr}");

    // The same names in a sumfile.
    let mut sums = String::new();
    for line in hashed.lines() {
        if !line.ends_with("  -") {
            sums.push_str(line);
            sums.push('\n');
        }
    }
    sums.push_str(&format!("{EMPTY}  directory\n"));
    sandbox.write("all.sums", sums.as_bytes());
    let output = assert_same_for_every_job_count(&sandbox, &["check", "all.sums"], b"");
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stdout(&output).matches("/dev/null: OK\n").count(), 2);
}

#[cfg(unix)]
#[test]
fn sha256_dev_stdin_twice_is_read_on_the_calling_thread() {
    let sandbox = Sandbox::new();
    let input = b"abc".repeat(50_000);
    let sequential = sandbox.pipe(&["hash", "-j", "1", "/dev/stdin", "/dev/stdin"], &input);
    assert_eq!(sequential.status.code(), Some(0));
    for _ in 0..50 {
        let output = sandbox.pipe(&["hash", "-j", "8", "/dev/stdin", "/dev/stdin"], &input);
        assert_eq!(output.stdout, sequential.stdout);
        assert_eq!(output.stderr, sequential.stderr);
        assert_eq!(output.status.code(), sequential.status.code());
    }
}

#[cfg(unix)]
#[test]
fn sha256_piped_dev_stdin_among_files_loses_no_data() {
    // Piped stdin is an anonymous FIFO: the worker that opens `/dev/stdin`
    // must hand the open handle back unread, and the calling thread reads it.
    let sandbox = Sandbox::new();
    let mut names = job_inputs(&sandbox);
    names.insert(45, "/dev/stdin".to_owned());
    let input = (0..1_000_000u32)
        .map(|index| (index % 253) as u8)
        .collect::<Vec<_>>();
    let mut args = vec!["hash"];
    args.extend(names.iter().map(String::as_str));
    let output = assert_same_for_every_job_count(&sandbox, &args, &input);
    let whole = stdout(&sandbox.pipe(&["hash", "-"], &input));
    let digest = whole.split_once("  ").unwrap().0;
    let lines = stdout(&output);
    assert!(
        lines.contains(&format!("{digest}  /dev/stdin\n")),
        "{lines}"
    );
}

/// About 3 MiB and one byte of deterministic content: well past the 1 MiB the
/// library hashes before it starts threads, and not a multiple of a segment.
fn large_parallel_input() -> Vec<u8> {
    (0..3 * 1024 * 1024 + 1)
        .map(|index: u32| (index.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect()
}

/// The lowercase hex digest of `bytes` from the library, independent of the CLI.
fn library_hex(algorithm: hasher::Algorithm, bytes: &[u8]) -> String {
    hasher::hash_bytes(algorithm, bytes).unwrap().to_hex()
}

#[test]
fn blake3_one_large_file_is_identical_for_every_job_count() {
    let sandbox = Sandbox::new();
    let large = large_parallel_input();
    sandbox.write("large.bin", &large);
    let output =
        assert_same_for_every_job_count(&sandbox, &["hash", "-a", "blake3", "large.bin"], b"");
    let digest = library_hex(hasher::Algorithm::Blake3, &large);
    assert_success(output, &format!("{digest}  large.bin\n"));
}

#[test]
fn blake3_large_stdin_is_identical_for_every_job_count() {
    let sandbox = Sandbox::new();
    let large = large_parallel_input();
    let output = assert_same_for_every_job_count(&sandbox, &["hash", "-a", "blake3"], &large);
    let digest = library_hex(hasher::Algorithm::Blake3, &large);
    assert_success(output, &format!("{digest}  -\n"));
    let output = assert_same_for_every_job_count(&sandbox, &["hash", "-a", "blake3", "-"], &large);
    assert_success(output, &format!("{digest}  -\n"));
}

#[test]
fn blake3_two_large_files_and_a_small_one_are_identical_for_every_job_count() {
    let sandbox = Sandbox::new();
    let large = large_parallel_input();
    let mut other = large.clone();
    other.reverse();
    sandbox.write("a.bin", &large);
    sandbox.write("small.txt", b"abc");
    sandbox.write("b.bin", &other);
    let output = assert_same_for_every_job_count(
        &sandbox,
        &["hash", "-a", "blake3", "a.bin", "small.txt", "b.bin"],
        b"",
    );
    let blake3 = |bytes: &[u8]| library_hex(hasher::Algorithm::Blake3, bytes);
    assert_success(
        output,
        &format!(
            "{}  a.bin\n{}  small.txt\n{}  b.bin\n",
            blake3(&large),
            blake3(b"abc"),
            blake3(&other)
        ),
    );
}

#[test]
fn blake3_check_of_a_large_file_passes_for_every_job_count() {
    let sandbox = Sandbox::new();
    let large = large_parallel_input();
    sandbox.write("large.bin", &large);
    let digest = library_hex(hasher::Algorithm::Blake3, &large);
    sandbox.write("one.sums", format!("{digest}  large.bin\n").as_bytes());
    sandbox.write("small.txt", b"abc");
    let small = library_hex(hasher::Algorithm::Blake3, b"abc");
    sandbox.write(
        "two.sums",
        format!("{digest}  large.bin\n{small}  small.txt\n{digest}  large.bin\n").as_bytes(),
    );
    let output =
        assert_same_for_every_job_count(&sandbox, &["check", "-a", "blake3", "one.sums"], b"");
    assert_success(output, "large.bin: OK\n");
    let output =
        assert_same_for_every_job_count(&sandbox, &["check", "-a", "blake3", "two.sums"], b"");
    assert_success(output, "large.bin: OK\nsmall.txt: OK\nlarge.bin: OK\n");
}

#[test]
fn blake3_expect_with_a_large_file_is_identical_for_every_job_count() {
    let sandbox = Sandbox::new();
    let large = large_parallel_input();
    sandbox.write("large.bin", &large);
    let digest = library_hex(hasher::Algorithm::Blake3, &large);
    let output = assert_same_for_every_job_count(
        &sandbox,
        &["hash", "-a", "blake3", "--expect", &digest, "large.bin"],
        b"",
    );
    assert_success(output, "large.bin: OK\n");
    let wrong = library_hex(hasher::Algorithm::Blake3, b"abc");
    let output = assert_same_for_every_job_count(
        &sandbox,
        &["hash", "-a", "blake3", "--expect", &wrong, "large.bin"],
        b"",
    );
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stdout(&output), "large.bin: MISMATCH\n");
}

#[test]
fn sha256_one_large_file_is_identical_for_every_job_count() {
    let sandbox = Sandbox::new();
    let large = large_parallel_input();
    sandbox.write("large.bin", &large);
    let output = assert_same_for_every_job_count(&sandbox, &["hash", "large.bin"], b"");
    let digest = library_hex(hasher::Algorithm::Sha256, &large);
    assert_success(output, &format!("{digest}  large.bin\n"));
}

/// One large file hashed with `algorithm` (CLI name `name`) gives the
/// library's digest and the same output for every job count.
fn assert_one_large_file_for_every_job_count(name: &str, algorithm: hasher::Algorithm) {
    let sandbox = Sandbox::new();
    let large = large_parallel_input();
    sandbox.write("large.bin", &large);
    let output = assert_same_for_every_job_count(&sandbox, &["hash", "-a", name, "large.bin"], b"");
    let digest = library_hex(algorithm, &large);
    assert_success(output, &format!("{digest}  large.bin\n"));
}

#[test]
fn crc32_one_large_file_is_identical_for_every_job_count() {
    assert_one_large_file_for_every_job_count("crc32", hasher::Algorithm::Crc32);
}

#[test]
fn crc32c_one_large_file_is_identical_for_every_job_count() {
    assert_one_large_file_for_every_job_count("crc32c", hasher::Algorithm::Crc32c);
}

#[test]
fn crc64_nvme_one_large_file_is_identical_for_every_job_count() {
    assert_one_large_file_for_every_job_count("crc64-nvme", hasher::Algorithm::Crc64Nvme);
}

#[test]
fn crc32cksum_one_large_file_is_identical_for_every_job_count() {
    assert_one_large_file_for_every_job_count("crc32-cksum", hasher::Algorithm::Crc32Cksum);
}

#[test]
fn adler32_one_large_file_is_identical_for_every_job_count() {
    assert_one_large_file_for_every_job_count("adler32", hasher::Algorithm::Adler32);
}

/// The key of the SipHash reference vectors, bytes 00 01 ... 0f, as `--key` takes it.
const SIPHASH_KEY: &str = "000102030405060708090a0b0c0d0e0f";
/// SipHash-2-4 of `abc`: with the default all-zero key, and with `SIPHASH_KEY`,
/// from OpenSSL 4.1.0 (`openssl mac -macopt hexkey:<key> -macopt size:8 SIPHASH`).
const SIPHASH_ABC_ZERO_KEY: &str = "deee70479684c83f";
const SIPHASH_ABC: &str = "a50720aa53fabc5d";

#[test]
fn siphash_2_4_hashes_files_and_stdin() {
    assert_hashes(&["siphash-2-4", "siphash24"], b"abc", SIPHASH_ABC_ZERO_KEY);
    // The reference implementation's vector for the empty message with the
    // zero key, and the paper's Appendix A value written little-endian.
    assert_hashes(&["siphash-2-4"], b"", "d70077739d4b921e");
}

#[test]
fn siphash_2_4_key_in_either_case_with_or_without_0x() {
    let sandbox = Sandbox::new();
    sandbox.write("abc.txt", b"abc");
    sandbox.write("m15", &(0..15).collect::<Vec<u8>>());
    for key in [
        SIPHASH_KEY,
        "0x000102030405060708090a0b0c0d0e0f",
        "000102030405060708090A0B0C0D0E0F",
    ] {
        assert_success(
            sandbox.run(&["hash", "-a", "siphash-2-4", "--key", key, "abc.txt"]),
            &format!("{SIPHASH_ABC}  abc.txt\n"),
        );
        assert_success(
            sandbox.pipe(&["hash", "--key", key, "-a", "siphash24"], b"abc"),
            &format!("{SIPHASH_ABC}  -\n"),
        );
        assert_success(
            sandbox.run(&["hash", "-a", "siphash-2-4", &format!("--key={key}"), "m15"]),
            "e545be4961ca29a1  m15\n",
        );
    }
    // The empty message with the reference key is vectors_sip64[0].
    assert_success(
        sandbox.pipe(&["hash", "-a", "siphash-2-4", "--key", SIPHASH_KEY], b""),
        "310e0edd47db6f72  -\n",
    );
}

#[test]
fn siphash_2_4_zero_key_is_the_default() {
    let sandbox = Sandbox::new();
    for key in [
        "00000000000000000000000000000000",
        "0x00000000000000000000000000000000",
    ] {
        assert_success(
            sandbox.pipe(&["hash", "-a", "siphash-2-4", "--key", key], b"abc"),
            &format!("{SIPHASH_ABC_ZERO_KEY}  -\n"),
        );
    }
}

#[test]
fn siphash_2_4_check_uses_the_key() {
    let sandbox = Sandbox::new();
    sandbox.write("abc.txt", b"abc");
    sandbox.write("long.bin", &[7; 1000]);
    let sums = sandbox.run(&[
        "hash",
        "-a",
        "siphash-2-4",
        "--key",
        SIPHASH_KEY,
        "abc.txt",
        "long.bin",
    ]);
    assert_eq!(sums.status.code(), Some(0));
    assert!(stdout(&sums).starts_with(&format!("{SIPHASH_ABC}  abc.txt\n")));
    sandbox.write("sums", &sums.stdout);
    assert_success(
        sandbox.run(&["check", "-a", "siphash24", "--key", SIPHASH_KEY, "sums"]),
        "abc.txt: OK\nlong.bin: OK\n",
    );
    for args in [
        &["check", "-a", "siphash-2-4", "sums"][..],
        &[
            "check",
            "-a",
            "siphash-2-4",
            "--key",
            "00000000000000000000000000000000",
            "sums",
        ][..],
        &[
            "check",
            "-a",
            "siphash-2-4",
            "--key",
            "000102030405060708090a0b0c0d0e0e",
            "sums",
        ][..],
    ] {
        let output = sandbox.run(args);
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        assert_eq!(
            output.stdout, b"abc.txt: FAILED\nlong.bin: FAILED\n",
            "{args:?}"
        );
    }
}

#[test]
fn siphash_2_4_expect_with_key() {
    let sandbox = Sandbox::new();
    assert_success(
        sandbox.pipe(
            &[
                "hash",
                "-a",
                "siphash-2-4",
                "--key",
                SIPHASH_KEY,
                "--expect",
                SIPHASH_ABC,
            ],
            b"abc",
        ),
        "-: OK\n",
    );
    let output = sandbox.pipe(
        &["hash", "-a", "siphash-2-4", "--expect", SIPHASH_ABC],
        b"abc",
    );
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stdout, b"-: MISMATCH\n");
}

#[test]
fn siphash_2_4_wrong_key_length_is_a_usage_error_before_reading_input() {
    let sandbox = Sandbox::new();
    // A missing file would fail with status 1 if any input were opened.
    for (key, len) in [
        ("00", 1),
        ("000102030405060708090a0b0c0d0e", 15),
        ("0x000102030405060708090a0b0c0d0e0f10", 17),
        (
            "000102030405060708090a0b0c0d0e0f000102030405060708090a0b0c0d0e0f",
            32,
        ),
    ] {
        for command in ["hash", "check"] {
            let output = sandbox.pipe(
                &[command, "-a", "siphash-2-4", "--key", key, "missing.txt"],
                b"",
            );
            assert_usage_error(
                &output,
                &format!(
                    "--key: siphash-2-4 takes a key of exactly 16 bytes, not {len} (32 hex digits)"
                ),
            );
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(!stderr.contains("missing"), "{stderr}");
        }
    }
}

#[test]
fn siphash_2_4_rejects_malformed_keys() {
    let sandbox = Sandbox::new();
    sandbox.write("abc.txt", b"abc");
    for command in ["hash", "check"] {
        for key in ["", "0x", "0X00", "zz", "00 11", "00_11", "+00"] {
            let flag = format!("--key={key}");
            let output = sandbox.run(&[command, "-a", "siphash-2-4", &flag, "abc.txt"]);
            assert_usage_error(
                &output,
                &format!(
                    "error: invalid value '{key}' for '--key <HEX>': \
                     expected hex digits, optionally after 0x"
                ),
            );
        }
        let output = sandbox.run(&[command, "-a", "siphash-2-4", "--key=0x123", "abc.txt"]);
        assert_usage_error(
            &output,
            "expected an even number of hex digits, two per key byte, not 3",
        );
    }
}

#[test]
fn siphash_2_4_with_a_seed_is_a_usage_error() {
    let output = Sandbox::new().pipe(&["hash", "-a", "siphash-2-4", "--seed", "0"], b"abc");
    assert_usage_error(
        &output,
        "--seed: siphash-2-4 does not support the seed parameter",
    );
}

#[test]
fn sha256_rejects_a_key_before_reading_input() {
    let sandbox = Sandbox::new();
    for args in [
        &["hash", "--key", SIPHASH_KEY, "missing.txt"][..],
        &[
            "hash",
            "-a",
            "sha256",
            "--key",
            "00000000000000000000000000000000",
            "-",
        ][..],
        &["check", "--key", SIPHASH_KEY, "missing.sums"][..],
    ] {
        let output = sandbox.pipe(args, b"abc");
        assert_usage_error(&output, "--key: sha256 does not support the key parameter");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!stderr.contains("missing"), "{stderr}");
    }
    for name in ["xxh64", "md5", "blake3"] {
        let output = sandbox.pipe(&["hash", "-a", name, "--key", SIPHASH_KEY], b"abc");
        assert_usage_error(
            &output,
            &format!("--key: {name} does not support the key parameter"),
        );
    }
}

#[test]
fn siphash_2_4_hash_and_check_are_identical_for_every_job_count() {
    let sandbox = Sandbox::new();
    let names = job_inputs(&sandbox);
    let mut args = vec!["hash", "-a", "siphash-2-4", "--key", SIPHASH_KEY];
    args.extend(names.iter().map(String::as_str));
    let output = assert_same_for_every_job_count(&sandbox, &args, b"");
    assert_eq!(output.status.code(), Some(1));
    sandbox.write("sums", &output.stdout);
    let output = assert_same_for_every_job_count(
        &sandbox,
        &["check", "-a", "siphash-2-4", "--key", SIPHASH_KEY, "sums"],
        b"",
    );
    assert_eq!(output.status.code(), Some(0));
    assert!(stdout(&output).lines().all(|line| line.ends_with(": OK")));
    let output =
        assert_same_for_every_job_count(&sandbox, &["check", "-a", "siphash-2-4", "sums"], b"");
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stdout(&output)
            .lines()
            .all(|line| line.ends_with(": FAILED"))
    );
}

#[test]
fn siphash_2_4_one_large_file_is_identical_for_every_job_count() {
    assert_one_large_file_for_every_job_count("siphash-2-4", hasher::Algorithm::SipHash24);
}

/// SipHash-1-3 of `abc`: with the default all-zero key, and with `SIPHASH_KEY`,
/// from OpenSSL 4.1.0 (`openssl mac -macopt hexkey:<key> -macopt size:8
/// -macopt c-rounds:1 -macopt d-rounds:3 SIPHASH`).
const SIPHASH13_ABC_ZERO_KEY: &str = "f2302604a0c33bc0";
const SIPHASH13_ABC: &str = "eb4681afe824ce6f";

#[test]
fn siphash_1_3_hashes_files_and_stdin() {
    assert_hashes(
        &["siphash-1-3", "siphash13"],
        b"abc",
        SIPHASH13_ABC_ZERO_KEY,
    );
    assert_hashes(&["siphash-1-3"], b"", "2c530c1562a7fbd1");
}

#[test]
fn siphash_1_3_key_in_either_case_with_or_without_0x() {
    let sandbox = Sandbox::new();
    sandbox.write("abc.txt", b"abc");
    sandbox.write("m15", &(0..15).collect::<Vec<u8>>());
    for key in [
        SIPHASH_KEY,
        "0x000102030405060708090a0b0c0d0e0f",
        "000102030405060708090A0B0C0D0E0F",
    ] {
        assert_success(
            sandbox.run(&["hash", "-a", "siphash-1-3", "--key", key, "abc.txt"]),
            &format!("{SIPHASH13_ABC}  abc.txt\n"),
        );
        assert_success(
            sandbox.pipe(&["hash", "--key", key, "-a", "siphash13"], b"abc"),
            &format!("{SIPHASH13_ABC}  -\n"),
        );
        assert_success(
            sandbox.run(&["hash", "-a", "siphash-1-3", &format!("--key={key}"), "m15"]),
            "5699512a6dd820d3  m15\n",
        );
    }
    assert_success(
        sandbox.pipe(&["hash", "-a", "siphash-1-3", "--key", SIPHASH_KEY], b""),
        "dcc40f055801acab  -\n",
    );
}

#[test]
fn siphash_1_3_zero_key_is_the_default() {
    let sandbox = Sandbox::new();
    for key in [
        "00000000000000000000000000000000",
        "0x00000000000000000000000000000000",
    ] {
        assert_success(
            sandbox.pipe(&["hash", "-a", "siphash-1-3", "--key", key], b"abc"),
            &format!("{SIPHASH13_ABC_ZERO_KEY}  -\n"),
        );
    }
}

/// The two SipHash variants give different digests for the same key, so a
/// sumfile made with one fails `check` with the other.
#[test]
fn siphash_1_3_differs_from_siphash_2_4() {
    let sandbox = Sandbox::new();
    sandbox.write("abc.txt", b"abc");
    let sums = sandbox.run(&["hash", "-a", "siphash-2-4", "--key", SIPHASH_KEY, "abc.txt"]);
    assert_eq!(stdout(&sums), format!("{SIPHASH_ABC}  abc.txt\n"));
    sandbox.write("sums", &sums.stdout);
    let output = sandbox.run(&["check", "-a", "siphash-1-3", "--key", SIPHASH_KEY, "sums"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stdout, b"abc.txt: FAILED\n");
}

#[test]
fn siphash_1_3_check_uses_the_key() {
    let sandbox = Sandbox::new();
    sandbox.write("abc.txt", b"abc");
    sandbox.write("long.bin", &[7; 1000]);
    let sums = sandbox.run(&[
        "hash",
        "-a",
        "siphash-1-3",
        "--key",
        SIPHASH_KEY,
        "abc.txt",
        "long.bin",
    ]);
    assert_eq!(sums.status.code(), Some(0));
    assert!(stdout(&sums).starts_with(&format!("{SIPHASH13_ABC}  abc.txt\n")));
    sandbox.write("sums", &sums.stdout);
    assert_success(
        sandbox.run(&["check", "-a", "siphash13", "--key", SIPHASH_KEY, "sums"]),
        "abc.txt: OK\nlong.bin: OK\n",
    );
    for args in [
        &["check", "-a", "siphash-1-3", "sums"][..],
        &[
            "check",
            "-a",
            "siphash-1-3",
            "--key",
            "000102030405060708090a0b0c0d0e0e",
            "sums",
        ][..],
    ] {
        let output = sandbox.run(args);
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        assert_eq!(
            output.stdout, b"abc.txt: FAILED\nlong.bin: FAILED\n",
            "{args:?}"
        );
    }
}

#[test]
fn siphash_1_3_expect_with_key() {
    let sandbox = Sandbox::new();
    assert_success(
        sandbox.pipe(
            &[
                "hash",
                "-a",
                "siphash-1-3",
                "--key",
                SIPHASH_KEY,
                "--expect",
                SIPHASH13_ABC,
            ],
            b"abc",
        ),
        "-: OK\n",
    );
    let output = sandbox.pipe(
        &["hash", "-a", "siphash-1-3", "--expect", SIPHASH13_ABC],
        b"abc",
    );
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stdout, b"-: MISMATCH\n");
}

#[test]
fn siphash_1_3_wrong_key_length_is_a_usage_error_before_reading_input() {
    let sandbox = Sandbox::new();
    // A missing file would fail with status 1 if any input were opened.
    for (key, len) in [
        ("00", 1),
        ("000102030405060708090a0b0c0d0e", 15),
        ("0x000102030405060708090a0b0c0d0e0f10", 17),
    ] {
        for command in ["hash", "check"] {
            let output = sandbox.pipe(
                &[command, "-a", "siphash-1-3", "--key", key, "missing.txt"],
                b"",
            );
            assert_usage_error(
                &output,
                &format!(
                    "--key: siphash-1-3 takes a key of exactly 16 bytes, not {len} (32 hex digits)"
                ),
            );
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(!stderr.contains("missing"), "{stderr}");
        }
    }
}

#[test]
fn siphash_1_3_rejects_malformed_keys() {
    let sandbox = Sandbox::new();
    sandbox.write("abc.txt", b"abc");
    for command in ["hash", "check"] {
        for key in ["", "0x", "zz", "00 11"] {
            let flag = format!("--key={key}");
            let output = sandbox.run(&[command, "-a", "siphash-1-3", &flag, "abc.txt"]);
            assert_usage_error(
                &output,
                &format!(
                    "error: invalid value '{key}' for '--key <HEX>': \
                     expected hex digits, optionally after 0x"
                ),
            );
        }
    }
}

#[test]
fn siphash_1_3_with_a_seed_or_output_length_is_a_usage_error() {
    let sandbox = Sandbox::new();
    let output = sandbox.pipe(&["hash", "-a", "siphash-1-3", "--seed", "0"], b"abc");
    assert_usage_error(
        &output,
        "--seed: siphash-1-3 does not support the seed parameter",
    );
    let output = sandbox.pipe(
        &["hash", "-a", "siphash-1-3", "--output-length", "8"],
        b"abc",
    );
    assert_usage_error(
        &output,
        "--output-length: siphash-1-3 does not support the output-length parameter",
    );
}

#[test]
fn siphash_1_3_hash_and_check_are_identical_for_every_job_count() {
    let sandbox = Sandbox::new();
    let names = job_inputs(&sandbox);
    let mut args = vec!["hash", "-a", "siphash-1-3", "--key", SIPHASH_KEY];
    args.extend(names.iter().map(String::as_str));
    let output = assert_same_for_every_job_count(&sandbox, &args, b"");
    assert_eq!(output.status.code(), Some(1));
    sandbox.write("sums", &output.stdout);
    let output = assert_same_for_every_job_count(
        &sandbox,
        &["check", "-a", "siphash-1-3", "--key", SIPHASH_KEY, "sums"],
        b"",
    );
    assert_eq!(output.status.code(), Some(0));
    assert!(stdout(&output).lines().all(|line| line.ends_with(": OK")));
}

#[test]
fn siphash_1_3_one_large_file_is_identical_for_every_job_count() {
    assert_one_large_file_for_every_job_count("siphash-1-3", hasher::Algorithm::SipHash13);
}

#[test]
fn siphash_1_3_algorithms_describes_the_key() {
    let sandbox = Sandbox::new();
    let details = algorithm_details(&sandbox, "siphash-1-3");
    assert_eq!(detail(&details, "name"), "siphash-1-3");
    assert_eq!(detail(&details, "aliases"), "siphash13");
    assert_eq!(detail(&details, "class"), "keyed");
    assert_eq!(detail(&details, "digest"), "64 bits (8 bytes)");
    assert_eq!(detail(&details, "parameters"), "key");
    let key = detail(&details, "key");
    for text in [
        "--key HEX",
        "exactly 16 bytes (32 hex digits)",
        "default the all-zero key",
        "process list",
    ] {
        assert!(key.contains(text), "{key}");
    }
    assert_eq!(
        detail(&details, "example"),
        "hasher hash -a siphash-1-3 --key 000102030405060708090a0b0c0d0e0f FILE"
    );
}

/// SHAKE256 of the empty message and of `abc`, at 32 bytes and at the default
/// 64, from Python 3.14.8 `hashlib.shake_256`, cross-checked with
/// `openssl dgst -shake256 -xoflen <bytes>` (OpenSSL 4.1.0). The empty value
/// at 32 bytes is NIST CAVP SHAKE256ShortMsg.rsp `Len = 0`.
const SHAKE256_EMPTY_32: &str = "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f";
const SHAKE256_EMPTY_64: &str = "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f\
                                 d75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be";
const SHAKE256_ABC_32: &str = "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739";
const SHAKE256_ABC_64: &str = "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739\
                               d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4";

/// The library's SHAKE256 output of `input` at `length` bytes.
fn shake256_hex(input: &[u8], length: usize) -> String {
    let params = hasher::Params::new().output_length(length);
    let mut state = hasher::Hasher::with_params(hasher::Algorithm::Shake256, &params).unwrap();
    state.update(input).unwrap();
    state.finalize().to_hex()
}

#[test]
fn shake256_hashes_files_and_stdin_at_the_default_length() {
    assert_hashes(&["shake256", "shake-256"], b"abc", SHAKE256_ABC_64);
    assert_hashes(&["shake256"], b"", SHAKE256_EMPTY_64);
}

#[test]
fn shake256_output_length_selects_the_output_length() {
    let sandbox = Sandbox::new();
    sandbox.write("abc.txt", b"abc");
    assert_success(
        sandbox.pipe(&["hash", "-a", "shake256", "--output-length", "32"], b""),
        &format!("{SHAKE256_EMPTY_32}  -\n"),
    );
    assert_success(
        sandbox.run(&["hash", "-a", "shake256", "--output-length=32", "abc.txt"]),
        &format!("{SHAKE256_ABC_32}  abc.txt\n"),
    );
    assert_success(
        sandbox.run(&[
            "hash",
            "--output-length",
            "64",
            "-a",
            "shake-256",
            "abc.txt",
        ]),
        &format!("{SHAKE256_ABC_64}  abc.txt\n"),
    );
    for length in [1, 135, 136, 137, 1000, 65_536] {
        let text = length.to_string();
        let output = sandbox.run(&[
            "hash",
            "-a",
            "shake256",
            "--output-length",
            &text,
            "abc.txt",
        ]);
        let expected = shake256_hex(b"abc", length);
        assert_eq!(expected.len(), 2 * length);
        assert!(SHAKE256_ABC_64.starts_with(&expected[..expected.len().min(128)]));
        assert_success(output, &format!("{expected}  abc.txt\n"));
    }
    // Leading zeros are decimal digits like any other.
    assert_success(
        sandbox.run(&[
            "hash",
            "-a",
            "shake256",
            "--output-length",
            "0032",
            "abc.txt",
        ]),
        &format!("{SHAKE256_ABC_32}  abc.txt\n"),
    );
}

#[test]
fn shake256_expect_uses_the_length() {
    let sandbox = Sandbox::new();
    assert_success(
        sandbox.pipe(
            &[
                "hash",
                "-a",
                "shake256",
                "--output-length",
                "32",
                "--expect",
                SHAKE256_ABC_32,
            ],
            b"abc",
        ),
        "-: OK\n",
    );
    assert_success(
        sandbox.pipe(
            &["hash", "-a", "shake256", "--expect", SHAKE256_ABC_64],
            b"abc",
        ),
        "-: OK\n",
    );
    // A digest of another length is a usage error naming the expected digits.
    let output = sandbox.pipe(
        &["hash", "-a", "shake256", "--expect", SHAKE256_ABC_32],
        b"abc",
    );
    assert_usage_error(&output, "--expect needs 128 hex digits for shake256");
    let output = sandbox.pipe(
        &[
            "hash",
            "-a",
            "shake256",
            "--output-length",
            "16",
            "--expect",
            SHAKE256_ABC_32,
        ],
        b"abc",
    );
    assert_usage_error(&output, "--expect needs 32 hex digits for shake256");
}

#[test]
fn shake256_check_uses_the_length_on_its_own_command_line() {
    let sandbox = Sandbox::new();
    sandbox.write("abc.txt", b"abc");
    sandbox.write("long.bin", &[7; 1000]);
    let sums = sandbox.run(&[
        "hash",
        "-a",
        "shake256",
        "--output-length",
        "32",
        "abc.txt",
        "long.bin",
    ]);
    assert_eq!(sums.status.code(), Some(0));
    assert!(stdout(&sums).starts_with(&format!("{SHAKE256_ABC_32}  abc.txt\n")));
    sandbox.write("sums32", &sums.stdout);
    assert_success(
        sandbox.run(&["check", "-a", "shake256", "--output-length", "32", "sums32"]),
        "abc.txt: OK\nlong.bin: OK\n",
    );
    let sums = sandbox.run(&["hash", "-a", "shake256", "abc.txt", "long.bin"]);
    sandbox.write("sums64", &sums.stdout);
    for args in [
        &["check", "-a", "shake256", "sums64"][..],
        &["check", "-a", "shake256", "--output-length", "64", "sums64"][..],
    ] {
        assert_success(sandbox.run(args), "abc.txt: OK\nlong.bin: OK\n");
    }
    // A digest line whose length differs from the selected output length gets
    // the wrong-length diagnostic, like any digest of the wrong length: no
    // file is read for it.
    for (args, selected, expected, found) in [
        (
            &["check", "-a", "shake256", "sums32"][..],
            "shake256",
            128,
            64,
        ),
        (
            &["check", "-a", "shake256", "--output-length", "33", "sums32"][..],
            "shake256 with --output-length 33",
            66,
            64,
        ),
        (
            &["check", "-a", "shake256", "--output-length", "32", "sums64"][..],
            "shake256 with --output-length 32",
            64,
            128,
        ),
    ] {
        let output = sandbox.run(args);
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
        let sumfile = args[args.len() - 1];
        let expected = (1..=2)
            .map(|line| {
                format!(
                    "hasher: {sumfile}:{line}: wrong digest length for {selected}: \
                     expected {expected} hex digits, found {found}; select the list's \
                     algorithm with -a, or its digest length in bytes with --output-length\n"
                )
            })
            .collect::<String>();
        assert_eq!(
            String::from_utf8_lossy(&output.stderr),
            expected,
            "{args:?}"
        );
    }
    // A line of the right length but another output's prefix fails to verify.
    let mut truncated = String::new();
    for line in stdout(&sums).lines() {
        let (hex, label) = line.split_once("  ").unwrap();
        truncated.push_str(&format!("{}  {label}\n", &hex[..64]));
    }
    sandbox.write("prefix", truncated.as_bytes());
    assert_success(
        sandbox.run(&["check", "-a", "shake256", "--output-length", "32", "prefix"]),
        "abc.txt: OK\nlong.bin: OK\n",
    );
    let mut altered = truncated.into_bytes();
    altered[0] = if altered[0] == b'0' { b'1' } else { b'0' };
    sandbox.write("altered", &altered);
    let output = sandbox.run(&[
        "check",
        "-a",
        "shake256",
        "--output-length",
        "32",
        "altered",
    ]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stdout, b"abc.txt: FAILED\nlong.bin: OK\n");
}

#[test]
fn shake256_output_length_out_of_range_is_a_usage_error_before_reading_input() {
    let sandbox = Sandbox::new();
    for length in ["0", "65537", "4294967296", "18446744073709551615"] {
        for command in ["hash", "check"] {
            let output = sandbox.pipe(
                &[
                    command,
                    "-a",
                    "shake256",
                    "--output-length",
                    length,
                    "missing.txt",
                ],
                b"",
            );
            assert_usage_error(
                &output,
                &format!(
                    "--output-length: shake256 takes an output length of 1 to 65536 bytes, not {length}"
                ),
            );
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(!stderr.contains("missing"), "{stderr}");
        }
    }
}

#[test]
fn shake256_rejects_malformed_lengths() {
    let sandbox = Sandbox::new();
    sandbox.write("abc.txt", b"abc");
    for command in ["hash", "check"] {
        for length in ["", "-1", "+32", "0x20", "32 ", "3_2", "1e3", "32b"] {
            let flag = format!("--output-length={length}");
            let output = sandbox.run(&[command, "-a", "shake256", &flag, "abc.txt"]);
            assert_usage_error(
                &output,
                &format!(
                    "error: invalid value '{length}' for '--output-length <BYTES>': \
                     expected an unsigned decimal integer"
                ),
            );
        }
        let output = sandbox.run(&[
            command,
            "-a",
            "shake256",
            "--output-length",
            "184467440737095516150",
            "abc.txt",
        ]);
        assert_usage_error(&output, "the length must be at most 18446744073709551615");
    }
}

#[test]
fn shake256_old_length_flag_is_an_unknown_argument() {
    let sandbox = Sandbox::new();
    for command in ["hash", "check"] {
        let output = sandbox.pipe(
            &[command, "-a", "shake256", "--length", "32", "missing.txt"],
            b"",
        );
        assert_usage_error(&output, "error: unexpected argument '--length' found");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!stderr.contains("missing"), "{stderr}");
    }
}

#[test]
fn shake256_with_a_seed_or_key_is_a_usage_error() {
    let sandbox = Sandbox::new();
    let output = sandbox.pipe(&["hash", "-a", "shake256", "--seed", "0"], b"abc");
    assert_usage_error(
        &output,
        "--seed: shake256 does not support the seed parameter",
    );
    let output = sandbox.pipe(&["hash", "-a", "shake256", "--key", SIPHASH_KEY], b"abc");
    assert_usage_error(
        &output,
        "--key: shake256 does not support the key parameter",
    );
}

#[test]
fn output_length_is_rejected_for_every_other_algorithm_before_reading_input() {
    let sandbox = Sandbox::new();
    for name in [
        "sha256",
        "sha3-256",
        "keccak-256",
        "sha3-512",
        "blake2b-512",
        "blake3",
        "xxh64",
        "siphash-2-4",
        "siphash-1-3",
    ] {
        for command in ["hash", "check"] {
            for length in ["32", "64", "0"] {
                let output = sandbox.pipe(
                    &[
                        command,
                        "-a",
                        name,
                        "--output-length",
                        length,
                        "missing.txt",
                    ],
                    b"abc",
                );
                assert_usage_error(
                    &output,
                    &format!(
                        "--output-length: {name} does not support the output-length parameter"
                    ),
                );
                let stderr = String::from_utf8_lossy(&output.stderr);
                assert!(!stderr.contains("missing"), "{stderr}");
            }
        }
    }
    // The default algorithm is sha256.
    let output = sandbox.pipe(&["hash", "--output-length", "32"], b"abc");
    assert_usage_error(
        &output,
        "--output-length: sha256 does not support the output-length parameter",
    );
}

#[test]
fn shake256_hash_and_check_are_identical_for_every_job_count() {
    let sandbox = Sandbox::new();
    let names = job_inputs(&sandbox);
    for length in [None, Some("1"), Some("200")] {
        let mut args = vec!["hash", "-a", "shake256"];
        let mut check = vec!["check", "-a", "shake256"];
        if let Some(length) = length {
            args.extend(["--output-length", length]);
            check.extend(["--output-length", length]);
        }
        args.extend(names.iter().map(String::as_str));
        let output = assert_same_for_every_job_count(&sandbox, &args, b"");
        assert_eq!(output.status.code(), Some(1));
        sandbox.write("sums", &output.stdout);
        check.push("sums");
        let output = assert_same_for_every_job_count(&sandbox, &check, b"");
        assert_eq!(output.status.code(), Some(0), "{length:?}");
        assert!(stdout(&output).lines().all(|line| line.ends_with(": OK")));
    }
}

#[test]
fn shake256_one_large_file_is_identical_for_every_job_count() {
    assert_one_large_file_for_every_job_count("shake256", hasher::Algorithm::Shake256);
}

/// SHAKE128 of the empty message and of `abc`, at 16 bytes and at the default
/// 32, from Python 3.14.8 `hashlib.shake_128`, cross-checked with
/// `openssl dgst -shake128 -xoflen <bytes>` (OpenSSL 4.1.0). The empty value
/// at 16 bytes is NIST CAVP SHAKE128ShortMsg.rsp `Len = 0`.
const SHAKE128_EMPTY_16: &str = "7f9c2ba4e88f827d616045507605853e";
const SHAKE128_EMPTY_32: &str = "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26";
const SHAKE128_ABC_16: &str = "5881092dd818bf5cf8a3ddb793fbcba7";
const SHAKE128_ABC_32: &str = "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8";

/// The library's SHAKE128 output of `input` at `length` bytes.
fn shake128_hex(input: &[u8], length: usize) -> String {
    let params = hasher::Params::new().output_length(length);
    let mut state = hasher::Hasher::with_params(hasher::Algorithm::Shake128, &params).unwrap();
    state.update(input).unwrap();
    state.finalize().to_hex()
}

#[test]
fn shake128_hashes_files_and_stdin_at_the_default_length() {
    assert_hashes(&["shake128", "shake-128"], b"abc", SHAKE128_ABC_32);
    assert_hashes(&["shake128"], b"", SHAKE128_EMPTY_32);
}

#[test]
fn shake128_output_length_selects_the_output_length() {
    let sandbox = Sandbox::new();
    sandbox.write("abc.txt", b"abc");
    assert_success(
        sandbox.pipe(&["hash", "-a", "shake128", "--output-length", "16"], b""),
        &format!("{SHAKE128_EMPTY_16}  -\n"),
    );
    assert_success(
        sandbox.run(&["hash", "-a", "shake128", "--output-length=16", "abc.txt"]),
        &format!("{SHAKE128_ABC_16}  abc.txt\n"),
    );
    assert_success(
        sandbox.run(&[
            "hash",
            "--output-length",
            "32",
            "-a",
            "shake-128",
            "abc.txt",
        ]),
        &format!("{SHAKE128_ABC_32}  abc.txt\n"),
    );
    for length in [1, 64, 167, 168, 169, 1000, 65_536] {
        let text = length.to_string();
        let output = sandbox.run(&[
            "hash",
            "-a",
            "shake128",
            "--output-length",
            &text,
            "abc.txt",
        ]);
        let expected = shake128_hex(b"abc", length);
        assert_eq!(expected.len(), 2 * length);
        let common = expected.len().min(SHAKE128_ABC_32.len());
        assert_eq!(expected[..common], SHAKE128_ABC_32[..common]);
        assert_success(output, &format!("{expected}  abc.txt\n"));
    }
    // SHAKE128 and SHAKE256 differ at the same length.
    let output = sandbox.run(&["hash", "-a", "shake256", "--output-length", "32", "abc.txt"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(!stdout(&output).starts_with(SHAKE128_ABC_32));
}

#[test]
fn shake128_expect_uses_the_length() {
    let sandbox = Sandbox::new();
    assert_success(
        sandbox.pipe(
            &[
                "hash",
                "-a",
                "shake128",
                "--output-length",
                "16",
                "--expect",
                SHAKE128_ABC_16,
            ],
            b"abc",
        ),
        "-: OK\n",
    );
    assert_success(
        sandbox.pipe(
            &["hash", "-a", "shake128", "--expect", SHAKE128_ABC_32],
            b"abc",
        ),
        "-: OK\n",
    );
    let output = sandbox.pipe(
        &["hash", "-a", "shake128", "--expect", SHAKE128_ABC_16],
        b"abc",
    );
    assert_usage_error(&output, "--expect needs 64 hex digits for shake128");
}

#[test]
fn shake128_check_uses_the_length_on_its_own_command_line() {
    let sandbox = Sandbox::new();
    sandbox.write("abc.txt", b"abc");
    sandbox.write("long.bin", &[7; 1000]);
    let sums = sandbox.run(&["hash", "-a", "shake128", "abc.txt", "long.bin"]);
    assert_eq!(sums.status.code(), Some(0));
    assert!(stdout(&sums).starts_with(&format!("{SHAKE128_ABC_32}  abc.txt\n")));
    sandbox.write("sums32", &sums.stdout);
    for args in [
        &["check", "-a", "shake128", "sums32"][..],
        &[
            "check",
            "-a",
            "shake-128",
            "--output-length",
            "32",
            "sums32",
        ][..],
    ] {
        assert_success(sandbox.run(args), "abc.txt: OK\nlong.bin: OK\n");
    }
    let sums = sandbox.run(&[
        "hash",
        "-a",
        "shake128",
        "--output-length",
        "200",
        "abc.txt",
        "long.bin",
    ]);
    sandbox.write("sums200", &sums.stdout);
    assert_success(
        sandbox.run(&[
            "check",
            "-a",
            "shake128",
            "--output-length",
            "200",
            "sums200",
        ]),
        "abc.txt: OK\nlong.bin: OK\n",
    );
    // A digest line of another length gets the wrong-length diagnostic; no
    // file is read for it.
    for (args, selected, expected, found) in [
        (
            &["check", "-a", "shake128", "sums200"][..],
            "shake128",
            64,
            400,
        ),
        (
            &["check", "-a", "shake128", "--output-length", "16", "sums32"][..],
            "shake128 with --output-length 16",
            32,
            64,
        ),
    ] {
        let output = sandbox.run(args);
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
        let sumfile = args[args.len() - 1];
        let expected = (1..=2)
            .map(|line| {
                format!(
                    "hasher: {sumfile}:{line}: wrong digest length for {selected}: \
                     expected {expected} hex digits, found {found}; select the list's \
                     algorithm with -a, or its digest length in bytes with --output-length\n"
                )
            })
            .collect::<String>();
        assert_eq!(
            String::from_utf8_lossy(&output.stderr),
            expected,
            "{args:?}"
        );
    }
    // The same digests read as SHAKE256 at 32 bytes fail to verify.
    let output = sandbox.run(&["check", "-a", "shake256", "--output-length", "32", "sums32"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stdout, b"abc.txt: FAILED\nlong.bin: FAILED\n");
}

#[test]
fn shake128_output_length_out_of_range_is_a_usage_error_before_reading_input() {
    let sandbox = Sandbox::new();
    for length in ["0", "65537", "4294967296", "18446744073709551615"] {
        for command in ["hash", "check"] {
            let output = sandbox.pipe(
                &[
                    command,
                    "-a",
                    "shake128",
                    "--output-length",
                    length,
                    "missing.txt",
                ],
                b"",
            );
            assert_usage_error(
                &output,
                &format!(
                    "--output-length: shake128 takes an output length of 1 to 65536 bytes, not {length}"
                ),
            );
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(!stderr.contains("missing"), "{stderr}");
        }
    }
}

#[test]
fn shake128_with_a_seed_or_key_is_a_usage_error() {
    let sandbox = Sandbox::new();
    let output = sandbox.pipe(&["hash", "-a", "shake128", "--seed", "0"], b"abc");
    assert_usage_error(
        &output,
        "--seed: shake128 does not support the seed parameter",
    );
    let output = sandbox.pipe(&["hash", "-a", "shake128", "--key", SIPHASH_KEY], b"abc");
    assert_usage_error(
        &output,
        "--key: shake128 does not support the key parameter",
    );
    let output = sandbox.run(&["hash", "-a", "shake128", "--output-length=-1", "abc.txt"]);
    assert_usage_error(
        &output,
        "error: invalid value '-1' for '--output-length <BYTES>': \
         expected an unsigned decimal integer",
    );
}

#[test]
fn shake128_hash_and_check_are_identical_for_every_job_count() {
    let sandbox = Sandbox::new();
    let names = job_inputs(&sandbox);
    for length in [None, Some("1"), Some("200")] {
        let mut args = vec!["hash", "-a", "shake128"];
        let mut check = vec!["check", "-a", "shake128"];
        if let Some(length) = length {
            args.extend(["--output-length", length]);
            check.extend(["--output-length", length]);
        }
        args.extend(names.iter().map(String::as_str));
        let output = assert_same_for_every_job_count(&sandbox, &args, b"");
        assert_eq!(output.status.code(), Some(1));
        sandbox.write("sums", &output.stdout);
        check.push("sums");
        let output = assert_same_for_every_job_count(&sandbox, &check, b"");
        assert_eq!(output.status.code(), Some(0), "{length:?}");
        assert!(stdout(&output).lines().all(|line| line.ends_with(": OK")));
    }
}

#[test]
fn shake128_one_large_file_is_identical_for_every_job_count() {
    assert_one_large_file_for_every_job_count("shake128", hasher::Algorithm::Shake128);
}

#[test]
fn shake128_benchmark_row() {
    let sandbox = Sandbox::new();
    let output = sandbox.run(&[
        "benchmark",
        "-a",
        "shake128",
        "--size",
        "1",
        "--min-time",
        "0",
    ]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty(), "{:?}", output.stderr);
    let text = stdout(&output);
    let (_, table) = text.split_once("\n\n").unwrap();
    let rows: Vec<Vec<&str>> = table.lines().skip(1).map(columns).collect();
    assert_eq!(rows.len(), 1, "{table}");
    let row = &rows[0];
    assert_eq!(row.len(), 7, "{row:?}");
    assert_eq!(row[0], "shake128");
    for cell in &row[1..3] {
        assert!(benchmark_rate(cell) > 0.0, "{row:?}");
    }
    // No back end and no parallel path.
    let simd = if cfg!(feature = "simd") { "-" } else { "n/a" };
    assert_eq!((row[3], row[4], row[5]), (simd, "-", simd), "{row:?}");
}

// SHA-512/256. CLI tests use the prefix `sha512256_`, so that the `sha512_`
// filter of the SHA-512 tests does not select them.

/// SHA-512/256 of `abc`, the FIPS 180-4 example value.
const SHA512_256_ABC: &str = "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23";

#[test]
fn sha512256_hashes_files_and_stdin() {
    assert_hashes(
        &["sha512-256", "sha512/256", "sha-512/256", "sha512_256"],
        b"abc",
        SHA512_256_ABC,
    );
    // NIST CAVP SHA512_256ShortMsg.rsp, Len = 0.
    assert_hashes(
        &["sha512-256"],
        b"",
        "c672b8d1ef56ed28ab87c3622c5114069bdd3ad7b8f9737498d0c01ecef0967a",
    );
    // The FIPS 180-4 example value for the 112-byte two-block message.
    assert_hashes(
        &["sha512/256"],
        b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
        "3928e184fb8690f840da3988121d31be65cb9d3ef83ee6146feac861e19b563a",
    );
}

#[test]
fn sha512256_is_not_truncated_sha512() {
    let output = Sandbox::new().pipe(&["hash", "-a", "sha512-256"], b"abc");
    assert_eq!(output.status.code(), Some(0));
    assert!(!stdout(&output).starts_with(&SHA512_ABC[..64]));
}

#[test]
fn sha512256_check_verifies_hash_output() {
    let sandbox = Sandbox::new();
    sandbox.write("input", b"abc");
    sandbox.write("empty", b"");
    let digests = sandbox.run(&["hash", "-a", "sha512/256", "input", "empty"]);
    assert_eq!(digests.status.code(), Some(0));
    assert_eq!(
        stdout(&digests),
        format!(
            "{SHA512_256_ABC}  input\n\
             c672b8d1ef56ed28ab87c3622c5114069bdd3ad7b8f9737498d0c01ecef0967a  empty\n"
        )
    );
    sandbox.write("SUMS", &digests.stdout);
    assert_success(
        sandbox.run(&["check", "-a", "sha512-256", "SUMS"]),
        "input: OK\nempty: OK\n",
    );
    assert_success(
        sandbox.run(&[
            "hash",
            "-a",
            "sha-512/256",
            "--expect",
            SHA512_256_ABC,
            "input",
        ]),
        "input: OK\n",
    );
    // The SHA-256 digest of the same input has the same length and does not verify.
    sandbox.write(
        "SHA256",
        b"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  input\n",
    );
    let output = sandbox.run(&["check", "-a", "sha512-256", "SHA256"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stdout(&output), "input: FAILED\n");
}

#[test]
fn sha512256_with_a_parameter_is_a_usage_error() {
    for (args, message) in [
        (
            &["--seed", "0"][..],
            "--seed: sha512-256 does not support the seed parameter",
        ),
        (
            &["--key", "000102030405060708090a0b0c0d0e0f"][..],
            "--key: sha512-256 does not support the key parameter",
        ),
        (
            &["--output-length", "32"][..],
            "--output-length: sha512-256 does not support the output-length parameter",
        ),
    ] {
        let mut full = vec!["hash", "-a", "sha512-256"];
        full.extend(args);
        full.push("-");
        assert_usage_error(&Sandbox::new().run(&full), message);
    }
}

#[test]
fn sha512256_hash_and_check_are_identical_for_every_job_count() {
    let sandbox = Sandbox::new();
    let names = job_inputs(&sandbox);
    let mut args = vec!["hash", "-a", "sha512-256"];
    args.extend(names.iter().map(String::as_str));
    let output = assert_same_for_every_job_count(&sandbox, &args, b"");
    assert_eq!(output.status.code(), Some(1));
    sandbox.write("sums", &output.stdout);
    let output =
        assert_same_for_every_job_count(&sandbox, &["check", "-a", "sha512-256", "sums"], b"");
    assert_eq!(output.status.code(), Some(0));
    assert!(stdout(&output).lines().all(|line| line.ends_with(": OK")));
}

#[test]
fn sha512256_one_large_file_is_identical_for_every_job_count() {
    assert_one_large_file_for_every_job_count("sha512-256", hasher::Algorithm::Sha512_256);
}

/// `--simd` gives the plain output for `abc` and for a multi-MiB file, which
/// the SHA-512 back end compresses where the CPU has it.
#[cfg(feature = "simd")]
#[test]
fn sha512256_simd_output_equals_plain_output() {
    assert_simd_matches_plain("sha512-256", SHA512_256_ABC);
    let sandbox = Sandbox::new();
    sandbox.write("three.bin", &random_bytes(3 * 1024 * 1024 + 5));
    let output = assert_same_with_simd(&sandbox, &["hash", "-a", "sha512/256", "three.bin"], b"");
    assert_eq!(output.status.code(), Some(0));
}

#[test]
fn sha512256_benchmark_row() {
    let sandbox = Sandbox::new();
    let output = sandbox.run(&[
        "benchmark",
        "-a",
        "sha512-256",
        "--size",
        "1",
        "--min-time",
        "0",
    ]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty(), "{:?}", output.stderr);
    let text = stdout(&output);
    let (_, table) = text.split_once("\n\n").unwrap();
    let rows: Vec<Vec<&str>> = table.lines().skip(1).map(columns).collect();
    assert_eq!(rows.len(), 1, "{table}");
    let row = &rows[0];
    assert_eq!(row.len(), 7, "{row:?}");
    assert_eq!(row[0], "sha512-256");
    for cell in &row[1..3] {
        assert!(benchmark_rate(cell) > 0.0, "{row:?}");
    }
    // The SHA-512 back end where the CPU has it, and no parallel path.
    if !cfg!(feature = "simd") {
        assert_eq!((row[3], row[4], row[5]), ("n/a", "-", "n/a"), "{row:?}");
    } else if hasher::Algorithm::Sha512_256.accelerated() {
        assert!(benchmark_rate(row[3]) > 0.0, "{row:?}");
        assert_eq!((row[4], row[5]), ("-", "-"), "{row:?}");
    } else {
        assert_eq!((row[3], row[4], row[5]), ("-", "-", "-"), "{row:?}");
    }
}

// SHA-512/224. CLI tests use the prefix `sha512224_`, so that the `sha512_`
// filter of the SHA-512 tests and the `sha512256_` filter do not select them.

/// SHA-512/224 of `abc`, the FIPS 180-4 example value.
const SHA512_224_ABC: &str = "4634270f707b6a54daae7530460842e20e37ed265ceee9a43e8924aa";

#[test]
fn sha512224_hashes_files_and_stdin() {
    assert_hashes(
        &["sha512-224", "sha512/224", "sha-512/224", "sha512_224"],
        b"abc",
        SHA512_224_ABC,
    );
    // NIST CAVP SHA512_224ShortMsg.rsp, Len = 0.
    assert_hashes(
        &["sha512-224"],
        b"",
        "6ed0dd02806fa89e25de060c19d3ac86cabb87d6a0ddd05c333b84f4",
    );
    // The FIPS 180-4 example value for the 112-byte two-block message.
    assert_hashes(
        &["sha512/224"],
        b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
        "23fec5bb94d60b23308192640b0c453335d664734fe40e7268674af9",
    );
}

#[test]
fn sha512224_is_not_truncated_sha512_or_sha512256() {
    let output = Sandbox::new().pipe(&["hash", "-a", "sha512-224"], b"abc");
    assert_eq!(output.status.code(), Some(0));
    assert!(!stdout(&output).starts_with(&SHA512_ABC[..56]));
    assert!(!stdout(&output).starts_with(&SHA512_256_ABC[..56]));
}

#[test]
fn sha512224_check_verifies_hash_output() {
    let sandbox = Sandbox::new();
    sandbox.write("input", b"abc");
    sandbox.write("empty", b"");
    let digests = sandbox.run(&["hash", "-a", "sha512/224", "input", "empty"]);
    assert_eq!(digests.status.code(), Some(0));
    assert_eq!(
        stdout(&digests),
        format!(
            "{SHA512_224_ABC}  input\n\
             6ed0dd02806fa89e25de060c19d3ac86cabb87d6a0ddd05c333b84f4  empty\n"
        )
    );
    sandbox.write("SUMS", &digests.stdout);
    assert_success(
        sandbox.run(&["check", "-a", "sha512-224", "SUMS"]),
        "input: OK\nempty: OK\n",
    );
    assert_success(
        sandbox.run(&[
            "hash",
            "-a",
            "sha-512/224",
            "--expect",
            SHA512_224_ABC,
            "input",
        ]),
        "input: OK\n",
    );
    // The SHA-224 digest of the same input has the same length and does not verify.
    sandbox.write(
        "SHA224",
        b"23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7  input\n",
    );
    let output = sandbox.run(&["check", "-a", "sha512-224", "SHA224"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stdout(&output), "input: FAILED\n");
}

#[test]
fn sha512224_with_a_parameter_is_a_usage_error() {
    for (args, message) in [
        (
            &["--seed", "0"][..],
            "--seed: sha512-224 does not support the seed parameter",
        ),
        (
            &["--key", "000102030405060708090a0b0c0d0e0f"][..],
            "--key: sha512-224 does not support the key parameter",
        ),
        (
            &["--output-length", "32"][..],
            "--output-length: sha512-224 does not support the output-length parameter",
        ),
    ] {
        let mut full = vec!["hash", "-a", "sha512-224"];
        full.extend(args);
        full.push("-");
        assert_usage_error(&Sandbox::new().run(&full), message);
    }
}

#[test]
fn sha512224_hash_and_check_are_identical_for_every_job_count() {
    let sandbox = Sandbox::new();
    let names = job_inputs(&sandbox);
    let mut args = vec!["hash", "-a", "sha512-224"];
    args.extend(names.iter().map(String::as_str));
    let output = assert_same_for_every_job_count(&sandbox, &args, b"");
    assert_eq!(output.status.code(), Some(1));
    sandbox.write("sums", &output.stdout);
    let output =
        assert_same_for_every_job_count(&sandbox, &["check", "-a", "sha512-224", "sums"], b"");
    assert_eq!(output.status.code(), Some(0));
    assert!(stdout(&output).lines().all(|line| line.ends_with(": OK")));
}

#[test]
fn sha512224_one_large_file_is_identical_for_every_job_count() {
    assert_one_large_file_for_every_job_count("sha512-224", hasher::Algorithm::Sha512_224);
}

/// `--simd` gives the plain output for `abc` and for a multi-MiB file, which
/// the SHA-512 back end compresses where the CPU has it.
#[cfg(feature = "simd")]
#[test]
fn sha512224_simd_output_equals_plain_output() {
    assert_simd_matches_plain("sha512-224", SHA512_224_ABC);
    let sandbox = Sandbox::new();
    sandbox.write("three.bin", &random_bytes(3 * 1024 * 1024 + 5));
    let output = assert_same_with_simd(&sandbox, &["hash", "-a", "sha512/224", "three.bin"], b"");
    assert_eq!(output.status.code(), Some(0));
}

#[test]
fn sha512224_benchmark_row() {
    let sandbox = Sandbox::new();
    let output = sandbox.run(&[
        "benchmark",
        "-a",
        "sha512-224",
        "--size",
        "1",
        "--min-time",
        "0",
    ]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty(), "{:?}", output.stderr);
    let text = stdout(&output);
    let (_, table) = text.split_once("\n\n").unwrap();
    let rows: Vec<Vec<&str>> = table.lines().skip(1).map(columns).collect();
    assert_eq!(rows.len(), 1, "{table}");
    let row = &rows[0];
    assert_eq!(row.len(), 7, "{row:?}");
    assert_eq!(row[0], "sha512-224");
    for cell in &row[1..3] {
        assert!(benchmark_rate(cell) > 0.0, "{row:?}");
    }
    // The SHA-512 back end where the CPU has it, and no parallel path.
    if !cfg!(feature = "simd") {
        assert_eq!((row[3], row[4], row[5]), ("n/a", "-", "n/a"), "{row:?}");
    } else if hasher::Algorithm::Sha512_224.accelerated() {
        assert!(benchmark_rate(row[3]) > 0.0, "{row:?}");
        assert_eq!((row[4], row[5]), ("-", "-"), "{row:?}");
    } else {
        assert_eq!((row[3], row[4], row[5]), ("-", "-", "-"), "{row:?}");
    }
}

#[test]
fn sha512224_large_file_matches_independent_implementations() {
    // 3,000,000 bytes of the `i % 251` pattern: Python 3.14.8
    // `hashlib.new("sha512_224")`, OpenSSL 4.1.0 `openssl dgst -sha512-224`
    // and `shasum -a 512224` (6.02) all give this digest.
    let sandbox = Sandbox::new();
    let input = (0..3_000_000)
        .map(|index| (index % 251) as u8)
        .collect::<Vec<_>>();
    sandbox.write("large.bin", &input);
    assert_success(
        sandbox.run(&["hash", "-a", "sha512-224", "large.bin"]),
        "3ace5860e2dc2b9defa75e0e9bd0b7fc26401f0cf2110057b6638d95  large.bin\n",
    );
}

#[test]
fn sha512224_algorithms_describes_a_plain_algorithm() {
    let sandbox = Sandbox::new();
    let details = algorithm_details(&sandbox, "sha-512/224");
    assert_eq!(detail(&details, "name"), "sha512-224");
    assert_eq!(
        detail(&details, "aliases"),
        "sha512/224, sha-512/224, sha512_224"
    );
    assert_eq!(detail(&details, "class"), "cryptographic");
    assert_eq!(detail(&details, "digest"), "224 bits (28 bytes)");
    assert_eq!(detail(&details, "parameters"), "-");
    assert_eq!(detail(&details, "supports_parallel"), "no");
    assert_eq!(
        detail(&details, "simd"),
        simd_detail(&sandbox, "sha512-224")
    );
    let example = detail(&details, "example");
    assert_eq!(example, "hasher hash -a sha512-224 FILE");
    sandbox.write("FILE", b"abc");
    let args = example.split(' ').skip(1).collect::<Vec<_>>();
    assert_success(sandbox.run(&args), &format!("{SHA512_224_ABC}  FILE\n"));
}

// BLAKE2sp-256. CLI tests use the prefix `blake2sp256_`, which neither the
// `blake2s256_` nor the `blake2b512_` filter selects.

/// BLAKE2sp-256 of `abc`, from the project-written composition
/// `tests/vectors/blake2sp-256/blake2sp-reference.py` over Python's
/// `hashlib.blake2s`.
const BLAKE2SP256_ABC: &str = "70f75b58f1fecab821db43c88ad84edde5a52600616cd22517b7bb14d440a7d5";
/// BLAKE2sp-256 of the empty input, the first unkeyed `blake2sp` case of the
/// BLAKE2 reference `blake2-kat.json`.
const BLAKE2SP256_EMPTY: &str = "dd0e891776933f43c7d032b08a917e25741f8aa9a12c12e1cac8801500f2ca4f";

#[test]
fn blake2sp256_hashes_files_and_stdin() {
    assert_hashes(&["blake2sp-256", "blake2sp256"], b"abc", BLAKE2SP256_ABC);
    assert_hashes(&["blake2sp256"], b"", BLAKE2SP256_EMPTY);
    // The composition script, as above.
    assert_hashes(
        &["blake2sp-256"],
        &vec![b'a'; 1_000_000],
        "106cd96590d84eede13f09f3940b8e1a7c728988f9b771f811a2f21fd768cc92",
    );
}

#[test]
fn blake2sp256_bare_blake2sp_is_not_an_alias() {
    let sandbox = Sandbox::new();
    sandbox.write("input", b"abc");
    assert_usage_error(
        &sandbox.run(&["hash", "-a", "blake2sp", "input"]),
        "invalid value 'blake2sp'",
    );
}

#[test]
fn blake2sp256_differs_from_blake2s256() {
    let output = Sandbox::new().pipe(&["hash", "-a", "blake2sp-256"], b"abc");
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(stdout(&output), format!("{BLAKE2SP256_ABC}  -\n"));
    assert_ne!(stdout(&output), format!("{BLAKE2S256_ABC}  -\n"));
}

#[test]
fn blake2sp256_large_file_matches_the_reference_composition() {
    // 3,000,000 bytes of the `i % 251` pattern, from the composition script;
    // no BLAKE2sp implementation is installed on this machine. 7-Zip, run by
    // hand in a container, matched the reference set and random files of up
    // to 3,000,000 bytes, but not this file (docs/blake2sp-256.md).
    let sandbox = Sandbox::new();
    let input = (0..3_000_000)
        .map(|index| (index % 251) as u8)
        .collect::<Vec<_>>();
    sandbox.write("large.bin", &input);
    assert_success(
        sandbox.run(&["hash", "-a", "blake2sp-256", "large.bin"]),
        "5f86282ddddbaa1063dbc281ef466c0e20a82a9a6ed544f6ae5a63850069ae8c  large.bin\n",
    );
}

#[test]
fn blake2sp256_check_verifies_hash_output() {
    let sandbox = Sandbox::new();
    sandbox.write("input", b"abc");
    sandbox.write("empty", b"");
    let digests = sandbox.run(&["hash", "-a", "blake2sp256", "input", "empty"]);
    assert_eq!(digests.status.code(), Some(0));
    assert_eq!(
        stdout(&digests),
        format!("{BLAKE2SP256_ABC}  input\n{BLAKE2SP256_EMPTY}  empty\n")
    );
    sandbox.write("SUMS", &digests.stdout);
    assert_success(
        sandbox.run(&["check", "-a", "blake2sp-256", "SUMS"]),
        "input: OK\nempty: OK\n",
    );
    assert_success(
        sandbox.run(&[
            "hash",
            "-a",
            "blake2sp-256",
            "--expect",
            BLAKE2SP256_ABC,
            "input",
        ]),
        "input: OK\n",
    );
    // The BLAKE2s-256 digest of the same input has the same length and does
    // not verify.
    sandbox.write("OTHER", format!("{BLAKE2S256_ABC}  input\n").as_bytes());
    let output = sandbox.run(&["check", "-a", "blake2sp-256", "OTHER"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stdout(&output), "input: FAILED\n");
}

#[test]
fn blake2sp256_with_a_parameter_is_a_usage_error() {
    for (args, message) in [
        (
            &["--seed", "0"][..],
            "--seed: blake2sp-256 does not support the seed parameter",
        ),
        (
            &["--key", "000102030405060708090a0b0c0d0e0f"][..],
            "--key: blake2sp-256 does not support the key parameter",
        ),
        (
            &["--output-length", "32"][..],
            "--output-length: blake2sp-256 does not support the output-length parameter",
        ),
    ] {
        for command in ["hash", "check"] {
            let mut full = vec![command, "-a", "blake2sp-256"];
            full.extend(args);
            full.push("missing.txt");
            assert_usage_error(&Sandbox::new().run(&full), message);
        }
    }
}

#[test]
fn blake2sp256_hash_and_check_are_identical_for_every_job_count() {
    let sandbox = Sandbox::new();
    let names = job_inputs(&sandbox);
    let mut args = vec!["hash", "-a", "blake2sp-256"];
    args.extend(names.iter().map(String::as_str));
    let output = assert_same_for_every_job_count(&sandbox, &args, b"");
    assert_eq!(output.status.code(), Some(1));
    sandbox.write("sums", &output.stdout);
    let output =
        assert_same_for_every_job_count(&sandbox, &["check", "-a", "blake2sp-256", "sums"], b"");
    assert_eq!(output.status.code(), Some(0));
    assert!(stdout(&output).lines().all(|line| line.ends_with(": OK")));
}

#[test]
fn blake2sp256_one_large_file_is_identical_for_every_job_count() {
    assert_one_large_file_for_every_job_count("blake2sp-256", hasher::Algorithm::Blake2sp256);
}

#[test]
fn blake2sp256_benchmark_row() {
    let sandbox = Sandbox::new();
    let output = sandbox.run(&[
        "benchmark",
        "-a",
        "blake2sp-256",
        "--size",
        "1",
        "--min-time",
        "0",
    ]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty(), "{:?}", output.stderr);
    let text = stdout(&output);
    let (_, table) = text.split_once("\n\n").unwrap();
    let rows: Vec<Vec<&str>> = table.lines().skip(1).map(columns).collect();
    assert_eq!(rows.len(), 1, "{table}");
    let row = &rows[0];
    assert_eq!(row.len(), 7, "{row:?}");
    assert_eq!(row[0], "blake2sp-256");
    for cell in &row[1..3] {
        assert!(benchmark_rate(cell) > 0.0, "{row:?}");
    }
    // No back end and no parallel path.
    let simd = if cfg!(feature = "simd") { "-" } else { "n/a" };
    assert_eq!((row[3], row[4], row[5]), (simd, "-", simd), "{row:?}");
}

#[test]
fn blake2sp256_algorithms_describes_a_plain_algorithm() {
    let sandbox = Sandbox::new();
    let details = algorithm_details(&sandbox, "blake2sp-256");
    assert_eq!(algorithm_details(&sandbox, "blake2sp256"), details);
    assert_eq!(detail(&details, "name"), "blake2sp-256");
    assert_eq!(detail(&details, "aliases"), "blake2sp256");
    assert_eq!(detail(&details, "class"), "cryptographic");
    assert_eq!(detail(&details, "digest"), "256 bits (32 bytes)");
    assert_eq!(detail(&details, "parameters"), "-");
    assert_eq!(detail(&details, "supports_parallel"), "no");
    assert_eq!(
        detail(&details, "simd"),
        simd_detail(&sandbox, "blake2sp-256")
    );
    assert_eq!(
        detail(&details, "simd"),
        if cfg!(feature = "simd") {
            "no"
        } else {
            "not built"
        }
    );
    let example = detail(&details, "example");
    assert_eq!(example, "hasher hash -a blake2sp-256 FILE");
    sandbox.write("FILE", b"abc");
    let args = example.split(' ').skip(1).collect::<Vec<_>>();
    assert_success(sandbox.run(&args), &format!("{BLAKE2SP256_ABC}  FILE\n"));
}

/// XXH32 of `abc` with seed 0 and with seed 0x9E3779B1, from the reference
/// `xxhash.h` 0.8.5; the unseeded value also from `xxhsum -H0`.
const XXH32_ABC: &str = "32d153ff";
const XXH32_ABC_SEEDED: &str = "a1ae7709";
const XXH32_SEED_DECIMAL: &str = "2654435761";
const XXH32_SEED_HEX: &str = "0x9E3779B1";

#[test]
fn xxh32_hashes_files_and_stdin() {
    assert_hashes(&["xxh32", "xxhash32"], b"abc", XXH32_ABC);
    assert_hashes(&["xxh32"], b"", "02cc5d05");
    assert_hashes(&["xxhash32"], b"123456789", "937bad67");
}

#[test]
fn xxh32_seed_in_decimal_and_hex() {
    let sandbox = Sandbox::new();
    sandbox.write("abc.txt", b"abc");
    for name in ["xxh32", "xxhash32"] {
        for seed in [
            XXH32_SEED_DECIMAL,
            XXH32_SEED_HEX,
            &XXH32_SEED_HEX.to_ascii_lowercase(),
            "0x000000009e3779b1",
        ] {
            assert_success(
                sandbox.run(&["hash", "-a", name, "--seed", seed, "abc.txt"]),
                &format!("{XXH32_ABC_SEEDED}  abc.txt\n"),
            );
            assert_success(
                sandbox.pipe(&["hash", "--seed", seed, "-a", name], b"abc"),
                &format!("{XXH32_ABC_SEEDED}  -\n"),
            );
        }
    }
    // The largest seed, in both notations.
    for seed in ["4294967295", "0xffffffff", "0xFFFFFFFF"] {
        assert_success(
            sandbox.pipe(&["hash", "-a", "xxh32", "--seed", seed], b"abc"),
            "b22b1420  -\n",
        );
    }
}

#[test]
fn xxh32_seed_0_is_the_default() {
    assert_seed_zero_is_the_default("xxh32", XXH32_ABC_SEEDED);
    assert_success(
        Sandbox::new().pipe(&["hash", "-a", "xxh32", "--seed", "0x0"], b"abc"),
        &format!("{XXH32_ABC}  -\n"),
    );
}

#[test]
fn xxh32_seed_above_32_bits_is_a_usage_error_before_reading_input() {
    let sandbox = Sandbox::new();
    sandbox.write("abc.txt", b"abc");
    for (seed, value) in [
        ("4294967296", "4294967296"),
        ("0x100000000", "4294967296"),
        ("0x9E3779B185EBCA8D", "11400714785074694797"),
        ("18446744073709551615", "18446744073709551615"),
    ] {
        // A missing file would fail with status 1 if any input were opened.
        for args in [
            &["hash", "-a", "xxh32", "--seed", seed, "missing.txt"][..],
            &[
                "hash", "-a", "xxhash32", "--seed", seed, "--expect", XXH32_ABC, "abc.txt",
            ][..],
            &["check", "-a", "xxh32", "--seed", seed, "missing.sums"][..],
            &["hash", "-a", "xxh32", "--seed", seed][..],
        ] {
            let output = sandbox.pipe(args, b"abc");
            assert_usage_error(
                &output,
                &format!("--seed: xxh32 takes a seed of at most 4294967295, not {value}"),
            );
            assert!(output.stdout.is_empty(), "{args:?}");
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(!stderr.contains("missing"), "{stderr}");
        }
    }
    // A seed that is not a u64 at all is still rejected by the value parser.
    let output = sandbox.run(&[
        "hash",
        "-a",
        "xxh32",
        "--seed=0x10000000000000000",
        "abc.txt",
    ]);
    assert_usage_error(&output, "--seed <N>");
}

#[test]
fn xxh32_check_uses_the_seed() {
    let sandbox = Sandbox::new();
    sandbox.write("abc.txt", b"abc");
    sandbox.write("long.bin", &[7; 1000]);
    let sums = sandbox.run(&[
        "hash",
        "-a",
        "xxh32",
        "--seed",
        XXH32_SEED_HEX,
        "abc.txt",
        "long.bin",
    ]);
    assert_eq!(sums.status.code(), Some(0));
    assert!(
        stdout(&sums).starts_with(&format!("{XXH32_ABC_SEEDED}  abc.txt\n")),
        "{sums:?}"
    );
    sandbox.write("sums", &sums.stdout);
    assert_success(
        sandbox.run(&["check", "-a", "xxh32", "--seed", XXH32_SEED_DECIMAL, "sums"]),
        "abc.txt: OK\nlong.bin: OK\n",
    );
    for args in [
        &["check", "-a", "xxh32", "sums"][..],
        &["check", "-a", "xxh32", "--seed", "0", "sums"][..],
        &["check", "-a", "xxh32", "--seed", "0x9E3779B0", "sums"][..],
    ] {
        let output = sandbox.run(args);
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        assert_eq!(
            output.stdout, b"abc.txt: FAILED\nlong.bin: FAILED\n",
            "{args:?}"
        );
    }
    // A digest line of another length, such as XXH64's, is malformed.
    sandbox.write("long.sums", b"44bc2cf5ad770999  abc.txt\n");
    let output = sandbox.run(&["check", "-a", "xxh32", "long.sums"]);
    assert_eq!(output.status.code(), Some(1));
}

#[test]
fn xxh32_expect_with_seed() {
    let sandbox = Sandbox::new();
    assert_success(
        sandbox.pipe(
            &[
                "hash",
                "-a",
                "xxh32",
                "--seed",
                XXH32_SEED_HEX,
                "--expect",
                XXH32_ABC_SEEDED,
            ],
            b"abc",
        ),
        "-: OK\n",
    );
    let output = sandbox.pipe(
        &[
            "hash",
            "-a",
            "xxh32",
            "--seed",
            XXH32_SEED_HEX,
            "--expect",
            XXH32_ABC,
        ],
        b"abc",
    );
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stdout, b"-: MISMATCH\n");
}

#[test]
fn xxh32_with_a_key_or_output_length_is_a_usage_error() {
    let sandbox = Sandbox::new();
    let output = sandbox.pipe(&["hash", "-a", "xxh32", "--key", SIPHASH_KEY], b"abc");
    assert_usage_error(&output, "--key: xxh32 does not support the key parameter");
    let output = sandbox.pipe(&["hash", "-a", "xxh32", "--output-length", "4"], b"abc");
    assert_usage_error(
        &output,
        "--output-length: xxh32 does not support the output-length parameter",
    );
}

#[test]
fn xxh32_hash_and_check_are_identical_for_every_job_count() {
    let sandbox = Sandbox::new();
    let names = job_inputs(&sandbox);
    for seed in [None, Some("0xFFFFFFFF")] {
        let mut args = vec!["hash", "-a", "xxh32"];
        let mut check = vec!["check", "-a", "xxh32"];
        if let Some(seed) = seed {
            args.extend(["--seed", seed]);
            check.extend(["--seed", seed]);
        }
        args.extend(names.iter().map(String::as_str));
        let output = assert_same_for_every_job_count(&sandbox, &args, b"");
        assert_eq!(output.status.code(), Some(1));
        sandbox.write("sums", &output.stdout);
        check.push("sums");
        let output = assert_same_for_every_job_count(&sandbox, &check, b"");
        assert_eq!(output.status.code(), Some(0), "{seed:?}");
        assert!(stdout(&output).lines().all(|line| line.ends_with(": OK")));
    }
}

#[test]
fn xxh32_one_large_file_is_identical_for_every_job_count() {
    assert_one_large_file_for_every_job_count("xxh32", hasher::Algorithm::Xxh32);
}

#[test]
fn xxh32_benchmark_row() {
    let sandbox = Sandbox::new();
    let output = sandbox.run(&["benchmark", "-a", "xxh32", "--size", "1", "--min-time", "0"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty(), "{:?}", output.stderr);
    let text = stdout(&output);
    let (_, table) = text.split_once("\n\n").unwrap();
    let rows: Vec<Vec<&str>> = table.lines().skip(1).map(columns).collect();
    assert_eq!(rows.len(), 1, "{table}");
    let row = &rows[0];
    assert_eq!(row.len(), 7, "{row:?}");
    assert_eq!(row[0], "xxh32");
    for cell in &row[1..3] {
        assert!(benchmark_rate(cell) > 0.0, "{row:?}");
    }
    // No accelerated back end and no parallel path.
    let simd = if cfg!(feature = "simd") { "-" } else { "n/a" };
    assert_eq!((row[3], row[4], row[5]), (simd, "-", simd), "{row:?}");
}

/// MurmurHash3 x86_32 of `hello` with seed 0: the integer 0x248bfa47 that is
/// usually quoted, printed as the reference's output bytes on a
/// little-endian machine, which reverse it.
const MURMUR3_X86_32_HELLO: &str = "47fa8b24";
/// Of `abc` with seed 0, and with seed 0x9747b28c (2538058380).
const MURMUR3_X86_32_ABC: &str = "fa93ddb3";
const MURMUR3_X86_32_ABC_SEEDED: &str = "dd624ac8";
const MURMUR3_X86_32_SEED_DECIMAL: &str = "2538058380";
const MURMUR3_X86_32_SEED_HEX: &str = "0x9747b28c";

#[test]
fn murmur3_x86_32_hashes_files_and_stdin() {
    assert_hashes(
        &[
            "murmur3-x86-32",
            "murmurhash3-x86-32",
            "mmh3-32",
            "murmur3-32",
        ],
        b"hello",
        MURMUR3_X86_32_HELLO,
    );
    assert_hashes(&["murmur3-x86-32"], b"", "00000000");
    assert_hashes(&["mmh3-32"], b"abc", MURMUR3_X86_32_ABC);
    assert_hashes(&["murmur3-32"], b"123456789", "82f3feb4");
}

#[test]
fn murmur3_x86_32_prints_the_reference_output_bytes() {
    let output = Sandbox::new().pipe(&["hash", "-a", "murmur3-x86-32"], b"hello");
    let hex = stdout(&output);
    let hex = hex.strip_suffix("  -\n").unwrap();
    let bytes: [u8; 4] = (0..4)
        .map(|index| u8::from_str_radix(&hex[2 * index..2 * index + 2], 16).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    assert_eq!(u32::from_le_bytes(bytes), 0x248b_fa47);
    assert_eq!(library_hex(hasher::Algorithm::Murmur3X86_32, b"hello"), hex);
}

#[test]
fn murmur3_x86_32_seed_in_decimal_and_hex() {
    let sandbox = Sandbox::new();
    sandbox.write("abc.txt", b"abc");
    for name in ["murmur3-x86-32", "mmh3-32"] {
        for seed in [
            MURMUR3_X86_32_SEED_DECIMAL,
            MURMUR3_X86_32_SEED_HEX,
            &MURMUR3_X86_32_SEED_HEX
                .to_ascii_uppercase()
                .replace("0X", "0x"),
            "0x000000009747b28c",
        ] {
            assert_success(
                sandbox.run(&["hash", "-a", name, "--seed", seed, "abc.txt"]),
                &format!("{MURMUR3_X86_32_ABC_SEEDED}  abc.txt\n"),
            );
            assert_success(
                sandbox.pipe(&["hash", "--seed", seed, "-a", name], b"abc"),
                &format!("{MURMUR3_X86_32_ABC_SEEDED}  -\n"),
            );
        }
    }
    // Seeds 1 and the largest of the empty input: the published integers
    // 0x514e28b7 and 0x81f16f39, byte-reversed.
    assert_success(
        sandbox.pipe(&["hash", "-a", "murmur3-x86-32", "--seed", "1"], b""),
        "b7284e51  -\n",
    );
    for seed in ["4294967295", "0xffffffff", "0xFFFFFFFF"] {
        assert_success(
            sandbox.pipe(&["hash", "-a", "murmur3-x86-32", "--seed", seed], b""),
            "396ff181  -\n",
        );
    }
}

#[test]
fn murmur3_x86_32_seed_0_is_the_default() {
    assert_seed_zero_is_the_default("murmur3-x86-32", MURMUR3_X86_32_ABC_SEEDED);
}

#[test]
fn murmur3_x86_32_seed_above_32_bits_is_a_usage_error_before_reading_input() {
    let sandbox = Sandbox::new();
    sandbox.write("abc.txt", b"abc");
    for (seed, value) in [
        ("4294967296", "4294967296"),
        ("0x100000000", "4294967296"),
        ("18446744073709551615", "18446744073709551615"),
    ] {
        // A missing file would fail with status 1 if any input were opened.
        for args in [
            &[
                "hash",
                "-a",
                "murmur3-x86-32",
                "--seed",
                seed,
                "missing.txt",
            ][..],
            &[
                "check",
                "-a",
                "mmh3-32",
                "--seed",
                seed,
                "--expect",
                MURMUR3_X86_32_ABC,
                "abc.txt",
            ][..],
            &[
                "check",
                "-a",
                "murmur3-x86-32",
                "--seed",
                seed,
                "missing.sums",
            ][..],
            &["hash", "-a", "murmur3-x86-32", "--seed", seed][..],
        ] {
            let output = sandbox.pipe(args, b"abc");
            assert_usage_error(
                &output,
                &format!("--seed: murmur3-x86-32 takes a seed of at most 4294967295, not {value}"),
            );
            assert!(output.stdout.is_empty(), "{args:?}");
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(!stderr.contains("missing"), "{stderr}");
        }
    }
}

#[test]
fn murmur3_x86_32_check_uses_the_seed() {
    let sandbox = Sandbox::new();
    sandbox.write("abc.txt", b"abc");
    sandbox.write("long.bin", &[7; 1000]);
    let sums = sandbox.run(&[
        "hash",
        "-a",
        "murmur3-x86-32",
        "--seed",
        MURMUR3_X86_32_SEED_HEX,
        "abc.txt",
        "long.bin",
    ]);
    assert_eq!(sums.status.code(), Some(0));
    assert!(
        stdout(&sums).starts_with(&format!("{MURMUR3_X86_32_ABC_SEEDED}  abc.txt\n")),
        "{sums:?}"
    );
    sandbox.write("sums", &sums.stdout);
    assert_success(
        sandbox.run(&[
            "check",
            "-a",
            "murmur3-x86-32",
            "--seed",
            MURMUR3_X86_32_SEED_DECIMAL,
            "sums",
        ]),
        "abc.txt: OK\nlong.bin: OK\n",
    );
    for args in [
        &["check", "-a", "murmur3-x86-32", "sums"][..],
        &["check", "-a", "mmh3-32", "--seed", "0x9747b28d", "sums"][..],
    ] {
        let output = sandbox.run(args);
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        assert_eq!(
            output.stdout, b"abc.txt: FAILED\nlong.bin: FAILED\n",
            "{args:?}"
        );
    }
    assert_success(
        sandbox.pipe(
            &[
                "check",
                "-a",
                "murmur3-x86-32",
                "--seed",
                MURMUR3_X86_32_SEED_HEX,
                "--expect",
                MURMUR3_X86_32_ABC_SEEDED,
                "-",
            ],
            b"abc",
        ),
        "-: OK\n",
    );
}

#[test]
fn murmur3_x86_32_with_a_key_or_output_length_is_a_usage_error() {
    let sandbox = Sandbox::new();
    let output = sandbox.pipe(
        &["hash", "-a", "murmur3-x86-32", "--key", SIPHASH_KEY],
        b"abc",
    );
    assert_usage_error(
        &output,
        "--key: murmur3-x86-32 does not support the key parameter",
    );
    let output = sandbox.pipe(
        &["hash", "-a", "murmur3-x86-32", "--output-length", "4"],
        b"abc",
    );
    assert_usage_error(
        &output,
        "--output-length: murmur3-x86-32 does not support the output-length parameter",
    );
}

#[test]
fn murmur3_x86_32_hash_and_check_are_identical_for_every_job_count() {
    let sandbox = Sandbox::new();
    let names = job_inputs(&sandbox);
    for seed in [None, Some("0xFFFFFFFF")] {
        let mut args = vec!["hash", "-a", "murmur3-x86-32"];
        let mut check = vec!["check", "-a", "murmur3-x86-32"];
        if let Some(seed) = seed {
            args.extend(["--seed", seed]);
            check.extend(["--seed", seed]);
        }
        args.extend(names.iter().map(String::as_str));
        let output = assert_same_for_every_job_count(&sandbox, &args, b"");
        assert_eq!(output.status.code(), Some(1));
        sandbox.write("sums", &output.stdout);
        check.push("sums");
        let output = assert_same_for_every_job_count(&sandbox, &check, b"");
        assert_eq!(output.status.code(), Some(0), "{seed:?}");
        assert!(stdout(&output).lines().all(|line| line.ends_with(": OK")));
    }
}

#[test]
fn murmur3_x86_32_one_large_file_is_identical_for_every_job_count() {
    assert_one_large_file_for_every_job_count("murmur3-x86-32", hasher::Algorithm::Murmur3X86_32);
}

#[test]
fn murmur3_x86_32_benchmark_row() {
    let sandbox = Sandbox::new();
    let output = sandbox.run(&[
        "benchmark",
        "-a",
        "murmur3-x86-32",
        "--size",
        "1",
        "--min-time",
        "0",
    ]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty(), "{:?}", output.stderr);
    let text = stdout(&output);
    let (_, table) = text.split_once("\n\n").unwrap();
    let rows: Vec<Vec<&str>> = table.lines().skip(1).map(columns).collect();
    assert_eq!(rows.len(), 1, "{table}");
    let row = &rows[0];
    assert_eq!(row.len(), 7, "{row:?}");
    assert_eq!(row[0], "murmur3-x86-32");
    for cell in &row[1..3] {
        assert!(benchmark_rate(cell) > 0.0, "{row:?}");
    }
    // No accelerated back end and no parallel path.
    let simd = if cfg!(feature = "simd") { "-" } else { "n/a" };
    assert_eq!((row[3], row[4], row[5]), (simd, "-", simd), "{row:?}");
}

#[test]
fn murmur3_x86_32_algorithms_describes_the_32_bit_seed() {
    let sandbox = Sandbox::new();
    let details = algorithm_details(&sandbox, "mmh3-32");
    assert_eq!(algorithm_details(&sandbox, "murmur3-x86-32"), details);
    assert_eq!(detail(&details, "name"), "murmur3-x86-32");
    assert_eq!(
        detail(&details, "aliases"),
        "murmurhash3-x86-32, mmh3-32, murmur3-32"
    );
    assert_eq!(detail(&details, "class"), "non-cryptographic");
    assert_eq!(detail(&details, "digest"), "32 bits (4 bytes)");
    assert_eq!(detail(&details, "parameters"), "seed");
    assert_eq!(
        detail(&details, "seed"),
        "--seed N, an unsigned 32-bit integer in decimal or after 0x in hex, \
         0 to 4294967295 (0xffffffff); default 0"
    );
    assert_eq!(detail(&details, "supports_parallel"), "no");
    let example = detail(&details, "example");
    assert_eq!(example, "hasher hash -a murmur3-x86-32 --seed 42 FILE");
    // The example runs as printed, with FILE filled in.
    sandbox.write("FILE", b"abc");
    let args = example.split(' ').skip(1).collect::<Vec<_>>();
    assert_success(sandbox.run(&args), "681e4f4e  FILE\n");
}

/// MurmurHash3 x64_128 of `hello` with seed 0, `h1` then `h2`, each
/// little-endian: the halves Python's `mmh3.hash64` prints as
/// (-3758069500696749310, 6565844092913065241).
const MURMUR3_X64_128_HELLO: &str = "029bbd41b3a7d8cb191dae486a901e5b";
/// Of `abc` with seed 0, and with seed 0x9747b28c (2538058380).
const MURMUR3_X64_128_ABC: &str = "6778ad3f3f3f96b4522dca264174a23b";
const MURMUR3_X64_128_ABC_SEEDED: &str = "dccec3bf0d634337bf04b52034a2e0cd";

#[test]
fn murmur3_x64_128_hashes_files_and_stdin() {
    assert_hashes(
        &["murmur3-x64-128", "murmurhash3-x64-128", "mmh3-128"],
        b"hello",
        MURMUR3_X64_128_HELLO,
    );
    assert_hashes(
        &["murmur3-x64-128"],
        b"",
        "00000000000000000000000000000000",
    );
    assert_hashes(&["mmh3-128"], b"abc", MURMUR3_X64_128_ABC);
    assert_hashes(
        &["murmur3-x64-128"],
        b"The quick brown fox jumps over the lazy dog",
        "6c1b07bc7bbc4be347939ac4a93c437a",
    );
}

#[test]
fn murmur3_x64_128_is_not_selected_by_an_ambiguous_name() {
    // A bare `murmur3-128` could also mean MurmurHash3 x86_128.
    for name in ["murmur3-128", "murmur3", "mmh3", "murmur3_128"] {
        let output = Sandbox::new().pipe(&["hash", "-a", name], b"abc");
        assert_eq!(output.status.code(), Some(2), "{name}");
        assert!(output.stdout.is_empty(), "{name}");
    }
}

#[test]
fn murmur3_x64_128_seed_in_decimal_and_hex() {
    let sandbox = Sandbox::new();
    sandbox.write("abc.txt", b"abc");
    for seed in [
        "2538058380",
        "0x9747b28c",
        "0x9747B28C",
        "0x000000009747b28c",
    ] {
        assert_success(
            sandbox.run(&["hash", "-a", "murmur3-x64-128", "--seed", seed, "abc.txt"]),
            &format!("{MURMUR3_X64_128_ABC_SEEDED}  abc.txt\n"),
        );
        assert_success(
            sandbox.pipe(&["hash", "--seed", seed, "-a", "mmh3-128"], b"abc"),
            &format!("{MURMUR3_X64_128_ABC_SEEDED}  -\n"),
        );
    }
    for seed in ["4294967295", "0xffffffff"] {
        assert_success(
            sandbox.pipe(&["hash", "-a", "murmur3-x64-128", "--seed", seed], b""),
            "ecc93b9d4ddff16a6b44e61e12217485  -\n",
        );
    }
}

#[test]
fn murmur3_x64_128_seed_0_is_the_default() {
    assert_seed_zero_is_the_default("murmur3-x64-128", MURMUR3_X64_128_ABC_SEEDED);
}

#[test]
fn murmur3_x64_128_seed_above_32_bits_is_a_usage_error_before_reading_input() {
    let sandbox = Sandbox::new();
    for (seed, value) in [
        ("4294967296", "4294967296"),
        ("0x100000000", "4294967296"),
        ("18446744073709551615", "18446744073709551615"),
    ] {
        for args in [
            &[
                "hash",
                "-a",
                "murmur3-x64-128",
                "--seed",
                seed,
                "missing.txt",
            ][..],
            &["check", "-a", "mmh3-128", "--seed", seed, "missing.sums"][..],
            &["hash", "-a", "murmur3-x64-128", "--seed", seed][..],
        ] {
            let output = sandbox.pipe(args, b"abc");
            assert_usage_error(
                &output,
                &format!("--seed: murmur3-x64-128 takes a seed of at most 4294967295, not {value}"),
            );
            assert!(output.stdout.is_empty(), "{args:?}");
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(!stderr.contains("missing"), "{stderr}");
        }
    }
}

#[test]
fn murmur3_x64_128_check_uses_the_seed() {
    let sandbox = Sandbox::new();
    sandbox.write("abc.txt", b"abc");
    sandbox.write("long.bin", &[0xff; 1000]);
    let sums = sandbox.run(&[
        "hash",
        "-a",
        "murmur3-x64-128",
        "--seed",
        "0x9747b28c",
        "abc.txt",
        "long.bin",
    ]);
    assert_eq!(sums.status.code(), Some(0));
    assert!(
        stdout(&sums).starts_with(&format!("{MURMUR3_X64_128_ABC_SEEDED}  abc.txt\n")),
        "{sums:?}"
    );
    sandbox.write("sums", &sums.stdout);
    assert_success(
        sandbox.run(&[
            "check",
            "-a",
            "murmur3-x64-128",
            "--seed",
            "2538058380",
            "sums",
        ]),
        "abc.txt: OK\nlong.bin: OK\n",
    );
    let output = sandbox.run(&["check", "-a", "mmh3-128", "sums"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stdout, b"abc.txt: FAILED\nlong.bin: FAILED\n");
    // A MurmurHash3 x86_32 line is the wrong length for x64_128.
    sandbox.write("short.sums", b"fa93ddb3  abc.txt\n");
    let output = sandbox.run(&["check", "-a", "murmur3-x64-128", "short.sums"]);
    assert_eq!(output.status.code(), Some(1));
}

#[test]
fn murmur3_x64_128_with_a_key_or_output_length_is_a_usage_error() {
    let sandbox = Sandbox::new();
    let output = sandbox.pipe(
        &["hash", "-a", "murmur3-x64-128", "--key", SIPHASH_KEY],
        b"abc",
    );
    assert_usage_error(
        &output,
        "--key: murmur3-x64-128 does not support the key parameter",
    );
    let output = sandbox.pipe(
        &["hash", "-a", "murmur3-x64-128", "--output-length", "16"],
        b"abc",
    );
    assert_usage_error(
        &output,
        "--output-length: murmur3-x64-128 does not support the output-length parameter",
    );
}

#[test]
fn murmur3_x64_128_hash_and_check_are_identical_for_every_job_count() {
    let sandbox = Sandbox::new();
    let names = job_inputs(&sandbox);
    for seed in [None, Some("0xFFFFFFFF")] {
        let mut args = vec!["hash", "-a", "murmur3-x64-128"];
        let mut check = vec!["check", "-a", "murmur3-x64-128"];
        if let Some(seed) = seed {
            args.extend(["--seed", seed]);
            check.extend(["--seed", seed]);
        }
        args.extend(names.iter().map(String::as_str));
        let output = assert_same_for_every_job_count(&sandbox, &args, b"");
        assert_eq!(output.status.code(), Some(1));
        sandbox.write("sums", &output.stdout);
        check.push("sums");
        let output = assert_same_for_every_job_count(&sandbox, &check, b"");
        assert_eq!(output.status.code(), Some(0), "{seed:?}");
        assert!(stdout(&output).lines().all(|line| line.ends_with(": OK")));
    }
}

#[test]
fn murmur3_x64_128_one_large_file_is_identical_for_every_job_count() {
    assert_one_large_file_for_every_job_count("murmur3-x64-128", hasher::Algorithm::Murmur3X64_128);
}

#[test]
fn murmur3_x64_128_benchmark_row() {
    let sandbox = Sandbox::new();
    let output = sandbox.run(&[
        "benchmark",
        "-a",
        "murmur3-x64-128",
        "--size",
        "1",
        "--min-time",
        "0",
    ]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty(), "{:?}", output.stderr);
    let text = stdout(&output);
    let (_, table) = text.split_once("\n\n").unwrap();
    let rows: Vec<Vec<&str>> = table.lines().skip(1).map(columns).collect();
    assert_eq!(rows.len(), 1, "{table}");
    let row = &rows[0];
    assert_eq!(row.len(), 7, "{row:?}");
    assert_eq!(row[0], "murmur3-x64-128");
    for cell in &row[1..3] {
        assert!(benchmark_rate(cell) > 0.0, "{row:?}");
    }
    let simd = if cfg!(feature = "simd") { "-" } else { "n/a" };
    assert_eq!((row[3], row[4], row[5]), (simd, "-", simd), "{row:?}");
}

#[test]
fn murmur3_x64_128_algorithms_describes_the_32_bit_seed() {
    let sandbox = Sandbox::new();
    let details = algorithm_details(&sandbox, "mmh3-128");
    assert_eq!(algorithm_details(&sandbox, "murmur3-x64-128"), details);
    assert_eq!(detail(&details, "name"), "murmur3-x64-128");
    assert_eq!(detail(&details, "aliases"), "murmurhash3-x64-128, mmh3-128");
    assert_eq!(detail(&details, "class"), "non-cryptographic");
    assert_eq!(detail(&details, "digest"), "128 bits (16 bytes)");
    assert_eq!(detail(&details, "parameters"), "seed");
    assert_eq!(
        detail(&details, "seed"),
        "--seed N, an unsigned 32-bit integer in decimal or after 0x in hex, \
         0 to 4294967295 (0xffffffff); default 0"
    );
    let example = detail(&details, "example");
    assert_eq!(example, "hasher hash -a murmur3-x64-128 --seed 42 FILE");
    sandbox.write("FILE", b"abc");
    let args = example.split(' ').skip(1).collect::<Vec<_>>();
    assert_success(
        sandbox.run(&args),
        "d6f7cfb39f08850d303d35422b711075  FILE\n",
    );
}

/// FNV-1a 64 of `foobar`, a test value of RFC 9923 section 8.3.
const FNV1A_64_FOOBAR: &str = "85944171f73967e8";

#[test]
fn fnv1a_64_hashes_files_and_stdin() {
    // RFC 9923 section 8.3 values, the hash as a big-endian integer.
    assert_hashes(
        &["fnv1a-64", "fnv1a64", "fnv-1a-64"],
        b"foobar",
        FNV1A_64_FOOBAR,
    );
    assert_hashes(&["fnv1a-64"], b"", "cbf29ce484222325");
    assert_hashes(&["fnv1a-64"], b"a", "af63dc4c8601ec8c");
    // The string followed by its NUL, as the RFC's block test hashes it.
    assert_hashes(&["fnv1a-64"], b"foobar\0", "34531ca7168b8f38");
}

#[test]
fn fnv1a_64_is_not_selected_by_a_bare_fnv_name() {
    for name in ["fnv", "fnv1a", "fnv64", "fnv1-64"] {
        let output = Sandbox::new().pipe(&["hash", "-a", name], b"foobar");
        assert_eq!(output.status.code(), Some(2), "{name}");
        assert!(output.stdout.is_empty(), "{name}");
    }
}

#[test]
fn fnv1a_64_check_and_expect() {
    let sandbox = Sandbox::new();
    sandbox.write("input", b"foobar");
    let digests = sandbox.run(&["hash", "-a", "fnv1a-64", "input"]);
    assert_success(digests.clone(), &format!("{FNV1A_64_FOOBAR}  input\n"));
    sandbox.write("SUMS", &digests.stdout);
    assert_success(
        sandbox.run(&["check", "-a", "fnv-1a-64", "SUMS"]),
        "input: OK\n",
    );
    sandbox.write("input", b"foobaz");
    let output = sandbox.run(&["check", "-a", "fnv1a-64", "SUMS"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stdout(&output), "input: FAILED\n");
    let upper = FNV1A_64_FOOBAR.to_ascii_uppercase();
    assert_success(
        sandbox.pipe(&["hash", "-a", "fnv1a-64", "--expect", &upper], b"foobar"),
        "-: OK\n",
    );
}

#[test]
fn fnv1a_64_with_a_seed_key_or_output_length_is_a_usage_error() {
    let sandbox = Sandbox::new();
    let output = sandbox.pipe(&["hash", "-a", "fnv1a-64", "--seed", "0"], b"foobar");
    assert_usage_error(
        &output,
        "--seed: fnv1a-64 does not support the seed parameter",
    );
    let output = sandbox.pipe(&["hash", "-a", "fnv1a-64", "--key", SIPHASH_KEY], b"foobar");
    assert_usage_error(
        &output,
        "--key: fnv1a-64 does not support the key parameter",
    );
    let output = sandbox.pipe(
        &["hash", "-a", "fnv1a-64", "--output-length", "8"],
        b"foobar",
    );
    assert_usage_error(
        &output,
        "--output-length: fnv1a-64 does not support the output-length parameter",
    );
}

#[test]
fn fnv1a_64_hash_and_check_are_identical_for_every_job_count() {
    let sandbox = Sandbox::new();
    let names = job_inputs(&sandbox);
    let mut args = vec!["hash", "-a", "fnv1a-64"];
    args.extend(names.iter().map(String::as_str));
    let output = assert_same_for_every_job_count(&sandbox, &args, b"");
    assert_eq!(output.status.code(), Some(1));
    sandbox.write("sums", &output.stdout);
    let output =
        assert_same_for_every_job_count(&sandbox, &["check", "-a", "fnv1a-64", "sums"], b"");
    assert_eq!(output.status.code(), Some(0));
    assert!(stdout(&output).lines().all(|line| line.ends_with(": OK")));
}

#[test]
fn fnv1a_64_one_large_file_is_identical_for_every_job_count() {
    assert_one_large_file_for_every_job_count("fnv1a-64", hasher::Algorithm::Fnv1a64);
}

#[test]
fn fnv1a_64_benchmark_row() {
    let sandbox = Sandbox::new();
    let output = sandbox.run(&[
        "benchmark",
        "-a",
        "fnv1a-64",
        "--size",
        "1",
        "--min-time",
        "0",
    ]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty(), "{:?}", output.stderr);
    let text = stdout(&output);
    let (_, table) = text.split_once("\n\n").unwrap();
    let rows: Vec<Vec<&str>> = table.lines().skip(1).map(columns).collect();
    assert_eq!(rows.len(), 1, "{table}");
    let row = &rows[0];
    assert_eq!(row.len(), 7, "{row:?}");
    assert_eq!(row[0], "fnv1a-64");
    for cell in &row[1..3] {
        assert!(benchmark_rate(cell) > 0.0, "{row:?}");
    }
    // No accelerated back end and no parallel path.
    let simd = if cfg!(feature = "simd") { "-" } else { "n/a" };
    assert_eq!((row[3], row[4], row[5]), (simd, "-", simd), "{row:?}");
}

/// FNV-1a 32 of `foobar`, a test value of RFC 9923 section 8.3.
const FNV1A_32_FOOBAR: &str = "bf9cf968";

#[test]
fn fnv1a_32_hashes_files_and_stdin() {
    // RFC 9923 section 8.3 values, the hash as a big-endian integer.
    assert_hashes(
        &["fnv1a-32", "fnv1a32", "fnv-1a-32"],
        b"foobar",
        FNV1A_32_FOOBAR,
    );
    assert_hashes(&["fnv1a-32"], b"", "811c9dc5");
    assert_hashes(&["fnv1a-32"], b"a", "e40c292c");
    // The string followed by its NUL, as the RFC's block test hashes it.
    assert_hashes(&["fnv1a-32"], b"foobar\0", "0c1c9eb8");
}

#[test]
fn fnv1a_32_is_not_selected_by_a_bare_fnv_name() {
    for name in ["fnv", "fnv1a", "fnv32", "fnv1-32"] {
        let output = Sandbox::new().pipe(&["hash", "-a", name], b"foobar");
        assert_eq!(output.status.code(), Some(2), "{name}");
        assert!(output.stdout.is_empty(), "{name}");
    }
}

#[test]
fn fnv1a_32_check_and_expect() {
    let sandbox = Sandbox::new();
    sandbox.write("input", b"foobar");
    let digests = sandbox.run(&["hash", "-a", "fnv1a-32", "input"]);
    assert_success(digests.clone(), &format!("{FNV1A_32_FOOBAR}  input\n"));
    sandbox.write("SUMS", &digests.stdout);
    assert_success(
        sandbox.run(&["check", "-a", "fnv-1a-32", "SUMS"]),
        "input: OK\n",
    );
    sandbox.write("input", b"foobaz");
    let output = sandbox.run(&["check", "-a", "fnv1a-32", "SUMS"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stdout(&output), "input: FAILED\n");
    let upper = FNV1A_32_FOOBAR.to_ascii_uppercase();
    assert_success(
        sandbox.pipe(&["hash", "-a", "fnv1a-32", "--expect", &upper], b"foobar"),
        "-: OK\n",
    );
}

#[test]
fn fnv1a_32_with_a_seed_key_or_output_length_is_a_usage_error() {
    let sandbox = Sandbox::new();
    let output = sandbox.pipe(&["hash", "-a", "fnv1a-32", "--seed", "0"], b"foobar");
    assert_usage_error(
        &output,
        "--seed: fnv1a-32 does not support the seed parameter",
    );
    let output = sandbox.pipe(&["hash", "-a", "fnv1a-32", "--key", SIPHASH_KEY], b"foobar");
    assert_usage_error(
        &output,
        "--key: fnv1a-32 does not support the key parameter",
    );
    let output = sandbox.pipe(
        &["hash", "-a", "fnv1a-32", "--output-length", "4"],
        b"foobar",
    );
    assert_usage_error(
        &output,
        "--output-length: fnv1a-32 does not support the output-length parameter",
    );
}

#[test]
fn fnv1a_32_hash_and_check_are_identical_for_every_job_count() {
    let sandbox = Sandbox::new();
    let names = job_inputs(&sandbox);
    let mut args = vec!["hash", "-a", "fnv1a-32"];
    args.extend(names.iter().map(String::as_str));
    let output = assert_same_for_every_job_count(&sandbox, &args, b"");
    assert_eq!(output.status.code(), Some(1));
    sandbox.write("sums", &output.stdout);
    let output =
        assert_same_for_every_job_count(&sandbox, &["check", "-a", "fnv1a-32", "sums"], b"");
    assert_eq!(output.status.code(), Some(0));
    assert!(stdout(&output).lines().all(|line| line.ends_with(": OK")));
}

#[test]
fn fnv1a_32_one_large_file_is_identical_for_every_job_count() {
    assert_one_large_file_for_every_job_count("fnv1a-32", hasher::Algorithm::Fnv1a32);
}

#[test]
fn fnv1a_32_benchmark_row() {
    let sandbox = Sandbox::new();
    let output = sandbox.run(&[
        "benchmark",
        "-a",
        "fnv1a-32",
        "--size",
        "1",
        "--min-time",
        "0",
    ]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty(), "{:?}", output.stderr);
    let text = stdout(&output);
    let (_, table) = text.split_once("\n\n").unwrap();
    let rows: Vec<Vec<&str>> = table.lines().skip(1).map(columns).collect();
    assert_eq!(rows.len(), 1, "{table}");
    let row = &rows[0];
    assert_eq!(row.len(), 7, "{row:?}");
    assert_eq!(row[0], "fnv1a-32");
    for cell in &row[1..3] {
        assert!(benchmark_rate(cell) > 0.0, "{row:?}");
    }
    // No accelerated back end and no parallel path.
    let simd = if cfg!(feature = "simd") { "-" } else { "n/a" };
    assert_eq!((row[3], row[4], row[5]), (simd, "-", simd), "{row:?}");
}

#[test]
fn fnv1a_32_is_not_the_low_half_of_fnv1a_64() {
    let sandbox = Sandbox::new();
    let wide = stdout(&sandbox.pipe(&["hash", "-a", "fnv1a-64"], b"foobar"));
    let narrow = stdout(&sandbox.pipe(&["hash", "-a", "fnv1a-32"], b"foobar"));
    assert_eq!(wide, "85944171f73967e8  -\n");
    assert_eq!(narrow, "bf9cf968  -\n");
    assert!(!wide.contains(narrow.trim_end_matches("  -\n")));
}

// Command-level tests for `check --expect`, checksum-list pipelines,
// `algorithms`, the help text and the wrong-length diagnostic. Their names
// start with no algorithm prefix unless they are about one algorithm.

/// The digest `hash` prints for `file` with `options`.
fn digest_of(sandbox: &Sandbox, options: &[&str], file: &str) -> String {
    let output = sandbox.run(&[&["hash"], options, &[file]].concat());
    assert_eq!(output.status.code(), Some(0), "{options:?}");
    stdout(&output).split_once("  ").unwrap().0.to_owned()
}

#[test]
fn check_expect_reports_match_and_mismatch() {
    let sandbox = Sandbox::new();
    sandbox.write("abc", b"abc");
    assert_success(sandbox.run(&["check", "--expect", ABC, "abc"]), "abc: OK\n");
    assert_success(
        sandbox.run(&["check", "--expect", &ABC.to_uppercase(), "abc"]),
        "abc: OK\n",
    );
    assert_success(
        sandbox.pipe(&["check", "--expect", ABC, "-"], b"abc"),
        "-: OK\n",
    );
    for args in [
        &["check", "--expect", EMPTY, "abc"][..],
        &["check", "--expect", EMPTY, "-"][..],
    ] {
        let output = sandbox.pipe(args, b"abc");
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        let label = args[3];
        assert_eq!(stdout(&output), format!("{label}: FAILED\n"));
        assert!(output.stderr.is_empty());
    }
    let output = sandbox.run(&["check", "--expect", ABC, "missing"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(output.stderr.starts_with(b"hasher: missing: "));
    // `hash --expect` keeps its own spelling of a mismatch.
    let output = sandbox.run(&["hash", "--expect", EMPTY, "abc"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stdout(&output), "abc: MISMATCH\n");
}

#[test]
fn check_expect_needs_exactly_one_operand() {
    let sandbox = Sandbox::new();
    sandbox.write("abc", b"abc");
    let none = format!(
        "--expect takes the digest as its value and one FILE after it; \
         no FILE was given (--expect {ABC})"
    );
    for (args, message) in [
        (&["check", "--expect", ABC][..], &none[..]),
        (&["check", "-q", "--expect", ABC][..], &none[..]),
        (
            &["check", "--expect", ABC, "abc", "abc"][..],
            "--expect requires exactly one input",
        ),
        (
            &["check", "--expect", ABC, "abc", "-"][..],
            "--expect requires exactly one input",
        ),
        (
            &["check", "-q", "--expect", ABC, "-", "-"][..],
            "--expect requires exactly one input",
        ),
    ] {
        // Piped stdin does not stand in for a missing operand.
        assert_usage_error(&sandbox.pipe(args, b"abc"), message);
        assert_usage_error(&sandbox.run(args), message);
    }
    // A forgotten digest makes the file name the value of --expect; the
    // message shows it, and the file is not read.
    let output = sandbox.run(&["check", "--expect", "abc"]);
    assert_usage_error(
        &output,
        "error: --expect takes the digest as its value and one FILE after it; \
         no FILE was given (--expect abc)",
    );
}

#[test]
fn check_expect_validates_hex_as_hash_expect_does() {
    let sandbox = Sandbox::new();
    sandbox.write("abc", b"abc");
    let zs = "z".repeat(64);
    for value in [&ABC[..63], &format!("{ABC}0")[..], &zs[..], ""] {
        for command in ["hash", "check"] {
            let output = sandbox.run(&[command, "--expect", value, "abc"]);
            assert_usage_error(&output, "--expect needs 64 hex digits for sha256");
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                stderr.contains(&format!("Usage: hasher {command}")),
                "{stderr}"
            );
        }
    }
    assert_usage_error(
        &sandbox.run(&["check", "-a", "crc32", "--expect", "cbf4392", "abc"]),
        "--expect needs 8 hex digits for crc32",
    );
}

#[test]
fn check_expect_takes_the_algorithm_and_performance_options() {
    let sandbox = Sandbox::new();
    sandbox.write("input", &(0..=255u8).cycle().take(5000).collect::<Vec<_>>());
    let key = "000102030405060708090a0b0c0d0e0f";
    let mut cases: Vec<Vec<&str>> = vec![
        vec!["-a", "xxh32", "--seed", "0xffffffff"],
        vec!["-a", "xxh64", "--seed", "42"],
        vec!["-a", "siphash-2-4", "--key", key],
        vec!["-a", "siphash-1-3", "--key", key],
        vec!["-a", "shake256", "--output-length", "20"],
        vec!["-a", "blake3", "--jobs", "4"],
        vec!["-a", "sha256", "-j", "1"],
    ];
    if cfg!(feature = "simd") {
        cases.push(vec!["-a", "sha256", "--simd"]);
        cases.push(vec!["-a", "blake3", "--simd", "--jobs", "3"]);
    }
    for options in &cases {
        let digest = digest_of(&sandbox, options, "input");
        let expect = [&["check"], &options[..], &["--expect", &digest, "input"]].concat();
        assert_success(sandbox.run(&expect), "input: OK\n");
        let piped = [&["check"], &options[..], &["--expect", &digest, "-"]].concat();
        let contents = fs::read(sandbox.0.join("input")).unwrap();
        assert_success(sandbox.pipe(&piped, &contents), "-: OK\n");
        // The same digest without the parameter does not verify, or is the
        // wrong length for the algorithm's default.
        let plain = ["check", "-a", options[1], "--expect", &digest, "input"];
        let output = sandbox.run(&plain);
        if options[2].starts_with("--seed") || options[2] == "--key" {
            assert_eq!(output.status.code(), Some(1), "{options:?}");
            assert_eq!(stdout(&output), "input: FAILED\n");
        } else if options[2] == "--output-length" {
            assert_usage_error(&output, "--expect needs 128 hex digits for shake256");
        }
    }
}

#[test]
fn check_quiet_prints_only_failures_in_both_modes() {
    let sandbox = Sandbox::new();
    sandbox.write("good", b"abc");
    sandbox.write("changed", b"abd");
    sandbox.write("SUMS", format!("{ABC}  good\n").as_bytes());
    assert_success(sandbox.run(&["check", "-q", "SUMS"]), "");
    assert_success(
        sandbox.run(&["check", "--quiet", "--expect", ABC, "good"]),
        "",
    );
    assert_success(
        sandbox.pipe(&["check", "-q", "--expect", ABC, "-"], b"abc"),
        "",
    );
    let output = sandbox.run(&["check", "-q", "--expect", ABC, "changed"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stdout(&output), "changed: FAILED\n");
    assert!(output.stderr.is_empty());
    let output = sandbox.run(&["check", "-q", "--expect", ABC, "missing"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(output.stderr.starts_with(b"hasher: missing: "));
    sandbox.write("SUMS", format!("{ABC}  good\n{ABC}  changed\n").as_bytes());
    let output = sandbox.run(&["check", "--quiet", "SUMS"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stdout(&output), "changed: FAILED\n");
}

#[test]
fn check_without_operands_reads_the_list_from_piped_stdin() {
    let sandbox = Sandbox::new();
    sandbox.write("good", b"abc");
    sandbox.write("changed", b"abd");
    assert_success(
        sandbox.pipe(&["check"], format!("{ABC}  good\n").as_bytes()),
        "good: OK\n",
    );
    let output = sandbox.pipe(
        &["check", "-q"],
        format!("{ABC}  good\n{ABC}  changed\n").as_bytes(),
    );
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stdout(&output), "changed: FAILED\n");
    // An empty list on stdin is reported like an empty sumfile named `-`.
    let output = sandbox.pipe(&["check"], b"");
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stderr, b"hasher: -: no digest lines found\n");
}

/// Runs `hasher hash <files>` and feeds its stdout to `hasher check` as two
/// processes joined by a pipe, as a shell pipeline does.
fn hash_into_check(sandbox: &Sandbox, files: &[&str]) -> Output {
    let mut hash = sandbox
        .cli()
        .arg("hash")
        .args(files)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let pipe = hash.stdout.take().unwrap();
    let check = sandbox
        .cli()
        .arg("check")
        .stdin(Stdio::from(pipe))
        .output()
        .unwrap();
    assert!(hash.wait().unwrap().success());
    check
}

#[test]
fn check_pipeline_from_hash_verifies_every_file() {
    let sandbox = Sandbox::new();
    sandbox.write("a.bin", b"first file");
    sandbox.write("b.bin", b"second file");
    assert_success(
        hash_into_check(&sandbox, &["a.bin", "b.bin"]),
        "a.bin: OK\nb.bin: OK\n",
    );
    // Modify a file between hashing and checking.
    let mut hash = sandbox.cli();
    let list = hash.args(["hash", "a.bin", "b.bin"]).output().unwrap();
    sandbox.write("b.bin", b"second file, changed");
    let output = sandbox.pipe(&["check"], &list.stdout);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stdout(&output), "a.bin: OK\nb.bin: FAILED\n");
}

#[test]
fn algorithms_without_a_name_equals_list() {
    let sandbox = Sandbox::new();
    let algorithms = sandbox.run(&["algorithms"]);
    let list = sandbox.run(&["list"]);
    assert_eq!(algorithms.status.code(), Some(0));
    assert_eq!(list.status.code(), Some(0));
    assert!(algorithms.stderr.is_empty() && list.stderr.is_empty());
    assert_eq!(algorithms.stdout, list.stdout);
    assert!(stdout(&list).starts_with("NAME "));
    // `list` is the same command, details included.
    assert_eq!(
        sandbox.run(&["list", "md5"]).stdout,
        sandbox.run(&["algorithms", "md5"]).stdout
    );
}

/// The `key: value` fields of `hasher algorithms <name>`, in order.
fn algorithm_details(sandbox: &Sandbox, name: &str) -> Vec<(String, String)> {
    let output = sandbox.run(&["algorithms", name]);
    assert_eq!(output.status.code(), Some(0), "{name}");
    assert!(output.stderr.is_empty());
    stdout(&output)
        .lines()
        .map(|line| {
            let (key, value) = line.split_once(": ").expect("key: value");
            (key.to_owned(), value.to_owned())
        })
        .collect()
}

fn detail(details: &[(String, String)], key: &str) -> String {
    details
        .iter()
        .find(|(name, _)| name == key)
        .unwrap_or_else(|| panic!("no {key} in {details:?}"))
        .1
        .clone()
}

/// `yes` / `no` / `not built` for `algorithms NAME`, from the `list` cell.
fn simd_detail(sandbox: &Sandbox, name: &str) -> &'static str {
    let list = stdout(&sandbox.run(&["list"]));
    let row = list
        .lines()
        .find(|line| line.split_whitespace().next() == Some(name))
        .unwrap();
    match row.split_whitespace().last().unwrap() {
        "yes" => "yes",
        "-" => "no",
        "n/a" => "not built",
        cell => panic!("{cell}"),
    }
}

#[test]
fn algorithms_name_prints_the_fields_in_a_stable_order() {
    let sandbox = Sandbox::new();
    let list = stdout(&sandbox.run(&["list"]));
    for row in list.lines().skip(1) {
        let name = row.split_whitespace().next().unwrap();
        let details = algorithm_details(&sandbox, name);
        let keys = details
            .iter()
            .map(|(key, _)| key.as_str())
            .filter(|key| !["seed", "seed0", "key", "output-length"].contains(key))
            .collect::<Vec<_>>();
        assert_eq!(
            keys,
            [
                "name",
                "aliases",
                "class",
                "digest",
                "parameters",
                "supports_parallel",
                "simd",
                "example"
            ],
            "{name}"
        );
        assert_eq!(detail(&details, "name"), name);
        assert_eq!(detail(&details, "simd"), simd_detail(&sandbox, name));
        let parameters = detail(&details, "parameters");
        if parameters != "-" {
            for parameter in parameters.split(", ") {
                assert!(
                    detail(&details, parameter).starts_with(&format!("--{parameter} ")),
                    "{name}"
                );
            }
        }
    }
}

#[test]
fn sha256_algorithms_describes_a_plain_algorithm() {
    let sandbox = Sandbox::new();
    let details = algorithm_details(&sandbox, "sha256");
    // An alias selects the same algorithm.
    assert_eq!(algorithm_details(&sandbox, "sha-256"), details);
    assert_eq!(detail(&details, "aliases"), "sha-256");
    assert_eq!(detail(&details, "class"), "cryptographic");
    assert_eq!(detail(&details, "digest"), "256 bits (32 bytes)");
    assert_eq!(detail(&details, "parameters"), "-");
    assert_eq!(detail(&details, "supports_parallel"), "no");
    assert_eq!(detail(&details, "example"), "hasher hash -a sha256 FILE");
}

#[test]
fn xxh32_algorithms_describes_the_32_bit_seed() {
    let sandbox = Sandbox::new();
    let details = algorithm_details(&sandbox, "xxhash32");
    assert_eq!(detail(&details, "name"), "xxh32");
    assert_eq!(detail(&details, "parameters"), "seed");
    assert_eq!(
        detail(&details, "seed"),
        "--seed N, an unsigned 32-bit integer in decimal or after 0x in hex, \
         0 to 4294967295 (0xffffffff); default 0"
    );
    let xxh64 = algorithm_details(&sandbox, "xxh64");
    assert!(
        detail(&xxh64, "seed").contains("64-bit integer in decimal or after 0x in hex, 0 to 18446744073709551615 (0xffffffffffffffff); default 0"),
        "{xxh64:?}"
    );
}

#[test]
fn siphash_2_4_algorithms_describes_the_key() {
    let sandbox = Sandbox::new();
    let details = algorithm_details(&sandbox, "siphash-2-4");
    assert_eq!(detail(&details, "class"), "keyed");
    assert_eq!(detail(&details, "digest"), "64 bits (8 bytes)");
    let key = detail(&details, "key");
    for text in [
        "--key HEX",
        "exactly 16 bytes (32 hex digits)",
        "default the all-zero key",
        "process list",
    ] {
        assert!(key.contains(text), "{key}");
    }
    assert_eq!(
        detail(&details, "example"),
        "hasher hash -a siphash-2-4 --key 000102030405060708090a0b0c0d0e0f FILE"
    );
}

#[test]
fn shake256_algorithms_describes_the_variable_length() {
    let sandbox = Sandbox::new();
    let details = algorithm_details(&sandbox, "shake256");
    assert_eq!(
        detail(&details, "digest"),
        "512 bits (64 bytes) by default; variable, set with --output-length"
    );
    assert_eq!(
        detail(&details, "output-length"),
        "--output-length BYTES, 1 to 65536 bytes; default 64"
    );
    let shake128 = algorithm_details(&sandbox, "shake-128");
    assert_eq!(
        detail(&shake128, "output-length"),
        "--output-length BYTES, 1 to 65536 bytes; default 32"
    );
}

#[test]
fn blake3_algorithms_shows_parallel_input_and_simd() {
    let sandbox = Sandbox::new();
    let details = algorithm_details(&sandbox, "b3");
    assert_eq!(detail(&details, "supports_parallel"), "yes");
    assert_eq!(detail(&details, "simd"), simd_detail(&sandbox, "blake3"));
    if !cfg!(feature = "simd") {
        assert_eq!(detail(&details, "simd"), "not built");
    }
}

#[test]
fn algorithms_rejects_unknown_names_and_extra_operands() {
    let sandbox = Sandbox::new();
    for args in [
        &["algorithms", "sha-257"][..],
        &["list", "sha-257"][..],
        &["algorithms", "sha256", "md5"][..],
    ] {
        let output = sandbox.run(args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty());
    }
    assert_usage_error(
        &sandbox.run(&["algorithms", "sha265"]),
        "a similar value exists: 'sha256'",
    );
}

#[test]
fn algorithms_example_commands_run() {
    let sandbox = Sandbox::new();
    sandbox.write("input", b"abc");
    let list = stdout(&sandbox.run(&["list"]));
    for row in list.lines().skip(1) {
        let name = row.split_whitespace().next().unwrap();
        let example = detail(&algorithm_details(&sandbox, name), "example");
        // Shell-safe as printed: no redirection characters, only FILE to fill in.
        assert!(!example.contains(['<', '>', '|']), "{example}");
        let command = example.strip_prefix("hasher ").unwrap();
        let args = command
            .split_whitespace()
            .map(|word| if word == "FILE" { "input" } else { word })
            .collect::<Vec<_>>();
        let output = sandbox.run(&args);
        assert_eq!(output.status.code(), Some(0), "{example}");
        let line = stdout(&output);
        let (hex, label) = line.split_once("  ").unwrap();
        assert_eq!(label, "input\n", "{example}");
        assert!(hex.bytes().all(|byte| byte.is_ascii_hexdigit()), "{line}");
    }
}

#[test]
fn help_shows_task_examples() {
    let output = Sandbox::new().run(&["--help"]);
    assert_eq!(output.status.code(), Some(0));
    let help = stdout(&output);
    for example in [
        "hasher hash file.iso",
        "hasher check --expect HEX file.iso",
        "hasher hash *.iso > SHA256SUMS",
        "hasher check SHA256SUMS",
        "printf 'hello' | hasher hash",
        "hasher algorithms blake3",
    ] {
        assert!(help.contains(example), "{help}");
    }
    for command in ["hash", "check", "algorithms", "benchmark", "list"] {
        assert!(help.contains(command), "{help}");
    }
    // The examples are also in the help printed without arguments.
    let stderr = String::from_utf8(Sandbox::new().run(&[]).stderr).unwrap();
    assert!(stderr.contains("hasher check --expect"), "{stderr}");
}

#[test]
fn help_short_form_is_shorter_than_the_long_form() {
    let sandbox = Sandbox::new();
    for command in ["hash", "check"] {
        let short = stdout(&sandbox.run(&[command, "-h"]));
        let long = stdout(&sandbox.run(&[command, "--help"]));
        assert!(short.len() < long.len(), "{command}");
        // One line per option in the short form: every line of an option
        // section names an option and carries its description.
        for heading in ["Options", "Algorithm options", "Performance"] {
            for line in help_section(&short, heading).lines() {
                assert!(line.trim_start().starts_with('-'), "{short}");
                assert!(line.trim().contains("  "), "{line}");
            }
        }
        let options = |help: &str| {
            help.lines()
                .filter(|line| line.trim_start().starts_with('-'))
                .count()
        };
        let expected = if cfg!(feature = "simd") { 9 } else { 8 };
        // Both add --base64, and `check` adds -q.
        assert_eq!(
            options(&short),
            expected + 1 + usize::from(command == "check"),
            "{short}"
        );
        assert_eq!(options(&short), options(&long), "{long}");
    }
    let check = stdout(&sandbox.run(&["check", "--help"]));
    assert!(
        check.contains("hasher check [OPTIONS] --expect <HEX> <FILE>"),
        "{check}"
    );
}

/// The option lines under `heading` in short help, up to the blank line.
fn help_section(help: &str, heading: &str) -> String {
    let start = help
        .find(&format!("\n{heading}:\n"))
        .unwrap_or_else(|| panic!("no {heading} in {help}"));
    let rest = &help[start + heading.len() + 3..];
    rest[..rest.find("\n\n").unwrap_or(rest.len())].to_owned()
}

#[test]
fn help_groups_algorithm_and_performance_options() {
    let sandbox = Sandbox::new();
    for command in ["hash", "check"] {
        for flag in ["-h", "--help"] {
            let help = stdout(&sandbox.run(&[command, flag]));
            let short = stdout(&sandbox.run(&[command, "-h"]));
            let algorithm = help_section(&short, "Algorithm options");
            for option in ["--seed", "--key", "--output-length"] {
                assert!(algorithm.contains(option), "{help}");
            }
            let performance = help_section(&short, "Performance");
            assert!(performance.contains("--jobs"), "{help}");
            assert_eq!(performance.contains("--simd"), cfg!(feature = "simd"));
            assert_eq!(help.contains("--simd"), cfg!(feature = "simd"));
            let options = help_section(&short, "Options");
            for option in ["--seed", "--key", "--output-length", "--jobs", "--simd"] {
                assert!(!options.contains(option), "{help}");
            }
        }
    }
    let benchmark = stdout(&sandbox.run(&["benchmark", "-h"]));
    assert!(help_section(&benchmark, "Performance").contains("--jobs"));
    let options = help_section(&benchmark, "Options");
    assert!(options.contains("--size <MIB>"), "{benchmark}");
    assert!(options.contains("--min-time <MS>"), "{benchmark}");
}

#[test]
fn check_reports_a_wrong_digest_length() {
    let sandbox = Sandbox::new();
    sandbox.write("abc", b"abc");
    sandbox.write("SHA256SUMS", format!("{ABC}  abc\n").as_bytes());
    sandbox.write("SHA512SUMS", format!("{SHA512_ABC}  abc\n").as_bytes());
    let output = sandbox.run(&["check", "-a", "sha512", "SHA256SUMS"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_eq!(
        String::from_utf8(output.stderr).unwrap(),
        "hasher: SHA256SUMS:1: wrong digest length for sha512: expected 128 hex digits, \
         found 64; select the list's algorithm with -a\n"
    );
    let output = sandbox.run(&["check", "SHA512SUMS"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        String::from_utf8(output.stderr).unwrap(),
        "hasher: SHA512SUMS:1: wrong digest length for sha256: expected 64 hex digits, \
         found 128; select the list's algorithm with -a\n"
    );
    // The digest width never selects the algorithm.
    assert_success(
        sandbox.run(&["check", "-a", "sha512", "SHA512SUMS"]),
        "abc: OK\n",
    );
}

#[test]
fn shake256_check_wrong_length_mentions_output_length() {
    let sandbox = Sandbox::new();
    sandbox.write("abc", b"abc");
    let digest = digest_of(
        &sandbox,
        &["-a", "shake256", "--output-length", "32"],
        "abc",
    );
    sandbox.write("SUMS", format!("{digest}  abc\n").as_bytes());
    let output = sandbox.run(&["check", "-a", "shake256", "SUMS"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        String::from_utf8(output.stderr).unwrap(),
        "hasher: SUMS:1: wrong digest length for shake256: expected 128 hex digits, found 64; \
         select the list's algorithm with -a, or its digest length in bytes with --output-length\n"
    );
    let output = sandbox.run(&["check", "-a", "shake256", "--output-length", "16", "SUMS"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8(output.stderr).unwrap().starts_with(
        "hasher: SUMS:1: wrong digest length for shake256 with --output-length 16: \
             expected 32 hex digits, found 64; "
    ));
    assert_success(
        sandbox.run(&["check", "-a", "shake256", "--output-length", "32", "SUMS"]),
        "abc: OK\n",
    );
}

#[test]
fn check_reports_each_line_of_a_mixed_sumfile() {
    let sandbox = Sandbox::new();
    sandbox.write("good", b"abc");
    sandbox.write(
        "SUMS",
        format!("{SHA1_ABC}  good\n{ABC}  good\nnot a digest line\n").as_bytes(),
    );
    let output = sandbox.run(&["check", "SUMS"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stdout(&output), "good: OK\n");
    assert_eq!(
        String::from_utf8(output.stderr).unwrap(),
        "hasher: SUMS:1: wrong digest length for sha256: expected 64 hex digits, found 40; \
         select the list's algorithm with -a\n\
         hasher: SUMS:3: malformed line\n"
    );
}

/// The example command lines at the end of the top-level help.
fn help_examples(help: &str) -> Vec<String> {
    let (_, examples) = help.split_once("\nExamples:\n").expect("an Examples block");
    examples
        .lines()
        .filter(|line| line.starts_with("    "))
        .map(|line| line.trim().to_owned())
        .collect()
}

/// Runs one example line in `sandbox` as a shell would, for the forms the
/// examples use: `hasher ...`, `printf 'TEXT' | hasher ...` and
/// `hasher ... > FILE`. `HEX` and `*.iso` are the only substitutions.
fn run_example(sandbox: &Sandbox, line: &str, hex: &str, isos: &[&str]) -> Output {
    let mut stdin = Vec::new();
    let mut last = None;
    for segment in line.split(" | ") {
        // A trailing ` > FILE` redirects this command's stdout to FILE.
        let (segment, redirect) = match segment.split_once(" > ") {
            Some((command, file)) => (command, Some(file)),
            None => (segment, None),
        };
        if let Some(text) = segment.strip_prefix("printf ") {
            stdin = text.trim_matches('\'').as_bytes().to_vec();
        } else {
            let mut args = Vec::new();
            for word in segment.strip_prefix("hasher ").unwrap().split_whitespace() {
                match word {
                    "HEX" => args.push(hex),
                    "*.iso" => args.extend(isos),
                    word => args.push(word),
                }
            }
            let output = sandbox.pipe(&args, &stdin);
            if let Some(file) = redirect {
                sandbox.write(file, &output.stdout);
            }
            stdin = output.stdout.clone();
            last = Some(output);
        }
    }
    last.expect("a hasher command")
}

#[test]
fn help_examples_run_as_written() {
    let sandbox = Sandbox::new();
    sandbox.write("file.iso", b"first image");
    sandbox.write("other.iso", b"second image");
    let help = stdout(&sandbox.run(&["--help"]));
    let examples = help_examples(&help);
    assert_eq!(examples.len(), 6, "{help}");
    let hex = digest_of(&sandbox, &[], "file.iso");
    for line in &examples {
        // No placeholder in angle brackets: a shell reads `<HEX>` as
        // redirections. A real ` > FILE` redirect is allowed.
        assert!(!line.contains('<'), "{line}");
        assert!(!line.replace(" > ", " ").contains('>'), "{line}");
        let output = run_example(&sandbox, line, &hex, &["file.iso", "other.iso"]);
        assert_eq!(output.status.code(), Some(0), "{line}");
        assert!(output.stderr.is_empty(), "{line}");
    }
    assert_eq!(
        fs::read_to_string(sandbox.0.join("SHA256SUMS")).unwrap(),
        format!(
            "{hex}  file.iso\n{}  other.iso\n",
            digest_of(&sandbox, &[], "other.iso")
        )
    );
    // Clap's own notation in usage lines keeps its angle brackets.
    let check = stdout(&sandbox.run(&["check", "-h"]));
    assert!(check.contains("--expect <HEX> <FILE>"), "{check}");
}

#[test]
fn check_classifies_only_plausible_digests_as_wrong_length() {
    let sandbox = Sandbox::new();
    sandbox.write("good", b"abc");
    let short = &ABC[..60];
    let long_odd = "a".repeat(1001);
    sandbox.write(
        "SUMS",
        format!(
            "de  facto standard\n\
             ab  cd  one.bin\n\
             {}  good\n\
             a  good\n\
             {long_odd}  good\n\
             {SHA1_ABC}  good\n\
             {short}  good\r\n\
             {short}  good  \n\
             {ABC}  good\n\
             {short}  good",
            &ABC[..63]
        )
        .as_bytes(),
    );
    let output = sandbox.run(&["check", "SUMS"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stdout(&output), "good: OK\n");
    let wrong = |line: usize, found: usize| {
        format!(
            "hasher: SUMS:{line}: wrong digest length for sha256: expected 64 hex digits, \
             found {found}; select the list's algorithm with -a\n"
        )
    };
    let malformed = |line: usize| format!("hasher: SUMS:{line}: malformed line\n");
    // Prose, odd widths and a very long odd line are malformed; even widths
    // of at least 8 digits are wrong lengths, also after CRLF, with trailing
    // spaces in the label, and on a last line without a newline.
    let expected = [
        malformed(1),
        malformed(2),
        malformed(3),
        malformed(4),
        malformed(5),
        wrong(6, 40),
        wrong(7, 60),
        wrong(8, 60),
        wrong(10, 60),
    ]
    .concat();
    assert_eq!(String::from_utf8(output.stderr).unwrap(), expected);
}

#[test]
fn shake256_check_one_byte_line_is_a_wrong_length() {
    let sandbox = Sandbox::new();
    sandbox.write("good", b"abc");
    sandbox.write("SUMS", b"ab  good\nabc  good\nde  facto standard\n");
    let output = sandbox.run(&["check", "-a", "shake256", "SUMS"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let hint = "select the list's algorithm with -a, or its digest length in bytes with \
                --output-length";
    assert_eq!(
        String::from_utf8(output.stderr).unwrap(),
        format!(
            "hasher: SUMS:1: wrong digest length for shake256: expected 128 hex digits, \
             found 2; {hint}\n\
             hasher: SUMS:2: malformed line\n\
             hasher: SUMS:3: wrong digest length for shake256: expected 128 hex digits, \
             found 2; {hint}\n"
        )
    );
}

#[test]
fn check_wrong_length_line_does_not_open_its_file() {
    let sandbox = Sandbox::new();
    sandbox.write("SUMS", format!("{}  missing\n", &ABC[..60]).as_bytes());
    let output = sandbox.run(&["check", "SUMS"]);
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.starts_with("hasher: SUMS:1: wrong digest length"),
        "{stderr}"
    );
    assert_eq!(stderr.lines().count(), 1, "{stderr}");
    assert!(!stderr.contains("missing:"), "{stderr}");
}

#[test]
fn check_expect_rejects_0x_and_whitespace_like_hash_expect() {
    let sandbox = Sandbox::new();
    sandbox.write("abc", b"abc");
    for value in [
        format!("0x{ABC}"),
        format!(" {ABC}"),
        format!("{ABC} "),
        format!("{} ", &ABC[..63]),
    ] {
        for command in ["hash", "check"] {
            assert_usage_error(
                &sandbox.run(&[command, "--expect", &value, "abc"]),
                "--expect needs 64 hex digits for sha256",
            );
        }
    }
}

#[test]
fn shake256_check_expect_needs_the_selected_output_length() {
    let sandbox = Sandbox::new();
    sandbox.write("abc", b"abc");
    let full = digest_of(
        &sandbox,
        &["-a", "shake256", "--output-length", "32"],
        "abc",
    );
    // A digest of another length is a usage error, not a prefix match.
    for (length, digits) in [("16", 32), ("33", 66), ("64", 128)] {
        assert_usage_error(
            &sandbox.run(&[
                "check",
                "-a",
                "shake256",
                "--output-length",
                length,
                "--expect",
                &full,
                "abc",
            ]),
            &format!("--expect needs {digits} hex digits for shake256"),
        );
    }
    assert_usage_error(
        &sandbox.run(&["check", "-a", "shake256", "--expect", &full, "abc"]),
        "--expect needs 128 hex digits for shake256",
    );
    assert_success(
        sandbox.run(&[
            "check",
            "-a",
            "shake256",
            "--output-length",
            "32",
            "--expect",
            &full,
            "abc",
        ]),
        "abc: OK\n",
    );
}

// SM3. CLI tests use the prefix `sm3_`.

/// SM3 of `abc`, the first example of GB/T 32905-2016.
const SM3_ABC: &str = "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0";
/// SM3 of the empty input, from Python hashlib and OpenSSL 4.1.0.
const SM3_EMPTY: &str = "1ab21d8355cfa17f8e61194831e81a8f22bec8c728fefb747ed035eb5082aa2b";

#[test]
fn sm3_hashes_files_and_stdin() {
    assert_hashes(&["sm3"], b"abc", SM3_ABC);
    assert_hashes(&["sm3"], b"", SM3_EMPTY);
    assert_hashes(
        &["sm3"],
        &b"abcd".repeat(16),
        "debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732",
    );
}

#[test]
fn sm3_differs_from_sha256() {
    let output = Sandbox::new().pipe(&["hash", "-a", "sm3"], b"abc");
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(stdout(&output), format!("{SM3_ABC}  -\n"));
    assert_ne!(stdout(&output), format!("{ABC}  -\n"));
}

#[test]
fn sm3_check_verifies_hash_output() {
    let sandbox = Sandbox::new();
    sandbox.write("input", b"abc");
    sandbox.write("empty", b"");
    let digests = sandbox.run(&["hash", "-a", "sm3", "input", "empty"]);
    assert_eq!(digests.status.code(), Some(0));
    assert_eq!(
        stdout(&digests),
        format!("{SM3_ABC}  input\n{SM3_EMPTY}  empty\n")
    );
    sandbox.write("SUMS", &digests.stdout);
    assert_success(
        sandbox.run(&["check", "-a", "sm3", "SUMS"]),
        "input: OK\nempty: OK\n",
    );
    assert_success(
        sandbox.run(&["hash", "-a", "sm3", "--expect", SM3_ABC, "input"]),
        "input: OK\n",
    );
    assert_success(
        sandbox.run(&["check", "-a", "sm3", "--expect", SM3_ABC, "input"]),
        "input: OK\n",
    );
    // The SHA-256 digest of the same input has the same length and does not verify.
    sandbox.write("OTHER", format!("{ABC}  input\n").as_bytes());
    let output = sandbox.run(&["check", "-a", "sm3", "OTHER"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stdout(&output), "input: FAILED\n");
}

#[test]
fn sm3_with_a_parameter_is_a_usage_error() {
    for (args, message) in [
        (
            &["--seed", "0"][..],
            "--seed: sm3 does not support the seed parameter",
        ),
        (
            &["--key", "000102030405060708090a0b0c0d0e0f"][..],
            "--key: sm3 does not support the key parameter",
        ),
        (
            &["--output-length", "32"][..],
            "--output-length: sm3 does not support the output-length parameter",
        ),
    ] {
        let mut full = vec!["hash", "-a", "sm3"];
        full.extend(args);
        full.push("-");
        assert_usage_error(&Sandbox::new().run(&full), message);
    }
}

#[test]
fn sm3_hash_and_check_are_identical_for_every_job_count() {
    let sandbox = Sandbox::new();
    let names = job_inputs(&sandbox);
    let mut args = vec!["hash", "-a", "sm3"];
    args.extend(names.iter().map(String::as_str));
    let output = assert_same_for_every_job_count(&sandbox, &args, b"");
    assert_eq!(output.status.code(), Some(1));
    sandbox.write("sums", &output.stdout);
    let output = assert_same_for_every_job_count(&sandbox, &["check", "-a", "sm3", "sums"], b"");
    assert_eq!(output.status.code(), Some(0));
    assert!(stdout(&output).lines().all(|line| line.ends_with(": OK")));
}

#[test]
fn sm3_one_large_file_is_identical_for_every_job_count() {
    assert_one_large_file_for_every_job_count("sm3", hasher::Algorithm::Sm3);
}

#[test]
fn sm3_benchmark_row() {
    let sandbox = Sandbox::new();
    let output = sandbox.run(&["benchmark", "-a", "sm3", "--size", "1", "--min-time", "0"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty(), "{:?}", output.stderr);
    let text = stdout(&output);
    let (_, table) = text.split_once("\n\n").unwrap();
    let rows: Vec<Vec<&str>> = table.lines().skip(1).map(columns).collect();
    assert_eq!(rows.len(), 1, "{table}");
    let row = &rows[0];
    assert_eq!(row.len(), 7, "{row:?}");
    assert_eq!(row[0], "sm3");
    for cell in &row[1..3] {
        assert!(benchmark_rate(cell) > 0.0, "{row:?}");
    }
    // No back end and no parallel path.
    let simd = if cfg!(feature = "simd") { "-" } else { "n/a" };
    assert_eq!((row[3], row[4], row[5]), (simd, "-", simd), "{row:?}");
}

#[test]
fn sm3_algorithms_describes_a_plain_algorithm() {
    let sandbox = Sandbox::new();
    let details = algorithm_details(&sandbox, "sm3");
    assert_eq!(detail(&details, "name"), "sm3");
    assert_eq!(detail(&details, "aliases"), "-");
    assert_eq!(detail(&details, "class"), "cryptographic");
    assert_eq!(detail(&details, "digest"), "256 bits (32 bytes)");
    assert_eq!(detail(&details, "parameters"), "-");
    assert_eq!(detail(&details, "supports_parallel"), "no");
    assert_eq!(detail(&details, "simd"), simd_detail(&sandbox, "sm3"));
    assert_eq!(
        detail(&details, "simd"),
        if cfg!(feature = "simd") {
            "no"
        } else {
            "not built"
        }
    );
    let example = detail(&details, "example");
    assert_eq!(example, "hasher hash -a sm3 FILE");
    sandbox.write("FILE", b"abc");
    let args = example.split(' ').skip(1).collect::<Vec<_>>();
    assert_success(sandbox.run(&args), &format!("{SM3_ABC}  FILE\n"));
}

// RIPEMD-160. CLI tests use the prefix `ripemd160_`.

/// RIPEMD-160 of `abc`, a test value on the authors' RIPEMD-160 page.
const RIPEMD160_ABC: &str = "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc";
/// RIPEMD-160 of the empty input, a test value on the authors' RIPEMD-160 page.
const RIPEMD160_EMPTY: &str = "9c1185a5c5e9fc54612808977ee8f548b2258d31";

#[test]
fn ripemd160_hashes_files_and_stdin() {
    assert_hashes(
        &["ripemd160", "ripemd-160", "rmd160"],
        b"abc",
        RIPEMD160_ABC,
    );
    assert_hashes(&["ripemd160"], b"", RIPEMD160_EMPTY);
    assert_hashes(
        &["ripemd-160"],
        b"message digest",
        "5d0689ef49d2fae572b881b123a85ffa21595f36",
    );
    assert_hashes(
        &["ripemd-160"],
        &b"1234567890".repeat(8),
        "9b752e45573d4b39f4dbd3323cab82bf63326bfb",
    );
}

#[test]
fn ripemd160_differs_from_sha1() {
    let output = Sandbox::new().pipe(&["hash", "-a", "ripemd160"], b"abc");
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(stdout(&output), format!("{RIPEMD160_ABC}  -\n"));
    assert_ne!(stdout(&output), format!("{SHA1_ABC}  -\n"));
}

#[test]
fn ripemd160_check_verifies_hash_output() {
    let sandbox = Sandbox::new();
    sandbox.write("input", b"abc");
    sandbox.write("empty", b"");
    let digests = sandbox.run(&["hash", "-a", "ripemd-160", "input", "empty"]);
    assert_eq!(digests.status.code(), Some(0));
    assert_eq!(
        stdout(&digests),
        format!("{RIPEMD160_ABC}  input\n{RIPEMD160_EMPTY}  empty\n")
    );
    sandbox.write("SUMS", &digests.stdout);
    assert_success(
        sandbox.run(&["check", "-a", "ripemd160", "SUMS"]),
        "input: OK\nempty: OK\n",
    );
    assert_success(
        sandbox.run(&[
            "hash",
            "-a",
            "ripemd160",
            "--expect",
            RIPEMD160_ABC,
            "input",
        ]),
        "input: OK\n",
    );
    assert_success(
        sandbox.run(&[
            "check",
            "-a",
            "ripemd160",
            "--expect",
            RIPEMD160_ABC,
            "input",
        ]),
        "input: OK\n",
    );
    // The SHA-1 digest of the same input has the same length and does not verify.
    sandbox.write("OTHER", format!("{SHA1_ABC}  input\n").as_bytes());
    let output = sandbox.run(&["check", "-a", "ripemd160", "OTHER"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stdout(&output), "input: FAILED\n");
}

#[test]
fn ripemd160_with_a_parameter_is_a_usage_error() {
    for (args, message) in [
        (
            &["--seed", "0"][..],
            "--seed: ripemd160 does not support the seed parameter",
        ),
        (
            &["--key", "000102030405060708090a0b0c0d0e0f"][..],
            "--key: ripemd160 does not support the key parameter",
        ),
        (
            &["--output-length", "20"][..],
            "--output-length: ripemd160 does not support the output-length parameter",
        ),
    ] {
        let mut full = vec!["hash", "-a", "ripemd160"];
        full.extend(args);
        full.push("-");
        assert_usage_error(&Sandbox::new().run(&full), message);
    }
}

#[test]
fn ripemd160_hash_and_check_are_identical_for_every_job_count() {
    let sandbox = Sandbox::new();
    let names = job_inputs(&sandbox);
    let mut args = vec!["hash", "-a", "ripemd160"];
    args.extend(names.iter().map(String::as_str));
    let output = assert_same_for_every_job_count(&sandbox, &args, b"");
    assert_eq!(output.status.code(), Some(1));
    sandbox.write("sums", &output.stdout);
    let output =
        assert_same_for_every_job_count(&sandbox, &["check", "-a", "ripemd160", "sums"], b"");
    assert_eq!(output.status.code(), Some(0));
    assert!(stdout(&output).lines().all(|line| line.ends_with(": OK")));
}

#[test]
fn ripemd160_one_large_file_is_identical_for_every_job_count() {
    assert_one_large_file_for_every_job_count("ripemd160", hasher::Algorithm::Ripemd160);
}

#[test]
fn ripemd160_benchmark_row() {
    let sandbox = Sandbox::new();
    let output = sandbox.run(&[
        "benchmark",
        "-a",
        "ripemd160",
        "--size",
        "1",
        "--min-time",
        "0",
    ]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty(), "{:?}", output.stderr);
    let text = stdout(&output);
    let (_, table) = text.split_once("\n\n").unwrap();
    let rows: Vec<Vec<&str>> = table.lines().skip(1).map(columns).collect();
    assert_eq!(rows.len(), 1, "{table}");
    let row = &rows[0];
    assert_eq!(row.len(), 7, "{row:?}");
    assert_eq!(row[0], "ripemd160");
    for cell in &row[1..3] {
        assert!(benchmark_rate(cell) > 0.0, "{row:?}");
    }
    // No back end and no parallel path.
    let simd = if cfg!(feature = "simd") { "-" } else { "n/a" };
    assert_eq!((row[3], row[4], row[5]), (simd, "-", simd), "{row:?}");
}

#[test]
fn ripemd160_algorithms_describes_a_plain_algorithm() {
    let sandbox = Sandbox::new();
    let details = algorithm_details(&sandbox, "ripemd160");
    assert_eq!(algorithm_details(&sandbox, "ripemd-160"), details);
    assert_eq!(algorithm_details(&sandbox, "rmd160"), details);
    assert_eq!(detail(&details, "name"), "ripemd160");
    assert_eq!(detail(&details, "aliases"), "ripemd-160, rmd160");
    assert_eq!(detail(&details, "class"), "legacy");
    assert_eq!(detail(&details, "digest"), "160 bits (20 bytes)");
    assert_eq!(detail(&details, "parameters"), "-");
    assert_eq!(detail(&details, "supports_parallel"), "no");
    assert_eq!(detail(&details, "simd"), simd_detail(&sandbox, "ripemd160"));
    assert_eq!(
        detail(&details, "simd"),
        if cfg!(feature = "simd") {
            "no"
        } else {
            "not built"
        }
    );
    let example = detail(&details, "example");
    assert_eq!(example, "hasher hash -a ripemd160 FILE");
    sandbox.write("FILE", b"abc");
    let args = example.split(' ').skip(1).collect::<Vec<_>>();
    assert_success(sandbox.run(&args), &format!("{RIPEMD160_ABC}  FILE\n"));
}

// BLAKE2s-256. CLI tests use the prefix `blake2s256_`, which neither the
// `blake2b512_` nor the `blake3_` filter selects.

/// BLAKE2s-256 of `abc`, from RFC 7693 Appendix B.
const BLAKE2S256_ABC: &str = "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982";
/// BLAKE2s-256 of the empty input, the first unkeyed `blake2s` case of the
/// BLAKE2 reference `blake2-kat.json`.
const BLAKE2S256_EMPTY: &str = "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9";

#[test]
fn blake2s256_hashes_files_and_stdin() {
    assert_hashes(&["blake2s-256", "blake2s256"], b"abc", BLAKE2S256_ABC);
    assert_hashes(&["blake2s256"], b"", BLAKE2S256_EMPTY);
    // Python 3.14.8 hashlib.blake2s, cross-checked with openssl dgst -blake2s256.
    assert_hashes(
        &["blake2s-256"],
        &vec![b'a'; 1_000_000],
        "bec0c0e6cde5b67acb73b81f79a67a4079ae1c60dac9d2661af18e9f8b50dfa5",
    );
}

#[test]
fn blake2s256_bare_blake2s_is_not_an_alias() {
    let sandbox = Sandbox::new();
    sandbox.write("input", b"abc");
    assert_usage_error(
        &sandbox.run(&["hash", "-a", "blake2s", "input"]),
        "invalid value 'blake2s'",
    );
}

#[test]
fn blake2s256_differs_from_sha256_and_blake3() {
    let output = Sandbox::new().pipe(&["hash", "-a", "blake2s-256"], b"abc");
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(stdout(&output), format!("{BLAKE2S256_ABC}  -\n"));
    assert_ne!(stdout(&output), format!("{ABC}  -\n"));
    let blake3 = Sandbox::new().pipe(&["hash", "-a", "blake3"], b"abc");
    assert_eq!(blake3.status.code(), Some(0));
    assert_ne!(stdout(&output), stdout(&blake3));
}

#[test]
fn blake2s256_check_verifies_hash_output() {
    let sandbox = Sandbox::new();
    sandbox.write("input", b"abc");
    sandbox.write("empty", b"");
    let digests = sandbox.run(&["hash", "-a", "blake2s256", "input", "empty"]);
    assert_eq!(digests.status.code(), Some(0));
    assert_eq!(
        stdout(&digests),
        format!("{BLAKE2S256_ABC}  input\n{BLAKE2S256_EMPTY}  empty\n")
    );
    sandbox.write("SUMS", &digests.stdout);
    assert_success(
        sandbox.run(&["check", "-a", "blake2s-256", "SUMS"]),
        "input: OK\nempty: OK\n",
    );
    assert_success(
        sandbox.run(&[
            "hash",
            "-a",
            "blake2s-256",
            "--expect",
            BLAKE2S256_ABC,
            "input",
        ]),
        "input: OK\n",
    );
    // The first 32 bytes of the BLAKE2b-512 digest of the same input have the
    // same length and do not verify.
    sandbox.write(
        "OTHER",
        b"ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1  input\n",
    );
    let output = sandbox.run(&["check", "-a", "blake2s-256", "OTHER"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stdout(&output), "input: FAILED\n");
}

#[test]
fn blake2s256_with_a_parameter_is_a_usage_error() {
    for (args, message) in [
        (
            &["--seed", "0"][..],
            "--seed: blake2s-256 does not support the seed parameter",
        ),
        (
            &["--key", "000102030405060708090a0b0c0d0e0f"][..],
            "--key: blake2s-256 does not support the key parameter",
        ),
        (
            &["--output-length", "32"][..],
            "--output-length: blake2s-256 does not support the output-length parameter",
        ),
    ] {
        for command in ["hash", "check"] {
            let mut full = vec![command, "-a", "blake2s-256"];
            full.extend(args);
            full.push("missing.txt");
            assert_usage_error(&Sandbox::new().run(&full), message);
        }
    }
}

#[test]
fn blake2s256_hash_and_check_are_identical_for_every_job_count() {
    let sandbox = Sandbox::new();
    let names = job_inputs(&sandbox);
    let mut args = vec!["hash", "-a", "blake2s-256"];
    args.extend(names.iter().map(String::as_str));
    let output = assert_same_for_every_job_count(&sandbox, &args, b"");
    assert_eq!(output.status.code(), Some(1));
    sandbox.write("sums", &output.stdout);
    let output =
        assert_same_for_every_job_count(&sandbox, &["check", "-a", "blake2s-256", "sums"], b"");
    assert_eq!(output.status.code(), Some(0));
    assert!(stdout(&output).lines().all(|line| line.ends_with(": OK")));
}

#[test]
fn blake2s256_one_large_file_is_identical_for_every_job_count() {
    assert_one_large_file_for_every_job_count("blake2s-256", hasher::Algorithm::Blake2s256);
}

#[test]
fn blake2s256_benchmark_row() {
    let sandbox = Sandbox::new();
    let output = sandbox.run(&[
        "benchmark",
        "-a",
        "blake2s-256",
        "--size",
        "1",
        "--min-time",
        "0",
    ]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty(), "{:?}", output.stderr);
    let text = stdout(&output);
    let (_, table) = text.split_once("\n\n").unwrap();
    let rows: Vec<Vec<&str>> = table.lines().skip(1).map(columns).collect();
    assert_eq!(rows.len(), 1, "{table}");
    let row = &rows[0];
    assert_eq!(row.len(), 7, "{row:?}");
    assert_eq!(row[0], "blake2s-256");
    for cell in &row[1..3] {
        assert!(benchmark_rate(cell) > 0.0, "{row:?}");
    }
    // No back end and no parallel path.
    let simd = if cfg!(feature = "simd") { "-" } else { "n/a" };
    assert_eq!((row[3], row[4], row[5]), (simd, "-", simd), "{row:?}");
}

#[test]
fn blake2s256_algorithms_describes_a_plain_algorithm() {
    let sandbox = Sandbox::new();
    let details = algorithm_details(&sandbox, "blake2s-256");
    assert_eq!(algorithm_details(&sandbox, "blake2s256"), details);
    assert_eq!(detail(&details, "name"), "blake2s-256");
    assert_eq!(detail(&details, "aliases"), "blake2s256");
    assert_eq!(detail(&details, "class"), "cryptographic");
    assert_eq!(detail(&details, "digest"), "256 bits (32 bytes)");
    assert_eq!(detail(&details, "parameters"), "-");
    assert_eq!(detail(&details, "supports_parallel"), "no");
    assert_eq!(
        detail(&details, "simd"),
        simd_detail(&sandbox, "blake2s-256")
    );
    assert_eq!(
        detail(&details, "simd"),
        if cfg!(feature = "simd") {
            "no"
        } else {
            "not built"
        }
    );
    let example = detail(&details, "example");
    assert_eq!(example, "hasher hash -a blake2s-256 FILE");
    sandbox.write("FILE", b"abc");
    let args = example.split(' ').skip(1).collect::<Vec<_>>();
    assert_success(sandbox.run(&args), &format!("{BLAKE2S256_ABC}  FILE\n"));
}

// MD4. CLI tests use the prefix `md4_`, which the `md5_` filter does not
// select.

/// MD4 of `abc`, from the RFC 1320 appendix A.5 test suite.
const MD4_ABC: &str = "a448017aaf21d8525fc10ae87aa6729d";
/// MD4 of the empty input, from the RFC 1320 appendix A.5 test suite.
const MD4_EMPTY: &str = "31d6cfe0d16ae931b73c59d7e0c089c0";

#[test]
fn md4_hashes_files_and_stdin() {
    assert_hashes(&["md4"], b"abc", MD4_ABC);
    assert_hashes(&["md4"], b"", MD4_EMPTY);
    assert_hashes(
        &["md4"],
        b"message digest",
        "d9130a8164549fe818874806e1c7014b",
    );
    assert_hashes(
        &["md4"],
        &b"1234567890".repeat(8),
        "e33b4ddc9c38f2199c3e7b164fcc0536",
    );
}

#[test]
fn md4_differs_from_md5() {
    let output = Sandbox::new().pipe(&["hash", "-a", "md4"], b"abc");
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(stdout(&output), format!("{MD4_ABC}  -\n"));
    assert_ne!(stdout(&output), format!("{MD5_ABC}  -\n"));
}

#[test]
fn md4_check_verifies_hash_output() {
    let sandbox = Sandbox::new();
    sandbox.write("input", b"abc");
    sandbox.write("empty", b"");
    let digests = sandbox.run(&["hash", "-a", "md4", "input", "empty"]);
    assert_eq!(digests.status.code(), Some(0));
    assert_eq!(
        stdout(&digests),
        format!("{MD4_ABC}  input\n{MD4_EMPTY}  empty\n")
    );
    sandbox.write("SUMS", &digests.stdout);
    assert_success(
        sandbox.run(&["check", "-a", "md4", "SUMS"]),
        "input: OK\nempty: OK\n",
    );
    assert_success(
        sandbox.run(&["hash", "-a", "md4", "--expect", MD4_ABC, "input"]),
        "input: OK\n",
    );
    assert_success(
        sandbox.run(&["check", "-a", "md4", "--expect", MD4_ABC, "input"]),
        "input: OK\n",
    );
    // The MD5 digest of the same input has the same length and does not verify.
    sandbox.write("OTHER", format!("{MD5_ABC}  input\n").as_bytes());
    let output = sandbox.run(&["check", "-a", "md4", "OTHER"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stdout(&output), "input: FAILED\n");
}

#[test]
fn md4_with_a_parameter_is_a_usage_error() {
    for (args, message) in [
        (
            &["--seed", "0"][..],
            "--seed: md4 does not support the seed parameter",
        ),
        (
            &["--key", "000102030405060708090a0b0c0d0e0f"][..],
            "--key: md4 does not support the key parameter",
        ),
        (
            &["--output-length", "16"][..],
            "--output-length: md4 does not support the output-length parameter",
        ),
    ] {
        let mut full = vec!["hash", "-a", "md4"];
        full.extend(args);
        full.push("-");
        assert_usage_error(&Sandbox::new().run(&full), message);
    }
}

#[test]
fn md4_hash_and_check_are_identical_for_every_job_count() {
    let sandbox = Sandbox::new();
    let names = job_inputs(&sandbox);
    let mut args = vec!["hash", "-a", "md4"];
    args.extend(names.iter().map(String::as_str));
    let output = assert_same_for_every_job_count(&sandbox, &args, b"");
    assert_eq!(output.status.code(), Some(1));
    sandbox.write("sums", &output.stdout);
    let output = assert_same_for_every_job_count(&sandbox, &["check", "-a", "md4", "sums"], b"");
    assert_eq!(output.status.code(), Some(0));
    assert!(stdout(&output).lines().all(|line| line.ends_with(": OK")));
}

#[test]
fn md4_one_large_file_is_identical_for_every_job_count() {
    assert_one_large_file_for_every_job_count("md4", hasher::Algorithm::Md4);
}

#[test]
fn md4_benchmark_row() {
    let sandbox = Sandbox::new();
    let output = sandbox.run(&["benchmark", "-a", "md4", "--size", "1", "--min-time", "0"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty(), "{:?}", output.stderr);
    let text = stdout(&output);
    let (_, table) = text.split_once("\n\n").unwrap();
    let rows: Vec<Vec<&str>> = table.lines().skip(1).map(columns).collect();
    assert_eq!(rows.len(), 1, "{table}");
    let row = &rows[0];
    assert_eq!(row.len(), 7, "{row:?}");
    assert_eq!(row[0], "md4");
    for cell in &row[1..3] {
        assert!(benchmark_rate(cell) > 0.0, "{row:?}");
    }
    // No back end and no parallel path.
    let simd = if cfg!(feature = "simd") { "-" } else { "n/a" };
    assert_eq!((row[3], row[4], row[5]), (simd, "-", simd), "{row:?}");
}

#[test]
fn md4_algorithms_describes_a_plain_algorithm() {
    let sandbox = Sandbox::new();
    let details = algorithm_details(&sandbox, "md4");
    assert_eq!(detail(&details, "name"), "md4");
    assert_eq!(detail(&details, "aliases"), "-");
    assert_eq!(detail(&details, "class"), "legacy");
    assert_eq!(detail(&details, "digest"), "128 bits (16 bytes)");
    assert_eq!(detail(&details, "parameters"), "-");
    assert_eq!(detail(&details, "supports_parallel"), "no");
    assert_eq!(detail(&details, "simd"), simd_detail(&sandbox, "md4"));
    assert_eq!(
        detail(&details, "simd"),
        if cfg!(feature = "simd") {
            "no"
        } else {
            "not built"
        }
    );
    let example = detail(&details, "example");
    assert_eq!(example, "hasher hash -a md4 FILE");
    sandbox.write("FILE", b"abc");
    let args = example.split(' ').skip(1).collect::<Vec<_>>();
    assert_success(sandbox.run(&args), &format!("{MD4_ABC}  FILE\n"));
}

// CRC-64/XZ. CLI tests use the prefix `crc64_xz_`, which the `crc64_nvme_`
// filter does not select.

/// CRC-64/XZ of `123456789`, the CRC RevEng catalogue check value.
const CRC64_XZ_CHECK: &str = "995dc9bbdf1939fa";
/// CRC-64/XZ of `abc`, from the golden table of Go's `hash/crc64`.
const CRC64_XZ_ABC: &str = "2cd8094a1a277627";

#[test]
fn crc64_xz_hashes_files_and_stdin() {
    assert_hashes(&["crc64-xz", "crc64xz"], b"123456789", CRC64_XZ_CHECK);
    // Sixteen digits, including leading zeroes.
    assert_hashes(&["crc64-xz"], b"", "0000000000000000");
    assert_hashes(&["crc64xz"], b"abc", CRC64_XZ_ABC);
    // XZ Utils 5.8.4, the CRC-64 check field of an .xz file.
    assert_hashes(&["crc64-xz"], b"message digest", "5dbcc956318a9b6f");
}

#[test]
fn crc64_xz_differs_from_crc64_nvme() {
    let output = Sandbox::new().pipe(&["hash", "-a", "crc64-xz"], b"123456789");
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(stdout(&output), format!("{CRC64_XZ_CHECK}  -\n"));
    assert_ne!(stdout(&output), "ae8b14860a799888  -\n");
}

#[test]
fn crc64_xz_check_verifies_hash_output() {
    let sandbox = Sandbox::new();
    sandbox.write("input", b"123456789");
    sandbox.write("empty", b"");
    let digests = sandbox.run(&["hash", "-a", "crc64xz", "input", "empty"]);
    assert_eq!(digests.status.code(), Some(0));
    assert_eq!(
        stdout(&digests),
        format!("{CRC64_XZ_CHECK}  input\n0000000000000000  empty\n")
    );
    sandbox.write("SUMS", &digests.stdout);
    assert_success(
        sandbox.run(&["check", "-a", "crc64-xz", "SUMS"]),
        "input: OK\nempty: OK\n",
    );
    assert_success(
        sandbox.run(&[
            "hash",
            "-a",
            "crc64-xz",
            "--expect",
            CRC64_XZ_CHECK,
            "input",
        ]),
        "input: OK\n",
    );
    // The CRC-64/NVME value of the same input has the same length and does not verify.
    sandbox.write("OTHER", b"ae8b14860a799888  input\n");
    let output = sandbox.run(&["check", "-a", "crc64-xz", "OTHER"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stdout(&output), "input: FAILED\n");
}

#[test]
fn crc64_xz_with_a_seed_is_a_usage_error() {
    let output = Sandbox::new().run(&["hash", "-a", "crc64-xz", "--seed", "0", "-"]);
    assert_usage_error(
        &output,
        "--seed: crc64-xz does not support the seed parameter",
    );
}

#[cfg(feature = "simd")]
#[test]
fn crc64_xz_simd_output_equals_plain_output() {
    assert_simd_matches_plain("crc64-xz", CRC64_XZ_ABC);
}

#[test]
fn crc64_xz_hash_and_check_are_identical_for_every_job_count() {
    let sandbox = Sandbox::new();
    let names = job_inputs(&sandbox);
    let mut args = vec!["hash", "-a", "crc64-xz"];
    args.extend(names.iter().map(String::as_str));
    let output = assert_same_for_every_job_count(&sandbox, &args, b"");
    assert_eq!(output.status.code(), Some(1));
    sandbox.write("sums", &output.stdout);
    let output =
        assert_same_for_every_job_count(&sandbox, &["check", "-a", "crc64-xz", "sums"], b"");
    assert_eq!(output.status.code(), Some(0));
    assert!(stdout(&output).lines().all(|line| line.ends_with(": OK")));
}

#[test]
fn crc64_xz_one_large_file_is_identical_for_every_job_count() {
    assert_one_large_file_for_every_job_count("crc64-xz", hasher::Algorithm::Crc64Xz);
}

#[test]
fn crc64_xz_benchmark_row() {
    let sandbox = Sandbox::new();
    let output = sandbox.run(&[
        "benchmark",
        "-a",
        "crc64-xz",
        "-j",
        "2",
        "--size",
        "1",
        "--min-time",
        "0",
    ]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty(), "{:?}", output.stderr);
    let text = stdout(&output);
    let (_, table) = text.split_once("\n\n").unwrap();
    let rows: Vec<Vec<&str>> = table.lines().skip(1).map(columns).collect();
    assert_eq!(rows.len(), 1, "{table}");
    let row = &rows[0];
    assert_eq!(row.len(), 7, "{row:?}");
    assert_eq!(row[0], "crc64-xz");
    for cell in [row[1], row[2], row[4]] {
        assert!(benchmark_rate(cell) > 0.0, "{row:?}");
    }
    // A parallel path, and the PMULL back end where the CPU has it.
    if !cfg!(feature = "simd") {
        assert_eq!((row[3], row[5]), ("n/a", "n/a"), "{row:?}");
    } else if hasher::Algorithm::Crc64Xz.accelerated() {
        for cell in [row[3], row[5]] {
            assert!(benchmark_rate(cell) > 0.0, "{row:?}");
        }
    } else {
        assert_eq!((row[3], row[5]), ("-", "-"), "{row:?}");
    }
}

#[test]
fn crc64_xz_algorithms_describes_a_parallel_checksum() {
    let sandbox = Sandbox::new();
    let details = algorithm_details(&sandbox, "crc64-xz");
    assert_eq!(algorithm_details(&sandbox, "crc64xz"), details);
    assert_eq!(detail(&details, "name"), "crc64-xz");
    assert_eq!(detail(&details, "aliases"), "crc64xz");
    assert_eq!(detail(&details, "class"), "checksum");
    assert_eq!(detail(&details, "digest"), "64 bits (8 bytes)");
    assert_eq!(detail(&details, "parameters"), "-");
    assert_eq!(detail(&details, "supports_parallel"), "yes");
    assert_eq!(detail(&details, "simd"), simd_detail(&sandbox, "crc64-xz"));
    assert_eq!(
        detail(&details, "simd"),
        if !cfg!(feature = "simd") {
            "not built"
        } else if hasher::Algorithm::Crc64Xz.accelerated() {
            "yes"
        } else {
            "no"
        }
    );
    // Every Apple-silicon CPU runs the PMULL back end.
    if cfg!(all(
        feature = "simd",
        target_os = "macos",
        target_arch = "aarch64"
    )) {
        assert_eq!(detail(&details, "simd"), "yes");
    }
    let example = detail(&details, "example");
    assert_eq!(example, "hasher hash -a crc64-xz FILE");
    sandbox.write("FILE", b"abc");
    let args = example.split(' ').skip(1).collect::<Vec<_>>();
    assert_success(sandbox.run(&args), &format!("{CRC64_XZ_ABC}  FILE\n"));
}

// Whirlpool. CLI tests use the prefix `whirlpool_`, which no other
// algorithm's filter selects.

/// Whirlpool of `abc`, ISO/IEC 10118-3 example 3 from the reference package.
const WHIRLPOOL_ABC: &str = "4e2448a4c6f486bb16b6562c73b4020bf3043e3a731bce721ae1b303d97e6d4c7181eebdb6c57e277d0e34957114cbd6c797fc9d95d8b582d225292076d4eef5";
/// Whirlpool of the empty input, ISO/IEC 10118-3 example 1.
const WHIRLPOOL_EMPTY: &str = "19fa61d75522a4669b44e39c1d2e1726c530232130d407f89afee0964997f7a73e83be698b288febcf88e3e03c4f0757ea8964e59b63d93708b138cc42a66eb3";

#[test]
fn whirlpool_hashes_files_and_stdin() {
    assert_hashes(&["whirlpool"], b"abc", WHIRLPOOL_ABC);
    assert_hashes(&["whirlpool"], b"", WHIRLPOOL_EMPTY);
    assert_hashes(
        &["whirlpool"],
        b"message digest",
        "378c84a4126e2dc6e56dcc7458377aac838d00032230f53ce1f5700c0ffb4d3b8421557659ef55c106b4b52ac5a4aaa692ed920052838f3362e86dbd37a8903e",
    );
    assert_hashes(
        &["whirlpool"],
        &b"1234567890".repeat(8),
        "466ef18babb0154d25b9d38a6414f5c08784372bccb204d6549c4afadb6014294d5bd8df2a6c44e538cd047b2681a51a2c60481e88c5a20b2c2a80cf3a9a083b",
    );
}

#[test]
fn whirlpool_differs_from_sha512() {
    let output = Sandbox::new().pipe(&["hash", "-a", "whirlpool"], b"abc");
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(stdout(&output), format!("{WHIRLPOOL_ABC}  -\n"));
    assert_ne!(stdout(&output), format!("{SHA512_ABC}  -\n"));
}

#[test]
fn whirlpool_check_verifies_hash_output() {
    let sandbox = Sandbox::new();
    sandbox.write("input", b"abc");
    sandbox.write("empty", b"");
    let digests = sandbox.run(&["hash", "-a", "whirlpool", "input", "empty"]);
    assert_eq!(digests.status.code(), Some(0));
    assert_eq!(
        stdout(&digests),
        format!("{WHIRLPOOL_ABC}  input\n{WHIRLPOOL_EMPTY}  empty\n")
    );
    sandbox.write("SUMS", &digests.stdout);
    assert_success(
        sandbox.run(&["check", "-a", "whirlpool", "SUMS"]),
        "input: OK\nempty: OK\n",
    );
    assert_success(
        sandbox.run(&[
            "hash",
            "-a",
            "whirlpool",
            "--expect",
            WHIRLPOOL_ABC,
            "input",
        ]),
        "input: OK\n",
    );
    assert_success(
        sandbox.run(&[
            "check",
            "-a",
            "whirlpool",
            "--expect",
            WHIRLPOOL_ABC,
            "input",
        ]),
        "input: OK\n",
    );
    // The SHA-512 digest of the same input has the same length and does not verify.
    sandbox.write("OTHER", format!("{SHA512_ABC}  input\n").as_bytes());
    let output = sandbox.run(&["check", "-a", "whirlpool", "OTHER"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stdout(&output), "input: FAILED\n");
}

#[test]
fn whirlpool_with_a_parameter_is_a_usage_error() {
    for (args, message) in [
        (
            &["--seed", "0"][..],
            "--seed: whirlpool does not support the seed parameter",
        ),
        (
            &["--key", "000102030405060708090a0b0c0d0e0f"][..],
            "--key: whirlpool does not support the key parameter",
        ),
        (
            &["--output-length", "64"][..],
            "--output-length: whirlpool does not support the output-length parameter",
        ),
    ] {
        let mut full = vec!["hash", "-a", "whirlpool"];
        full.extend(args);
        full.push("-");
        assert_usage_error(&Sandbox::new().run(&full), message);
    }
}

#[test]
fn whirlpool_hash_and_check_are_identical_for_every_job_count() {
    let sandbox = Sandbox::new();
    let names = job_inputs(&sandbox);
    let mut args = vec!["hash", "-a", "whirlpool"];
    args.extend(names.iter().map(String::as_str));
    let output = assert_same_for_every_job_count(&sandbox, &args, b"");
    assert_eq!(output.status.code(), Some(1));
    sandbox.write("sums", &output.stdout);
    let output =
        assert_same_for_every_job_count(&sandbox, &["check", "-a", "whirlpool", "sums"], b"");
    assert_eq!(output.status.code(), Some(0));
    assert!(stdout(&output).lines().all(|line| line.ends_with(": OK")));
}

#[test]
fn whirlpool_one_large_file_is_identical_for_every_job_count() {
    assert_one_large_file_for_every_job_count("whirlpool", hasher::Algorithm::Whirlpool);
}

#[test]
fn whirlpool_benchmark_row() {
    let sandbox = Sandbox::new();
    let output = sandbox.run(&[
        "benchmark",
        "-a",
        "whirlpool",
        "--size",
        "1",
        "--min-time",
        "0",
    ]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty(), "{:?}", output.stderr);
    let text = stdout(&output);
    let (_, table) = text.split_once("\n\n").unwrap();
    let rows: Vec<Vec<&str>> = table.lines().skip(1).map(columns).collect();
    assert_eq!(rows.len(), 1, "{table}");
    let row = &rows[0];
    assert_eq!(row.len(), 7, "{row:?}");
    assert_eq!(row[0], "whirlpool");
    for cell in &row[1..3] {
        assert!(benchmark_rate(cell) > 0.0, "{row:?}");
    }
    // No back end and no parallel path.
    let simd = if cfg!(feature = "simd") { "-" } else { "n/a" };
    assert_eq!((row[3], row[4], row[5]), (simd, "-", simd), "{row:?}");
}

#[test]
fn whirlpool_algorithms_describes_a_plain_algorithm() {
    let sandbox = Sandbox::new();
    let details = algorithm_details(&sandbox, "whirlpool");
    assert_eq!(detail(&details, "name"), "whirlpool");
    assert_eq!(detail(&details, "aliases"), "-");
    assert_eq!(detail(&details, "class"), "cryptographic");
    assert_eq!(detail(&details, "digest"), "512 bits (64 bytes)");
    assert_eq!(detail(&details, "parameters"), "-");
    assert_eq!(detail(&details, "supports_parallel"), "no");
    assert_eq!(detail(&details, "simd"), simd_detail(&sandbox, "whirlpool"));
    assert_eq!(
        detail(&details, "simd"),
        if cfg!(feature = "simd") {
            "no"
        } else {
            "not built"
        }
    );
    let example = detail(&details, "example");
    assert_eq!(example, "hasher hash -a whirlpool FILE");
    sandbox.write("FILE", b"abc");
    let args = example.split(' ').skip(1).collect::<Vec<_>>();
    assert_success(sandbox.run(&args), &format!("{WHIRLPOOL_ABC}  FILE\n"));
}

// BSD `sum`. CLI tests use the prefix `sum_bsd_`, which no other algorithm's
// filter selects. The values were printed in decimal by the macOS
// `/usr/bin/cksum -o 1` and `/usr/bin/sum`; here they are four hex digits.

/// BSD `sum` of `abc` (`cksum -o 1` prints 16556).
const SUM_BSD_ABC: &str = "40ac";

#[test]
fn sum_bsd_hashes_files_and_stdin() {
    assert_hashes(&["sum-bsd", "bsd", "sumbsd"], b"abc", SUM_BSD_ABC);
    assert_hashes(&["sum-bsd"], b"", "0000");
    // 97: a value below 256 keeps its leading zeroes.
    assert_hashes(&["sum-bsd"], b"a", "0061");
    assert_hashes(&["bsd"], b"123456789", "d16f");
    assert_hashes(&["sum-bsd"], &[0xff; 32], "fffd");
}

#[test]
fn sum_bsd_large_file_matches_the_system_tool() {
    // 3,000,000 bytes of the `i % 251` pattern: `cksum -o 1` and `sum` print
    // 53871 2930, and 53871 is d26f.
    let sandbox = Sandbox::new();
    let input = (0..3_000_000)
        .map(|index| (index % 251) as u8)
        .collect::<Vec<_>>();
    sandbox.write("large.bin", &input);
    assert_success(
        sandbox.run(&["hash", "-a", "sum-bsd", "large.bin"]),
        "d26f  large.bin\n",
    );
}

#[test]
fn sum_bsd_check_verifies_hash_output() {
    let sandbox = Sandbox::new();
    sandbox.write("input", b"abc");
    sandbox.write("empty", b"");
    let digests = sandbox.run(&["hash", "-a", "sum-bsd", "input", "empty"]);
    assert_eq!(digests.status.code(), Some(0));
    assert_eq!(
        stdout(&digests),
        format!("{SUM_BSD_ABC}  input\n0000  empty\n")
    );
    sandbox.write("SUMS", &digests.stdout);
    assert_success(
        sandbox.run(&["check", "-a", "sum-bsd", "SUMS"]),
        "input: OK\nempty: OK\n",
    );
    assert_success(
        sandbox.run(&["hash", "-a", "bsd", "--expect", SUM_BSD_ABC, "input"]),
        "input: OK\n",
    );
    assert_success(
        sandbox.run(&["check", "-a", "sum-bsd", "--expect", SUM_BSD_ABC, "input"]),
        "input: OK\n",
    );
    // The decimal value that `sum` prints is not a digest line.
    sandbox.write("DECIMAL", b"16556  input\n");
    let output = sandbox.run(&["check", "-a", "sum-bsd", "DECIMAL"]);
    assert_eq!(output.status.code(), Some(1));
    // Another four-digit value does not verify.
    sandbox.write("OTHER", b"0126  input\n");
    let output = sandbox.run(&["check", "-a", "sum-bsd", "OTHER"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stdout(&output), "input: FAILED\n");
}

#[test]
fn sum_bsd_with_a_parameter_is_a_usage_error() {
    for (args, message) in [
        (
            &["--seed", "0"][..],
            "--seed: sum-bsd does not support the seed parameter",
        ),
        (
            &["--key", "000102030405060708090a0b0c0d0e0f"][..],
            "--key: sum-bsd does not support the key parameter",
        ),
        (
            &["--output-length", "2"][..],
            "--output-length: sum-bsd does not support the output-length parameter",
        ),
    ] {
        let mut full = vec!["hash", "-a", "sum-bsd"];
        full.extend(args);
        full.push("-");
        assert_usage_error(&Sandbox::new().run(&full), message);
    }
}

#[test]
fn sum_bsd_hash_and_check_are_identical_for_every_job_count() {
    let sandbox = Sandbox::new();
    let names = job_inputs(&sandbox);
    let mut args = vec!["hash", "-a", "sum-bsd"];
    args.extend(names.iter().map(String::as_str));
    let output = assert_same_for_every_job_count(&sandbox, &args, b"");
    assert_eq!(output.status.code(), Some(1));
    sandbox.write("sums", &output.stdout);
    let output =
        assert_same_for_every_job_count(&sandbox, &["check", "-a", "sum-bsd", "sums"], b"");
    assert_eq!(output.status.code(), Some(0));
    assert!(stdout(&output).lines().all(|line| line.ends_with(": OK")));
}

#[test]
fn sum_bsd_one_large_file_is_identical_for_every_job_count() {
    assert_one_large_file_for_every_job_count("sum-bsd", hasher::Algorithm::SumBsd);
}

/// The BSD `sum` has no accelerated back end: `--simd` is accepted and
/// gives the plain output.
#[cfg(feature = "simd")]
#[test]
fn sum_bsd_simd_output_equals_plain_output() {
    assert_simd_matches_plain("sum-bsd", SUM_BSD_ABC);
}

#[test]
fn sum_bsd_benchmark_row() {
    let sandbox = Sandbox::new();
    let output = sandbox.run(&[
        "benchmark",
        "-a",
        "sum-bsd",
        "--size",
        "1",
        "--min-time",
        "0",
    ]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty(), "{:?}", output.stderr);
    let text = stdout(&output);
    let (_, table) = text.split_once("\n\n").unwrap();
    let rows: Vec<Vec<&str>> = table.lines().skip(1).map(columns).collect();
    assert_eq!(rows.len(), 1, "{table}");
    let row = &rows[0];
    assert_eq!(row.len(), 7, "{row:?}");
    assert_eq!(row[0], "sum-bsd");
    for cell in &row[1..3] {
        assert!(benchmark_rate(cell) > 0.0, "{row:?}");
    }
    // No back end and no parallel path.
    let simd = if cfg!(feature = "simd") { "-" } else { "n/a" };
    assert_eq!((row[3], row[4], row[5]), (simd, "-", simd), "{row:?}");
}

#[test]
fn sum_bsd_algorithms_describes_a_plain_algorithm() {
    let sandbox = Sandbox::new();
    let details = algorithm_details(&sandbox, "bsd");
    assert_eq!(detail(&details, "name"), "sum-bsd");
    assert_eq!(detail(&details, "aliases"), "bsd, sumbsd");
    assert_eq!(detail(&details, "class"), "checksum");
    assert_eq!(detail(&details, "digest"), "16 bits (2 bytes)");
    assert_eq!(detail(&details, "parameters"), "-");
    assert_eq!(detail(&details, "supports_parallel"), "no");
    assert_eq!(detail(&details, "simd"), simd_detail(&sandbox, "sum-bsd"));
    assert_eq!(
        detail(&details, "simd"),
        if cfg!(feature = "simd") {
            "no"
        } else {
            "not built"
        }
    );
    let example = detail(&details, "example");
    assert_eq!(example, "hasher hash -a sum-bsd FILE");
    sandbox.write("FILE", b"abc");
    let args = example.split(' ').skip(1).collect::<Vec<_>>();
    assert_success(sandbox.run(&args), &format!("{SUM_BSD_ABC}  FILE\n"));
}

// System V `sum`. CLI tests use the prefix `sum_sysv_`, which no other
// algorithm's filter selects. The values were printed in decimal by the macOS
// `/usr/bin/cksum -o 2`; here they are four hex digits.

/// System V `sum` of `abc` (`cksum -o 2` prints 294).
const SUM_SYSV_ABC: &str = "0126";

#[test]
fn sum_sysv_hashes_files_and_stdin() {
    assert_hashes(&["sum-sysv", "sysv", "sumsysv"], b"abc", SUM_SYSV_ABC);
    assert_hashes(&["sum-sysv"], b"", "0000");
    // 97: a value below 256 keeps its leading zeroes.
    assert_hashes(&["sum-sysv"], b"a", "0061");
    assert_hashes(&["sysv"], b"123456789", "01dd");
    // 257 bytes of 0xff sum to 65535, the largest value.
    assert_hashes(&["sum-sysv"], &[0xff; 257], "ffff");
    assert_hashes(&["sum-sysv"], &[0xff; 32], "1fe0");
}

#[test]
fn sum_sysv_large_file_matches_the_system_tool() {
    // 3,000,000 bytes of the `i % 251` pattern: `cksum -o 2` prints 3858 5860,
    // and 3858 is 0f12.
    let sandbox = Sandbox::new();
    let input = (0..3_000_000)
        .map(|index| (index % 251) as u8)
        .collect::<Vec<_>>();
    sandbox.write("large.bin", &input);
    assert_success(
        sandbox.run(&["hash", "-a", "sum-sysv", "large.bin"]),
        "0f12  large.bin\n",
    );
}

#[test]
fn sum_sysv_check_verifies_hash_output() {
    let sandbox = Sandbox::new();
    sandbox.write("input", b"abc");
    sandbox.write("empty", b"");
    let digests = sandbox.run(&["hash", "-a", "sum-sysv", "input", "empty"]);
    assert_eq!(digests.status.code(), Some(0));
    assert_eq!(
        stdout(&digests),
        format!("{SUM_SYSV_ABC}  input\n0000  empty\n")
    );
    sandbox.write("SUMS", &digests.stdout);
    assert_success(
        sandbox.run(&["check", "-a", "sum-sysv", "SUMS"]),
        "input: OK\nempty: OK\n",
    );
    assert_success(
        sandbox.run(&["hash", "-a", "sysv", "--expect", SUM_SYSV_ABC, "input"]),
        "input: OK\n",
    );
    assert_success(
        sandbox.run(&["check", "-a", "sum-sysv", "--expect", SUM_SYSV_ABC, "input"]),
        "input: OK\n",
    );
    // The decimal value that `sum -s` prints, padded to four digits, is read
    // as hex and does not verify.
    sandbox.write("DECIMAL", b"0294  input\n");
    let output = sandbox.run(&["check", "-a", "sum-sysv", "DECIMAL"]);
    assert_eq!(output.status.code(), Some(1));
    // The BSD `sum` of the same input does not verify.
    sandbox.write("OTHER", b"40ac  input\n");
    let output = sandbox.run(&["check", "-a", "sum-sysv", "OTHER"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stdout(&output), "input: FAILED\n");
}

#[test]
fn sum_sysv_with_a_parameter_is_a_usage_error() {
    for (args, message) in [
        (
            &["--seed", "0"][..],
            "--seed: sum-sysv does not support the seed parameter",
        ),
        (
            &["--key", "000102030405060708090a0b0c0d0e0f"][..],
            "--key: sum-sysv does not support the key parameter",
        ),
        (
            &["--output-length", "2"][..],
            "--output-length: sum-sysv does not support the output-length parameter",
        ),
    ] {
        let mut full = vec!["hash", "-a", "sum-sysv"];
        full.extend(args);
        full.push("-");
        assert_usage_error(&Sandbox::new().run(&full), message);
    }
}

#[test]
fn sum_sysv_hash_and_check_are_identical_for_every_job_count() {
    let sandbox = Sandbox::new();
    let names = job_inputs(&sandbox);
    let mut args = vec!["hash", "-a", "sum-sysv"];
    args.extend(names.iter().map(String::as_str));
    let output = assert_same_for_every_job_count(&sandbox, &args, b"");
    assert_eq!(output.status.code(), Some(1));
    sandbox.write("sums", &output.stdout);
    let output =
        assert_same_for_every_job_count(&sandbox, &["check", "-a", "sum-sysv", "sums"], b"");
    assert_eq!(output.status.code(), Some(0));
    assert!(stdout(&output).lines().all(|line| line.ends_with(": OK")));
}

#[test]
fn sum_sysv_one_large_file_is_identical_for_every_job_count() {
    assert_one_large_file_for_every_job_count("sum-sysv", hasher::Algorithm::SumSysv);
}

/// The System V `sum` has no accelerated back end: `--simd` is accepted and
/// gives the plain output.
#[cfg(feature = "simd")]
#[test]
fn sum_sysv_simd_output_equals_plain_output() {
    assert_simd_matches_plain("sum-sysv", SUM_SYSV_ABC);
}

#[test]
fn sum_sysv_benchmark_row() {
    let sandbox = Sandbox::new();
    let output = sandbox.run(&[
        "benchmark",
        "-a",
        "sum-sysv",
        "--size",
        "1",
        "--min-time",
        "0",
    ]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty(), "{:?}", output.stderr);
    let text = stdout(&output);
    let (_, table) = text.split_once("\n\n").unwrap();
    let rows: Vec<Vec<&str>> = table.lines().skip(1).map(columns).collect();
    assert_eq!(rows.len(), 1, "{table}");
    let row = &rows[0];
    assert_eq!(row.len(), 7, "{row:?}");
    assert_eq!(row[0], "sum-sysv");
    for cell in &row[1..3] {
        assert!(benchmark_rate(cell) > 0.0, "{row:?}");
    }
    // No back end and no parallel path.
    let simd = if cfg!(feature = "simd") { "-" } else { "n/a" };
    assert_eq!((row[3], row[4], row[5]), (simd, "-", simd), "{row:?}");
}

#[test]
fn sum_sysv_algorithms_describes_a_plain_algorithm() {
    let sandbox = Sandbox::new();
    let details = algorithm_details(&sandbox, "sysv");
    assert_eq!(detail(&details, "name"), "sum-sysv");
    assert_eq!(detail(&details, "aliases"), "sysv, sumsysv");
    assert_eq!(detail(&details, "class"), "checksum");
    assert_eq!(detail(&details, "digest"), "16 bits (2 bytes)");
    assert_eq!(detail(&details, "parameters"), "-");
    assert_eq!(detail(&details, "supports_parallel"), "no");
    assert_eq!(detail(&details, "simd"), simd_detail(&sandbox, "sum-sysv"));
    assert_eq!(
        detail(&details, "simd"),
        if cfg!(feature = "simd") {
            "no"
        } else {
            "not built"
        }
    );
    let example = detail(&details, "example");
    assert_eq!(example, "hasher hash -a sum-sysv FILE");
    sandbox.write("FILE", b"abc");
    let args = example.split(' ').skip(1).collect::<Vec<_>>();
    assert_success(sandbox.run(&args), &format!("{SUM_SYSV_ABC}  FILE\n"));
}

// CRC-16/XMODEM. CLI tests use the prefix `crc16_xmodem_`, which no other
// algorithm's filter selects. The values were reproduced with Python's
// `binascii.crc_hqx(data, 0)` and Perl's `Digest::CRC`.

/// The CRC RevEng check value of CRC-16/XMODEM, for `123456789`.
const CRC16_XMODEM_CHECK: &str = "31c3";

/// CRC-16/XMODEM of `abc`.
const CRC16_XMODEM_ABC: &str = "9dd6";

#[test]
fn crc16_xmodem_hashes_files_and_stdin() {
    assert_hashes(
        &["crc16-xmodem", "crc16xmodem"],
        b"123456789",
        CRC16_XMODEM_CHECK,
    );
    assert_hashes(&["crc16-xmodem"], b"", "0000");
    assert_hashes(&["crc16-xmodem"], b"abc", CRC16_XMODEM_ABC);
    // The catalogue's Numerical Recipes codeword: `T` gives 1a71.
    assert_hashes(&["crc16xmodem"], b"T", "1a71");
    assert_hashes(&["crc16-xmodem"], b"message digest", "9ba6");
}

#[test]
fn crc16_xmodem_large_file_matches_an_independent_implementation() {
    // 3,000,000 bytes of the `i % 251` pattern: Python's
    // `binascii.crc_hqx(data, 0)` and Perl's `Digest::CRC` both give 022a.
    let sandbox = Sandbox::new();
    let input = (0..3_000_000)
        .map(|index| (index % 251) as u8)
        .collect::<Vec<_>>();
    sandbox.write("large.bin", &input);
    assert_success(
        sandbox.run(&["hash", "-a", "crc16-xmodem", "large.bin"]),
        "022a  large.bin\n",
    );
}

#[test]
fn crc16_xmodem_check_verifies_hash_output() {
    let sandbox = Sandbox::new();
    sandbox.write("input", b"abc");
    sandbox.write("empty", b"");
    let digests = sandbox.run(&["hash", "-a", "crc16-xmodem", "input", "empty"]);
    assert_eq!(digests.status.code(), Some(0));
    assert_eq!(
        stdout(&digests),
        format!("{CRC16_XMODEM_ABC}  input\n0000  empty\n")
    );
    sandbox.write("SUMS", &digests.stdout);
    assert_success(
        sandbox.run(&["check", "-a", "crc16-xmodem", "SUMS"]),
        "input: OK\nempty: OK\n",
    );
    assert_success(
        sandbox.run(&[
            "hash",
            "-a",
            "crc16xmodem",
            "--expect",
            CRC16_XMODEM_ABC,
            "input",
        ]),
        "input: OK\n",
    );
    assert_success(
        sandbox.run(&[
            "check",
            "-a",
            "crc16-xmodem",
            "--expect",
            CRC16_XMODEM_ABC,
            "input",
        ]),
        "input: OK\n",
    );
    // The two bytes in the other order do not verify.
    sandbox.write("SWAPPED", b"d69d  input\n");
    let output = sandbox.run(&["check", "-a", "crc16-xmodem", "SWAPPED"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stdout(&output), "input: FAILED\n");
    // A CRC-32 line is the wrong length, not a guess at another algorithm.
    sandbox.write("OTHER", b"352441c2  input\n");
    let output = sandbox.run(&["check", "-a", "crc16-xmodem", "OTHER"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "hasher: OTHER:1: wrong digest length for crc16-xmodem: expected 4 hex digits, \
         found 8; select the list's algorithm with -a\n"
    );
}

#[test]
fn crc16_xmodem_with_a_parameter_is_a_usage_error() {
    for (args, message) in [
        (
            &["--seed", "0"][..],
            "--seed: crc16-xmodem does not support the seed parameter",
        ),
        (
            &["--key", "000102030405060708090a0b0c0d0e0f"][..],
            "--key: crc16-xmodem does not support the key parameter",
        ),
        (
            &["--output-length", "2"][..],
            "--output-length: crc16-xmodem does not support the output-length parameter",
        ),
    ] {
        let mut full = vec!["hash", "-a", "crc16-xmodem"];
        full.extend(args);
        full.push("-");
        assert_usage_error(&Sandbox::new().run(&full), message);
    }
}

#[test]
fn crc16_xmodem_hash_and_check_are_identical_for_every_job_count() {
    let sandbox = Sandbox::new();
    let names = job_inputs(&sandbox);
    let mut args = vec!["hash", "-a", "crc16-xmodem"];
    args.extend(names.iter().map(String::as_str));
    let output = assert_same_for_every_job_count(&sandbox, &args, b"");
    assert_eq!(output.status.code(), Some(1));
    sandbox.write("sums", &output.stdout);
    let output =
        assert_same_for_every_job_count(&sandbox, &["check", "-a", "crc16-xmodem", "sums"], b"");
    assert_eq!(output.status.code(), Some(0));
    assert!(stdout(&output).lines().all(|line| line.ends_with(": OK")));
}

#[test]
fn crc16_xmodem_one_large_file_is_identical_for_every_job_count() {
    assert_one_large_file_for_every_job_count("crc16-xmodem", hasher::Algorithm::Crc16Xmodem);
}

/// CRC-16/XMODEM has no accelerated back end: `--simd` is accepted and gives
/// the plain output.
#[cfg(feature = "simd")]
#[test]
fn crc16_xmodem_simd_output_equals_plain_output() {
    assert_simd_matches_plain("crc16-xmodem", CRC16_XMODEM_ABC);
}

#[test]
fn crc16_xmodem_benchmark_row() {
    let sandbox = Sandbox::new();
    let output = sandbox.run(&[
        "benchmark",
        "-a",
        "crc16-xmodem",
        "--size",
        "1",
        "--min-time",
        "0",
    ]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty(), "{:?}", output.stderr);
    let text = stdout(&output);
    let (_, table) = text.split_once("\n\n").unwrap();
    let rows: Vec<Vec<&str>> = table.lines().skip(1).map(columns).collect();
    assert_eq!(rows.len(), 1, "{table}");
    let row = &rows[0];
    assert_eq!(row.len(), 7, "{row:?}");
    assert_eq!(row[0], "crc16-xmodem");
    for cell in &row[1..3] {
        assert!(benchmark_rate(cell) > 0.0, "{row:?}");
    }
    // No back end and no parallel path.
    let simd = if cfg!(feature = "simd") { "-" } else { "n/a" };
    assert_eq!((row[3], row[4], row[5]), (simd, "-", simd), "{row:?}");
}

#[test]
fn crc16_xmodem_algorithms_describes_a_plain_algorithm() {
    let sandbox = Sandbox::new();
    let details = algorithm_details(&sandbox, "crc16xmodem");
    assert_eq!(detail(&details, "name"), "crc16-xmodem");
    assert_eq!(detail(&details, "aliases"), "crc16xmodem");
    assert_eq!(detail(&details, "class"), "checksum");
    assert_eq!(detail(&details, "digest"), "16 bits (2 bytes)");
    assert_eq!(detail(&details, "parameters"), "-");
    assert_eq!(detail(&details, "supports_parallel"), "no");
    assert_eq!(
        detail(&details, "simd"),
        simd_detail(&sandbox, "crc16-xmodem")
    );
    assert_eq!(
        detail(&details, "simd"),
        if cfg!(feature = "simd") {
            "no"
        } else {
            "not built"
        }
    );
    let example = detail(&details, "example");
    assert_eq!(example, "hasher hash -a crc16-xmodem FILE");
    sandbox.write("FILE", b"abc");
    let args = example.split(' ').skip(1).collect::<Vec<_>>();
    assert_success(sandbox.run(&args), &format!("{CRC16_XMODEM_ABC}  FILE\n"));
}

// CRC-16/MODBUS. CLI tests use the prefix `crc16_modbus_`, which no other
// algorithm's filter selects. The values were reproduced with Perl's
// `Digest::CRC` and a project-written bitwise script.

/// The CRC RevEng check value of CRC-16/MODBUS, for `123456789`.
const CRC16_MODBUS_CHECK: &str = "4b37";

/// CRC-16/MODBUS of `abc`.
const CRC16_MODBUS_ABC: &str = "5749";

#[test]
fn crc16_modbus_hashes_files_and_stdin() {
    assert_hashes(
        &["crc16-modbus", "crc16modbus"],
        b"123456789",
        CRC16_MODBUS_CHECK,
    );
    assert_hashes(&["crc16-modbus"], b"", "ffff");
    assert_hashes(&["crc16-modbus"], b"abc", CRC16_MODBUS_ABC);
    // A Modbus RTU request (slave 1, function 3, address 0, 10 registers):
    // printed cdc5, sent on the wire as c5 cd.
    assert_hashes(&["crc16modbus"], &[1, 3, 0, 0, 0, 10], "cdc5");
    assert_hashes(&["crc16-modbus"], b"message digest", "3aef");
}

#[test]
fn crc16_modbus_large_file_matches_an_independent_implementation() {
    // 3,000,000 bytes of the `i % 251` pattern: Perl's `Digest::CRC` and the
    // project-written bitwise script both give 1f45.
    let sandbox = Sandbox::new();
    let input = (0..3_000_000)
        .map(|index| (index % 251) as u8)
        .collect::<Vec<_>>();
    sandbox.write("large.bin", &input);
    assert_success(
        sandbox.run(&["hash", "-a", "crc16-modbus", "large.bin"]),
        "1f45  large.bin\n",
    );
}

#[test]
fn crc16_modbus_check_verifies_hash_output() {
    let sandbox = Sandbox::new();
    sandbox.write("input", b"abc");
    sandbox.write("empty", b"");
    let digests = sandbox.run(&["hash", "-a", "crc16-modbus", "input", "empty"]);
    assert_eq!(digests.status.code(), Some(0));
    assert_eq!(
        stdout(&digests),
        format!("{CRC16_MODBUS_ABC}  input\nffff  empty\n")
    );
    sandbox.write("SUMS", &digests.stdout);
    assert_success(
        sandbox.run(&["check", "-a", "crc16-modbus", "SUMS"]),
        "input: OK\nempty: OK\n",
    );
    assert_success(
        sandbox.run(&[
            "hash",
            "-a",
            "crc16modbus",
            "--expect",
            CRC16_MODBUS_ABC,
            "input",
        ]),
        "input: OK\n",
    );
    assert_success(
        sandbox.run(&[
            "check",
            "-a",
            "crc16-modbus",
            "--expect",
            CRC16_MODBUS_ABC,
            "input",
        ]),
        "input: OK\n",
    );
    // The two bytes in wire order (low byte first) do not verify.
    sandbox.write("SWAPPED", b"4957  input\n");
    let output = sandbox.run(&["check", "-a", "crc16-modbus", "SWAPPED"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stdout(&output), "input: FAILED\n");
    // A CRC-32 line is the wrong length, not a guess at another algorithm.
    sandbox.write("OTHER", b"352441c2  input\n");
    let output = sandbox.run(&["check", "-a", "crc16-modbus", "OTHER"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "hasher: OTHER:1: wrong digest length for crc16-modbus: expected 4 hex digits, \
         found 8; select the list's algorithm with -a\n"
    );
}

#[test]
fn crc16_modbus_with_a_parameter_is_a_usage_error() {
    for (args, message) in [
        (
            &["--seed", "0"][..],
            "--seed: crc16-modbus does not support the seed parameter",
        ),
        (
            &["--key", "000102030405060708090a0b0c0d0e0f"][..],
            "--key: crc16-modbus does not support the key parameter",
        ),
        (
            &["--output-length", "2"][..],
            "--output-length: crc16-modbus does not support the output-length parameter",
        ),
    ] {
        let mut full = vec!["hash", "-a", "crc16-modbus"];
        full.extend(args);
        full.push("-");
        assert_usage_error(&Sandbox::new().run(&full), message);
    }
}

#[test]
fn crc16_modbus_hash_and_check_are_identical_for_every_job_count() {
    let sandbox = Sandbox::new();
    let names = job_inputs(&sandbox);
    let mut args = vec!["hash", "-a", "crc16-modbus"];
    args.extend(names.iter().map(String::as_str));
    let output = assert_same_for_every_job_count(&sandbox, &args, b"");
    assert_eq!(output.status.code(), Some(1));
    sandbox.write("sums", &output.stdout);
    let output =
        assert_same_for_every_job_count(&sandbox, &["check", "-a", "crc16-modbus", "sums"], b"");
    assert_eq!(output.status.code(), Some(0));
    assert!(stdout(&output).lines().all(|line| line.ends_with(": OK")));
}

#[test]
fn crc16_modbus_one_large_file_is_identical_for_every_job_count() {
    assert_one_large_file_for_every_job_count("crc16-modbus", hasher::Algorithm::Crc16Modbus);
}

/// CRC-16/MODBUS has no accelerated back end: `--simd` is accepted and gives
/// the plain output.
#[cfg(feature = "simd")]
#[test]
fn crc16_modbus_simd_output_equals_plain_output() {
    assert_simd_matches_plain("crc16-modbus", CRC16_MODBUS_ABC);
}

#[test]
fn crc16_modbus_benchmark_row() {
    let sandbox = Sandbox::new();
    let output = sandbox.run(&[
        "benchmark",
        "-a",
        "crc16-modbus",
        "--size",
        "1",
        "--min-time",
        "0",
    ]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty(), "{:?}", output.stderr);
    let text = stdout(&output);
    let (_, table) = text.split_once("\n\n").unwrap();
    let rows: Vec<Vec<&str>> = table.lines().skip(1).map(columns).collect();
    assert_eq!(rows.len(), 1, "{table}");
    let row = &rows[0];
    assert_eq!(row.len(), 7, "{row:?}");
    assert_eq!(row[0], "crc16-modbus");
    for cell in &row[1..3] {
        assert!(benchmark_rate(cell) > 0.0, "{row:?}");
    }
    // No back end and no parallel path.
    let simd = if cfg!(feature = "simd") { "-" } else { "n/a" };
    assert_eq!((row[3], row[4], row[5]), (simd, "-", simd), "{row:?}");
}

#[test]
fn crc16_modbus_algorithms_describes_a_plain_algorithm() {
    let sandbox = Sandbox::new();
    let details = algorithm_details(&sandbox, "crc16modbus");
    assert_eq!(detail(&details, "name"), "crc16-modbus");
    assert_eq!(detail(&details, "aliases"), "crc16modbus");
    assert_eq!(detail(&details, "class"), "checksum");
    assert_eq!(detail(&details, "digest"), "16 bits (2 bytes)");
    assert_eq!(detail(&details, "parameters"), "-");
    assert_eq!(detail(&details, "supports_parallel"), "no");
    assert_eq!(
        detail(&details, "simd"),
        simd_detail(&sandbox, "crc16-modbus")
    );
    assert_eq!(
        detail(&details, "simd"),
        if cfg!(feature = "simd") {
            "no"
        } else {
            "not built"
        }
    );
    let example = detail(&details, "example");
    assert_eq!(example, "hasher hash -a crc16-modbus FILE");
    sandbox.write("FILE", b"abc");
    let args = example.split(' ').skip(1).collect::<Vec<_>>();
    assert_success(sandbox.run(&args), &format!("{CRC16_MODBUS_ABC}  FILE\n"));
}

// MurmurHash2. CLI tests use the prefix `murmur2_`, which the `murmur3_`
// filters do not select. Values from Apache Commons Codec `MurmurHash2.hash32`
// and Kafka's `UtilsTest.testMurmur2`.

/// MurmurHash2 of `abc` with seed 0: the integer 0x13577c9b, printed as its
/// little-endian bytes.
const MURMUR2_ABC: &str = "9b7c5713";
/// Of `abc` with Kafka's seed 0x9747b28c (2538058380): Kafka's
/// `Utils.murmur2` value 479470107 (0x1c94221b), byte-reversed.
const MURMUR2_ABC_SEEDED: &str = "1b22941c";
const MURMUR2_SEED_DECIMAL: &str = "2538058380";
const MURMUR2_SEED_HEX: &str = "0x9747b28c";

#[test]
fn murmur2_hashes_files_and_stdin() {
    assert_hashes(&["murmur2", "murmurhash2"], b"abc", MURMUR2_ABC);
    assert_hashes(&["murmur2"], b"", "00000000");
    assert_hashes(&["murmurhash2"], b"hello", "cb2961e5");
    assert_hashes(&["murmur2"], b"123456789", "6701cbdc");
}

#[test]
fn murmur2_other_murmur_names_are_not_aliases() {
    let sandbox = Sandbox::new();
    sandbox.write("input", b"abc");
    for name in ["murmur", "mmh2", "murmur2a", "murmur64a", "murmurhash2a"] {
        assert_usage_error(
            &sandbox.run(&["hash", "-a", name, "input"]),
            &format!("invalid value '{name}'"),
        );
    }
}

#[test]
fn murmur2_prints_the_result_little_endian() {
    let output = Sandbox::new().pipe(
        &["hash", "-a", "murmur2", "--seed", MURMUR2_SEED_HEX],
        b"21",
    );
    let hex = stdout(&output);
    let hex = hex.strip_suffix("  -\n").unwrap();
    let bytes: [u8; 4] = (0..4)
        .map(|index| u8::from_str_radix(&hex[2 * index..2 * index + 2], 16).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    // Kafka's `UtilsTest.testMurmur2` value for "21".
    assert_eq!(i32::from_le_bytes(bytes), -973_932_308);
    assert_eq!(hex, "ecf8f2c5");
}

#[test]
fn murmur2_seed_in_decimal_and_hex() {
    let sandbox = Sandbox::new();
    sandbox.write("abc.txt", b"abc");
    for name in ["murmur2", "murmurhash2"] {
        for seed in [
            MURMUR2_SEED_DECIMAL,
            MURMUR2_SEED_HEX,
            "0x9747B28C",
            "0x000000009747b28c",
        ] {
            assert_success(
                sandbox.run(&["hash", "-a", name, "--seed", seed, "abc.txt"]),
                &format!("{MURMUR2_ABC_SEEDED}  abc.txt\n"),
            );
            assert_success(
                sandbox.pipe(&["hash", "--seed", seed, "-a", name], b"abc"),
                &format!("{MURMUR2_ABC_SEEDED}  -\n"),
            );
        }
    }
    assert_success(
        sandbox.pipe(&["hash", "-a", "murmur2", "--seed", "1"], b""),
        "365ed15b  -\n",
    );
    for seed in ["4294967295", "0xffffffff", "0xFFFFFFFF"] {
        assert_success(
            sandbox.pipe(&["hash", "-a", "murmur2", "--seed", seed], b""),
            "b06659b3  -\n",
        );
    }
}

#[test]
fn murmur2_seed_0_is_the_default() {
    assert_seed_zero_is_the_default("murmur2", MURMUR2_ABC_SEEDED);
}

#[test]
fn murmur2_seed_above_32_bits_is_a_usage_error_before_reading_input() {
    let sandbox = Sandbox::new();
    sandbox.write("abc.txt", b"abc");
    for (seed, value) in [
        ("4294967296", "4294967296"),
        ("0x100000000", "4294967296"),
        ("18446744073709551615", "18446744073709551615"),
    ] {
        // A missing file would fail with status 1 if any input were opened.
        for args in [
            &["hash", "-a", "murmur2", "--seed", seed, "missing.txt"][..],
            &[
                "check",
                "-a",
                "murmurhash2",
                "--seed",
                seed,
                "--expect",
                MURMUR2_ABC,
                "abc.txt",
            ][..],
            &["check", "-a", "murmur2", "--seed", seed, "missing.sums"][..],
            &["hash", "-a", "murmur2", "--seed", seed][..],
        ] {
            let output = sandbox.pipe(args, b"abc");
            assert_usage_error(
                &output,
                &format!("--seed: murmur2 takes a seed of at most 4294967295, not {value}"),
            );
            assert!(output.stdout.is_empty(), "{args:?}");
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(!stderr.contains("missing"), "{stderr}");
        }
    }
}

#[test]
fn murmur2_check_uses_the_seed() {
    let sandbox = Sandbox::new();
    sandbox.write("abc.txt", b"abc");
    sandbox.write("long.bin", &[7; 1000]);
    let sums = sandbox.run(&[
        "hash",
        "-a",
        "murmur2",
        "--seed",
        MURMUR2_SEED_HEX,
        "abc.txt",
        "long.bin",
    ]);
    assert_eq!(sums.status.code(), Some(0));
    assert!(
        stdout(&sums).starts_with(&format!("{MURMUR2_ABC_SEEDED}  abc.txt\n")),
        "{sums:?}"
    );
    sandbox.write("sums", &sums.stdout);
    assert_success(
        sandbox.run(&[
            "check",
            "-a",
            "murmur2",
            "--seed",
            MURMUR2_SEED_DECIMAL,
            "sums",
        ]),
        "abc.txt: OK\nlong.bin: OK\n",
    );
    for args in [
        &["check", "-a", "murmur2", "sums"][..],
        &["check", "-a", "murmurhash2", "--seed", "0x9747b28d", "sums"][..],
    ] {
        let output = sandbox.run(args);
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        assert_eq!(
            output.stdout, b"abc.txt: FAILED\nlong.bin: FAILED\n",
            "{args:?}"
        );
    }
    assert_success(
        sandbox.pipe(
            &[
                "check",
                "-a",
                "murmur2",
                "--seed",
                MURMUR2_SEED_HEX,
                "--expect",
                MURMUR2_ABC_SEEDED,
                "-",
            ],
            b"abc",
        ),
        "-: OK\n",
    );
}

#[test]
fn murmur2_with_a_key_or_output_length_is_a_usage_error() {
    let sandbox = Sandbox::new();
    let output = sandbox.pipe(&["hash", "-a", "murmur2", "--key", SIPHASH_KEY], b"abc");
    assert_usage_error(&output, "--key: murmur2 does not support the key parameter");
    let output = sandbox.pipe(&["hash", "-a", "murmur2", "--output-length", "4"], b"abc");
    assert_usage_error(
        &output,
        "--output-length: murmur2 does not support the output-length parameter",
    );
}

#[test]
fn murmur2_large_file_matches_commons_codec() {
    // 3,000,000 bytes of the `i % 251` pattern, from Apache Commons Codec
    // `MurmurHash2.hash32(data, length, 0)`, byte-reversed.
    let sandbox = Sandbox::new();
    let input = (0..3_000_000)
        .map(|index| (index % 251) as u8)
        .collect::<Vec<_>>();
    sandbox.write("large.bin", &input);
    assert_success(
        sandbox.run(&["hash", "-a", "murmur2", "large.bin"]),
        "a60f4917  large.bin\n",
    );
    assert_success(
        sandbox.pipe(&["hash", "-a", "murmur2"], &input),
        "a60f4917  -\n",
    );
}

#[test]
fn murmur2_hash_and_check_are_identical_for_every_job_count() {
    let sandbox = Sandbox::new();
    let names = job_inputs(&sandbox);
    for seed in [None, Some("0xFFFFFFFF")] {
        let mut args = vec!["hash", "-a", "murmur2"];
        let mut check = vec!["check", "-a", "murmur2"];
        if let Some(seed) = seed {
            args.extend(["--seed", seed]);
            check.extend(["--seed", seed]);
        }
        args.extend(names.iter().map(String::as_str));
        let output = assert_same_for_every_job_count(&sandbox, &args, b"");
        assert_eq!(output.status.code(), Some(1));
        sandbox.write("sums", &output.stdout);
        check.push("sums");
        let output = assert_same_for_every_job_count(&sandbox, &check, b"");
        assert_eq!(output.status.code(), Some(0), "{seed:?}");
        assert!(stdout(&output).lines().all(|line| line.ends_with(": OK")));
    }
}

#[test]
fn murmur2_one_large_file_is_identical_for_every_job_count() {
    assert_one_large_file_for_every_job_count("murmur2", hasher::Algorithm::Murmur2);
}

#[test]
fn murmur2_benchmark_row() {
    let sandbox = Sandbox::new();
    let output = sandbox.run(&[
        "benchmark",
        "-a",
        "murmur2",
        "--size",
        "1",
        "--min-time",
        "0",
    ]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty(), "{:?}", output.stderr);
    let text = stdout(&output);
    let (_, table) = text.split_once("\n\n").unwrap();
    let rows: Vec<Vec<&str>> = table.lines().skip(1).map(columns).collect();
    assert_eq!(rows.len(), 1, "{table}");
    let row = &rows[0];
    assert_eq!(row.len(), 7, "{row:?}");
    assert_eq!(row[0], "murmur2");
    for cell in &row[1..3] {
        assert!(benchmark_rate(cell) > 0.0, "{row:?}");
    }
    // No accelerated back end and no parallel path.
    let simd = if cfg!(feature = "simd") { "-" } else { "n/a" };
    assert_eq!((row[3], row[4], row[5]), (simd, "-", simd), "{row:?}");
}

#[test]
fn murmur2_algorithms_describes_the_32_bit_seed() {
    let sandbox = Sandbox::new();
    let details = algorithm_details(&sandbox, "murmurhash2");
    assert_eq!(algorithm_details(&sandbox, "murmur2"), details);
    assert_eq!(detail(&details, "name"), "murmur2");
    assert_eq!(detail(&details, "aliases"), "murmurhash2");
    assert_eq!(detail(&details, "class"), "non-cryptographic");
    assert_eq!(detail(&details, "digest"), "32 bits (4 bytes)");
    assert_eq!(detail(&details, "parameters"), "seed");
    assert_eq!(
        detail(&details, "seed"),
        "--seed N, an unsigned 32-bit integer in decimal or after 0x in hex, \
         0 to 4294967295 (0xffffffff); default 0"
    );
    assert_eq!(detail(&details, "supports_parallel"), "no");
    let example = detail(&details, "example");
    assert_eq!(example, "hasher hash -a murmur2 --seed 42 FILE");
    // The example runs as printed, with FILE filled in.
    sandbox.write("FILE", b"abc");
    let args = example.split(' ').skip(1).collect::<Vec<_>>();
    assert_success(sandbox.run(&args), "00140dda  FILE\n");
}

// CityHash64. CLI tests use the prefix `cityhash64_`. Values from the Kotlin
// compiler's CityHash64 port, which reproduces CityHash's own test table.

/// CityHash64 of `abc`: the integer 0x24a5b3a074e7f369, printed big-endian.
const CITYHASH64_ABC: &str = "24a5b3a074e7f369";

#[test]
fn cityhash64_hashes_files_and_stdin() {
    assert_hashes(&["cityhash64", "city64"], b"abc", CITYHASH64_ABC);
    assert_hashes(&["cityhash64"], b"", "9ae16a3b2f90404f");
    assert_hashes(&["city64"], b"hello", "b48be5a931380ce8");
    assert_hashes(&["cityhash64"], b"123456789", "6290b5b99f49dc6a");
}

#[test]
fn cityhash64_other_city_names_are_not_aliases() {
    let sandbox = Sandbox::new();
    sandbox.write("input", b"abc");
    for name in ["city", "cityhash", "cityhash32", "cityhash128", "city-64"] {
        assert_usage_error(
            &sandbox.run(&["hash", "-a", name, "input"]),
            &format!("invalid value '{name}'"),
        );
    }
}

/// `CityHash64WithSeed` of `abc` with seed 0x9E3779B185EBCA8D and with seed
/// 0: `HashLen16(CityHash64("abc") - k2, seed)` computed from the reference's
/// formula, not an independent value (the independent seeded values are the
/// `city-test.cc` column in the library's `public_cityhash64.rs`, and
/// `CITYHASH64_EMPTY_SEED_1234567` below).
const CITYHASH64_ABC_SEEDED: &str = "fdd128b241186a7f";
const CITYHASH64_ABC_SEED_ZERO: &str = "56848711f2055db1";
/// The first row of `city-test.cc`: `CityHash64WithSeed` of the empty input
/// with `kSeed0` = 1234567.
const CITYHASH64_EMPTY_SEED_1234567: &str = "75106db890237a4a";

#[test]
fn cityhash64_seed_selects_cityhash64_with_seed() {
    assert_seeded_hashes("cityhash64", CITYHASH64_ABC_SEEDED);
    assert_seeded_hashes("city64", CITYHASH64_ABC_SEEDED);
    let sandbox = Sandbox::new();
    assert_success(
        sandbox.pipe(&["hash", "-a", "cityhash64", "--seed", "1234567"], b""),
        &format!("{CITYHASH64_EMPTY_SEED_1234567}  -\n"),
    );
    // Without --seed the output is the unseeded CityHash64.
    assert_success(
        sandbox.pipe(&["hash", "-a", "cityhash64"], b"abc"),
        &format!("{CITYHASH64_ABC}  -\n"),
    );
    // Seed 0 is a seed: CityHash64WithSeed(s, len, 0), not CityHash64.
    for seed in ["0", "0x0"] {
        assert_success(
            sandbox.pipe(&["hash", "-a", "cityhash64", "--seed", seed], b"abc"),
            &format!("{CITYHASH64_ABC_SEED_ZERO}  -\n"),
        );
    }
    assert_ne!(CITYHASH64_ABC_SEED_ZERO, CITYHASH64_ABC);
    assert_success(
        sandbox.pipe(
            &["hash", "-a", "cityhash64", "--seed", "18446744073709551615"],
            b"abc",
        ),
        // Derived from the formula, as CITYHASH64_ABC_SEEDED.
        "774f109c6679e4ff  -\n",
    );
}

#[test]
fn cityhash64_seeded_check_and_expect() {
    assert_seeded_check("cityhash64");
    assert_seeded_expect("cityhash64", CITYHASH64_ABC_SEEDED);
}

#[test]
fn cityhash64_key_or_output_length_is_a_usage_error() {
    let sandbox = Sandbox::new();
    for (option, value, message) in [
        (
            "--key",
            SIPHASH_KEY,
            "--key: cityhash64 does not support the key parameter",
        ),
        (
            "--output-length",
            "8",
            "--output-length: cityhash64 does not support the output-length parameter",
        ),
    ] {
        let output = sandbox.pipe(&["hash", "-a", "cityhash64", option, value], b"abc");
        assert_usage_error(&output, message);
    }
}

#[test]
fn cityhash64_large_file_matches_the_kotlin_port() {
    // 3,000,000 bytes of the `i % 251` pattern, from the Kotlin compiler's
    // `CityHashKt.cityHash64`.
    let sandbox = Sandbox::new();
    let input = (0..3_000_000)
        .map(|index| (index % 251) as u8)
        .collect::<Vec<_>>();
    sandbox.write("large.bin", &input);
    assert_success(
        sandbox.run(&["hash", "-a", "cityhash64", "large.bin"]),
        "21c783c506cc1081  large.bin\n",
    );
    assert_success(
        sandbox.pipe(&["hash", "-a", "cityhash64"], &input),
        "21c783c506cc1081  -\n",
    );
}

#[test]
fn cityhash64_check_verifies_hash_output() {
    let sandbox = Sandbox::new();
    sandbox.write("abc.txt", b"abc");
    sandbox.write("long.bin", &[7; 1000]);
    let sums = sandbox.run(&["hash", "-a", "cityhash64", "abc.txt", "long.bin"]);
    assert_eq!(sums.status.code(), Some(0));
    assert!(
        stdout(&sums).starts_with(&format!("{CITYHASH64_ABC}  abc.txt\n")),
        "{sums:?}"
    );
    sandbox.write("sums", &sums.stdout);
    assert_success(
        sandbox.run(&["check", "-a", "city64", "sums"]),
        "abc.txt: OK\nlong.bin: OK\n",
    );
    assert_success(
        sandbox.pipe(
            &["check", "-a", "cityhash64", "--expect", CITYHASH64_ABC, "-"],
            b"abc",
        ),
        "-: OK\n",
    );
}

#[test]
fn cityhash64_hash_and_check_are_identical_for_every_job_count() {
    let sandbox = Sandbox::new();
    let names = job_inputs(&sandbox);
    let mut args = vec!["hash", "-a", "cityhash64"];
    args.extend(names.iter().map(String::as_str));
    let output = assert_same_for_every_job_count(&sandbox, &args, b"");
    assert_eq!(output.status.code(), Some(1));
    sandbox.write("sums", &output.stdout);
    let output =
        assert_same_for_every_job_count(&sandbox, &["check", "-a", "cityhash64", "sums"], b"");
    assert_eq!(output.status.code(), Some(0));
    assert!(stdout(&output).lines().all(|line| line.ends_with(": OK")));
}

#[test]
fn cityhash64_one_large_file_is_identical_for_every_job_count() {
    assert_one_large_file_for_every_job_count("cityhash64", hasher::Algorithm::CityHash64);
}

#[test]
fn cityhash64_benchmark_row() {
    let sandbox = Sandbox::new();
    let output = sandbox.run(&[
        "benchmark",
        "-a",
        "cityhash64",
        "--size",
        "1",
        "--min-time",
        "0",
    ]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty(), "{:?}", output.stderr);
    let text = stdout(&output);
    let (_, table) = text.split_once("\n\n").unwrap();
    let rows: Vec<Vec<&str>> = table.lines().skip(1).map(columns).collect();
    assert_eq!(rows.len(), 1, "{table}");
    let row = &rows[0];
    assert_eq!(row.len(), 7, "{row:?}");
    assert_eq!(row[0], "cityhash64");
    for cell in &row[1..3] {
        assert!(benchmark_rate(cell) > 0.0, "{row:?}");
    }
    // No accelerated back end and no parallel path.
    let simd = if cfg!(feature = "simd") { "-" } else { "n/a" };
    assert_eq!((row[3], row[4], row[5]), (simd, "-", simd), "{row:?}");
}

#[test]
fn cityhash64_algorithms_describes_the_seed() {
    let sandbox = Sandbox::new();
    let details = algorithm_details(&sandbox, "city64");
    assert_eq!(algorithm_details(&sandbox, "cityhash64"), details);
    assert_eq!(detail(&details, "name"), "cityhash64");
    assert_eq!(detail(&details, "aliases"), "city64");
    assert_eq!(detail(&details, "class"), "non-cryptographic");
    assert_eq!(detail(&details, "digest"), "64 bits (8 bytes)");
    assert_eq!(detail(&details, "parameters"), "seed, seed0");
    assert_eq!(
        detail(&details, "seed"),
        "--seed N, an unsigned 64-bit integer in decimal or after 0x in hex, \
         0 to 18446744073709551615 (0xffffffffffffffff); no default: without --seed \
         the unseeded function, with one (0 included) the seeded function, so seed 0 \
         gives another digest"
    );
    assert_eq!(
        detail(&details, "seed0"),
        "--seed0 N, an unsigned 64-bit integer in decimal or after 0x in hex, \
         0 to 18446744073709551615 (0xffffffffffffffff); only together with --seed, \
         which is then the second seed of the two-seed function; no default: without \
         --seed0 the one-seed function, which equals --seed0 0x9ae16a3b2f90404f"
    );
    assert_eq!(detail(&details, "supports_parallel"), "no");
    let example = detail(&details, "example");
    assert_eq!(
        example,
        "hasher hash -a cityhash64 --seed 42 --seed0 7 FILE"
    );
    sandbox.write("FILE", b"abc");
    let args = example.split(' ').skip(1).collect::<Vec<_>>();
    // CityHash64WithSeeds("abc", 7, 42), derived from the formula.
    assert_success(sandbox.run(&args), "8a45f26d5656bac7  FILE\n");
}

/// `CityHash64WithSeeds("abc", seed0 7, seed1 5)` =
/// `HashLen16(CityHash64("abc") - 7, 5)`, derived from the reference's
/// formula; the independent two-seed values are the `city-test.cc` column in
/// the library's `public_cityhash64.rs`, and
/// `CITYHASH64_EMPTY_SEEDS_1234567_K0` below.
const CITYHASH64_ABC_SEEDS_7_5: &str = "13cfa3218b472985";
/// The first row of `city-test.cc`: `CityHash64WithSeeds` of the empty input
/// with `kSeed0` = 1234567 and `kSeed1` = k0.
const CITYHASH64_EMPTY_SEEDS_1234567_K0: &str = "3feac5f636039766";

#[test]
fn cityhash64_seed0_selects_cityhash64_with_seeds() {
    let sandbox = Sandbox::new();
    sandbox.write("abc.txt", b"abc");
    for (seed, seed0) in [("5", "7"), ("0x5", "0x7")] {
        for name in ["cityhash64", "city64"] {
            let args = ["hash", "-a", name, "--seed", seed, "--seed0", seed0];
            let mut with_file = args.to_vec();
            with_file.push("abc.txt");
            assert_success(
                sandbox.run(&with_file),
                &format!("{CITYHASH64_ABC_SEEDS_7_5}  abc.txt\n"),
            );
            assert_success(
                sandbox.pipe(&args, b"abc"),
                &format!("{CITYHASH64_ABC_SEEDS_7_5}  -\n"),
            );
        }
    }
    // The option order does not matter.
    assert_success(
        sandbox.pipe(
            &["hash", "--seed0", "7", "-a", "cityhash64", "--seed", "5"],
            b"abc",
        ),
        &format!("{CITYHASH64_ABC_SEEDS_7_5}  -\n"),
    );
    assert_success(
        sandbox.pipe(
            &[
                "hash",
                "-a",
                "cityhash64",
                "--seed0",
                "1234567",
                "--seed",
                "0xc3a5c85c97cb3127",
            ],
            b"",
        ),
        &format!("{CITYHASH64_EMPTY_SEEDS_1234567_K0}  -\n"),
    );
    // --seed0 k2 is the one-seed function.
    assert_success(
        sandbox.pipe(
            &[
                "hash",
                "-a",
                "cityhash64",
                "--seed",
                "0x9E3779B185EBCA8D",
                "--seed0",
                "0x9ae16a3b2f90404f",
            ],
            b"abc",
        ),
        &format!("{CITYHASH64_ABC_SEEDED}  -\n"),
    );
    assert_usage_error(
        &sandbox.pipe(
            &[
                "hash",
                "-a",
                "cityhash64",
                "--seed",
                "5",
                "--seed0",
                "18446744073709551616",
            ],
            b"abc",
        ),
        "invalid value '18446744073709551616' for '--seed0 <N>'",
    );
}

#[test]
fn cityhash64_seed0_check_and_expect() {
    let sandbox = Sandbox::new();
    sandbox.write("abc.txt", b"abc");
    sandbox.write("long.bin", &[7; 1000]);
    let seeds = ["--seed", "5", "--seed0", "7"];
    let mut args = vec!["hash", "-a", "cityhash64"];
    args.extend(seeds);
    args.extend(["abc.txt", "long.bin"]);
    let sums = sandbox.run(&args);
    assert_eq!(sums.status.code(), Some(0), "{sums:?}");
    assert!(
        stdout(&sums).starts_with(&format!("{CITYHASH64_ABC_SEEDS_7_5}  abc.txt\n")),
        "{sums:?}"
    );
    sandbox.write("sums", &sums.stdout);
    let mut check = vec!["check", "-a", "cityhash64"];
    check.extend(seeds);
    check.push("sums");
    assert_success(sandbox.run(&check), "abc.txt: OK\nlong.bin: OK\n");
    // The seeds are not in the digest line: other seeds, the seed alone or no
    // seed fail.
    for other in [
        &["--seed", "5", "--seed0", "8"][..],
        &["--seed", "6", "--seed0", "7"][..],
        &["--seed", "5"][..],
        &[][..],
    ] {
        let mut check = vec!["check", "-a", "cityhash64"];
        check.extend(other);
        check.push("sums");
        let output = sandbox.run(&check);
        assert_eq!(output.status.code(), Some(1), "{other:?}");
        assert_eq!(
            stdout(&output),
            "abc.txt: FAILED\nlong.bin: FAILED\n",
            "{other:?}"
        );
    }
    for command in ["hash", "check"] {
        let mut args = vec![command, "-a", "cityhash64"];
        args.extend(seeds);
        args.extend(["--expect", CITYHASH64_ABC_SEEDS_7_5, "abc.txt"]);
        assert_success(sandbox.run(&args), "abc.txt: OK\n");
    }
}

#[test]
fn cityhash64_seed0_without_seed_is_a_usage_error() {
    let sandbox = Sandbox::new();
    // A missing file shows that no input is read: reading it would fail
    // with status 1 instead.
    for args in [
        &["hash", "-a", "cityhash64", "--seed0", "7", "missing.bin"][..],
        &["check", "-a", "cityhash64", "--seed0", "7", "missing.sums"][..],
        &[
            "check",
            "-a",
            "cityhash64",
            "--seed0",
            "7",
            "--expect",
            CITYHASH64_ABC,
            "missing.bin",
        ][..],
    ] {
        assert_usage_error(
            &sandbox.run(args),
            "--seed0: cityhash64 takes seed0 only together with seed",
        );
    }
    let output = sandbox.pipe(&["hash", "-a", "cityhash64", "--seed0", "0"], b"abc");
    assert_usage_error(
        &output,
        "--seed0: cityhash64 takes seed0 only together with seed",
    );
}

#[test]
fn cityhash64_seed0_with_another_algorithm_is_a_usage_error() {
    let sandbox = Sandbox::new();
    for (name, extra) in [
        ("xxh64", &["--seed", "5"][..]),
        ("farmhash-fingerprint64", &[][..]),
        ("sha256", &[][..]),
    ] {
        for command in ["hash", "check"] {
            let mut args = vec![command, "-a", name];
            args.extend(extra);
            args.extend(["--seed0", "7", "missing.bin"]);
            assert_usage_error(
                &sandbox.run(&args),
                &format!("--seed0: {name} does not support the seed0 parameter"),
            );
        }
    }
}

// FarmHash Fingerprint64. CLI tests use the prefix `farmhash_fingerprint64_`.
// Values from Guava's and hash4j's FarmHash ports, which reproduce FarmHash's
// own self-test table.

/// FarmHash Fingerprint64 of `abc`: the integer 0x24a5b3a074e7f369, printed
/// big-endian. Up to 32 bytes it equals CityHash64.
const FARMHASH_FINGERPRINT64_ABC: &str = "24a5b3a074e7f369";

#[test]
fn farmhash_fingerprint64_hashes_files_and_stdin() {
    assert_hashes(
        &["farmhash-fingerprint64", "farmhashfingerprint64"],
        b"abc",
        FARMHASH_FINGERPRINT64_ABC,
    );
    assert_hashes(&["farmhash-fingerprint64"], b"", "9ae16a3b2f90404f");
    assert_hashes(&["farmhashfingerprint64"], b"hello", "b48be5a931380ce8");
    // BigQuery: FARM_FINGERPRINT("1footrue") = -1541654101129638711.
    assert_hashes(&["farmhash-fingerprint64"], b"1footrue", "ea9af1c357a4ccc9");
}

#[test]
fn farmhash_fingerprint64_other_farmhash_names_are_not_aliases() {
    let sandbox = Sandbox::new();
    sandbox.write("input", b"abc");
    for name in [
        "farmhash",
        "farmhash64",
        "fingerprint64",
        "farm-fingerprint64",
        "farmhash-fingerprint32",
        "farm_fingerprint",
    ] {
        assert_usage_error(
            &sandbox.run(&["hash", "-a", name, "input"]),
            &format!("invalid value '{name}'"),
        );
    }
}

#[test]
fn farmhash_fingerprint64_with_a_parameter_is_a_usage_error() {
    let sandbox = Sandbox::new();
    for (option, value, message) in [
        (
            "--seed",
            "1",
            "--seed: farmhash-fingerprint64 does not support the seed parameter",
        ),
        (
            "--key",
            SIPHASH_KEY,
            "--key: farmhash-fingerprint64 does not support the key parameter",
        ),
        (
            "--output-length",
            "8",
            "--output-length: farmhash-fingerprint64 does not support the output-length parameter",
        ),
    ] {
        let output = sandbox.pipe(
            &["hash", "-a", "farmhash-fingerprint64", option, value],
            b"abc",
        );
        assert_usage_error(&output, message);
    }
}

#[test]
fn farmhash_fingerprint64_large_file_matches_guava_and_hash4j() {
    // 3,000,000 bytes of the `i % 251` pattern, from Guava's
    // `Hashing.farmHashFingerprint64()` and hash4j's `Hashing.farmHashNa()`.
    let sandbox = Sandbox::new();
    let input = (0..3_000_000)
        .map(|index| (index % 251) as u8)
        .collect::<Vec<_>>();
    sandbox.write("large.bin", &input);
    assert_success(
        sandbox.run(&["hash", "-a", "farmhash-fingerprint64", "large.bin"]),
        "367e0eed9e71343b  large.bin\n",
    );
    assert_success(
        sandbox.pipe(&["hash", "-a", "farmhash-fingerprint64"], &input),
        "367e0eed9e71343b  -\n",
    );
}

#[test]
fn farmhash_fingerprint64_check_verifies_hash_output() {
    let sandbox = Sandbox::new();
    sandbox.write("abc.txt", b"abc");
    sandbox.write("long.bin", &[7; 1000]);
    let sums = sandbox.run(&[
        "hash",
        "-a",
        "farmhash-fingerprint64",
        "abc.txt",
        "long.bin",
    ]);
    assert_eq!(sums.status.code(), Some(0));
    assert!(
        stdout(&sums).starts_with(&format!("{FARMHASH_FINGERPRINT64_ABC}  abc.txt\n")),
        "{sums:?}"
    );
    sandbox.write("sums", &sums.stdout);
    assert_success(
        sandbox.run(&["check", "-a", "farmhashfingerprint64", "sums"]),
        "abc.txt: OK\nlong.bin: OK\n",
    );
    assert_success(
        sandbox.pipe(
            &[
                "check",
                "-a",
                "farmhash-fingerprint64",
                "--expect",
                FARMHASH_FINGERPRINT64_ABC,
                "-",
            ],
            b"abc",
        ),
        "-: OK\n",
    );
}

#[test]
fn farmhash_fingerprint64_hash_and_check_are_identical_for_every_job_count() {
    let sandbox = Sandbox::new();
    let names = job_inputs(&sandbox);
    let mut args = vec!["hash", "-a", "farmhash-fingerprint64"];
    args.extend(names.iter().map(String::as_str));
    let output = assert_same_for_every_job_count(&sandbox, &args, b"");
    assert_eq!(output.status.code(), Some(1));
    sandbox.write("sums", &output.stdout);
    let output = assert_same_for_every_job_count(
        &sandbox,
        &["check", "-a", "farmhash-fingerprint64", "sums"],
        b"",
    );
    assert_eq!(output.status.code(), Some(0));
    assert!(stdout(&output).lines().all(|line| line.ends_with(": OK")));
}

#[test]
fn farmhash_fingerprint64_one_large_file_is_identical_for_every_job_count() {
    assert_one_large_file_for_every_job_count(
        "farmhash-fingerprint64",
        hasher::Algorithm::FarmHashFingerprint64,
    );
}

#[test]
fn farmhash_fingerprint64_benchmark_row() {
    let sandbox = Sandbox::new();
    let output = sandbox.run(&[
        "benchmark",
        "-a",
        "farmhash-fingerprint64",
        "--size",
        "1",
        "--min-time",
        "0",
    ]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty(), "{:?}", output.stderr);
    let text = stdout(&output);
    let (_, table) = text.split_once("\n\n").unwrap();
    let rows: Vec<Vec<&str>> = table.lines().skip(1).map(columns).collect();
    assert_eq!(rows.len(), 1, "{table}");
    let row = &rows[0];
    assert_eq!(row.len(), 7, "{row:?}");
    assert_eq!(row[0], "farmhash-fingerprint64");
    for cell in &row[1..3] {
        assert!(benchmark_rate(cell) > 0.0, "{row:?}");
    }
    // No accelerated back end and no parallel path.
    let simd = if cfg!(feature = "simd") { "-" } else { "n/a" };
    assert_eq!((row[3], row[4], row[5]), (simd, "-", simd), "{row:?}");
}

#[test]
fn farmhash_fingerprint64_algorithms_describes_a_plain_algorithm() {
    let sandbox = Sandbox::new();
    let details = algorithm_details(&sandbox, "farmhashfingerprint64");
    assert_eq!(
        algorithm_details(&sandbox, "farmhash-fingerprint64"),
        details
    );
    assert_eq!(detail(&details, "name"), "farmhash-fingerprint64");
    assert_eq!(detail(&details, "aliases"), "farmhashfingerprint64");
    assert_eq!(detail(&details, "class"), "non-cryptographic");
    assert_eq!(detail(&details, "digest"), "64 bits (8 bytes)");
    assert_eq!(detail(&details, "parameters"), "-");
    assert_eq!(detail(&details, "supports_parallel"), "no");
    let example = detail(&details, "example");
    assert_eq!(example, "hasher hash -a farmhash-fingerprint64 FILE");
    sandbox.write("FILE", b"abc");
    let args = example.split(' ').skip(1).collect::<Vec<_>>();
    assert_success(
        sandbox.run(&args),
        &format!("{FARMHASH_FINGERPRINT64_ABC}  FILE\n"),
    );
}

// wyhash. CLI tests use the prefix `wyhash_`. Values from the project's
// transcription of `wyhash.h` final version 4.2/4.3, which hash4j's
// WyhashFinal4 given the 4.2 secret confirms at these lengths.

/// wyhash of `abc` with seed 0: the integer 0x989b4a209c1011c9, printed
/// big-endian.
const WYHASH_ABC: &str = "989b4a209c1011c9";
/// wyhash of `abc` with seed 42.
const WYHASH_ABC_SEEDED: &str = "b0632d5ba93fcab5";

#[test]
fn wyhash_hashes_files_and_stdin() {
    assert_hashes(&["wyhash"], b"abc", WYHASH_ABC);
    assert_hashes(&["wyhash"], b"", "93228a4de0eec5a2");
    assert_hashes(&["wyhash"], b"hello", "49a593f92a7c549f");
}

#[test]
fn wyhash_test_vector_messages_with_their_seeds() {
    // The seven messages of `test_vector.cpp`, each hashed with its index as
    // the seed.
    let sandbox = Sandbox::new();
    for (seed, message, expected) in [
        ("0", "", "93228a4de0eec5a2"),
        ("1", "a", "c5bac3db178713c4"),
        ("2", "abc", "a97f2f7b1d9b3314"),
        ("3", "message digest", "786d1f1df3801df4"),
        ("4", "abcdefghijklmnopqrstuvwxyz", "dca5a8138ad37c87"),
        (
            "5",
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
            "b9e734f117cfaf70",
        ),
        (
            "6",
            "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
            "6cc5eab49a92d617",
        ),
    ] {
        assert_success(
            sandbox.pipe(
                &["hash", "-a", "wyhash", "--seed", seed],
                message.as_bytes(),
            ),
            &format!("{expected}  -\n"),
        );
    }
}

#[test]
fn wyhash_other_wy_names_are_not_aliases() {
    let sandbox = Sandbox::new();
    sandbox.write("input", b"abc");
    for name in [
        "wy",
        "wyhash64",
        "wyhash32",
        "wyhash-4",
        "wyhash3",
        "rapidhash",
    ] {
        assert_usage_error(
            &sandbox.run(&["hash", "-a", name, "input"]),
            &format!("invalid value '{name}'"),
        );
    }
}

#[test]
fn wyhash_seed_in_decimal_and_hex() {
    let sandbox = Sandbox::new();
    sandbox.write("abc.txt", b"abc");
    for seed in ["42", "0x2a", "0x2A", "0x000000000000002a"] {
        assert_success(
            sandbox.run(&["hash", "-a", "wyhash", "--seed", seed, "abc.txt"]),
            &format!("{WYHASH_ABC_SEEDED}  abc.txt\n"),
        );
    }
    for seed in ["18446744073709551615", "0xffffffffffffffff"] {
        assert_success(
            sandbox.pipe(&["hash", "-a", "wyhash", "--seed", seed], b"abc"),
            "78d078fe7b7d1058  -\n",
        );
    }
    assert_usage_error(
        &sandbox.pipe(
            &["hash", "-a", "wyhash", "--seed", "18446744073709551616"],
            b"abc",
        ),
        "--seed",
    );
}

#[test]
fn wyhash_seed_0_is_the_default() {
    assert_seed_zero_is_the_default("wyhash", WYHASH_ABC_SEEDED);
}

#[test]
fn wyhash_check_uses_the_seed() {
    let sandbox = Sandbox::new();
    sandbox.write("abc.txt", b"abc");
    sandbox.write("long.bin", &[7; 1000]);
    let sums = sandbox.run(&[
        "hash", "-a", "wyhash", "--seed", "42", "abc.txt", "long.bin",
    ]);
    assert_eq!(sums.status.code(), Some(0));
    assert!(
        stdout(&sums).starts_with(&format!("{WYHASH_ABC_SEEDED}  abc.txt\n")),
        "{sums:?}"
    );
    sandbox.write("sums", &sums.stdout);
    assert_success(
        sandbox.run(&["check", "-a", "wyhash", "--seed", "0x2a", "sums"]),
        "abc.txt: OK\nlong.bin: OK\n",
    );
    for args in [
        &["check", "-a", "wyhash", "sums"][..],
        &["check", "-a", "wyhash", "--seed", "43", "sums"][..],
    ] {
        let output = sandbox.run(args);
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        assert_eq!(
            output.stdout, b"abc.txt: FAILED\nlong.bin: FAILED\n",
            "{args:?}"
        );
    }
    assert_success(
        sandbox.pipe(
            &["check", "-a", "wyhash", "--expect", WYHASH_ABC, "-"],
            b"abc",
        ),
        "-: OK\n",
    );
}

#[test]
fn wyhash_with_a_key_or_output_length_is_a_usage_error() {
    let sandbox = Sandbox::new();
    let output = sandbox.pipe(&["hash", "-a", "wyhash", "--key", SIPHASH_KEY], b"abc");
    assert_usage_error(&output, "--key: wyhash does not support the key parameter");
    let output = sandbox.pipe(&["hash", "-a", "wyhash", "--output-length", "8"], b"abc");
    assert_usage_error(
        &output,
        "--output-length: wyhash does not support the output-length parameter",
    );
}

#[test]
fn wyhash_large_file_matches_hash4j() {
    // 3,000,001 bytes of the `i % 251` pattern, from hash4j's WyhashFinal4
    // given the 4.2 secret (valid at this length, which is not a multiple of
    // 48) and the project's transcription of `wyhash.h`.
    let sandbox = Sandbox::new();
    let input = (0..3_000_001)
        .map(|index| (index % 251) as u8)
        .collect::<Vec<_>>();
    sandbox.write("large.bin", &input);
    assert_success(
        sandbox.run(&["hash", "-a", "wyhash", "large.bin"]),
        "6b6274f5a3977418  large.bin\n",
    );
    assert_success(
        sandbox.pipe(&["hash", "-a", "wyhash"], &input),
        "6b6274f5a3977418  -\n",
    );
}

#[test]
fn wyhash_hash_and_check_are_identical_for_every_job_count() {
    let sandbox = Sandbox::new();
    let names = job_inputs(&sandbox);
    for seed in [None, Some("0xFFFFFFFFFFFFFFFF")] {
        let mut args = vec!["hash", "-a", "wyhash"];
        let mut check = vec!["check", "-a", "wyhash"];
        if let Some(seed) = seed {
            args.extend(["--seed", seed]);
            check.extend(["--seed", seed]);
        }
        args.extend(names.iter().map(String::as_str));
        let output = assert_same_for_every_job_count(&sandbox, &args, b"");
        assert_eq!(output.status.code(), Some(1));
        sandbox.write("sums", &output.stdout);
        check.push("sums");
        let output = assert_same_for_every_job_count(&sandbox, &check, b"");
        assert_eq!(output.status.code(), Some(0), "{seed:?}");
        assert!(stdout(&output).lines().all(|line| line.ends_with(": OK")));
    }
}

#[test]
fn wyhash_one_large_file_is_identical_for_every_job_count() {
    assert_one_large_file_for_every_job_count("wyhash", hasher::Algorithm::Wyhash);
}

#[test]
fn wyhash_benchmark_row() {
    let sandbox = Sandbox::new();
    let output = sandbox.run(&[
        "benchmark",
        "-a",
        "wyhash",
        "--size",
        "1",
        "--min-time",
        "0",
    ]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty(), "{:?}", output.stderr);
    let text = stdout(&output);
    let (_, table) = text.split_once("\n\n").unwrap();
    let rows: Vec<Vec<&str>> = table.lines().skip(1).map(columns).collect();
    assert_eq!(rows.len(), 1, "{table}");
    let row = &rows[0];
    assert_eq!(row.len(), 7, "{row:?}");
    assert_eq!(row[0], "wyhash");
    for cell in &row[1..3] {
        assert!(benchmark_rate(cell) > 0.0, "{row:?}");
    }
    // No accelerated back end and no parallel path.
    let simd = if cfg!(feature = "simd") { "-" } else { "n/a" };
    assert_eq!((row[3], row[4], row[5]), (simd, "-", simd), "{row:?}");
}

#[test]
fn wyhash_algorithms_describes_the_64_bit_seed() {
    let sandbox = Sandbox::new();
    let details = algorithm_details(&sandbox, "wyhash");
    assert_eq!(detail(&details, "name"), "wyhash");
    assert_eq!(detail(&details, "aliases"), "-");
    assert_eq!(detail(&details, "class"), "non-cryptographic");
    assert_eq!(detail(&details, "digest"), "64 bits (8 bytes)");
    assert_eq!(detail(&details, "parameters"), "seed");
    assert!(
        detail(&details, "seed").contains(
            "64-bit integer in decimal or after 0x in hex, 0 to 18446744073709551615 (0xffffffffffffffff); default 0"
        ),
        "{details:?}"
    );
    assert_eq!(detail(&details, "supports_parallel"), "no");
    let example = detail(&details, "example");
    assert_eq!(example, "hasher hash -a wyhash --seed 42 FILE");
    // The example runs as printed, with FILE filled in.
    sandbox.write("FILE", b"abc");
    let args = example.split(' ').skip(1).collect::<Vec<_>>();
    assert_success(sandbox.run(&args), &format!("{WYHASH_ABC_SEEDED}  FILE\n"));
}

// rapidhash V3. CLI tests use the prefix `rapidhash_v3_`. Values from hash4j's
// `Hashing.rapidhashV3()`, which the project's transcription of `rapidhash.h`
// (tag `rapidhash_v3`) reproduces.

/// rapidhash V3 of `abc` with seed 0: the integer 0xcb475beafa9c0da2, printed
/// big-endian.
const RAPIDHASH_V3_ABC: &str = "cb475beafa9c0da2";
/// rapidhash V3 of `abc` with seed 42.
const RAPIDHASH_V3_ABC_SEEDED: &str = "c9ec8265a55d0854";

#[test]
fn rapidhash_v3_hashes_files_and_stdin() {
    assert_hashes(&["rapidhash-v3", "rapidhashv3"], b"abc", RAPIDHASH_V3_ABC);
    assert_hashes(&["rapidhash-v3"], b"", "0338dc4be2cecdae");
    assert_hashes(&["rapidhash-v3"], b"hello", "2e2d7651b45f7946");
}

#[test]
fn rapidhash_v3_unversioned_and_other_variant_names_are_not_aliases() {
    let sandbox = Sandbox::new();
    sandbox.write("input", b"abc");
    for name in [
        "rapidhash",
        "rapidhash3",
        "rapidhash-v1",
        "rapidhash-v2",
        "rapidhash_v3",
        "rapidhash-micro",
        "rapidhashmicro",
        "rapidhash-nano",
        "rapidhashnano",
    ] {
        assert_usage_error(
            &sandbox.run(&["hash", "-a", name, "input"]),
            &format!("invalid value '{name}'"),
        );
    }
}

#[test]
fn rapidhash_v3_seed_in_decimal_and_hex() {
    let sandbox = Sandbox::new();
    sandbox.write("abc.txt", b"abc");
    for seed in ["42", "0x2a", "0x2A", "0x000000000000002a"] {
        assert_success(
            sandbox.run(&["hash", "-a", "rapidhash-v3", "--seed", seed, "abc.txt"]),
            &format!("{RAPIDHASH_V3_ABC_SEEDED}  abc.txt\n"),
        );
    }
    for seed in ["18446744073709551615", "0xffffffffffffffff"] {
        assert_success(
            sandbox.pipe(&["hash", "-a", "rapidhash-v3", "--seed", seed], b"abc"),
            "ac0a982a5654a40d  -\n",
        );
    }
    assert_usage_error(
        &sandbox.pipe(
            &[
                "hash",
                "-a",
                "rapidhash-v3",
                "--seed",
                "18446744073709551616",
            ],
            b"abc",
        ),
        "--seed",
    );
}

#[test]
fn rapidhash_v3_seed_0_is_the_default() {
    assert_seed_zero_is_the_default("rapidhash-v3", RAPIDHASH_V3_ABC_SEEDED);
}

#[test]
fn rapidhash_v3_check_uses_the_seed() {
    let sandbox = Sandbox::new();
    sandbox.write("abc.txt", b"abc");
    sandbox.write("long.bin", &[7; 1000]);
    let sums = sandbox.run(&[
        "hash",
        "-a",
        "rapidhash-v3",
        "--seed",
        "42",
        "abc.txt",
        "long.bin",
    ]);
    assert_eq!(sums.status.code(), Some(0));
    assert!(
        stdout(&sums).starts_with(&format!("{RAPIDHASH_V3_ABC_SEEDED}  abc.txt\n")),
        "{sums:?}"
    );
    sandbox.write("sums", &sums.stdout);
    assert_success(
        sandbox.run(&["check", "-a", "rapidhash-v3", "--seed", "0x2a", "sums"]),
        "abc.txt: OK\nlong.bin: OK\n",
    );
    for args in [
        &["check", "-a", "rapidhash-v3", "sums"][..],
        &["check", "-a", "rapidhash-v3", "--seed", "43", "sums"][..],
    ] {
        let output = sandbox.run(args);
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        assert_eq!(
            output.stdout, b"abc.txt: FAILED\nlong.bin: FAILED\n",
            "{args:?}"
        );
    }
    assert_success(
        sandbox.pipe(
            &[
                "check",
                "-a",
                "rapidhash-v3",
                "--expect",
                RAPIDHASH_V3_ABC,
                "-",
            ],
            b"abc",
        ),
        "-: OK\n",
    );
}

#[test]
fn rapidhash_v3_with_a_key_or_output_length_is_a_usage_error() {
    let sandbox = Sandbox::new();
    let output = sandbox.pipe(
        &["hash", "-a", "rapidhash-v3", "--key", SIPHASH_KEY],
        b"abc",
    );
    assert_usage_error(
        &output,
        "--key: rapidhash-v3 does not support the key parameter",
    );
    let output = sandbox.pipe(
        &["hash", "-a", "rapidhash-v3", "--output-length", "8"],
        b"abc",
    );
    assert_usage_error(
        &output,
        "--output-length: rapidhash-v3 does not support the output-length parameter",
    );
}

#[test]
fn rapidhash_v3_large_file_matches_hash4j() {
    // 3,000,001 bytes of the `i % 251` pattern, from hash4j's
    // `Hashing.rapidhashV3()` and the project's transcription of
    // `rapidhash.h`.
    let sandbox = Sandbox::new();
    let input = (0..3_000_001)
        .map(|index| (index % 251) as u8)
        .collect::<Vec<_>>();
    sandbox.write("large.bin", &input);
    assert_success(
        sandbox.run(&["hash", "-a", "rapidhash-v3", "large.bin"]),
        "e7e3a4d9624b09df  large.bin\n",
    );
    assert_success(
        sandbox.pipe(&["hash", "-a", "rapidhash-v3"], &input),
        "e7e3a4d9624b09df  -\n",
    );
}

#[test]
fn rapidhash_v3_hash_and_check_are_identical_for_every_job_count() {
    let sandbox = Sandbox::new();
    let names = job_inputs(&sandbox);
    for seed in [None, Some("0xFFFFFFFFFFFFFFFF")] {
        let mut args = vec!["hash", "-a", "rapidhash-v3"];
        let mut check = vec!["check", "-a", "rapidhash-v3"];
        if let Some(seed) = seed {
            args.extend(["--seed", seed]);
            check.extend(["--seed", seed]);
        }
        args.extend(names.iter().map(String::as_str));
        let output = assert_same_for_every_job_count(&sandbox, &args, b"");
        assert_eq!(output.status.code(), Some(1));
        sandbox.write("sums", &output.stdout);
        check.push("sums");
        let output = assert_same_for_every_job_count(&sandbox, &check, b"");
        assert_eq!(output.status.code(), Some(0), "{seed:?}");
        assert!(stdout(&output).lines().all(|line| line.ends_with(": OK")));
    }
}

#[test]
fn rapidhash_v3_one_large_file_is_identical_for_every_job_count() {
    assert_one_large_file_for_every_job_count("rapidhash-v3", hasher::Algorithm::RapidhashV3);
}

#[test]
fn rapidhash_v3_benchmark_row() {
    let sandbox = Sandbox::new();
    let output = sandbox.run(&[
        "benchmark",
        "-a",
        "rapidhash-v3",
        "--size",
        "1",
        "--min-time",
        "0",
    ]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty(), "{:?}", output.stderr);
    let text = stdout(&output);
    let (_, table) = text.split_once("\n\n").unwrap();
    let rows: Vec<Vec<&str>> = table.lines().skip(1).map(columns).collect();
    assert_eq!(rows.len(), 1, "{table}");
    let row = &rows[0];
    assert_eq!(row.len(), 7, "{row:?}");
    assert_eq!(row[0], "rapidhash-v3");
    for cell in &row[1..3] {
        assert!(benchmark_rate(cell) > 0.0, "{row:?}");
    }
    // No accelerated back end and no parallel path.
    let simd = if cfg!(feature = "simd") { "-" } else { "n/a" };
    assert_eq!((row[3], row[4], row[5]), (simd, "-", simd), "{row:?}");
}

#[test]
fn rapidhash_v3_algorithms_describes_the_64_bit_seed() {
    let sandbox = Sandbox::new();
    let details = algorithm_details(&sandbox, "rapidhash-v3");
    assert_eq!(detail(&details, "name"), "rapidhash-v3");
    assert_eq!(detail(&details, "aliases"), "rapidhashv3");
    assert_eq!(detail(&details, "class"), "non-cryptographic");
    assert_eq!(detail(&details, "digest"), "64 bits (8 bytes)");
    assert_eq!(detail(&details, "parameters"), "seed");
    assert!(
        detail(&details, "seed").contains(
            "64-bit integer in decimal or after 0x in hex, 0 to 18446744073709551615 (0xffffffffffffffff); default 0"
        ),
        "{details:?}"
    );
    assert_eq!(detail(&details, "supports_parallel"), "no");
    let example = detail(&details, "example");
    assert_eq!(example, "hasher hash -a rapidhash-v3 --seed 42 FILE");
    // The example runs as printed, with FILE filled in.
    sandbox.write("FILE", b"abc");
    let args = example.split(' ').skip(1).collect::<Vec<_>>();
    assert_success(
        sandbox.run(&args),
        &format!("{RAPIDHASH_V3_ABC_SEEDED}  FILE\n"),
    );
}

// QuickXorHash. CLI tests use the prefix `quickxorhash_`. Values from rclone's
// test table where noted, otherwise from the project's transcription of
// Microsoft's C# reference.

/// QuickXorHash of `abc`, the 20 bytes as hex; base64 `YRDDGAAAAAAAAAAAAwAAAAAAAAA=`.
const QUICKXORHASH_ABC: &str = "6110c31800000000000000000300000000000000";

#[test]
fn quickxorhash_hashes_files_and_stdin() {
    assert_hashes(&["quickxorhash", "quickxor"], b"abc", QUICKXORHASH_ABC);
    assert_hashes(
        &["quickxorhash"],
        b"",
        "0000000000000000000000000000000000000000",
    );
    assert_hashes(
        &["quickxorhash"],
        b"hello",
        "6828031bd8f00600000000000500000000000000",
    );
}

#[test]
fn quickxorhash_rclone_rows() {
    // rclone's quickxorhash_test.go rows of 1, 16 and 333 bytes; the
    // expected values there are base64 (`SgAAAAAAAAAAAAAAAQAAAAAAAAA=`,
    // `O9tHLAghgSvYohKFyMMxnNCHaHg=` and `e3+wo77iKcILiZegnzyUNcjCdoQ=`).
    const RCLONE: &str =
        include_str!("../../../tests/vectors/quickxorhash/rclone-test-vectors.tsv");
    let sandbox = Sandbox::new();
    for size in ["1", "16", "333"] {
        let line = RCLONE
            .lines()
            .find(|line| line.split('\t').next() == Some(size))
            .unwrap();
        let fields = line.split('\t').collect::<Vec<_>>();
        let input = (0..fields[1].len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&fields[1][i..i + 2], 16).unwrap())
            .collect::<Vec<_>>();
        assert_success(
            sandbox.pipe(&["hash", "-a", "quickxorhash"], &input),
            &format!("{}  -\n", fields[3]),
        );
    }
}

#[test]
fn quickxorhash_other_names_are_not_aliases() {
    let sandbox = Sandbox::new();
    sandbox.write("input", b"abc");
    for name in [
        "quickxor-hash",
        "quick-xor-hash",
        "qxh",
        "xorhash",
        "onedrive",
        "QuickXorHash",
    ] {
        assert_usage_error(
            &sandbox.run(&["hash", "-a", name, "input"]),
            &format!("invalid value '{name}'"),
        );
    }
}

#[test]
fn quickxorhash_with_a_parameter_is_a_usage_error() {
    let sandbox = Sandbox::new();
    for (option, value, message) in [
        (
            "--seed",
            "1",
            "--seed: quickxorhash does not support the seed parameter",
        ),
        (
            "--key",
            SIPHASH_KEY,
            "--key: quickxorhash does not support the key parameter",
        ),
        (
            "--output-length",
            "20",
            "--output-length: quickxorhash does not support the output-length parameter",
        ),
    ] {
        let output = sandbox.pipe(&["hash", "-a", "quickxorhash", option, value], b"abc");
        assert_usage_error(&output, message);
    }
}

#[test]
fn quickxorhash_large_file() {
    // 3,000,001 bytes of the `i % 251` pattern, from the 160-bit integer
    // formulation of the project's reference script (no independent tool
    // is available).
    let sandbox = Sandbox::new();
    let input = (0..3_000_001)
        .map(|index| (index % 251) as u8)
        .collect::<Vec<_>>();
    sandbox.write("large.bin", &input);
    assert_success(
        sandbox.run(&["hash", "-a", "quickxorhash", "large.bin"]),
        "a7fdb0915c9c9e5496009730b90356583ae4509f  large.bin\n",
    );
    assert_success(
        sandbox.pipe(&["hash", "-a", "quickxorhash"], &input),
        "a7fdb0915c9c9e5496009730b90356583ae4509f  -\n",
    );
}

#[test]
fn quickxorhash_check_verifies_hash_output() {
    let sandbox = Sandbox::new();
    sandbox.write("abc.txt", b"abc");
    sandbox.write("long.bin", &[7; 1000]);
    let sums = sandbox.run(&["hash", "-a", "quickxorhash", "abc.txt", "long.bin"]);
    assert_eq!(sums.status.code(), Some(0));
    assert!(
        stdout(&sums).starts_with(&format!("{QUICKXORHASH_ABC}  abc.txt\n")),
        "{sums:?}"
    );
    sandbox.write("sums", &sums.stdout);
    assert_success(
        sandbox.run(&["check", "-a", "quickxor", "sums"]),
        "abc.txt: OK\nlong.bin: OK\n",
    );
    assert_success(
        sandbox.pipe(
            &[
                "check",
                "-a",
                "quickxorhash",
                "--expect",
                QUICKXORHASH_ABC,
                "-",
            ],
            b"abc",
        ),
        "-: OK\n",
    );
}

#[test]
fn quickxorhash_hash_and_check_are_identical_for_every_job_count() {
    let sandbox = Sandbox::new();
    let names = job_inputs(&sandbox);
    let mut args = vec!["hash", "-a", "quickxorhash"];
    args.extend(names.iter().map(String::as_str));
    let output = assert_same_for_every_job_count(&sandbox, &args, b"");
    assert_eq!(output.status.code(), Some(1));
    sandbox.write("sums", &output.stdout);
    let output =
        assert_same_for_every_job_count(&sandbox, &["check", "-a", "quickxorhash", "sums"], b"");
    assert_eq!(output.status.code(), Some(0));
    assert!(stdout(&output).lines().all(|line| line.ends_with(": OK")));
}

#[test]
fn quickxorhash_one_large_file_is_identical_for_every_job_count() {
    assert_one_large_file_for_every_job_count("quickxorhash", hasher::Algorithm::QuickXorHash);
}

#[test]
fn quickxorhash_benchmark_row() {
    let sandbox = Sandbox::new();
    let output = sandbox.run(&[
        "benchmark",
        "-a",
        "quickxorhash",
        "--size",
        "1",
        "--min-time",
        "0",
    ]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty(), "{:?}", output.stderr);
    let text = stdout(&output);
    let (_, table) = text.split_once("\n\n").unwrap();
    let rows: Vec<Vec<&str>> = table.lines().skip(1).map(columns).collect();
    assert_eq!(rows.len(), 1, "{table}");
    let row = &rows[0];
    assert_eq!(row.len(), 7, "{row:?}");
    assert_eq!(row[0], "quickxorhash");
    for cell in &row[1..3] {
        assert!(benchmark_rate(cell) > 0.0, "{row:?}");
    }
    // No accelerated back end and no parallel path.
    let simd = if cfg!(feature = "simd") { "-" } else { "n/a" };
    assert_eq!((row[3], row[4], row[5]), (simd, "-", simd), "{row:?}");
}

#[test]
fn quickxorhash_algorithms_describes_a_plain_algorithm() {
    let sandbox = Sandbox::new();
    let details = algorithm_details(&sandbox, "quickxor");
    assert_eq!(algorithm_details(&sandbox, "quickxorhash"), details);
    assert_eq!(detail(&details, "name"), "quickxorhash");
    assert_eq!(detail(&details, "aliases"), "quickxor");
    assert_eq!(detail(&details, "class"), "checksum");
    assert_eq!(detail(&details, "digest"), "160 bits (20 bytes)");
    assert_eq!(detail(&details, "parameters"), "-");
    assert_eq!(detail(&details, "supports_parallel"), "no");
    let example = detail(&details, "example");
    assert_eq!(example, "hasher hash -a quickxorhash FILE");
    sandbox.write("FILE", b"abc");
    let args = example.split(' ').skip(1).collect::<Vec<_>>();
    assert_success(sandbox.run(&args), &format!("{QUICKXORHASH_ABC}  FILE\n"));
}

// KT128 (RFC 9861, empty customization string). The empty values are RFC
// 9861 vectors; `abc` is from Bouncy Castle 1.80.2 `Kangaroo.KangarooTwelve`
// and the project's `tests/vectors/kt128/kt128_reference.py`, which agree.
const KT128_EMPTY_16: &str = "1ac2d450fc3b4205d19da7bfca1b3751";
const KT128_EMPTY_32: &str = "1ac2d450fc3b4205d19da7bfca1b37513c0803577ac7167f06fe2ce1f0ef39e5";
const KT128_ABC_16: &str = "ab174f328c55a5510b0b209791bf8b60";
const KT128_ABC_32: &str = "ab174f328c55a5510b0b209791bf8b60e801a7cfc2aa42042dcb8f547fbe3a7d";

/// The library's KT128 output of `input` at `length` bytes.
fn kt128_hex(input: &[u8], length: usize) -> String {
    let params = hasher::Params::new().output_length(length);
    let mut state = hasher::Hasher::with_params(hasher::Algorithm::Kt128, &params).unwrap();
    state.update(input).unwrap();
    state.finalize().to_hex()
}

#[test]
fn kt128_hashes_files_and_stdin_at_the_default_length() {
    assert_hashes(&["kt128", "kangarootwelve", "k12"], b"abc", KT128_ABC_32);
    assert_hashes(&["kt128"], b"", KT128_EMPTY_32);
}

#[test]
fn kt128_output_length_selects_the_output_length() {
    let sandbox = Sandbox::new();
    sandbox.write("abc.txt", b"abc");
    assert_success(
        sandbox.pipe(&["hash", "-a", "kt128", "--output-length", "16"], b""),
        &format!("{KT128_EMPTY_16}  -\n"),
    );
    assert_success(
        sandbox.run(&["hash", "-a", "k12", "--output-length=16", "abc.txt"]),
        &format!("{KT128_ABC_16}  abc.txt\n"),
    );
    for length in [1, 64, 167, 168, 169, 1000, 65_536] {
        let text = length.to_string();
        let output = sandbox.run(&["hash", "-a", "kt128", "--output-length", &text, "abc.txt"]);
        let expected = kt128_hex(b"abc", length);
        assert_eq!(expected.len(), 2 * length);
        let common = expected.len().min(KT128_ABC_32.len());
        assert_eq!(expected[..common], KT128_ABC_32[..common]);
        assert_success(output, &format!("{expected}  abc.txt\n"));
    }
}

/// A 3,000,001-byte file of the `i % 251` pattern (a tree of 367 chunks), as
/// Bouncy Castle 1.80.2 `Kangaroo.KangarooTwelve` and the project's Python
/// script compute it, at 32 and 64 bytes.
#[test]
fn kt128_large_file() {
    let sandbox = Sandbox::new();
    let input = (0..3_000_001)
        .map(|index| (index % 251) as u8)
        .collect::<Vec<_>>();
    sandbox.write("large.bin", &input);
    assert_success(
        sandbox.run(&["hash", "-a", "kt128", "large.bin"]),
        "8e2aefb073792f259ca6d74d38467a3d7090f429f143f36537fb5506e200597f  large.bin\n",
    );
    assert_success(
        sandbox.pipe(&["hash", "-a", "kt128", "--output-length", "64"], &input),
        "8e2aefb073792f259ca6d74d38467a3d7090f429f143f36537fb5506e200597f\
         b50841b852e0918340fd3950880d916c8a5889fb648e1a378566b51e0a49a7fa  -\n",
    );
}

#[test]
fn kt128_expect_and_check_use_the_length() {
    let sandbox = Sandbox::new();
    assert_success(
        sandbox.pipe(&["hash", "-a", "kt128", "--expect", KT128_ABC_32], b"abc"),
        "-: OK\n",
    );
    assert_success(
        sandbox.pipe(
            &[
                "hash",
                "-a",
                "kt128",
                "--output-length",
                "16",
                "--expect",
                KT128_ABC_16,
            ],
            b"abc",
        ),
        "-: OK\n",
    );
    let output = sandbox.pipe(&["hash", "-a", "kt128", "--expect", KT128_ABC_16], b"abc");
    assert_usage_error(&output, "--expect needs 64 hex digits for kt128");

    sandbox.write("abc.txt", b"abc");
    sandbox.write("long.bin", &[7; 10_000]);
    let sums = sandbox.run(&["hash", "-a", "kt128", "abc.txt", "long.bin"]);
    assert_eq!(sums.status.code(), Some(0));
    assert!(stdout(&sums).starts_with(&format!("{KT128_ABC_32}  abc.txt\n")));
    sandbox.write("sums32", &sums.stdout);
    assert_success(
        sandbox.run(&["check", "-a", "kangarootwelve", "sums32"]),
        "abc.txt: OK\nlong.bin: OK\n",
    );
    let sums = sandbox.run(&[
        "hash",
        "-a",
        "kt128",
        "--output-length",
        "200",
        "abc.txt",
        "long.bin",
    ]);
    sandbox.write("sums200", &sums.stdout);
    assert_success(
        sandbox.run(&["check", "-a", "kt128", "--output-length", "200", "sums200"]),
        "abc.txt: OK\nlong.bin: OK\n",
    );
    let output = sandbox.run(&["check", "-a", "kt128", "sums200"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&output.stderr).starts_with(
            "hasher: sums200:1: wrong digest length for kt128: expected 64 hex digits, \
             found 400; select the list's algorithm with -a, or its digest length in bytes \
             with --output-length\n"
        ),
        "{output:?}"
    );
    // The same digests read as SHAKE128 fail to verify.
    let output = sandbox.run(&["check", "-a", "shake128", "sums32"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stdout, b"abc.txt: FAILED\nlong.bin: FAILED\n");
}

#[test]
fn kt128_usage_errors_come_before_reading_input() {
    let sandbox = Sandbox::new();
    for length in ["0", "65537", "18446744073709551615"] {
        for command in ["hash", "check"] {
            let output = sandbox.pipe(
                &[
                    command,
                    "-a",
                    "kt128",
                    "--output-length",
                    length,
                    "missing.txt",
                ],
                b"",
            );
            assert_usage_error(
                &output,
                &format!(
                    "--output-length: kt128 takes an output length of 1 to 65536 bytes, not {length}"
                ),
            );
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(!stderr.contains("missing"), "{stderr}");
        }
    }
    let output = sandbox.pipe(&["hash", "-a", "kt128", "--seed", "0"], b"abc");
    assert_usage_error(&output, "--seed: kt128 does not support the seed parameter");
    let output = sandbox.pipe(&["hash", "-a", "kt128", "--key", SIPHASH_KEY], b"abc");
    assert_usage_error(&output, "--key: kt128 does not support the key parameter");
}

#[test]
fn kt128_hash_and_check_are_identical_for_every_job_count() {
    let sandbox = Sandbox::new();
    let names = job_inputs(&sandbox);
    for length in [None, Some("1"), Some("200")] {
        let mut args = vec!["hash", "-a", "kt128"];
        let mut check = vec!["check", "-a", "kt128"];
        if let Some(length) = length {
            args.extend(["--output-length", length]);
            check.extend(["--output-length", length]);
        }
        args.extend(names.iter().map(String::as_str));
        let output = assert_same_for_every_job_count(&sandbox, &args, b"");
        assert_eq!(output.status.code(), Some(1));
        sandbox.write("sums", &output.stdout);
        check.push("sums");
        let output = assert_same_for_every_job_count(&sandbox, &check, b"");
        assert_eq!(output.status.code(), Some(0), "{length:?}");
        assert!(stdout(&output).lines().all(|line| line.ends_with(": OK")));
    }
}

#[test]
fn kt128_one_large_file_is_identical_for_every_job_count() {
    assert_one_large_file_for_every_job_count("kt128", hasher::Algorithm::Kt128);
}

#[test]
fn kt128_benchmark_row() {
    let sandbox = Sandbox::new();
    let output = sandbox.run(&["benchmark", "-a", "kt128", "--size", "1", "--min-time", "0"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty(), "{:?}", output.stderr);
    let text = stdout(&output);
    let (_, table) = text.split_once("\n\n").unwrap();
    let rows: Vec<Vec<&str>> = table.lines().skip(1).map(columns).collect();
    assert_eq!(rows.len(), 1, "{table}");
    let row = &rows[0];
    assert_eq!(row.len(), 7, "{row:?}");
    assert_eq!(row[0], "kt128");
    for cell in &row[1..3] {
        assert!(benchmark_rate(cell) > 0.0, "{row:?}");
    }
    // No back end and no parallel path.
    let simd = if cfg!(feature = "simd") { "-" } else { "n/a" };
    assert_eq!((row[3], row[4], row[5]), (simd, "-", simd), "{row:?}");
}

#[test]
fn kt128_algorithms_describes_the_variable_length() {
    let sandbox = Sandbox::new();
    let details = algorithm_details(&sandbox, "k12");
    assert_eq!(algorithm_details(&sandbox, "kt128"), details);
    assert_eq!(detail(&details, "name"), "kt128");
    assert_eq!(detail(&details, "aliases"), "kangarootwelve, k12");
    assert_eq!(detail(&details, "class"), "cryptographic");
    assert_eq!(
        detail(&details, "digest"),
        "256 bits (32 bytes) by default; variable, set with --output-length"
    );
    assert_eq!(detail(&details, "parameters"), "output-length");
    assert_eq!(
        detail(&details, "output-length"),
        "--output-length BYTES, 1 to 65536 bytes; default 32"
    );
    assert_eq!(detail(&details, "supports_parallel"), "no");
    assert_eq!(
        detail(&details, "example"),
        "hasher hash -a kt128 --output-length 32 FILE"
    );
}

// Streebog-256 (GOST R 34.11-2012, RFC 6986), printed lowest byte first, as
// rhash, the OpenSSL GOST engine and the Linux kernel print it. The empty
// value and M1 are the published fixed points (M1 is RFC 6986 section 10.1.2
// reversed); `abc` and the large file are from Bouncy Castle 1.80.2 and the
// project's `tests/vectors/streebog-256/streebog_reference.py`, which agree.
const STREEBOG_256_EMPTY: &str = "3f539a213e97c802cc229d474c6aa32a825a360b2a933a949fd925208d9ce1bb";
const STREEBOG_256_M1: &str = "9d151eefd8590b89daa6ba6cb74af9275dd051026bb149a452fd84e5e57b5500";
const STREEBOG_256_ABC: &str = "4e2919cf137ed41ec4fb6270c61826cc4fffb660341e0af3688cd0626d23b481";

#[test]
fn streebog_256_hashes_files_and_stdin() {
    assert_hashes(
        &["streebog-256", "streebog256", "gost12-256"],
        b"abc",
        STREEBOG_256_ABC,
    );
    assert_hashes(&["streebog-256"], b"", STREEBOG_256_EMPTY);
    assert_hashes(
        &["gost12-256"],
        b"012345678901234567890123456789012345678901234567890123456789012",
        STREEBOG_256_M1,
    );
}

#[test]
fn streebog_256_large_file() {
    let sandbox = Sandbox::new();
    let input = (0..3_000_001)
        .map(|index| (index % 251) as u8)
        .collect::<Vec<_>>();
    sandbox.write("large.bin", &input);
    assert_success(
        sandbox.run(&["hash", "-a", "streebog-256", "large.bin"]),
        "86656386c9ad79959ffabe7ee8cb3ffc1df4b220ed028a81d50a053488253d68  large.bin\n",
    );
}

#[test]
fn streebog_256_check_verifies_hash_output() {
    let sandbox = Sandbox::new();
    sandbox.write("abc.txt", b"abc");
    sandbox.write("long.bin", &[7; 1000]);
    let sums = sandbox.run(&["hash", "-a", "streebog-256", "abc.txt", "long.bin"]);
    assert_eq!(sums.status.code(), Some(0));
    assert!(stdout(&sums).starts_with(&format!("{STREEBOG_256_ABC}  abc.txt\n")));
    sandbox.write("sums", &sums.stdout);
    assert_success(
        sandbox.run(&["check", "-a", "gost12-256", "sums"]),
        "abc.txt: OK\nlong.bin: OK\n",
    );
    assert_success(
        sandbox.pipe(
            &[
                "check",
                "-a",
                "streebog-256",
                "--expect",
                STREEBOG_256_ABC,
                "-",
            ],
            b"abc",
        ),
        "-: OK\n",
    );
}

#[test]
fn streebog_256_with_a_parameter_is_a_usage_error() {
    let sandbox = Sandbox::new();
    let output = sandbox.pipe(&["hash", "-a", "streebog-256", "--seed", "0"], b"abc");
    assert_usage_error(
        &output,
        "--seed: streebog-256 does not support the seed parameter",
    );
    let output = sandbox.pipe(
        &["hash", "-a", "streebog-256", "--output-length", "32"],
        b"abc",
    );
    assert_usage_error(
        &output,
        "--output-length: streebog-256 does not support the output-length parameter",
    );
}

#[test]
fn streebog_256_hash_and_check_are_identical_for_every_job_count() {
    let sandbox = Sandbox::new();
    let names = job_inputs(&sandbox);
    let mut args = vec!["hash", "-a", "streebog-256"];
    args.extend(names.iter().map(String::as_str));
    let output = assert_same_for_every_job_count(&sandbox, &args, b"");
    assert_eq!(output.status.code(), Some(1));
    sandbox.write("sums", &output.stdout);
    let output =
        assert_same_for_every_job_count(&sandbox, &["check", "-a", "streebog-256", "sums"], b"");
    assert_eq!(output.status.code(), Some(0));
    assert!(stdout(&output).lines().all(|line| line.ends_with(": OK")));
}

#[test]
fn streebog_256_one_large_file_is_identical_for_every_job_count() {
    assert_one_large_file_for_every_job_count("streebog-256", hasher::Algorithm::Streebog256);
}

#[test]
fn streebog_256_benchmark_row() {
    let sandbox = Sandbox::new();
    let output = sandbox.run(&[
        "benchmark",
        "-a",
        "streebog-256",
        "--size",
        "1",
        "--min-time",
        "0",
    ]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty(), "{:?}", output.stderr);
    let text = stdout(&output);
    let (_, table) = text.split_once("\n\n").unwrap();
    let rows: Vec<Vec<&str>> = table.lines().skip(1).map(columns).collect();
    assert_eq!(rows.len(), 1, "{table}");
    let row = &rows[0];
    assert_eq!(row.len(), 7, "{row:?}");
    assert_eq!(row[0], "streebog-256");
    for cell in &row[1..3] {
        assert!(benchmark_rate(cell) > 0.0, "{row:?}");
    }
    let simd = if cfg!(feature = "simd") { "-" } else { "n/a" };
    assert_eq!((row[3], row[4], row[5]), (simd, "-", simd), "{row:?}");
}

#[test]
fn streebog_256_algorithms_describes_a_plain_algorithm() {
    let sandbox = Sandbox::new();
    let details = algorithm_details(&sandbox, "gost12-256");
    assert_eq!(algorithm_details(&sandbox, "streebog-256"), details);
    assert_eq!(detail(&details, "name"), "streebog-256");
    assert_eq!(detail(&details, "aliases"), "streebog256, gost12-256");
    assert_eq!(detail(&details, "class"), "cryptographic");
    assert_eq!(detail(&details, "digest"), "256 bits (32 bytes)");
    assert_eq!(detail(&details, "parameters"), "-");
    assert_eq!(detail(&details, "supports_parallel"), "no");
    let example = detail(&details, "example");
    assert_eq!(example, "hasher hash -a streebog-256 FILE");
    sandbox.write("FILE", b"abc");
    let args = example.split(' ').skip(1).collect::<Vec<_>>();
    assert_success(sandbox.run(&args), &format!("{STREEBOG_256_ABC}  FILE\n"));
}

const BASE64_SHA256_ABC: &str = "ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=";
const BASE64_SHA256_EMPTY: &str = "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";
const BASE64_QUICKXORHASH_ABC: &str = "YRDDGAAAAAAAAAAAAwAAAAAAAAA=";

#[test]
fn base64_hash_prints_padded_standard_base64() {
    let sandbox = Sandbox::new();
    sandbox.write("abc", b"abc");
    for (options, expected) in [
        (&["-a", "sha256"][..], BASE64_SHA256_ABC),
        (&["-a", "quickxorhash"][..], BASE64_QUICKXORHASH_ABC),
        // Two and four bytes, where hex and base64 have the same length.
        (&["-a", "crc16-xmodem"][..], "ndY="),
        (&["-a", "crc32"][..], "NSRBwg=="),
        (
            &["-a", "shake128", "--output-length", "16"][..],
            "WIEJLdgYv1z4o923k/vLpw==",
        ),
        (&["-a", "shake128", "--output-length", "5"][..], "WIEJLdg="),
    ] {
        let args = [&["hash", "--base64"], options, &["abc"]].concat();
        assert_success(sandbox.run(&args), &format!("{expected}  abc\n"));
        let args = [&["hash"], options, &["--base64"]].concat();
        assert_success(sandbox.pipe(&args, b"abc"), &format!("{expected}  -\n"));
    }
}

// A backslash is a path separator on Windows, so the file cannot be created there.
#[cfg(unix)]
#[test]
fn base64_hash_keeps_the_order_labels_and_errors_of_hex() {
    let sandbox = Sandbox::new();
    sandbox.write("abc", b"abc");
    sandbox.write("empty", b"");
    sandbox.write("back\\slash", b"abc");
    let args = [
        "hash",
        "--base64",
        "abc",
        "-",
        "missing",
        "back\\slash",
        "empty",
    ];
    let output = sandbox.pipe(&args, b"");
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        stdout(&output),
        format!(
            "{BASE64_SHA256_ABC}  abc\n{BASE64_SHA256_EMPTY}  -\n\
             \\{BASE64_SHA256_ABC}  back\\\\slash\n{BASE64_SHA256_EMPTY}  empty\n"
        )
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.starts_with("hasher: missing: "), "{stderr}");
    // The same stderr and exit status as without --base64.
    let hex = sandbox.pipe(
        &args[..1]
            .iter()
            .chain(&args[2..])
            .copied()
            .collect::<Vec<_>>(),
        b"",
    );
    assert_eq!(hex.stderr, output.stderr);
    assert_eq!(hex.status.code(), Some(1));
}

#[test]
fn base64_hash_output_is_identical_for_every_job_count() {
    let sandbox = Sandbox::new();
    let mut names = Vec::new();
    for index in 0..12 {
        let name = format!("file{index}");
        sandbox.write(&name, &vec![index as u8; 1000 * index]);
        names.push(name);
    }
    let run = |jobs: &str| {
        let mut args = vec!["hash", "--base64", "-a", "blake3", "--jobs", jobs];
        args.extend(names.iter().map(String::as_str));
        let output = sandbox.run(&args);
        assert_eq!(output.status.code(), Some(0));
        output.stdout
    };
    let one = run("1");
    assert_eq!(String::from_utf8(one.clone()).unwrap().lines().count(), 12);
    assert_eq!(run("4"), one);
    assert_eq!(run("32"), one);
}

#[test]
fn base64_hash_output_round_trips_through_check() {
    let sandbox = Sandbox::new();
    sandbox.write("a", b"abc");
    sandbox.write("b", b"");
    for algorithm in ["sha256", "quickxorhash", "crc16-xmodem", "crc32", "md5"] {
        let output = sandbox.run(&["hash", "--base64", "-a", algorithm, "a", "b"]);
        assert_eq!(output.status.code(), Some(0));
        assert_success(
            sandbox.pipe(&["check", "-a", algorithm], &output.stdout),
            "a: OK\nb: OK\n",
        );
    }
}

#[test]
fn base64_check_reads_a_sumfile_mixing_hex_and_base64() {
    let sandbox = Sandbox::new();
    sandbox.write("abc", b"abc");
    sandbox.write("empty", b"");
    let wrong = BASE64_SHA256_ABC.replace('u', "v");
    sandbox.write(
        "SUMS",
        format!(
            "{ABC}  abc\n{BASE64_SHA256_EMPTY}  empty\n{}  abc\n{wrong}  abc\n\
             {BASE64_SHA256_ABC}  empty\n",
            ABC.to_uppercase()
        )
        .as_bytes(),
    );
    let output = sandbox.run(&["check", "SUMS"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        stdout(&output),
        "abc: OK\nempty: OK\nabc: OK\nabc: FAILED\nempty: FAILED\n"
    );
    assert!(output.stderr.is_empty(), "{:?}", output.stderr);
    // Two- and four-byte digests, where both forms have the same length.
    for (algorithm, hex, base64) in [
        ("crc16-xmodem", "9dd6", "ndY="),
        ("crc32", "352441c2", "NSRBwg=="),
    ] {
        sandbox.write("SUMS", format!("{hex}  abc\n{base64}  abc\n").as_bytes());
        assert_success(
            sandbox.run(&["check", "-a", algorithm, "SUMS"]),
            "abc: OK\nabc: OK\n",
        );
    }
}

#[test]
fn base64_check_rejects_invalid_base64_lines_as_malformed() {
    let sandbox = Sandbox::new();
    sandbox.write("abc", b"abc");
    let truncated = &BASE64_SHA256_ABC[..43];
    let unpadded = format!("{truncated}A");
    let trailing_bits = format!("{}1=", &BASE64_SHA256_ABC[..42]);
    let url = BASE64_SHA256_ABC.replace('+', "-").replace('/', "_");
    let lines = [
        truncated.to_owned(),
        unpadded,
        trailing_bits,
        url,
        format!("{BASE64_SHA256_ABC}="),
        "ndY=".to_owned(),
    ];
    let sums: String = lines.iter().map(|line| format!("{line}  abc\n")).collect();
    sandbox.write(
        "SUMS",
        format!("{sums}{BASE64_SHA256_ABC}  abc\n").as_bytes(),
    );
    let output = sandbox.run(&["check", "SUMS"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stdout(&output), "abc: OK\n");
    let expected: String = (1..=lines.len())
        .map(|line| format!("hasher: SUMS:{line}: malformed line\n"))
        .collect();
    assert_eq!(String::from_utf8_lossy(&output.stderr), expected);
}

#[test]
fn base64_expect_verifies_on_hash_and_check() {
    let sandbox = Sandbox::new();
    sandbox.write("abc", b"abc");
    let wrong = BASE64_SHA256_ABC.replace('u', "v");
    for (command, mismatch) in [("hash", "MISMATCH"), ("check", "FAILED")] {
        assert_success(
            sandbox.run(&[command, "--expect", BASE64_SHA256_ABC, "abc"]),
            "abc: OK\n",
        );
        assert_success(
            sandbox.pipe(&[command, "--expect", BASE64_SHA256_ABC, "-"], b"abc"),
            "-: OK\n",
        );
        assert_success(
            sandbox.run(&[
                command,
                "-a",
                "quickxorhash",
                "--expect",
                BASE64_QUICKXORHASH_ABC,
                "abc",
            ]),
            "abc: OK\n",
        );
        for (algorithm, value) in [("crc16-xmodem", "ndY="), ("crc32", "NSRBwg==")] {
            assert_success(
                sandbox.run(&[command, "-a", algorithm, "--expect", value, "abc"]),
                "abc: OK\n",
            );
        }
        let output = sandbox.run(&[command, "--expect", &wrong, "abc"]);
        assert_eq!(output.status.code(), Some(1));
        assert_eq!(stdout(&output), format!("abc: {mismatch}\n"));
        assert!(output.stderr.is_empty(), "{:?}", output.stderr);
    }
    // With --expect, --base64 makes hash read the value as base64 only.
    assert_success(
        sandbox.run(&["hash", "--base64", "--expect", BASE64_SHA256_ABC, "abc"]),
        "abc: OK\n",
    );
    assert_eq!(
        sandbox
            .run(&["hash", "--base64", "--expect", ABC, "abc"])
            .status
            .code(),
        Some(2)
    );
}

#[test]
fn base64_expect_rejects_invalid_base64_as_a_usage_error() {
    let sandbox = Sandbox::new();
    sandbox.write("abc", b"abc");
    let trailing_bits = format!("{}1=", &BASE64_SHA256_ABC[..42]);
    let url = BASE64_SHA256_ABC.replace('+', "-").replace('/', "_");
    for value in [
        &BASE64_SHA256_ABC[..43],
        &format!("{BASE64_SHA256_ABC}=")[..],
        &trailing_bits,
        &url,
        &format!(" {}", &BASE64_SHA256_ABC[1..]),
    ] {
        for command in ["hash", "check"] {
            let output = sandbox.run(&[command, "--expect", value, "abc"]);
            assert_usage_error(
                &output,
                "--expect needs 64 hex digits for sha256, or 44 characters of padded base64",
            );
        }
    }
    // Four characters without padding are three bytes, not a CRC-16.
    assert_usage_error(
        &sandbox.run(&["check", "-a", "crc16-xmodem", "--expect", "nd0x", "abc"]),
        "--expect needs 4 hex digits for crc16-xmodem, or 4 characters of padded base64",
    );
}

#[test]
fn base64_help_lists_the_option_on_hash_and_check() {
    let sandbox = Sandbox::new();
    for command in ["hash", "check"] {
        let short = stdout(&sandbox.run(&[command, "-h"]));
        assert!(
            help_section(&short, "Options").contains("--base64"),
            "{short}"
        );
    }
    let long = stdout(&sandbox.run(&["hash", "--help"]));
    assert!(long.contains("RFC 4648"), "{long}");
    let check = stdout(&sandbox.run(&["check", "--help"]));
    assert!(check.contains("padded standard base64"), "{check}");
    assert!(
        check.contains("Read every digest as base64, never as hex"),
        "{check}"
    );
}

#[test]
fn base64_all_hex_base64_is_read_as_hex() {
    // SHAKE128 of `1` with 3 output bytes is `ebaf5c`, whose base64 `669c`
    // is made only of hex digits: hex is tried first, so it is read as a
    // two-byte hex digest, which is the wrong length, and never verifies.
    let sandbox = Sandbox::new();
    sandbox.write("one", b"1");
    let options = ["-a", "shake128", "--output-length", "3"];
    let args = [&["hash", "--base64"], &options[..], &["one"]].concat();
    assert_success(sandbox.run(&args), "669c  one\n");
    sandbox.write("SUMS", b"669c  one\n");
    let output = sandbox.run(&[&["check"], &options[..], &["SUMS"]].concat());
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty(), "{:?}", output.stdout);
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "hasher: SUMS:1: wrong digest length for shake128 with --output-length 3: \
         expected 6 hex digits, found 4; select the list's algorithm with -a, \
         or its digest length in bytes with --output-length\n"
    );
    let args = [&["check"], &options[..], &["--expect", "669c", "one"]].concat();
    assert_usage_error(
        &sandbox.run(&args),
        "--expect needs 6 hex digits for shake128, or 4 characters of padded base64",
    );
}

#[test]
fn base64_round_trips_with_parameters() {
    let sandbox = Sandbox::new();
    sandbox.write("a", b"abc");
    sandbox.write("b", &(0..=255u8).cycle().take(5000).collect::<Vec<_>>());
    let mut cases: Vec<Vec<&str>> = ["1", "2", "4", "5", "32", "33"]
        .iter()
        .map(|length| vec!["-a", "shake128", "--output-length", length])
        .collect();
    cases.push(vec!["-a", "xxh64", "--seed", "7"]);
    cases.push(vec!["-a", "siphash-2-4", "--key", SIPHASH_KEY]);
    cases.push(vec!["-a", "siphash-1-3", "--key", SIPHASH_KEY]);
    for options in &cases {
        let args = [&["hash", "--base64"], &options[..], &["a", "b"]].concat();
        let output = sandbox.run(&args);
        assert_eq!(output.status.code(), Some(0), "{options:?}");
        let sums = output.stdout;
        // The first field is base64, not the hex `hash` prints by default.
        let hex = stdout(&sandbox.run(&[&["hash"], &options[..], &["a"]].concat()));
        assert_ne!(
            String::from_utf8_lossy(&sums).split("  ").next(),
            hex.split("  ").next(),
            "{options:?}"
        );
        assert_success(
            sandbox.pipe(&[&["check"], &options[..]].concat(), &sums),
            "a: OK\nb: OK\n",
        );
        if options[1] == "xxh64" {
            let output = sandbox.pipe(&["check", "-a", "xxh64", "--seed", "8"], &sums);
            assert_eq!(output.status.code(), Some(1));
            assert_eq!(stdout(&output), "a: FAILED\nb: FAILED\n");
            assert!(output.stderr.is_empty(), "{:?}", output.stderr);
        }
    }
}

#[test]
fn base64_line_of_another_length_is_malformed_not_a_wrong_length() {
    let sandbox = Sandbox::new();
    sandbox.write("abc", b"abc");
    let output = sandbox.run(&["hash", "-a", "sha512", "--base64", "abc"]);
    assert_eq!(output.status.code(), Some(0));
    let output = sandbox.pipe(&["check", "-a", "sha256"], &output.stdout);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty(), "{:?}", output.stdout);
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "hasher: -:1: malformed line\n"
    );
}

/// Lines `{base64}  {label}` for SHAKE128 with 3 output bytes, as
/// `hash --base64` writes them, over `count` small files `f0`, `f1`, ...
fn base64_short_sums(sandbox: &Sandbox, count: usize) -> Vec<u8> {
    let mut names = Vec::new();
    for index in 0..count {
        let name = format!("f{index}");
        sandbox.write(&name, index.to_string().as_bytes());
        names.push(name);
    }
    let mut args = vec!["hash", "--base64", "-a", "shake128", "--output-length", "3"];
    args.extend(names.iter().map(String::as_str));
    let output = sandbox.run(&args);
    assert_eq!(output.status.code(), Some(0));
    output.stdout
}

#[test]
fn base64_forced_check_reads_all_hex_base64() {
    let sandbox = Sandbox::new();
    sandbox.write("one", b"1");
    let options = ["-a", "shake128", "--output-length", "3"];
    let sums = stdout(&sandbox.run(&[&["hash", "--base64"], &options[..], &["one"]].concat()));
    assert_eq!(sums, "669c  one\n");
    let check = [&["check", "--base64"], &options[..]].concat();
    assert_success(sandbox.pipe(&check, sums.as_bytes()), "one: OK\n");
    let quiet = [&check[..], &["-q"]].concat();
    assert_success(sandbox.pipe(&quiet, sums.as_bytes()), "");
    for command in ["hash", "check"] {
        let args = [
            &[command, "--base64"],
            &options[..],
            &["--expect", "669c", "one"],
        ]
        .concat();
        assert_success(sandbox.run(&args), "one: OK\n");
    }
    let args = [&check[..], &["-q", "--expect", "669c", "one"]].concat();
    assert_success(sandbox.run(&args), "");
}

#[test]
fn base64_forced_check_round_trips_many_short_digests() {
    let sandbox = Sandbox::new();
    let count = 300;
    let sums = base64_short_sums(&sandbox, count);
    let all_hex = String::from_utf8_lossy(&sums)
        .lines()
        .filter(|line| {
            line.split("  ")
                .next()
                .unwrap()
                .bytes()
                .all(|b| b.is_ascii_hexdigit())
        })
        .count();
    // About 1 in 72 is made only of hex digits; with --base64 all verify.
    assert!(all_hex > 0, "no all-hex digest among {count}");
    let output = sandbox.pipe(
        &[
            "check",
            "--base64",
            "-q",
            "-a",
            "shake128",
            "--output-length",
            "3",
        ],
        &sums,
    );
    assert_success(output, "");
    // Without --base64, exactly those lines get the wrong-length diagnostic.
    let output = sandbox.pipe(
        &["check", "-q", "-a", "shake128", "--output-length", "3"],
        &sums,
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty(), "{:?}", output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(stderr.lines().count(), all_hex, "{stderr}");
    assert!(
        stderr
            .lines()
            .all(|line| line.contains("wrong digest length")),
        "{stderr}"
    );
}

#[test]
fn base64_forced_check_rejects_hex() {
    let sandbox = Sandbox::new();
    sandbox.write("abc", b"abc");
    sandbox.write(
        "SUMS",
        format!("{ABC}  abc\n{BASE64_SHA256_ABC}  abc\n").as_bytes(),
    );
    let output = sandbox.run(&["check", "--base64", "SUMS"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stdout(&output), "abc: OK\n");
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "hasher: SUMS:1: malformed line\n"
    );
    for command in ["hash", "check"] {
        assert_usage_error(
            &sandbox.run(&[command, "--base64", "--expect", ABC, "abc"]),
            "--expect needs 44 characters of padded base64 for sha256 with --base64",
        );
        assert_success(
            sandbox.run(&[command, "--base64", "--expect", BASE64_SHA256_ABC, "abc"]),
            "abc: OK\n",
        );
    }
    // Two- and four-byte digests: base64 verifies, hex is rejected.
    for (algorithm, hex, base64) in [
        ("crc16-xmodem", "9dd6", "ndY="),
        ("crc32", "352441c2", "NSRBwg=="),
    ] {
        sandbox.write("SUMS", format!("{base64}  abc\n{hex}  abc\n").as_bytes());
        let output = sandbox.run(&["check", "--base64", "-a", algorithm, "SUMS"]);
        assert_eq!(output.status.code(), Some(1));
        assert_eq!(stdout(&output), "abc: OK\n");
        assert_eq!(
            String::from_utf8_lossy(&output.stderr),
            "hasher: SUMS:2: malformed line\n"
        );
        for command in ["hash", "check"] {
            assert_success(
                sandbox.run(&[
                    command, "--base64", "-a", algorithm, "--expect", base64, "abc",
                ]),
                "abc: OK\n",
            );
            let output =
                sandbox.run(&[command, "--base64", "-a", algorithm, "--expect", hex, "abc"]);
            assert_eq!(output.status.code(), Some(2), "{algorithm} {command}");
        }
    }
}

/// A 136-byte XXH3 custom secret in hex: byte i is (37 i + 11) mod 256, the
/// secret of `tests/vectors/xxh3-*/reference-lengths-secret-136.tsv`.
fn xxh3_secret_136() -> String {
    (0..136usize)
        .map(|i| format!("{:02x}", (37 * i + 11) % 256))
        .collect()
}

/// The XXH3 default secret, section "Seed and Secret" of the specification.
const XXH3_DEFAULT_SECRET: &str = "b8fe6c3923a44bbe7c01812cf721ad1cded46de9839097db7240a4a4b7b3671f\
    cb79e64eccc0e578825ad07dccff7221b8084674f743248ee03590e6813a264c\
    3c2852bb91c300cb88d0658b1b532ea371644897a20df94e3819ef46a9deacd8\
    a8fa763fe39c343ff9dcbbc7c70b4f1d8a51e04bcdb45931c89f7ec9d9787364\
    eac5ac8334d3ebc3c581a0fffa1363eb170ddd51b7f0da49d316552629d4689e\
    2b16be587d47a1fc8ff8b8d17ad031ce45cb3a8f95160428afd7fbcabb4b407e";

/// The pattern input of the reference sets: byte i is i mod 251.
fn xxh3_pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

/// `--key` with a 136-byte secret against two rows of the reference set
/// (`short` for 3 bytes, `long` for 1,000), through `hash`, `check`,
/// `check --expect` and `hash --expect`.
fn check_xxh3_key(name: &str, short: &str, long: &str) {
    let sandbox = Sandbox::new();
    let key = xxh3_secret_136();
    sandbox.write("short.bin", &xxh3_pattern(3));
    sandbox.write("long.bin", &xxh3_pattern(1000));
    let sums = sandbox.run(&["hash", "-a", name, "--key", &key, "short.bin", "long.bin"]);
    assert_success(
        Sandbox::new().pipe(&["hash", "-a", name, "--key", &key], &xxh3_pattern(3)),
        &format!("{short}  -\n"),
    );
    assert_eq!(sums.status.code(), Some(0));
    assert_eq!(
        stdout(&sums),
        format!("{short}  short.bin\n{long}  long.bin\n")
    );
    sandbox.write("sums", &sums.stdout);
    assert_success(
        sandbox.run(&["check", "-a", name, "--key", &key, "sums"]),
        "short.bin: OK\nlong.bin: OK\n",
    );
    let output = sandbox.run(&["check", "-a", name, "sums"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stdout, b"short.bin: FAILED\nlong.bin: FAILED\n");
    assert_success(
        sandbox.run(&[
            "check", "-a", name, "--key", &key, "--expect", long, "long.bin",
        ]),
        "long.bin: OK\n",
    );
    assert_success(
        sandbox.run(&[
            "hash", "-a", name, "--key", &key, "--expect", long, "long.bin",
        ]),
        "long.bin: OK\n",
    );
    // --simd and --jobs change nothing.
    for extra in [&["--simd"][..], &["--jobs", "4"][..], &["--jobs", "1"][..]] {
        let mut args = vec!["hash", "-a", name, "--key", &key];
        args.extend_from_slice(extra);
        args.extend(["short.bin", "long.bin"]);
        let output = sandbox.run(&args);
        if extra == ["--simd"] && output.status.code() == Some(2) {
            // A build without the `simd` feature rejects --simd.
            continue;
        }
        assert_eq!(output.status.code(), Some(0), "{extra:?}");
        assert_eq!(output.stdout, sums.stdout, "{extra:?}");
    }
}

/// The default secret as `--key` gives the digest without options, for
/// short, medium and long inputs.
fn check_xxh3_default_secret_key(name: &str) {
    let sandbox = Sandbox::new();
    let key = XXH3_DEFAULT_SECRET.replace(' ', "");
    assert_eq!(key.len(), 384);
    for len in [0, 3, 100, 200, 241, 5000] {
        let input = xxh3_pattern(len);
        let plain = sandbox.pipe(&["hash", "-a", name], &input);
        let keyed = sandbox.pipe(&["hash", "-a", name, "--key", &key], &input);
        assert_eq!(plain.status.code(), Some(0));
        assert_eq!(keyed.status.code(), Some(0));
        assert_eq!(keyed.stdout, plain.stdout, "length {len}");
    }
}

/// A seed with a key and a key of a wrong length are usage errors before
/// any input is read.
fn check_xxh3_bad_keys(name: &str) {
    let sandbox = Sandbox::new();
    let key = xxh3_secret_136();
    for command in ["hash", "check"] {
        for seed in ["0", "1"] {
            let output = sandbox.pipe(
                &[
                    command,
                    "-a",
                    name,
                    "--seed",
                    seed,
                    "--key",
                    &key,
                    "missing.txt",
                ],
                b"",
            );
            assert_usage_error(
                &output,
                &format!("--key: {name} takes either seed or key, not both"),
            );
            assert!(!String::from_utf8_lossy(&output.stderr).contains("missing"));
        }
        for (key, len) in [(key[..270].to_owned(), 135), ("00".repeat(4097), 4097)] {
            let output = sandbox.pipe(&[command, "-a", name, "--key", &key, "missing.txt"], b"");
            assert_usage_error(
                &output,
                &format!(
                    "--key: {name} takes a key of 136 to 4096 bytes, not {len} \
                     (272 to 8192 hex digits)"
                ),
            );
            assert!(!String::from_utf8_lossy(&output.stderr).contains("missing"));
        }
    }
    // The longest key is accepted.
    let output = sandbox.pipe(&["hash", "-a", name, "--key", &"ab".repeat(4096)], b"abc");
    assert_eq!(output.status.code(), Some(0));
}

#[test]
fn xxh3_64_key_is_a_custom_secret() {
    check_xxh3_key("xxh3-64", "55306a4a2843af15", "49c26ad7333b0e11");
}

#[test]
fn xxh3_128_key_is_a_custom_secret() {
    check_xxh3_key(
        "xxh3-128",
        "0e36fc0b1a16787255306a4a2843af15",
        "f2e6df669495e1c249c26ad7333b0e11",
    );
}

#[test]
fn xxh3_64_default_secret_as_key_is_the_default() {
    check_xxh3_default_secret_key("xxh3-64");
}

#[test]
fn xxh3_128_default_secret_as_key_is_the_default() {
    check_xxh3_default_secret_key("xxh3-128");
}

#[test]
fn xxh3_64_seed_with_key_and_wrong_key_lengths_are_usage_errors() {
    check_xxh3_bad_keys("xxh3-64");
}

#[test]
fn xxh3_128_seed_with_key_and_wrong_key_lengths_are_usage_errors() {
    check_xxh3_bad_keys("xxh3-128");
}

#[test]
fn xxh3_64_algorithms_shows_the_key() {
    let output = Sandbox::new().run(&["algorithms", "xxh3-64"]);
    assert_eq!(output.status.code(), Some(0));
    let text = stdout(&output);
    assert!(text.contains("parameters: seed, key\n"), "{text}");
    assert!(
        text.contains(
            "key: --key HEX, a custom secret of 136 to 4096 bytes (272 to 8192 hex digits), \
             optionally after 0x; used in place of the default secret; no default key; \
             cannot be combined with --seed;"
        ),
        "{text}"
    );
}

/// Runs `args` with stdout on a pipe whose reading end is already closed, so
/// the first write fails with a broken pipe whatever the timing.
fn run_with_closed_stdout(sandbox: &Sandbox, args: &[&str], input: &[u8]) -> Output {
    let (reader, writer) = io::pipe().unwrap();
    drop(reader);
    let mut child = sandbox
        .cli()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(writer)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    match child.stdin.take().unwrap().write_all(input) {
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => {}
        result => result.unwrap(),
    }
    child.wait_with_output().unwrap()
}

#[test]
fn closed_output_pipe_exits_141_silently() {
    let sandbox = Sandbox::new();
    sandbox.write("abc", b"abc");
    for args in [
        &["hash", "-"][..],
        &["hash", "abc", "abc"],
        &["check", "--expect", ABC, "-"],
        &["algorithms"],
        &["algorithms", "sha256"],
        &["--help"],
        &["--version"],
    ] {
        let output = run_with_closed_stdout(&sandbox, args, b"abc");
        assert_eq!(output.status.code(), Some(141), "{args:?}");
        assert!(output.stderr.is_empty(), "{args:?}: {:?}", output.stderr);
    }
    let sums = format!("{ABC}  abc\n");
    let output = run_with_closed_stdout(&sandbox, &["check"], sums.as_bytes());
    assert_eq!(output.status.code(), Some(141));
    assert!(output.stderr.is_empty(), "{:?}", output.stderr);
}

/// Closing the output pipe while `hash` is running, as `head -1` does.
#[cfg(unix)]
#[test]
fn sha256_hash_stops_with_141_when_the_reader_goes_away() {
    let sandbox = Sandbox::new();
    let mut child = sandbox
        .cli()
        .args(["hash", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(b"abc").unwrap();
    drop(stdin);
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(141));
    assert!(output.stderr.is_empty(), "{:?}", output.stderr);
}

#[cfg(target_os = "linux")]
#[test]
fn sha256_hash_reports_a_full_disk() {
    let sandbox = Sandbox::new();
    sandbox.write("abc", b"abc");
    let full = fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .unwrap();
    let output = sandbox
        .cli()
        .args(["hash", "abc"])
        .stdout(full)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.starts_with("hasher: "), "{stderr}");
    assert!(stderr.contains("No space left on device"), "{stderr}");
}

/// The names `hash` escapes, and the escaped labels, on platforms whose file
/// systems accept them.
#[cfg(unix)]
#[test]
fn sha256_escaped_names_round_trip_through_check() {
    let sandbox = Sandbox::new();
    let names = [
        ("back\\slash", "back\\\\slash"),
        ("line\nfeed", "line\\nfeed"),
        ("carriage\rreturn", "carriage\\rreturn"),
        ("tab\there", "tab\\x09here"),
        ("esc\x1b[0m", "esc\\x1b[0m"),
    ];
    for (name, _) in names {
        sandbox.write(name, b"abc");
    }
    let mut hash = sandbox.cli();
    hash.arg("hash").args(names.iter().map(|(name, _)| name));
    let digests = hash.output().unwrap();
    let expected: String = names
        .iter()
        .map(|(_, label)| format!("\\{ABC}  {label}\n"))
        .collect();
    assert_success(digests.clone(), &expected);
    let mut base64 = sandbox.cli();
    base64
        .args(["hash", "--base64"])
        .args(names.iter().map(|(name, _)| name));
    let base64 = base64.output().unwrap();
    let expected_base64: String = names
        .iter()
        .map(|(_, label)| format!("\\{BASE64_SHA256_ABC}  {label}\n"))
        .collect();
    assert_success(base64.clone(), &expected_base64);
    let verdicts: String = names
        .iter()
        .map(|(_, label)| format!("{label}: OK\n"))
        .collect();
    for sums in [digests.stdout, base64.stdout] {
        sandbox.write("SUMS", &sums);
        assert_success(sandbox.run(&["check", "SUMS"]), &verdicts);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn sha256_non_utf8_names_round_trip_through_check() {
    use std::os::unix::ffi::OsStrExt;
    let sandbox = Sandbox::new();
    let name = std::ffi::OsStr::from_bytes(b"caf\xe9");
    fs::write(sandbox.0.join(name), b"abc").unwrap();
    let digests = sandbox.cli().arg("hash").arg(name).output().unwrap();
    assert_success(digests.clone(), &format!("\\{ABC}  caf\\xe9\n"));
    sandbox.write("SUMS", &digests.stdout);
    assert_success(sandbox.run(&["check", "SUMS"]), "caf\\xe9: OK\n");
}

#[test]
fn sha256_plain_names_have_no_escape_marker() {
    let sandbox = Sandbox::new();
    sandbox.write("plain.txt", b"abc");
    sandbox.write(" two  spaces", b"abc");
    let digests = sandbox.run(&["hash", "plain.txt", " two  spaces"]);
    assert_success(
        digests.clone(),
        &format!("{ABC}  plain.txt\n{ABC}   two  spaces\n"),
    );
    sandbox.write("SUMS", &digests.stdout);
    assert_success(
        sandbox.run(&["check", "SUMS"]),
        "plain.txt: OK\n two  spaces: OK\n",
    );
}

/// Without the leading backslash a name is taken literally, as GNU does.
#[cfg(unix)]
#[test]
fn sha256_check_takes_unmarked_names_literally() {
    let sandbox = Sandbox::new();
    sandbox.write("a\\\\b", b"abc");
    sandbox.write("SUMS", format!("{ABC}  a\\\\b\n").as_bytes());
    assert_success(sandbox.run(&["check", "SUMS"]), "a\\\\\\\\b: OK\n");
    // The same name with the marker is `a\b`, which does not exist.
    sandbox.write("SUMS", format!("\\{ABC}  a\\\\b\n").as_bytes());
    let output = sandbox.run(&["check", "SUMS"]);
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.starts_with("hasher: a\\\\b: "), "{stderr}");
}

#[test]
fn sha256_check_reads_the_binary_marker() {
    let sandbox = Sandbox::new();
    sandbox.write("a.txt", b"abc");
    sandbox.write("SUMS", format!("{ABC} *a.txt\n").as_bytes());
    assert_success(sandbox.run(&["check", "SUMS"]), "a.txt: OK\n");
    sandbox.write("SUMS", format!("{ABC}  *a.txt\n").as_bytes());
    let output = sandbox.run(&["check", "SUMS"]);
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.starts_with("hasher: *a.txt: "), "{stderr}");
}

#[test]
fn sha256_check_reads_tagged_lines() {
    let sandbox = Sandbox::new();
    sandbox.write("a.txt", b"abc");
    sandbox.write("x) = y", b"abc");
    sandbox.write(
        "SUMS",
        format!(
            "SHA256 (a.txt) = {ABC}\n\
             SHA256 (a.txt) = {BASE64_SHA256_ABC}\n\
             sha-256 (x) = y) = {ABC}\r\n"
        )
        .as_bytes(),
    );
    assert_success(
        sandbox.run(&["check", "SUMS"]),
        "a.txt: OK\na.txt: OK\nx) = y: OK\n",
    );
    sandbox.write(
        "SUMS",
        format!("SHA512/256 (a.txt) = {SHA512_256_ABC}\n").as_bytes(),
    );
    assert_success(
        sandbox.run(&["check", "-a", "sha512-256", "SUMS"]),
        "a.txt: OK\n",
    );
    sandbox.write(
        "SUMS",
        format!(
            "SHA512 (a.txt) = {SHA512_ABC}\n\
             BLAKE2b (a.txt) = {ABC}\n\
             SHA256 (a.txt) = {ABC}\n"
        )
        .as_bytes(),
    );
    let output = sandbox.run(&["check", "SUMS"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stdout(&output), "a.txt: OK\n");
    assert_eq!(
        String::from_utf8(output.stderr).unwrap(),
        "hasher: SUMS:1: line is for sha512, not sha256; use -a sha512\n\
         hasher: SUMS:2: malformed line\n"
    );
}

#[cfg(unix)]
#[test]
fn sha256_check_reads_escaped_tagged_lines() {
    let sandbox = Sandbox::new();
    sandbox.write("a\nb", b"abc");
    sandbox.write("SUMS", format!("\\SHA256 (a\\nb) = {ABC}\n").as_bytes());
    assert_success(sandbox.run(&["check", "SUMS"]), "a\\nb: OK\n");
}
