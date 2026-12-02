//! Parsers and checks shared by the `public_<algorithm>.rs` test files and
//! `conformance.rs`.
//!
//! Every test file compiles its own copy of this module and uses only part of
//! it, so in a single-feature build most items are unused in some test crate.
//! `dead_code` is allowed for the whole module for that reason.
#![allow(dead_code)]

use std::io::{self, Read};

use hasher::{Algorithm, Digest, Execution, Hasher, Params, hash_bytes};

/// Bytes of the stack buffer `Hasher::digest_reader` starts with.
pub const READER_STACK_BUFFER: usize = 32 * 1024;

/// Bytes of the heap buffer `Hasher::digest_reader` switches to once it has
/// read more than `READER_STACK_BUFFER` bytes.
pub const READER_HEAP_BUFFER: usize = 256 * 1024;

/// Input lengths on both sides of each edge of the two-stage reader, for a
/// reader that fills every buffer it is given: one stack buffer, two stack
/// buffers (the second read is the one that passes the stack size, so the
/// switch to the heap buffer follows it), and two stack buffers plus one heap
/// buffer.
pub const READER_BOUNDARY_LENGTHS: [usize; 9] = [
    READER_STACK_BUFFER - 1,
    READER_STACK_BUFFER,
    READER_STACK_BUFFER + 1,
    2 * READER_STACK_BUFFER - 1,
    2 * READER_STACK_BUFFER,
    2 * READER_STACK_BUFFER + 1,
    2 * READER_STACK_BUFFER + READER_HEAP_BUFFER - 1,
    2 * READER_STACK_BUFFER + READER_HEAP_BUFFER,
    2 * READER_STACK_BUFFER + READER_HEAP_BUFFER + 1,
];

/// A reader that returns at most `limit` bytes per read and fails with
/// `Interrupted` before every `interrupt_every`-th read.
pub struct LimitedReader<'a> {
    pub remaining: &'a [u8],
    pub limit: usize,
    pub interrupt_every: usize,
    reads: usize,
}

impl<'a> LimitedReader<'a> {
    pub fn new(remaining: &'a [u8], limit: usize, interrupt_every: usize) -> Self {
        Self {
            remaining,
            limit,
            interrupt_every,
            reads: 0,
        }
    }
}

impl Read for LimitedReader<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.reads += 1;
        if self.reads.is_multiple_of(self.interrupt_every) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let limit = buffer.len().min(self.limit);
        self.remaining.read(&mut buffer[..limit])
    }
}

/// Asserts that `digest_reader` gives the digest of one `update` of the same
/// pattern input: through a slice, which fills every buffer, at every length
/// in `READER_BOUNDARY_LENGTHS`; through a reader of at most 13 bytes per
/// read, which passes the stack size in the middle of a read, up to the
/// second stack edge; and through a reader of at most 40,000 bytes per read,
/// which leaves every heap buffer partly filled, at the longest length. Both
/// short readers are interrupted now and then. The longer inputs are not
/// re-read through the short readers, so that the slow debug builds of the
/// Keccak family stay fast.
pub fn check_reader_boundaries(algorithm: Algorithm, params: &Params) {
    let longest = READER_BOUNDARY_LENGTHS[READER_BOUNDARY_LENGTHS.len() - 1];
    let input = pattern(longest);
    for execution in executions(algorithm) {
        check_reader_boundaries_with(algorithm, params, &execution, &input);
    }
}

fn check_reader_boundaries_with(
    algorithm: Algorithm,
    params: &Params,
    execution: &Execution,
    input: &[u8],
) {
    let longest = input.len();
    let hasher = || Hasher::with_execution(algorithm, params, execution).unwrap();
    for len in READER_BOUNDARY_LENGTHS {
        let message = &input[..len];
        let mut state = hasher();
        state.update(message).unwrap();
        let expected = state.finalize();
        let context = format!(
            "{} {params:?} {execution:?}, length {len}",
            algorithm.name()
        );
        assert_eq!(
            hasher().digest_reader(message).unwrap(),
            expected,
            "{context}, slice reader"
        );
        let mut readers = Vec::new();
        if len <= 2 * READER_STACK_BUFFER + 1 {
            readers.push((13, 1000));
        }
        if len == longest {
            readers.push((40_000, 3));
        }
        for (limit, interrupt_every) in readers {
            let reader = LimitedReader::new(message, limit, interrupt_every);
            assert_eq!(
                hasher().digest_reader(reader).unwrap(),
                expected,
                "{context}, reads of at most {limit} bytes"
            );
        }
    }
}

/// The execution options every shared check runs `algorithm` with: the
/// portable default, and also `Execution::simd` when an accelerated back end
/// for `algorithm` is compiled in and usable on this CPU. Algorithms without
/// one are not run twice, which would only repeat the portable code.
pub fn executions(algorithm: Algorithm) -> Vec<Execution> {
    let mut executions = vec![Execution::new()];
    if algorithm.accelerated() {
        executions.push(Execution::new().simd(true));
    }
    executions
}

/// A hasher with default parameters and the given execution options.
pub fn hasher_with(algorithm: Algorithm, execution: &Execution) -> Hasher {
    Hasher::with_execution(algorithm, &Params::new(), execution).unwrap()
}

/// Decodes an even-length string of hex digits.
pub fn decode_hex(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0, "odd-length hex: {hex}");
    (0..hex.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).unwrap())
        .collect()
}

/// The project-owned input of the generated reference sets: byte i = i % 251.
pub fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

/// Asserts that a digest has the expected algorithm, bytes and hex.
pub fn check_digest(digest: Digest, algorithm: Algorithm, expected: &[u8], context: &str) {
    assert_eq!(digest.algorithm(), algorithm, "{context}");
    assert_eq!(digest.as_bytes(), expected, "{context}");
    let hex = expected
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    assert_eq!(digest.to_hex(), hex, "{context}");
}

/// Checks `message` one-shot with `hash_bytes`, then, with every execution in
/// [`executions`], in one update, split at half its length, and fed in chunks
/// of each size in `chunk_sizes`.
pub fn check_message(
    algorithm: Algorithm,
    message: &[u8],
    expected: &[u8],
    chunk_sizes: &[usize],
    context: &str,
) {
    check_digest(
        hash_bytes(algorithm, message).unwrap(),
        algorithm,
        expected,
        &format!("{context}, one-shot"),
    );
    let half = message.len() / 2;
    for execution in executions(algorithm) {
        let mut state = hasher_with(algorithm, &execution);
        state.update(message).unwrap();
        check_digest(
            state.finalize(),
            algorithm,
            expected,
            &format!("{context}, {execution:?}, one update"),
        );
        let mut state = hasher_with(algorithm, &execution);
        state.update(&message[..half]).unwrap();
        state.update(&message[half..]).unwrap();
        check_digest(
            state.finalize(),
            algorithm,
            expected,
            &format!("{context}, {execution:?}, split at {half}"),
        );
        for &size in chunk_sizes {
            let mut state = hasher_with(algorithm, &execution);
            for chunk in message.chunks(size) {
                state.update(chunk).unwrap();
            }
            check_digest(
                state.finalize(),
                algorithm,
                expected,
                &format!("{context}, {execution:?}, {size}-byte chunks"),
            );
        }
    }
}

/// Lines of a NIST CAVP `.rsp` file with the line ending removed (the files
/// use CRLF), skipping `#` comments and blank lines.
fn rsp_lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .map(|line| line.trim_end_matches('\r'))
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
}

/// Splits `name = value`, asserting the name.
fn field<'a>(line: &'a str, name: &str) -> &'a str {
    let (key, value) = line
        .split_once(" = ")
        .unwrap_or_else(|| panic!("expected `{name} = ...`, found {line:?}"));
    assert_eq!(key, name, "unexpected line {line:?}");
    value
}

/// The unit of the `[L = n]` header: the SHS (SHA-1 and SHA-2) files give the
/// digest length in bytes, the SHA-3 files in bits.
#[derive(Clone, Copy)]
pub enum LengthUnit {
    Bytes,
    Bits,
}

impl LengthUnit {
    fn header_value(self, digest_bytes: usize) -> usize {
        match self {
            LengthUnit::Bytes => digest_bytes,
            LengthUnit::Bits => 8 * digest_bytes,
        }
    }
}

/// Parses the `[L = n]` line and returns n.
fn digest_length(line: Option<&str>) -> usize {
    let line = line.expect("missing [L = n] line");
    let value = line
        .strip_prefix("[L = ")
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or_else(|| panic!("expected [L = n], found {line:?}"));
    value.parse().unwrap()
}

/// One record of a CAVP ShortMsg or LongMsg file.
pub struct MessageCase {
    pub len_bits: usize,
    pub message: Vec<u8>,
    pub digest: Vec<u8>,
}

/// Parses a CAVP ShortMsg or LongMsg file. `Len = 0` is written with
/// `Msg = 00` and stands for the empty message. Each record's `Len` must be
/// 8 times the message byte length, and each `MD` must be `L` bytes long.
pub fn parse_message_file(text: &str, digest_bytes: usize) -> Vec<MessageCase> {
    parse_message_file_with_unit(text, digest_bytes, LengthUnit::Bytes)
}

/// [`parse_message_file`] for a file whose `[L = n]` header is in `unit`.
pub fn parse_message_file_with_unit(
    text: &str,
    digest_bytes: usize,
    unit: LengthUnit,
) -> Vec<MessageCase> {
    let mut lines = rsp_lines(text);
    assert_eq!(digest_length(lines.next()), unit.header_value(digest_bytes));
    let cases = message_records(lines, "MD", digest_bytes);
    for (index, case) in cases.iter().enumerate() {
        assert_eq!(
            case.len_bits,
            8 * case.message.len(),
            "Len for case {index}"
        );
    }
    cases
}

/// Reads `Len`, `Msg` and `<digest_field>` records (`MD` in the hash files,
/// `Output` in the SHAKE files) until the lines run out. `Len = 0` is
/// written with `Msg = 00` and stands for the empty message; otherwise `Msg`
/// holds the `Len` bits rounded up to whole bytes. Each digest must be
/// `digest_bytes` long.
fn message_records<'a>(
    mut lines: impl Iterator<Item = &'a str>,
    digest_field: &str,
    digest_bytes: usize,
) -> Vec<MessageCase> {
    let mut cases = Vec::new();
    while let Some(line) = lines.next() {
        let len_bits: usize = field(line, "Len").parse().unwrap();
        let mut message = decode_hex(field(lines.next().expect("missing Msg"), "Msg"));
        let digest = decode_hex(field(
            lines
                .next()
                .unwrap_or_else(|| panic!("missing {digest_field}")),
            digest_field,
        ));
        if len_bits == 0 {
            assert_eq!(message, [0], "Len = 0 must be written as Msg = 00");
            message.clear();
        }
        assert_eq!(
            message.len(),
            len_bits.div_ceil(8),
            "Msg for case {}",
            cases.len()
        );
        assert_eq!(
            digest.len(),
            digest_bytes,
            "{digest_field} for case {}",
            cases.len()
        );
        cases.push(MessageCase {
            len_bits,
            message,
            digest,
        });
    }
    cases
}

/// The records of a Keccak team known-answer file (`ShortMsgKAT_<n>.txt`,
/// `LongMsgKAT_<n>.txt`) split by whether `Len` is a whole number of bytes.
pub struct KatFile {
    /// The records whose `Len` is a multiple of 8, in file order.
    pub byte_aligned: Vec<MessageCase>,
    /// The number of records whose `Len` is not a multiple of 8.
    pub skipped: usize,
}

/// Parses a Keccak team known-answer file: `#` comment lines, then `Len`,
/// `Msg` and `MD` records separated by blank lines, with no `[L = n]` header.
/// The `Hasher` API takes whole bytes, so records whose `Len` is not a
/// multiple of 8 are counted in `skipped` and not returned.
pub fn parse_keccak_kat(text: &str, digest_bytes: usize) -> KatFile {
    let (byte_aligned, partial): (Vec<_>, Vec<_>) =
        message_records(rsp_lines(text), "MD", digest_bytes)
            .into_iter()
            .partition(|case| case.len_bits % 8 == 0);
    KatFile {
        byte_aligned,
        skipped: partial.len(),
    }
}

/// A parsed CAVP Monte file: the seed and the checkpoints in COUNT order.
pub struct MonteFile {
    pub seed: Vec<u8>,
    pub checkpoints: Vec<Vec<u8>>,
}

/// Parses a CAVP Monte file, asserting `COUNT` runs 0, 1, 2, ... in order.
pub fn parse_monte_file(text: &str, digest_bytes: usize) -> MonteFile {
    parse_monte_file_with_unit(text, digest_bytes, LengthUnit::Bytes)
}

/// [`parse_monte_file`] for a file whose `[L = n]` header is in `unit`.
pub fn parse_monte_file_with_unit(text: &str, digest_bytes: usize, unit: LengthUnit) -> MonteFile {
    let mut lines = rsp_lines(text);
    assert_eq!(digest_length(lines.next()), unit.header_value(digest_bytes));
    let seed = decode_hex(field(lines.next().expect("missing Seed"), "Seed"));
    assert_eq!(seed.len(), digest_bytes);
    let mut checkpoints = Vec::new();
    while let Some(line) = lines.next() {
        let count: usize = field(line, "COUNT").parse().unwrap();
        assert_eq!(count, checkpoints.len(), "COUNT out of order");
        let digest = decode_hex(field(lines.next().expect("missing MD"), "MD"));
        assert_eq!(digest.len(), digest_bytes);
        checkpoints.push(digest);
    }
    MonteFile { seed, checkpoints }
}

/// Runs the SHAVS section 6.4 Monte Carlo test and compares every checkpoint:
/// for each j, MD0 = MD1 = MD2 = Seed; for i in 3..=1002,
/// MDi = SHA(MD(i-3) || MD(i-2) || MD(i-1)); checkpoint j and the next Seed
/// are MD1002. The three-part message is fed as three updates.
///
/// Runs once with every execution in [`executions`].
pub fn run_monte_carlo(algorithm: Algorithm, monte: &MonteFile) {
    for execution in executions(algorithm) {
        run_monte_carlo_with(algorithm, &execution, monte);
    }
}

fn run_monte_carlo_with(algorithm: Algorithm, execution: &Execution, monte: &MonteFile) {
    let mut seed = monte.seed.clone();
    for (j, expected) in monte.checkpoints.iter().enumerate() {
        let mut window = [seed.clone(), seed.clone(), seed];
        for _ in 3..=1002 {
            let mut state = hasher_with(algorithm, execution);
            for part in &window {
                state.update(part).unwrap();
            }
            let next = state.finalize().as_bytes().to_vec();
            window.rotate_left(1);
            window[2] = next;
        }
        let [_, _, last] = window;
        assert_eq!(
            last, *expected,
            "Monte Carlo checkpoint COUNT = {j}, {execution:?}"
        );
        seed = last;
    }
}

/// Runs the SHA3VS section 6.2.3 Monte Carlo test and compares every
/// checkpoint: MD0 = Seed; for each j, MDi = SHA3(MD(i-1)) for i in 1..=1000,
/// checkpoint j is MD1000, and MD1000 becomes MD0 of the next j. Unlike the
/// SHAVS procedure, each message is the previous digest alone.
pub fn run_sha3_monte_carlo(algorithm: Algorithm, monte: &MonteFile) {
    let mut md = monte.seed.clone();
    for (j, expected) in monte.checkpoints.iter().enumerate() {
        for _ in 1..=1000 {
            md = hash_bytes(algorithm, &md).unwrap().as_bytes().to_vec();
        }
        assert_eq!(md, *expected, "Monte Carlo checkpoint COUNT = {j}");
    }
}

/// A bit count from a SHAKE file, which the byte-oriented API must express in
/// whole bytes.
fn bytes_of(bits: &str) -> usize {
    let bits: usize = bits.parse().unwrap();
    assert_eq!(bits % 8, 0, "{bits} bits is not whole bytes");
    bits / 8
}

/// Consumes the header lines `[<name> = <value>]` before the first record and
/// asserts that they are exactly `expected`.
fn expect_header<'a>(
    lines: &mut std::iter::Peekable<impl Iterator<Item = &'a str>>,
    expected: &[String],
) {
    let mut header = Vec::new();
    while let Some(line) = lines.next_if(|line| line.starts_with('[')) {
        header.push(line.to_string());
    }
    assert_eq!(header, expected);
}

/// Parses a CAVP SHAKE ShortMsg or LongMsg file (SHA3VS, byte-oriented): the
/// header `[Outputlen = <bits>]`, then `Len`, `Msg` and `Output` records, each
/// `Output` `output_bytes` long and each `Len` a whole number of bytes.
pub fn parse_shake_message_file(text: &str, output_bytes: usize) -> Vec<MessageCase> {
    let mut lines = rsp_lines(text).peekable();
    expect_header(&mut lines, &[format!("[Outputlen = {}]", 8 * output_bytes)]);
    let cases = message_records(lines, "Output", output_bytes);
    for (index, case) in cases.iter().enumerate() {
        assert_eq!(8 * case.message.len(), case.len_bits, "case {index}");
    }
    cases
}

/// One record of a CAVP SHAKE VariableOut file.
pub struct VariableOutCase {
    pub count: usize,
    pub message: Vec<u8>,
    pub output: Vec<u8>,
}

/// Parses a CAVP SHAKE VariableOut file: the header naming the input length
/// and the minimum and maximum output lengths in bits as the header writes
/// them (SHAKE128's minimum, 125 bits, is not a whole byte), then `COUNT`,
/// `Outputlen`, `Msg` and `Output` records with `COUNT` 0, 1, 2, ... in
/// order. Each message is `input_bytes` long and each output `Outputlen`.
pub fn parse_shake_variable_file(
    text: &str,
    input_bytes: usize,
    (min_bits, max_bits): (usize, usize),
) -> Vec<VariableOutCase> {
    let mut lines = rsp_lines(text).peekable();
    expect_header(
        &mut lines,
        &[
            "[Tested for Output of byte-oriented messages]".to_string(),
            format!("[Input Length = {}]", 8 * input_bytes),
            format!("[Minimum Output Length (bits) = {min_bits}]"),
            format!("[Maximum Output Length (bits) = {max_bits}]"),
        ],
    );
    let mut cases = Vec::new();
    while let Some(line) = lines.next() {
        let count: usize = field(line, "COUNT").parse().unwrap();
        assert_eq!(count, cases.len(), "COUNT out of order");
        let output_len = bytes_of(field(lines.next().expect("missing Outputlen"), "Outputlen"));
        let message = decode_hex(field(lines.next().expect("missing Msg"), "Msg"));
        let output = decode_hex(field(lines.next().expect("missing Output"), "Output"));
        assert_eq!(message.len(), input_bytes, "COUNT = {count}");
        assert_eq!(output.len(), output_len, "COUNT = {count}");
        cases.push(VariableOutCase {
            count,
            message,
            output,
        });
    }
    cases
}

/// Runs the SHAKE Monte Carlo test of SHA3VS on a CAVP SHAKE Monte file and
/// returns the number of checkpoints, every one of which must match. The
/// procedure was reconstructed from its published description and confirmed
/// against every checkpoint of `SHAKE128Monte.rsp` and `SHAKE256Monte.rsp`
/// (see the READMEs in `tests/vectors/shake128/nist-cavp/` and
/// `tests/vectors/shake256/nist-cavp/`).
///
/// With the header's minimum and maximum output lengths `min` and `max` in
/// bytes, the first output length is `max`. Each iteration hashes the
/// leftmost 16 bytes of the previous output (the seed `Msg` for the first),
/// padded with zero bytes when that output is shorter, and the next output
/// length is `min + (r mod (max - min + 1))`, where `r` is the rightmost 16
/// bits of the new output read big-endian. Checkpoint j and its `Outputlen`
/// are the output of the 1000th iteration and the length it was squeezed to;
/// the next checkpoint continues from it.
pub fn run_shake_monte_carlo(
    algorithm: Algorithm,
    text: &str,
    (min, max): (usize, usize),
) -> usize {
    let mut lines = rsp_lines(text).peekable();
    expect_header(
        &mut lines,
        &[
            format!("[Minimum Output Length (bits) = {}]", 8 * min),
            format!("[Maximum Output Length (bits) = {}]", 8 * max),
        ],
    );
    let mut output = decode_hex(field(lines.next().expect("missing Msg"), "Msg"));
    assert_eq!(output.len(), 16);
    let mut output_len = max;
    let mut checkpoints = 0;
    while let Some(line) = lines.next() {
        let index: usize = field(line, "COUNT").parse().unwrap();
        assert_eq!(index, checkpoints, "COUNT out of order");
        let expected_len = bytes_of(field(lines.next().expect("missing Outputlen"), "Outputlen"));
        let expected = decode_hex(field(lines.next().expect("missing Output"), "Output"));
        let mut last_len = 0;
        for _ in 0..1000 {
            let mut message = [0; 16];
            let take = output.len().min(16);
            message[..take].copy_from_slice(&output[..take]);
            let params = Params::new().output_length(output_len);
            let mut state = Hasher::with_params(algorithm, &params).unwrap();
            state.update(&message).unwrap();
            output = state.finalize().as_bytes().to_vec();
            assert_eq!(output.len(), output_len);
            last_len = output_len;
            let rightmost = u16::from_be_bytes([output[output_len - 2], output[output_len - 1]]);
            output_len = min + usize::from(rightmost) % (max - min + 1);
        }
        assert_eq!(
            last_len, expected_len,
            "Monte Carlo COUNT = {index} Outputlen"
        );
        assert_eq!(output, expected, "Monte Carlo checkpoint COUNT = {index}");
        checkpoints += 1;
    }
    checkpoints
}

/// Checks a generated extendable-output reference set of `<recipe>\t<hex>`
/// lines, each a 65,536-byte output, whose recipes must be `names` (`empty`,
/// or `pattern-<n>` for the first n bytes of [`pattern`]). The outputs of
/// every length from 1 to 1,100 bytes, of the lengths on both sides of each
/// `rate`-byte block boundary up to 4,096 bytes, and of a few long lengths up
/// to 65,536 bytes must be prefixes of the reference output; the full length
/// also goes through [`check_with_params`] with byte and `rate`-byte chunks.
pub fn check_long_outputs(algorithm: Algorithm, text: &str, names: &[&str], rate: usize) {
    let cases = text
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let (name, hex) = line.split_once('\t').unwrap();
            (name, decode_hex(hex))
        })
        .collect::<Vec<_>>();
    assert_eq!(
        cases.iter().map(|(name, _)| *name).collect::<Vec<_>>(),
        names
    );
    let mut lengths = (1..=1100).collect::<Vec<usize>>();
    for block in (1..=4096 / rate).map(|blocks| blocks * rate) {
        lengths.extend([block - 1, block, block + 1]);
    }
    lengths.extend([8191, 8192, 32_768, 65_535, 65_536]);
    for (name, reference) in &cases {
        assert_eq!(reference.len(), 65_536, "{name}");
        let input = match *name {
            "empty" => Vec::new(),
            other => pattern(other["pattern-".len()..].parse().unwrap()),
        };
        for &length in &lengths {
            let params = Params::new().output_length(length);
            let mut state = Hasher::with_params(algorithm, &params).unwrap();
            state.update(&input).unwrap();
            let digest = state.finalize();
            assert_eq!(
                digest.as_bytes(),
                &reference[..length],
                "{name}, {length} bytes"
            );
        }
        check_with_params(
            algorithm,
            &Params::new().output_length(65_536),
            &input,
            reference,
            &[1, rate],
            &format!("{name}, 65536 bytes"),
        );
    }
}

/// One record of the BLAKE2 reference `blake2-kat.json`, vendored in
/// `tests/vectors/blake2b-512/` and read by the BLAKE2b-512 and BLAKE2s-256 tests: `{"hash": ..., "in": ..., "key": ..., "out": ...}`.
pub struct Blake2KatCase<'a> {
    pub hash: &'a str,
    pub input: &'a str,
    pub key: &'a str,
    pub out: &'a str,
}

/// Parses the flat JSON array of `blake2-kat.json`. Every record has exactly the
/// four string fields `hash`, `in`, `key` and `out`, in that order, and no value
/// contains an escape, a comma or a brace, so splitting on those is exact.
pub fn parse_blake2_kat(text: &str) -> Vec<Blake2KatCase<'_>> {
    assert!(!text.contains('\\'), "escapes are not expected");
    let body = text
        .trim()
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .expect("a JSON array");
    let mut cases = Vec::new();
    for record in body.split('}') {
        let record = record.trim().trim_start_matches(',').trim();
        if record.is_empty() {
            continue;
        }
        let record = record.strip_prefix('{').expect("a JSON object");
        let fields = record
            .split(',')
            .map(|field| {
                let (name, value) = field
                    .split_once(':')
                    .unwrap_or_else(|| panic!("invalid field {field:?}"));
                (json_string(name), json_string(value))
            })
            .collect::<Vec<_>>();
        let names = fields.iter().map(|(name, _)| *name).collect::<Vec<_>>();
        assert_eq!(
            names,
            ["hash", "in", "key", "out"],
            "record {}",
            cases.len()
        );
        cases.push(Blake2KatCase {
            hash: fields[0].1,
            input: fields[1].1,
            key: fields[2].1,
            out: fields[3].1,
        });
    }
    cases
}

/// The contents of a JSON string literal without escapes, surrounding whitespace allowed.
fn json_string(text: &str) -> &str {
    let trimmed = text.trim();
    trimmed
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .unwrap_or_else(|| panic!("expected a JSON string, found {trimmed:?}"))
}

/// Parses a generated `<length>\t<hex>` reference set and asserts that it
/// lists exactly the lengths 0..=4160 in order, each with `hex_digits` digits.
pub fn parse_reference_lengths(text: &str, hex_digits: usize) -> Vec<(usize, Vec<u8>)> {
    let cases = text
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let (len, hex) = line
                .split_once('\t')
                .unwrap_or_else(|| panic!("invalid fixture line: {line:?}"));
            assert_eq!(hex.len(), hex_digits, "invalid fixture line: {line:?}");
            (len.parse::<usize>().unwrap(), decode_hex(hex))
        })
        .collect::<Vec<_>>();
    assert_eq!(cases.len(), 4161);
    for (index, (len, _)) in cases.iter().enumerate() {
        assert_eq!(*len, index, "lengths must be 0..=4160 in order");
    }
    cases
}

/// Checks `message` through `Hasher::with_execution` with `params` and every
/// execution in [`executions`]: one update, a split at half its length, chunks
/// of each size in `chunk_sizes`, and `digest_reader`.
pub fn check_with_params(
    algorithm: Algorithm,
    params: &Params,
    message: &[u8],
    expected: &[u8],
    chunk_sizes: &[usize],
    context: &str,
) {
    for execution in executions(algorithm) {
        let context = format!("{context}, {execution:?}");
        check_with_params_with(
            algorithm,
            params,
            &execution,
            message,
            expected,
            chunk_sizes,
            &context,
        );
    }
}

fn check_with_params_with(
    algorithm: Algorithm,
    params: &Params,
    execution: &Execution,
    message: &[u8],
    expected: &[u8],
    chunk_sizes: &[usize],
    context: &str,
) {
    let hasher = || Hasher::with_execution(algorithm, params, execution).unwrap();
    let mut state = hasher();
    state.update(message).unwrap();
    check_digest(
        state.finalize(),
        algorithm,
        expected,
        &format!("{context}, one update"),
    );
    let half = message.len() / 2;
    let mut state = hasher();
    state.update(&message[..half]).unwrap();
    state.update(&message[half..]).unwrap();
    check_digest(
        state.finalize(),
        algorithm,
        expected,
        &format!("{context}, split at {half}"),
    );
    for &size in chunk_sizes {
        let mut state = hasher();
        for chunk in message.chunks(size) {
            state.update(chunk).unwrap();
        }
        check_digest(
            state.finalize(),
            algorithm,
            expected,
            &format!("{context}, {size}-byte chunks"),
        );
    }
    check_digest(
        hasher().digest_reader(message).unwrap(),
        algorithm,
        expected,
        &format!("{context}, digest_reader"),
    );
}

/// Checks a seeded `<length>\t<hex>` reference set for lengths 0..=4160 of
/// the pattern input through `Hasher::with_params` with `seed`.
pub fn check_seeded_reference_lengths(
    algorithm: Algorithm,
    seed: u64,
    text: &str,
    hex_digits: usize,
) {
    let cases = parse_reference_lengths(text, hex_digits);
    let input = pattern(4160);
    let params = Params::new().seed(seed);
    for (len, expected) in &cases {
        check_with_params(
            algorithm,
            &params,
            &input[..*len],
            expected,
            &[37],
            &format!("seed {seed:#x}, length {len}"),
        );
    }
}

/// The lengths of the inline seeded vectors: both sides of every size class
/// of XXH3 and of the XXH64 stripe and block boundaries.
pub const SEED_CLASS_LENGTHS: [usize; 15] = [
    0, 1, 3, 4, 8, 9, 16, 17, 128, 129, 240, 241, 1024, 1025, 4096,
];

/// Checks the pattern input at each of `SEED_CLASS_LENGTHS` with `seed`
/// against `expected`, which lists the digests in the same order.
pub fn check_seed_classes(algorithm: Algorithm, seed: u64, expected: &[&str]) {
    assert_eq!(expected.len(), SEED_CLASS_LENGTHS.len());
    let input = pattern(4096);
    let params = Params::new().seed(seed);
    for (len, hex) in SEED_CLASS_LENGTHS.iter().zip(expected) {
        check_with_params(
            algorithm,
            &params,
            &input[..*len],
            &decode_hex(hex),
            &[1, 63, 64, 65],
            &format!("seed {seed:#x}, length {len}"),
        );
    }
}

/// Asserts that seed 0 through `with_params` equals `Hasher::new` for every
/// pattern length 0..=300 and for a 70,000-byte pattern input.
pub fn check_seed_zero_is_the_default(algorithm: Algorithm) {
    let input = pattern(70_000);
    let params = Params::new().seed(0);
    let lengths = (0..=300).chain([70_000]);
    for len in lengths {
        let message = &input[..len];
        let expected = hash_bytes(algorithm, message).unwrap();
        let mut state = Hasher::new(algorithm);
        state.update(message).unwrap();
        assert_eq!(state.finalize(), expected, "Hasher::new, length {len}");
        check_with_params(
            algorithm,
            &params,
            message,
            expected.as_bytes(),
            &[37],
            &format!("seed 0, length {len}"),
        );
    }
}

/// Asserts that `digest_reader` equals `update` plus `finalize`, with and
/// without a seed, for short inputs and across both edges of the two-stage
/// read buffer (see [`check_reader_boundaries`]).
pub fn check_digest_reader_matches_update(algorithm: Algorithm) {
    check_digest_reader_matches_update_with_seed(algorithm, 0x0123_4567_89ab_cdef);
}

/// [`check_digest_reader_matches_update`] with `seed` as the seed, for an
/// algorithm whose seeds are narrower than 64 bits.
pub fn check_digest_reader_matches_update_with_seed(algorithm: Algorithm, seed: u64) {
    let input = pattern(241);
    for params in [Params::new(), Params::new().seed(seed)] {
        for len in [0, 1, 240, 241] {
            let message = &input[..len];
            let mut state = Hasher::with_params(algorithm, &params).unwrap();
            state.update(message).unwrap();
            let expected = state.finalize();
            let digest = Hasher::with_params(algorithm, &params)
                .unwrap()
                .digest_reader(message)
                .unwrap();
            assert_eq!(digest, expected, "{params:?}, length {len}");
        }
        check_reader_boundaries(algorithm, &params);
    }
}

/// Checks long pattern inputs with seeds through `Hasher::with_execution`
/// with every execution in [`executions`], one update and 37-byte and
/// 4,099-byte chunks, against `(seed, length, hex)` values from the reference
/// library.
pub fn check_long_seeded(algorithm: Algorithm, cases: &[(u64, usize, &str)]) {
    let input = pattern(1_000_003);
    for execution in executions(algorithm) {
        check_long_seeded_with(algorithm, &execution, &input, cases);
    }
}

fn check_long_seeded_with(
    algorithm: Algorithm,
    execution: &Execution,
    input: &[u8],
    cases: &[(u64, usize, &str)],
) {
    for &(seed, len, hex) in cases {
        let params = Params::new().seed(seed);
        let expected = decode_hex(hex);
        let message = &input[..len];
        let hasher = || Hasher::with_execution(algorithm, &params, execution).unwrap();
        let mut state = hasher();
        state.update(message).unwrap();
        let context = format!("seed {seed:#x}, length {len}, {execution:?}");
        check_digest(
            state.finalize(),
            algorithm,
            &expected,
            &format!("{context}, one update"),
        );
        for size in [37, 4099] {
            let mut state = hasher();
            for chunk in message.chunks(size) {
                state.update(chunk).unwrap();
            }
            check_digest(
                state.finalize(),
                algorithm,
                &expected,
                &format!("{context}, {size}-byte chunks"),
            );
        }
    }
}
