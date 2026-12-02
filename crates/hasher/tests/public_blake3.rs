//! BLAKE3 against the official test vectors, vendored unmodified as
//! `tests/vectors/blake3/test_vectors.json` (see the README there), and a
//! reference set generated with the official C implementation.
#![cfg(feature = "blake3")]

mod common;

use common::{check_message, decode_hex, parse_reference_lengths, pattern};
use hasher::Algorithm;

const ALGORITHM: Algorithm = Algorithm::Blake3;
const VECTORS: &str = include_str!("../../../tests/vectors/blake3/test_vectors.json");
const REFERENCE_LENGTHS: &str = include_str!("../../../tests/vectors/blake3/reference-lengths.tsv");

/// A JSON value, as far as `test_vectors.json` needs: objects keep their key order.
#[derive(Debug)]
enum Json {
    Object(Vec<(String, Json)>),
    Array(Vec<Json>),
    String(String),
    Number(u64),
}

impl Json {
    fn field(&self, name: &str) -> &Json {
        let Json::Object(fields) = self else {
            panic!("expected an object, found {self:?}");
        };
        fields
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value)
            .unwrap_or_else(|| panic!("missing field {name:?}"))
    }

    fn keys(&self) -> Vec<&str> {
        let Json::Object(fields) = self else {
            panic!("expected an object, found {self:?}");
        };
        fields.iter().map(|(key, _)| key.as_str()).collect()
    }

    fn as_str(&self) -> &str {
        let Json::String(text) = self else {
            panic!("expected a string, found {self:?}");
        };
        text
    }

    fn as_u64(&self) -> u64 {
        let Json::Number(number) = self else {
            panic!("expected a number, found {self:?}");
        };
        *number
    }

    fn as_array(&self) -> &[Json] {
        let Json::Array(items) = self else {
            panic!("expected an array, found {self:?}");
        };
        items
    }
}

/// A minimal JSON reader for the vendored file: objects, arrays, strings with
/// the simple escapes, and non-negative integers. Anything else panics.
struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl Parser<'_> {
    fn parse(text: &str) -> Json {
        let mut parser = Parser {
            bytes: text.as_bytes(),
            pos: 0,
        };
        let value = parser.value();
        parser.skip_whitespace();
        assert_eq!(parser.pos, parser.bytes.len(), "trailing data");
        value
    }

    fn skip_whitespace(&mut self) {
        while self
            .bytes
            .get(self.pos)
            .is_some_and(|byte| byte.is_ascii_whitespace())
        {
            self.pos += 1;
        }
    }

    fn next(&mut self) -> u8 {
        let byte = *self.bytes.get(self.pos).expect("unexpected end of JSON");
        self.pos += 1;
        byte
    }

    fn expect(&mut self, wanted: u8) {
        self.skip_whitespace();
        let byte = self.next();
        assert_eq!(byte, wanted, "at byte {}", self.pos - 1);
    }

    /// After an opening bracket: true if the container is empty or a comma
    /// precedes the next item, false at the closing bracket.
    fn more(&mut self, close: u8, first: bool) -> bool {
        self.skip_whitespace();
        if self.bytes[self.pos] == close {
            self.pos += 1;
            return false;
        }
        if !first {
            self.expect(b',');
        }
        true
    }

    fn value(&mut self) -> Json {
        self.skip_whitespace();
        match self.bytes[self.pos] {
            b'{' => {
                self.pos += 1;
                let mut fields = Vec::new();
                while self.more(b'}', fields.is_empty()) {
                    self.skip_whitespace();
                    let key = self.string();
                    self.expect(b':');
                    fields.push((key, self.value()));
                }
                Json::Object(fields)
            }
            b'[' => {
                self.pos += 1;
                let mut items = Vec::new();
                while self.more(b']', items.is_empty()) {
                    items.push(self.value());
                }
                Json::Array(items)
            }
            b'"' => Json::String(self.string()),
            b'0'..=b'9' => {
                let start = self.pos;
                while self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                    self.pos += 1;
                }
                let digits = std::str::from_utf8(&self.bytes[start..self.pos]).unwrap();
                Json::Number(digits.parse().unwrap())
            }
            other => panic!("unexpected byte {other:#04x} at {}", self.pos),
        }
    }

    fn string(&mut self) -> String {
        assert_eq!(self.next(), b'"', "expected a string at {}", self.pos - 1);
        let mut bytes = Vec::new();
        loop {
            match self.next() {
                b'"' => break,
                b'\\' => bytes.push(match self.next() {
                    escaped @ (b'"' | b'\\' | b'/') => escaped,
                    b'n' => b'\n',
                    b't' => b'\t',
                    other => panic!("unsupported escape \\{}", other as char),
                }),
                byte => bytes.push(byte),
            }
        }
        String::from_utf8(bytes).unwrap()
    }
}

/// Reads the input rule from the file's own `_comment`: each input is "filled
/// with a repeating sequence of N bytes: 0, 1, 2, ..., N-2, N-1, 0, 1, ...".
/// Returns N.
fn input_period(comment: &str) -> usize {
    let marker = "filled with a repeating sequence of ";
    let rest = &comment[comment.find(marker).expect("input rule in _comment") + marker.len()..];
    let (count, rest) = rest.split_once(" bytes: ").expect("byte count");
    let period: usize = count.parse().unwrap();
    let sequence = format!("0, 1, 2, ..., {}, {}, 0, 1,", period - 2, period - 1);
    assert!(rest.starts_with(&sequence), "unexpected rule: {rest:?}");
    period
}

#[test]
fn blake3_official_test_vectors_hash_mode() {
    let file = Parser::parse(VECTORS);
    assert_eq!(file.keys(), ["_comment", "key", "context_string", "cases"]);
    let comment = file.field("_comment").as_str();
    assert!(comment.contains("first 32 bytes match their default-length output"));
    let period = input_period(comment);
    assert_eq!(period, 251);

    let cases = file.field("cases").as_array();
    assert_eq!(cases.len(), 35, "cases in test_vectors.json");
    let mut skipped = 0;
    let mut previous_len = None;
    for (index, case) in cases.iter().enumerate() {
        assert_eq!(
            case.keys(),
            ["input_len", "hash", "keyed_hash", "derive_key"],
            "case {index}"
        );
        // The keyed_hash and derive_key modes are out of scope.
        skipped += 2;
        let len = usize::try_from(case.field("input_len").as_u64()).unwrap();
        assert!(previous_len < Some(len), "input lengths ascend");
        previous_len = Some(len);
        let message = (0..len).map(|i| (i % period) as u8).collect::<Vec<_>>();
        let extended = decode_hex(case.field("hash").as_str());
        // Each `hash` is an extended output; the default 32-byte hash is its prefix.
        assert_eq!(extended.len(), 131, "case {index}");
        check_message(
            ALGORITHM,
            &message,
            &extended[..32],
            &[37, 1024],
            &format!("test_vectors.json hash, input_len {len}"),
        );
    }
    assert_eq!(previous_len, Some(102_400));
    assert_eq!(skipped, 70);
}

#[test]
fn blake3_reference_lengths_match_an_independent_implementation() {
    let cases = parse_reference_lengths(REFERENCE_LENGTHS, 64);
    let input = pattern(4160);
    for (len, expected) in &cases {
        check_message(
            ALGORITHM,
            &input[..*len],
            expected,
            &[37, 64, 1024],
            &format!("length {len}"),
        );
    }
}
