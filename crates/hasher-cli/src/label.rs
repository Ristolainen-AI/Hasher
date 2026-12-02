use std::{
    borrow::Cow,
    ffi::{OsStr, OsString},
    fmt::Write as _,
};

/// Escapes a path for a digest, status or diagnostic line: a backslash
/// becomes `\\`, a line feed `\n`, a carriage return `\r`, bytes `0x20` to
/// `0x7E` pass through, and every other byte becomes `\xhh`. `\\`, `\n` and
/// `\r` are the escapes of GNU coreutils; `\xhh` is this project's own.
pub(crate) fn path_label(path: &OsStr) -> String {
    let mut label = String::new();
    for &byte in path.as_encoded_bytes() {
        match byte {
            b'\\' => label.push_str("\\\\"),
            b'\n' => label.push_str("\\n"),
            b'\r' => label.push_str("\\r"),
            b' '..=b'~' => label.push(char::from(byte)),
            _ => write!(&mut label, "\\x{byte:02x}").expect("writing to a String"),
        }
    }
    label
}

/// Whether [`path_label`] changes `path`: it holds a backslash or a byte
/// outside `0x20` to `0x7E`.
pub(crate) fn needs_escape(path: &OsStr) -> bool {
    path.as_encoded_bytes()
        .iter()
        .any(|&byte| byte == b'\\' || !matches!(byte, b' '..=b'~'))
}

/// The digest line `hash` writes for `path`: `{digest}  {name}`, or, when the
/// name needs escaping, `\{digest}  {escaped name}`, the GNU coreutils form,
/// without the line feed.
pub(crate) fn digest_line(digest: &str, path: &OsStr) -> String {
    if needs_escape(path) {
        format!("\\{digest}  {}", path_label(path))
    } else {
        format!("{digest}  {}", path_label(path))
    }
}

/// Reverses [`path_label`], for the name of a digest line that starts with a
/// backslash. Returns `None` for a raw byte outside `0x20` to `0x7E`, a
/// backslash sequence other than `\\`, `\n`, `\r` or `\xhh` (either case),
/// a trailing lone backslash, or bytes the platform cannot hold in a path.
pub(crate) fn unescape(label: &str) -> Option<OsString> {
    let mut bytes = Vec::with_capacity(label.len());
    let mut rest = label.as_bytes();
    while let Some((&byte, tail)) = rest.split_first() {
        rest = tail;
        if !matches!(byte, b' '..=b'~') {
            return None;
        }
        if byte != b'\\' {
            bytes.push(byte);
            continue;
        }
        match rest {
            [b'\\', tail @ ..] => {
                bytes.push(b'\\');
                rest = tail;
            }
            [b'n', tail @ ..] => {
                bytes.push(b'\n');
                rest = tail;
            }
            [b'r', tail @ ..] => {
                bytes.push(b'\r');
                rest = tail;
            }
            [b'x', high, low, tail @ ..] => {
                bytes.push((hex_value(*high)? << 4) | hex_value(*low)?);
                rest = tail;
            }
            _ => return None,
        }
    }
    os_string_from_bytes(bytes)
}

/// [`unescape`] without an allocation for a label that has no escape
/// sequence: such a label is the path itself. Accepts and rejects exactly what
/// [`unescape`] does.
pub(crate) fn unescape_borrowed(label: &str) -> Option<Cow<'_, OsStr>> {
    if label
        .bytes()
        .all(|byte| matches!(byte, b' '..=b'~') && byte != b'\\')
    {
        Some(Cow::Borrowed(OsStr::new(label)))
    } else {
        unescape(label).map(Cow::Owned)
    }
}

/// The path of a digest line that does not start with a backslash: the name
/// as written, with no unescaping (the GNU coreutils rule), and the label for
/// status lines and diagnostics, which is [`path_label`] of it. Returns
/// `None` for a raw byte outside `0x20` to `0x7E`.
pub(crate) fn literal(name: &str) -> Option<(Cow<'_, str>, Cow<'_, OsStr>)> {
    if !name.bytes().all(|byte| matches!(byte, b' '..=b'~')) {
        return None;
    }
    let path = OsStr::new(name);
    let label = if name.contains('\\') {
        Cow::Owned(path_label(path))
    } else {
        Cow::Borrowed(name)
    };
    Some((label, Cow::Borrowed(path)))
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(unix)]
fn os_string_from_bytes(bytes: Vec<u8>) -> Option<OsString> {
    use std::os::unix::ffi::OsStringExt;
    Some(OsString::from_vec(bytes))
}

#[cfg(not(unix))]
fn os_string_from_bytes(bytes: Vec<u8>) -> Option<OsString> {
    String::from_utf8(bytes).ok().map(OsString::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unescape_borrowed_agrees_with_unescape() {
        for label in [
            "plain",
            "with space",
            "a\\\\b",
            "\\x41",
            "\\xZZ",
            "\\q",
            "a\\nb\\r",
            "tab\there",
            "\u{e9}",
            "",
            "~",
        ] {
            let borrowed = unescape_borrowed(label);
            assert_eq!(borrowed.as_deref(), unescape(label).as_deref(), "{label:?}");
            if !label.contains('\\') && borrowed.is_some() {
                assert!(matches!(borrowed, Some(Cow::Borrowed(_))), "{label:?}");
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn escapes_non_utf8_path_bytes() {
        use std::os::unix::ffi::OsStrExt;
        assert_eq!(path_label(OsStr::from_bytes(b"\xff")), "\\xff");
    }

    #[test]
    fn escapes_backslash_and_line_break() {
        assert_eq!(path_label(OsStr::new("a\\b\n")), "a\\\\b\\n");
        assert_eq!(path_label(OsStr::new("c\rd\te\x1b")), "c\\rd\\x09e\\x1b");
    }

    #[test]
    fn digest_line_marks_only_names_that_need_escaping() {
        for (name, line) in [
            ("plain.txt", "ab  plain.txt"),
            ("two  spaces ", "ab  two  spaces "),
            ("*star", "ab  *star"),
            ("a\\b", "\\ab  a\\\\b"),
            ("a\nb", "\\ab  a\\nb"),
            ("a\rb", "\\ab  a\\rb"),
            ("a\tb", "\\ab  a\\x09b"),
            ("\x1b", "\\ab  \\x1b"),
        ] {
            assert_eq!(digest_line("ab", OsStr::new(name)), line, "{name:?}");
            assert_eq!(needs_escape(OsStr::new(name)), line.starts_with('\\'));
        }
    }

    #[test]
    fn literal_names_are_not_unescaped() {
        let (label, path) = literal("a\\\\b\\n").unwrap();
        assert_eq!(path, OsStr::new("a\\\\b\\n"));
        assert_eq!(label, "a\\\\\\\\b\\\\n");
        let (label, path) = literal("plain name").unwrap();
        assert!(matches!(label, Cow::Borrowed("plain name")));
        assert_eq!(path, OsStr::new("plain name"));
        for name in ["a\rb", "\x1b", "tab\t", "\u{e9}"] {
            assert!(literal(name).is_none(), "{name:?}");
        }
    }

    #[test]
    fn unescape_reverses_escape() {
        for name in ["\\", "\n", "plain-name.txt", "a b\\c\r\td"] {
            let label = path_label(OsStr::new(name));
            assert_eq!(unescape(&label).as_deref(), Some(OsStr::new(name)));
        }
    }

    #[cfg(unix)]
    #[test]
    fn unescape_reverses_escape_of_non_utf8_bytes() {
        use std::os::unix::ffi::OsStrExt;
        let name = OsStr::from_bytes(b"x\xff\x80y");
        assert_eq!(unescape(&path_label(name)).as_deref(), Some(name));
    }

    #[test]
    fn unescape_accepts_either_hex_case() {
        assert_eq!(unescape("\\x4a\\x4A").as_deref(), Some(OsStr::new("JJ")));
    }

    #[test]
    fn unescape_rejects_raw_bytes_outside_printable_ascii() {
        for label in ["a\rb", "\x1b[31m", "a\0b", "\u{e9}", "tab\t", "\u{7f}"] {
            assert_eq!(unescape(label), None, "{label:?}");
        }
    }

    #[test]
    fn unescape_of_empty_label_is_empty_path() {
        // `check` rejects an empty label before calling `unescape`.
        assert_eq!(unescape("").as_deref(), Some(OsStr::new("")));
    }

    #[cfg(unix)]
    #[test]
    fn unescape_reverses_escape_of_every_byte() {
        use std::os::unix::ffi::OsStrExt;
        for byte in 0..=255u8 {
            let bytes = [byte];
            let name = OsStr::from_bytes(&bytes);
            assert_eq!(unescape(&path_label(name)).as_deref(), Some(name), "{byte}");
        }
    }

    #[test]
    fn unescape_rejects_bad_escapes() {
        for label in [
            "\\", "a\\", "\\t", "\\N", "\\x", "\\x4", "\\xg0", "\\x0g", "\\X41",
        ] {
            assert_eq!(unescape(label), None, "{label:?}");
        }
    }
}
