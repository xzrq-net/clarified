use std::{fmt, os::unix::ffi::OsStrExt, path::Path};

use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Serialize, Serializer, ser::SerializeMap};

/// Raw Unix path bytes. Serialization emits exactly one of `path` (UTF-8) or
/// `path_b64` (RFC 4648 standard alphabet, padded). No lossy conversion occurs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventPath(pub Vec<u8>);

impl From<&Path> for EventPath {
    fn from(path: &Path) -> Self {
        Self(path.as_os_str().as_bytes().to_vec())
    }
}

impl Serialize for EventPath {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(1))?;
        match std::str::from_utf8(&self.0) {
            Ok(path) => map.serialize_entry("path", path)?,
            Err(_) => map.serialize_entry("path_b64", &STANDARD.encode(&self.0))?,
        }
        map.end()
    }
}

impl fmt::Display for EventPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&escape(&self.0))
    }
}

/// A reversible path display: plain safe paths, otherwise shell-style `$'…'`.
/// Nonprinting characters (including their UTF-8 encoding) and invalid bytes
/// use `\xNN`. Unicode classification follows the Rust toolchain's tables.
/// Backslash and single quote escape themselves inside the quoted form.
pub fn escape(bytes: &[u8]) -> String {
    if let Ok(text) = std::str::from_utf8(bytes)
        && !text.is_empty()
        && text
            .chars()
            .all(|c| !nonprinting(c) && (c.is_alphanumeric() || "/._-@%+=:,".contains(c)))
    {
        return text.to_owned();
    }
    format!("$'{}'", escaped_contents(bytes, true))
}

/// Single-line prose, without quoting ordinary spaces or punctuation. Paths
/// embedded in prose must already use `EventPath`/`escape`: preserve their
/// backslashes rather than escaping the path a second time.
pub(super) fn escape_text(text: &str) -> String {
    escaped_contents(text.as_bytes(), false)
}

fn escaped_contents(mut bytes: &[u8], quote: bool) -> String {
    use std::fmt::Write;

    let mut out = String::new();
    while !bytes.is_empty() {
        let (valid, invalid) = match std::str::from_utf8(bytes) {
            Ok(text) => (text, 0),
            Err(error) => (
                // valid_up_to is defined by the UTF-8 validator.
                std::str::from_utf8(&bytes[..error.valid_up_to()]).expect("validated prefix"),
                error
                    .error_len()
                    .unwrap_or(bytes.len() - error.valid_up_to()),
            ),
        };
        for c in valid.chars() {
            match c {
                '\\' if quote => out.push_str("\\\\"),
                '\'' if quote => out.push_str("\\'"),
                c if nonprinting(c) => {
                    for byte in c.encode_utf8(&mut [0; 4]).as_bytes() {
                        write!(out, "\\x{byte:02x}").unwrap();
                    }
                }
                c => out.push(c),
            }
        }
        let start = valid.len();
        for byte in &bytes[start..start + invalid] {
            write!(out, "\\x{byte:02x}").unwrap();
        }
        bytes = &bytes[start + invalid..];
    }
    out
}

/// Use the standard library's Unicode tables instead of maintaining a second
/// unassigned-codepoint table. `char::escape_debug` covers Cc/Cf/Co/Cn/Zl/Zp,
/// non-ASCII spaces, grapheme extenders and default-ignorable code points.
/// ASCII quotes/backslashes belong to our quoting grammar, not this predicate.
///
/// Keep the blank Hangul fillers explicit (some are alphanumeric), and include
/// BRAILLE PATTERN BLANK, which is a visible-category symbol with no dots.
/// See Rust's `library/core/src/char/methods.rs::escape_debug_ext`.
fn nonprinting(c: char) -> bool {
    if c.is_ascii() {
        return c.is_ascii_control();
    }
    matches!(
        c,
        '\u{115f}' | '\u{1160}' | '\u{2800}' | '\u{3164}' | '\u{ffa0}'
    ) || c.escape_debug().nth(1).is_some()
}
