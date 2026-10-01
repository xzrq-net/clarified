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
/// Controls (including their UTF-8 encoding) and invalid bytes use `\xNN`.
/// Backslash and single quote escape themselves inside the quoted form.
pub fn escape(bytes: &[u8]) -> String {
    if let Ok(text) = std::str::from_utf8(bytes)
        && !text.is_empty()
        && text
            .chars()
            .all(|c| c.is_alphanumeric() || "/._-@%+=:,".contains(c))
    {
        return text.to_owned();
    }
    format!("$'{}'", escaped_contents(bytes, true))
}

/// Single-line prose, without quoting ordinary spaces or punctuation.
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
                '\\' => out.push_str("\\\\"),
                '\'' if quote => out.push_str("\\'"),
                c if c.is_control()
                    || matches!(c, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{200e}' | '\u{200f}' | '\u{061c}') =>
                {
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
