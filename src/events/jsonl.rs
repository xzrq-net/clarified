use std::io::{self, Write};

use super::Event;

/// Writes one JSON object and LF per event, flushing each record. Producers
/// rate-limit progress. Any error poisons the renderer: retrying after a short
/// write could splice two records into one. Dropping it never invents a finish.
pub struct Jsonl<W> {
    writer: W,
    poisoned: bool,
}

impl<W: Write> Jsonl<W> {
    pub fn new(writer: W) -> Self {
        Self {
            writer,
            poisoned: false,
        }
    }

    pub fn emit(&mut self, event: &Event) -> io::Result<()> {
        poisoning(&mut self.poisoned, || {
            let mut line = serde_json::to_vec(event).map_err(io::Error::other)?;
            line.push(b'\n');
            self.writer.write_all(&line)?;
            self.writer.flush()
        })
    }

    pub fn into_inner(self) -> W {
        self.writer
    }
}

/// Runs `write` unless an earlier one failed.
pub(super) fn poisoning(
    poisoned: &mut bool,
    write: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    if *poisoned {
        return Err(io::Error::other("an earlier write failed"));
    }
    let result = write();
    *poisoned = result.is_err();
    result
}
