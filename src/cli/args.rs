//! The command line (README.md "Usage").

use std::path::PathBuf;

use clap::Parser;

/// Deduplicate identical files, and identical parts of files, on one btrfs
/// filesystem.
///
/// Reports what it would do unless --apply is given. Files are only ever
/// shared through the kernel's FIDEDUPERANGE, which compares the bytes
/// first, so file contents never change.
#[derive(Debug, Parser)]
#[command(
    name = "clarified",
    version,
    after_help = "\
Exit status:
  0  success, including nothing to do
  1  fatal error, or interrupted (SIGINT/SIGTERM; a second signal kills at once)
  2  usage error
  3  completed, but some groups failed or coverage was incomplete
     (limits of partial matching on very common content, work and class
     size are reported as `coverage limited` and exit 0)"
)]
pub struct Args {
    /// Files and directory trees to deduplicate, all on one btrfs filesystem.
    /// Subvolumes are crossed; mounts and symlinks are not. With
    /// --filesystem, the one PATH names the filesystem.
    #[arg(required = true, value_name = "PATH")]
    pub paths: Vec<PathBuf>,

    /// Deduplicate the entire filesystem containing PATH: every subvolume,
    /// mounted or not, including what other mounts hide. Needs root.
    /// Paths are shown from the top-level subvolume, as fs:/....
    #[arg(long)]
    pub filesystem: bool,

    /// Perform the dedupe (default: report only).
    #[arg(long)]
    pub apply: bool,

    /// Write JSONL events to stdout instead of human output.
    #[arg(long)]
    pub json: bool,

    /// List every group and every skipped file with its reason; in JSONL,
    /// routine skips (symlinks, inline files, …) per file instead of one
    /// count per reason.
    #[arg(short, long)]
    pub verbose: bool,

    /// Leave a file or subtree out entirely: neither read nor modified
    /// (repeatable).
    #[arg(long, value_name = "PATH")]
    pub exclude: Vec<PathBuf>,

    /// Allow files in read-only subvolumes (snapshots), and under read-only
    /// mounts of the filesystem elsewhere, as destinations: their contents
    /// stay, but their extents and inode items change.
    #[arg(long)]
    pub modify_readonly: bool,

    /// Allow sharing data between files of different owners, which lets each
    /// owner observe that someone else holds identical content.
    #[arg(long)]
    pub cross_owner: bool,

    /// Include NOCOW files; shared data makes their later in-place writes
    /// copy-on-write (fragmenting them), defeating NOCOW.
    #[arg(long)]
    pub include_nocow: bool,

    /// Neither read nor write the cache of fingerprints and kernel verdicts
    /// from earlier runs (its path is shown at the start; to start it over,
    /// delete that file).
    #[arg(long)]
    pub no_cache: bool,

    /// Only deduplicate files that are identical as a whole. By default (as
    /// root) clarified also finds equal ranges inside files of any size, at
    /// any block-aligned offset: VM images and containers that share most of
    /// their blocks, appended logs, data repeated within one file.
    #[arg(long)]
    pub whole_files: bool,

    /// Partial matching ignores two files that share less than this at one
    /// offset (default 128K; K, M and G mean KiB, MiB and GiB). What they
    /// share need not be in one piece: rewritten blocks may lie between. Must
    /// be a multiple of the filesystem's block size. Smaller finds more and
    /// takes more time.
    #[arg(long, value_name = "SIZE", value_parser = parse_size, conflicts_with = "whole_files")]
    pub min_size: Option<u64>,
}

/// `--min-size` when not given.
pub const DEFAULT_MIN_SIZE: u64 = 128 << 10;

/// A byte count: digits, optionally followed by K, M or G (binary units,
/// either case). Positive.
pub fn parse_size(text: &str) -> Result<u64, String> {
    let (digits, shift) = match text.char_indices().last() {
        Some((at, 'k' | 'K')) => (&text[..at], 10),
        Some((at, 'm' | 'M')) => (&text[..at], 20),
        Some((at, 'g' | 'G')) => (&text[..at], 30),
        _ => (text, 0),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err("expected a number of bytes, optionally with a K, M or G suffix".into());
    }
    let value: u64 = digits.parse().map_err(|_| "too large".to_string())?;
    let bytes = value
        .checked_mul(1 << shift)
        .ok_or_else(|| "too large".to_string())?;
    if bytes == 0 {
        return Err("must be positive".into());
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_parse_with_binary_suffixes() {
        assert_eq!(parse_size("131072"), Ok(128 << 10));
        assert_eq!(parse_size("128K"), Ok(128 << 10));
        assert_eq!(parse_size("128k"), Ok(128 << 10));
        assert_eq!(parse_size("1M"), Ok(1 << 20));
        assert_eq!(parse_size("2g"), Ok(2 << 30));
        for bad in [
            "",
            "K",
            "0",
            "0K",
            "-1",
            "1.5M",
            "1T",
            "1 M",
            "1KB",
            "+4",
            "18446744073709551616",
            "17179869184G",
        ] {
            assert!(parse_size(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn whole_files_and_min_size_conflict() {
        use clap::Parser;
        let parsed = Args::try_parse_from(["clarified", "--min-size", "64K", "/x"]).unwrap();
        assert_eq!(parsed.min_size, Some(64 << 10));
        let both = Args::try_parse_from(["clarified", "--whole-files", "--min-size", "64K", "/x"]);
        assert!(both.is_err());
        let zero = Args::try_parse_from(["clarified", "--min-size", "0", "/x"]);
        assert_eq!(zero.unwrap_err().exit_code(), 2);
    }
}
