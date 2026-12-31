//! The command line (docs/manual.md).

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
  3  done, but some groups failed, or something in scope couldn't be examined
     (gaps that a rerun won't change are `coverage limited`, and exit 0)"
)]
pub struct Args {
    /// Files and directory trees to deduplicate, all on one btrfs filesystem.
    ///
    /// Subvolumes below a PATH are crossed. Mounts and symlinks below it are
    /// not: give what is mounted there as a PATH of its own.
    #[arg(required = true, value_name = "PATH")]
    pub paths: Vec<PathBuf>,

    /// Perform the dedupe (default: report only).
    #[arg(long)]
    pub apply: bool,

    /// Write JSONL events to stdout instead of human output.
    #[arg(long)]
    pub json: bool,

    /// List everything, not just the largest items.
    ///
    /// That is every pair of files or group, and every skipped file with its
    /// reason. In JSONL, routine skips (symlinks, NOCOW files, …) come per
    /// file instead of as one count per reason.
    #[arg(short, long)]
    pub verbose: bool,

    /// Leave a file or subtree out: neither read nor modified (repeatable).
    #[arg(long, value_name = "PATH")]
    pub exclude: Vec<PathBuf>,

    /// Also share data between files of different owners.
    ///
    /// Each owner can then observe that someone else has identical content.
    #[arg(long)]
    pub cross_owner: bool,

    /// Also free extents of which only a part has a copy elsewhere, by writing
    /// the rest anew.
    ///
    /// btrfs frees an extent only once nothing uses any of it, so a few unique
    /// blocks can hold on to 128 MiB. With this, clarified writes those
    /// blocks to an unnamed file and has all files share them from there,
    /// where that frees at least twice as much as it writes. Files share the copy
    /// only after the kernel has compared it with their contents, as always.
    ///
    /// The file is made in the first PATH that is a writable directory and not
    /// NOCOW, or in DIR, any such directory on the same filesystem. Nothing is
    /// left in it.
    ///
    /// Needs root, and over 1.1 GiB of free space: deduplicate without this
    /// first if there is less. Not possible with simple quotas.
    // With an `=` only: it would take a PATH for DIR otherwise.
    #[arg(long, value_name = "DIR", num_args = 0..=1, require_equals = true)]
    pub copy_rest: Option<Option<PathBuf>>,

    /// Neither read nor write the cache.
    ///
    /// It holds what earlier runs learned, so that unchanged files needn't be
    /// read again. Its path is shown at the start; to reset it, delete that
    /// file.
    #[arg(long)]
    pub no_cache: bool,

    /// Match only files that are identical as a whole.
    ///
    /// By default (as root) clarified also finds equal ranges inside files, at
    /// any block-aligned offset: VM images and containers that share most of
    /// their blocks, appended logs, data repeated within one file.
    #[arg(long)]
    pub whole_files: bool,

    /// The shortest match (default 128K): smaller files, and shorter equal
    /// ranges inside files, are left alone.
    ///
    /// K, M and G mean KiB, MiB and GiB; it must be a multiple of the
    /// filesystem's block size. Smaller finds more, and takes more time and
    /// memory.
    #[arg(long, value_name = "SIZE", value_parser = parse_size)]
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
    fn copy_rest_takes_a_directory_only_with_an_equals_sign() {
        let parse = |args: &[&str]| Args::try_parse_from([&["clarified"], args].concat());
        let paths = |names: &[&str]| names.iter().map(PathBuf::from).collect::<Vec<_>>();
        let args = parse(&["/x"]).unwrap();
        assert_eq!(args.copy_rest, None);
        let args = parse(&["--copy-rest", "/x", "/y"]).unwrap();
        assert_eq!(args.copy_rest, Some(None));
        assert_eq!(args.paths, paths(&["/x", "/y"]));
        let args = parse(&["--copy-rest=/x", "/y"]).unwrap();
        assert_eq!(args.copy_rest, Some(Some("/x".into())));
        assert_eq!(args.paths, paths(&["/y"]));
        // Say, from a variable that isn't set.
        assert_eq!(parse(&["--copy-rest=", "/x"]).unwrap_err().exit_code(), 2);
    }

    #[test]
    fn min_size_applies_to_whole_files_too() {
        use clap::Parser;
        let parsed = Args::try_parse_from(["clarified", "--min-size", "64K", "/x"]).unwrap();
        assert_eq!(parsed.min_size, Some(64 << 10));
        let both = Args::try_parse_from(["clarified", "--whole-files", "--min-size", "64K", "/x"]);
        assert_eq!(both.unwrap().min_size, Some(64 << 10));
        let zero = Args::try_parse_from(["clarified", "--min-size", "0", "/x"]);
        assert_eq!(zero.unwrap_err().exit_code(), 2);
    }
}
