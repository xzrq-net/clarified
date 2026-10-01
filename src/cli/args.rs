//! The command line (docs/design.md "CLI").

use std::path::PathBuf;

use clap::Parser;

/// Deduplicate identical files on one btrfs filesystem.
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
  3  completed, but some groups failed or coverage was incomplete"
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

    /// List every group and every skipped file with its reason (human
    /// output; JSONL always has everything).
    #[arg(short, long)]
    pub verbose: bool,

    /// Leave a file or subtree out entirely: neither read nor modified
    /// (repeatable).
    #[arg(long, value_name = "PATH")]
    pub exclude: Vec<PathBuf>,

    /// Allow files in read-only subvolumes (snapshots) as destinations: their
    /// contents stay, but their extents and inode items change.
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
}
