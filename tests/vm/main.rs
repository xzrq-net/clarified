//! Tests against a real btrfs, run as root inside a disposable VM.
//!
//! Built only with `--features vm-tests`; `scripts/check` runs them through
//! the `vm` harness (nix/vm/run.sh). Each test makes its own filesystem with
//! [`fixture::Btrfs`].

mod fixture;

mod apply;
mod cache;
mod cache_lock;
mod cli;
mod cli_cache;
mod csum;
mod csums;
mod dedupe;
mod fiemap;
mod file;
mod filesystem;
mod fs_info;
mod hardening;
mod logical_ino;
mod partial;
mod scan;
mod subvol;
mod tree_search;
mod walk;
