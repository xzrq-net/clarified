//! Tests against a real btrfs, run as root inside a disposable VM.
//!
//! Built only with `--features vm-tests`; `scripts/check` runs them through
//! the `vm` harness (nix/vm/run.sh). Each test makes its own filesystem with
//! [`fixture::Btrfs`].

mod fixture;

mod admit;
mod apply;
mod cli;
mod cli_cache;
mod copies;
mod csum;
mod csums;
mod dedupe;
mod fiemap;
mod file;
mod fs_info;
mod hardening;
mod logical_ino;
mod mounts;
mod partial;
mod scan;
mod tree_search;
mod walk;
