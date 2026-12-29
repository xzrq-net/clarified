//! clarified: a btrfs deduplication tool. See `docs/design.md`.

pub mod apply;
pub mod cache;
pub mod csum;
pub mod events;
pub mod extent;
mod layout;
pub mod lock;
pub mod mode;
pub mod plan;
pub mod scan;
pub mod sys;
pub mod walk;

/// Threads of the walk, and of each stage of the scan. Their work is system
/// calls on btrfs metadata: bound by the CPU where that is cached, and by seeks
/// or the device's latency where it isn't (docs/design.md "Pipeline",
/// Threads). What a thread holds, in fds and memory, is up to each stage.
pub(crate) const THREADS: usize = 8;
