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
