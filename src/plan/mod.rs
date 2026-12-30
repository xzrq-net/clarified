//! The planner: a pure function from a [`Model`] of the filesystem to a
//! [`Plan`] of retirement groups (docs/design.md "Plan").
//!
//! An allocation is *retired* when every reference to it is redirected to
//! equal content elsewhere. The planner only plans whole retirements.
//!
//! # Rules, and where they are enforced
//!
//! 1. An allocation is planned only if its census accounts for exactly the
//!    model's references to it (`build::census_shortfall`), every reference is
//!    in a [`Role::Both`] file, is written data and lies within EOF
//!    (`round::redirectable`), and every block of every reference gets a
//!    source: equal content (per [`Model::equal`]), pair compatible, written
//!    data (`round::piece_at`), or a fresh copy of the very bytes being
//!    redirected ([`plan_with_copies`]).
//! 2. No allocation is both retired and a source within a round.
//!    (`round::plan_round`, `round::piece_at`)
//! 3. Retired bytes are maximized greedily, trying the largest allocations
//!    first (`round::retirement_order`). Sources are chosen for the fewest
//!    pieces, then for allocations that stay anyway (`round::cover`).
//!    A retirement that would fragment a destination file is put off to the
//!    end of the round when the allocations it would keep are at least as
//!    large, so those can be retired instead (`round::worth_deferring`).
//!    What is refused:
//!    - a source that is partly preallocated, or of which the file has a use
//!      for less than half (`holding`);
//!    - more than one new piece per 128 KiB of a file's data (`fragmentation`);
//!    - what costs snapshots as much metadata as it frees (`metadata`).
//! 4. Runs only relate whole blocks, or the partial last blocks of files
//!    with the same length, so actions are block aligned except for a range
//!    ending at both EOFs. (`edges::check_shape`)
//! 5. Follows from 2: a destination references the retired allocation, a
//!    source doesn't.
//! 6. [`plan`] repeats rounds on a simulated remap of the model until a round
//!    plans nothing, so planning the simulated result of a plan plans
//!    nothing.
//! 7. [`Group::retired_bytes`] is the allocation's disk size if known, else
//!    `None`; [`Group::logical_bytes`] is always known.
//!
//! At the fixed point, [`Plan::unretired`] lists every allocation that still
//! has equal content in another allocation, with the first condition above
//! it fails (`round::unretired`).
//!
//! The planner's decisions depend only on the content of the model, not on
//! how extents and runs are split up or ordered, except that [`AllocId`] and
//! [`FileId`] order break ties. Malformed files and runs are
//! dropped, always toward planning less, and reported in
//! [`Plan::diagnostics`].
//!
//! A block can still be remapped in two rounds: round `n` uses an allocation
//! as a source that round `n + 1` can then retire (it couldn't in round `n`,
//! being a source). Avoiding that in general takes lookahead; the planner
//! only prefers sources that can't be retired at all, and in unprivileged
//! mode it stops trusting an allocation's unshared assertion once a remap
//! has shared it, as the next run would.
//!
//! # Unprivileged mode
//!
//! FIEMAP hides allocation boundaries, so unprivileged builders model each
//! file's data as one allocation of its own, with `disk_bytes: None` and
//! census [`Census::AssertedUnshared`] when FIEMAP reports no `SHARED`
//! extent ([`Census::Unknown`] otherwise): then nothing outside the file
//! references any of its real allocations, so redirecting all of the file's
//! data retires them all. Every FIEMAP extent, prealloc included, references
//! its own range of it, the ranges one block apart (`scan` packs them in file
//! order): FIEMAP extents are maximal physically contiguous runs, and the
//! gaps keep them separate pieces for the fragmentation bound. `UNWRITTEN`
//! extents (also past EOF) are [`ExtentKind::Prealloc`] references, which pin
//! the allocation like any prealloc reference. Holes need no redirecting.
//! That is the design's census substitute (no `SHARED`, no `UNWRITTEN`, whole
//! file covered) with no special case in the planner.

mod build;
mod edges;
mod fragmentation;
mod holding;
mod metadata;
mod model;
mod round;
mod state;

use std::collections::BTreeMap;

pub use model::{
    Action, AllocId, Allocation, Census, CensusRef, Compat, CopyCost, CopyRange, Diagnostic,
    EqualRun, Extent, ExtentKind, File, FileId, FilePos, Group, LayoutCost, Model, Obstacle, Plan,
    Role, Shortfall, Source, Unretired,
};
pub use state::ModelError;

/// The most rounds that copy. Each takes time in proportion to the model, and a
/// crafted one can need as many as it has allocations, each for a few blocks.
/// Real filesystems have been seen to take ten rounds of both kinds.
const COPY_ROUNDS: usize = 32;

/// Plans every retirement reachable from `model`, in rounds (rule 6).
pub fn plan(model: &Model) -> Result<Plan, ModelError> {
    run(model, None)
}

/// Give ordinary retirements priority. At each ordinary fixed point, try
/// one round that writes the unmatched parts to scratch, then try ordinary
/// retirements again. Only listed, identified allocations of checksummed
/// files may be copied. See [`Group::copies`] for the required writes.
///
/// Only data that has no equal copy is copied, so no other group ever reads a
/// copy, or retires one: outside of the group that makes it, its [`AllocId`]
/// doesn't occur.
///
/// The distinct source type keeps these plans out of ordinary apply.
pub fn plan_with_copies(model: &Model) -> Result<Plan<Source>, ModelError> {
    run(model, Some(Source::Scratch))
}

fn run<S: Copy + From<FileId>>(model: &Model, scratch: Option<S>) -> Result<Plan<S>, ModelError> {
    let (mut state, diagnostics) = build::build(model)?;
    let mut groups = Vec::new();
    let mut copy_rounds = 0;
    let mut copies_cut_short = false;
    // What copying cost too much for, as of the last round that tried.
    let mut too_costly = BTreeMap::new();
    // The same for metadata, as of the last ordinary round.
    let mut metadata = BTreeMap::new();
    // Every round strictly decreases the sum of referenced allocation
    // sizes. Unknown sizes count as one: they can only disappear. Each
    // retirement introducing fresh allocations writes at most half the
    // known size it retires. No remap revives an unreferenced allocation.
    for round in 0.. {
        let mut retirements;
        (retirements, metadata) = round::plan_round(&state);
        if retirements.is_empty() && scratch.is_some() {
            copies_cut_short = copy_rounds == COPY_ROUNDS;
            if !copies_cut_short {
                (retirements, too_costly) = round::mixed(&mut state, model);
                copy_rounds += 1;
            }
        }
        if retirements.is_empty() {
            break;
        }
        groups.extend(
            retirements
                .iter()
                .map(|r| state.to_group(round, r, scratch)),
        );
        state.apply(&retirements);
        // Runs are linked by what their members reference, which has changed:
        // link them again, as a fresh plan of the remapped model would (P5).
        // The diagnostics repeat the first build's.
        edges::build(model, &mut state, &mut Vec::new());
    }
    // At the fixed point: what still holds duplicated data, and why.
    // (If copying was cut short, that is why, and no cost is.)
    if copies_cut_short {
        too_costly.clear();
    }
    let unretired = round::unretired(&state, &metadata, &too_costly);
    Ok(Plan {
        groups,
        unretired,
        diagnostics,
        copies_cut_short,
        sparse_runs: state.sparse_runs.values().sum(),
    })
}
