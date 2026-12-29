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
//!    source: equal content (per [`Model::equal`] minus [`Model::rejected`]),
//!    pair compatible, written data (`round::piece_at`).
//! 2. No allocation is both retired and a source within a round.
//!    (`round::plan_round`, `round::piece_at`)
//! 3. Retired bytes are maximized greedily, trying the largest allocations
//!    first (`round::retirement_order`). Each block prefers a source whose
//!    allocation stays anyway, then the one that needs the fewest pieces; if
//!    those sources exceed the bound on fragmentation (`fragmentation`), the
//!    fewest-pieces choice is tried. A retirement that would fragment a
//!    destination file is put off to the end of the round when the
//!    allocations it would keep are at least as large, so those can be
//!    retired instead (`round::worth_deferring`). No file takes a source that
//!    is partly preallocated, or that it would leave more unused of than is
//!    freed (`holding`), and nothing is retired that costs snapshots more
//!    metadata than it frees (`round::worth_its_metadata`).
//!    (`round::try_retire`, `round::cover`)
//! 4. Runs only relate whole blocks, or the partial last blocks of files
//!    with the same length, so actions are block aligned except for a range
//!    ending at both EOFs. (`edges::check_shape`)
//! 5. Follows from 2: a destination references the retired allocation, a
//!    source doesn't.
//! 6. Rejected windows are subtracted from equal runs before planning.
//!    (`edges::build`)
//! 7. [`plan`] repeats rounds on a simulated remap of the model until a round
//!    plans nothing, so planning the simulated result of a plan plans
//!    nothing. Later rounds only look at the parts of the model that the last
//!    one changed (`components`): any other would plan nothing again.
//! 8. [`Group::retired_bytes`] is the allocation's disk size if known, else
//!    `None`; [`Group::logical_bytes`] is always known.
//!
//! At the fixed point, [`Plan::unretired`] lists every allocation that still
//! has equal content in another allocation, with the first condition above
//! it fails (`round::unretired`).
//!
//! The planner's decisions depend only on the content of the model, not on
//! how extents and runs are split up or ordered, except that [`AllocId`] and
//! [`FileId`] order break ties. Malformed files, runs and rejections are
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
mod components;
mod edges;
mod fragmentation;
mod holding;
mod model;
mod round;
mod state;

pub use model::{
    Action, AllocId, Allocation, Census, CensusRef, Compat, Diagnostic, EqualRun, Extent,
    ExtentKind, File, FileId, FilePos, Group, Model, Obstacle, Pairing, Plan, Role, Shortfall,
    Unretired,
};
pub use state::ModelError;

use components::Components;

/// Plans every retirement reachable from `model`, in rounds (rule 7).
pub fn plan(model: &Model) -> Result<Plan, ModelError> {
    let (mut state, diagnostics) = build::build(model)?;
    let components = Components::new(model, &state.files, state.allocs.len());
    let mut unsettled = vec![true; state.files.len()];
    let mut groups = Vec::new();
    // Terminates: a round retires at least one referenced allocation, and
    // remaps only add references to allocations that already have some, so
    // every round leaves fewer referenced allocations (`State::apply`
    // asserts the first half).
    for round in 0.. {
        let retirements = round::plan_round(&state, &unsettled);
        if retirements.is_empty() {
            break;
        }
        groups.extend(retirements.iter().map(|r| state.to_group(round, r)));
        state.apply(&retirements);
        let changed = (retirements.iter()).flat_map(|r| r.pieces.iter().map(|p| p.dst));
        unsettled = components.with(changed);
        // Runs are linked by what their members reference, which has changed:
        // link them again, as a fresh plan of the remapped model would (P5).
        // The diagnostics repeat the first build's.
        build::build_edges(model, &mut state, &unsettled, &mut Vec::new());
    }
    // At the fixed point: what still holds duplicated data, and why.
    let unretired = round::unretired(&state);
    Ok(Plan {
        groups,
        unretired,
        diagnostics,
        sparse_runs: state.sparse_runs.values().sum(),
    })
}
