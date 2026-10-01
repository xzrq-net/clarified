//! An anchored diagonal's two outward scans. Only one contiguous equal
//! segment is open at a time. A boundary closes it before it is retained;
//! neither resource exhaustion nor a file failure turns a prefix into a run.
use super::*;

pub(super) struct Bridge {
    seed: Seed,
    direction: BridgeDirection,
    next: Option<(u64, u64)>,
    right_start: (u64, u64),
    open: Option<(u64, u64, u64)>, // start_a, start_b, exclusive end_a
    mismatches: u64,
    floor: u64,
    covered_end: u64,
}
impl Bridge {
    pub(super) fn new(seed: Seed, (a, b, end): (u64, u64, u64), floor: u64) -> Self {
        Self {
            seed,
            direction: BridgeDirection::Left,
            next: a.checked_sub(1).zip(b.checked_sub(1)),
            right_start: (end, b + (end - a)),
            open: None,
            mismatches: 0,
            floor,
            covered_end: end,
        }
    }
    pub(super) fn covered_end(&self) -> u64 {
        self.covered_end
    }
    /// Left first keeps neighbouring probes together for the source's window
    /// cache. Reset the mismatch streak: the long anchor separates the wings.
    fn finish_wing(&mut self) -> bool {
        self.open = None;
        if self.direction == BridgeDirection::Right {
            true
        } else {
            self.direction = BridgeDirection::Right;
            self.next = Some(self.right_start);
            self.mismatches = 0;
            false
        }
    }
    fn advance(&mut self, a: u64, b: u64) {
        self.next = match self.direction {
            BridgeDirection::Left => a.checked_sub(1).zip(b.checked_sub(1)),
            // Probes are below EOF: even with block_size=1 their indices
            // are at most u64::MAX-1, so the exclusive endpoint fits.
            BridgeDirection::Right => Some((a + 1, b + 1)),
        };
    }
}

impl<S: BlockSource> Search<'_, S> {
    /// One comparison/transition, under the same slice and owner allowance as
    /// discovery. True means both directions have finished. Completed anchors
    /// have already received their seed disposition; these stops are separate.
    pub(super) fn bridge_step(&mut self, bridge: &mut Bridge) -> Result<bool, Error<S::Error>> {
        let seed = bridge.seed;
        let (a, b) = (self.index.nodes[seed.a], self.index.nodes[seed.b]);
        let bs = self.options.block_size;
        if let Some(reason) = self.unavailable(seed) {
            self.bridge_stop(bridge, bridge_reason(reason));
            return Ok(bridge.finish_wing());
        }
        let Some((ai, bi)) = bridge.next else {
            self.bridge_flush(bridge);
            return Ok(bridge.finish_wing());
        };
        if ai >= self.index.files[a.file].size.div_ceil(bs)
            || bi >= self.index.files[b.file].size.div_ceil(bs)
            || (bridge.direction == BridgeDirection::Left && ai < bridge.floor)
        {
            self.bridge_flush(bridge);
            return Ok(bridge.finish_wing());
        }
        let owner = &self.coverage.files[b.file];
        if owner.bridge_segments == owner.bridge_limit {
            self.bridge_stop(bridge, BridgeStopReason::Capacity);
            return Ok(bridge.finish_wing());
        }
        let before = owner.lookups;
        let probe = self.probe(seed, ai, bi, false)?;
        self.coverage.counts.bridge_lookups += self.coverage.files[b.file].lookups - before;
        match probe {
            Probe::Equal => {
                bridge.open = Some(match (bridge.direction, bridge.open) {
                    (BridgeDirection::Left, Some((_, _, end))) => (ai, bi, end),
                    (BridgeDirection::Right, Some((start_a, start_b, _))) => {
                        (start_a, start_b, ai + 1)
                    }
                    (_, None) => (ai, bi, ai + 1),
                });
                bridge.mismatches = 0;
            }
            Probe::Different => {
                if !self.bridge_flush(bridge) {
                    return Ok(bridge.finish_wing());
                }
                let limit = self.options.min_size.div_ceil(bs);
                if bridge.mismatches == limit {
                    self.bridge_stop(bridge, BridgeStopReason::GapLimit);
                    return Ok(bridge.finish_wing());
                }
                bridge.mismatches += 1;
            }
            Probe::Barrier => {
                self.bridge_flush(bridge);
                return Ok(bridge.finish_wing());
            }
            Probe::Skip(reason) => {
                self.bridge_stop(bridge, bridge_reason(reason));
                return Ok(bridge.finish_wing());
            }
        }
        bridge.advance(ai, bi);
        Ok(false)
    }

    fn bridge_flush(&mut self, bridge: &mut Bridge) -> bool {
        let Some((a, b, end)) = bridge.open.take() else {
            return true;
        };
        let owner = self.index.nodes[bridge.seed.b].file;
        // Capacity is reserved by admitting a probe only while a slot exists.
        // Other groups can consume it between slices, so check at flush too.
        if self.coverage.files[owner].bridge_segments == self.coverage.files[owner].bridge_limit {
            bridge.open = Some((a, b, end));
            self.bridge_stop(bridge, BridgeStopReason::Capacity);
            bridge.open = None;
            return false;
        }
        self.coverage.files[owner].bridge_segments += 1;
        self.coverage.counts.bridge_segments += 1;
        if self.range_len(bridge.seed, a, end) < self.options.min_size {
            self.coverage.counts.bridge_short_segments += 1;
        }
        self.record_range(bridge.seed, a, b, end);
        if bridge.direction == BridgeDirection::Right {
            bridge.covered_end = end;
        }
        true
    }

    fn bridge_stop(&mut self, bridge: &Bridge, reason: BridgeStopReason) {
        let c = &mut self.coverage.counts;
        match reason {
            BridgeStopReason::GapLimit => c.bridge_gap_stops += 1,
            BridgeStopReason::Budget => c.bridge_budget_stops += 1,
            BridgeStopReason::File { .. } => c.bridge_file_stops += 1,
            BridgeStopReason::Capacity => c.bridge_capacity_stops += 1,
        }
        let positions = [bridge.seed.a, bridge.seed.b].map(|i| {
            let node = self.index.nodes[i];
            if reason != BridgeStopReason::GapLimit {
                self.coverage.files[node.file].bridge_uncertain = true;
            }
            FilePos {
                file: self.index.files[node.file].id,
                offset: node.block * self.options.block_size,
            }
        });
        let next = bridge
            .next
            .unwrap_or_else(|| bridge.open.map_or(bridge.right_start, |(a, b, _)| (a, b)));
        self.coverage.bridge_stops.push(BridgeStop {
            anchor: positions,
            next_blocks: [next.0, next.1],
            direction: bridge.direction,
            reason,
            pending_blocks: bridge.open.map_or(0, |(a, _, end)| end - a),
        });
    }
}

fn bridge_reason(reason: SkipReason) -> BridgeStopReason {
    match reason {
        SkipReason::Budget => BridgeStopReason::Budget,
        SkipReason::File { file, issue } => BridgeStopReason::File { file, issue },
    }
}
