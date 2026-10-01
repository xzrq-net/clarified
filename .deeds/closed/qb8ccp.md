# planner: retirements depend on walk order (prop::retirements_ignore_walk_order counterexample)

`tests/plan/prop.rs` `retirements_ignore_walk_order` failed once during an
unrelated `scripts/check` (2026-10-01, UX batch 2k6zfz; no planner change in
that work): permuting file order changed the retired set (allocation 18
retired in one order, not the other). Proptest seed (append to
`tests/proptest-regressions/prop.txt` to reproduce):

```
cc ca122e17c3694796d0bc78f15f82a1cff2442e8ca27510819ce8cfe9d5e4ebe9 # shrinks to spec = Spec { block_size: 0, allocs: [AllocSpec { content: [0, 0, 2, 0], size: 0, census: 0 }, AllocSpec { content: [0, 0], size: 0, census: 0 }, AllocSpec { content: [1, 0], size: 0, census: 0 }], files: [FileSpec { segs: [(2, 0, 0, 72), (68, 0, 0, 0), (17, 234, 236, 3), (0, 0, 0, 4), (0, 0, 0, 0)], past_eof: 93, tail: 0, source_only: false, other_compat: false, copy: 0 }, FileSpec { segs: [(0, 0, 0, 0)], past_eof: 0, tail: 0, source_only: false, other_compat: false, copy: 0 }, FileSpec { segs: [(10, 26, 20, 1), (34, 113, 0, 0), (0, 0, 0, 0), (0, 0, 0, 0), (22, 191, 110, 1)], past_eof: 106, tail: 17324, source_only: false, other_compat: false, copy: 0 }, FileSpec { segs: [(0, 0, 0, 0)], past_eof: 0, tail: 0, source_only: false, other_compat: false, copy: 0 }, FileSpec { segs: [(0, 0, 0, 0)], past_eof: 0, tail: 0, source_only: false, other_compat: false, copy: 232 }], crowd: 12, choices: [14, 18] }
```

Closed: Large runs built from layout groups; twins interchangeable; seed kept in prop.txt.
