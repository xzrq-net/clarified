# Run-lock ancestor checks must distinguish bind mount aliases

`lock::check_ancestors` currently detects the process root by equality of the
parent/current `(st_dev, st_ino)`. Binding a directory onto its own child
(`/unsafe/owned` -> `/unsafe/owned/self`) gives the child and parent identical
inode keys through different mounts. The traversal stops before checking
`/unsafe`, accepting a writable or foreign-owned ancestor.

Cache storage uses the factored `check_ancestors_with_mounts`, which also
compares unique mount IDs before stopping. Its VM regression constructs this
layout. Switch the run lock to that traversal and add its own regression.
The cache task explicitly required identical run-lock behavior, so this
change remains separate; current run-lock tests still pass.

Closed: Run-lock checks now use mount IDs; writable/foreign-owned ancestors hidden by a bind alias are rejected. New cache_lock VM regressions and existing lock tests pass.
