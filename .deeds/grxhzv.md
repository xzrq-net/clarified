---
blocked-by: [8smqf3]
---
# M3: Cache

docs/design.md "Cache".

Walk hook needed (from 32ake7): the cache and lock files must classify as
Neither (design "Walk", Classification). The walker matches excludes by
`(dev, ino)` of pinned inodes (`src/walk/scope.rs`); the cache module should
register its own files the same way, with a new `Reason`.
