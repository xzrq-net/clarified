# Cache trust: accept owned symlinks and user-private-group modes for user caches; empty cache file

Acceptance review: common home layouts make every unprivileged run go
uncached with a warning: `~/.cache` as a symlink (to an owned 0700 dir), and
`~/.cache` or `$HOME` at 0775 under user-private-group distros (umask 002).
Decision (unprivileged caches only; root's /var/cache stays strict): accept
symlinks in the cache path that are owned by root or the effective user,
resolving them step by step with the same descriptor-based checks on the
target chain; accept group-writable directories whose group is the effective
user's own primary group *and* has no other members (if membership can't be
established cheaply and safely without NSS in a root context, accept gid ==
egid only in unprivileged runs, where the cache holds only hashes of files
the user can already read, and document the reasoning: worst case is
poisoned hints, which cost work, never data). Also: a zero-length cache file
(e.g. after `: > cache` to reset it) is stuck forever as "wrong magic; left
alone" — treat an empty regular file owned by the user as replaceable.

Implementation notes:

- Non-root directory paths resolve component by component through pinned
  descriptors. Each symlink is owner-checked before reading its pinned target;
  relative targets, absolute targets, nested links, and target `..` components
  all receive the same mount-aware ancestor checks. Resolution is bounded by
  40 links and PATH_MAX-sized pending paths/targets. Saves re-resolve the path
  and refuse a changed directory identity, including symlink retargeting.
- Uses the explicitly permitted `gid == egid` fallback, without NSS. This
  does not establish exclusive group membership: another member of a shared
  effective group can interfere with the namespace and hence the hints. In
  a non-root cache those hints concern files the user could already read;
  poisoned hints can cost work or opportunities, never authorize dedupe.
  World write and foreign ownership still fail. Other writable groups fail.
- The resolved final directory still requires effective-user ownership and
  0700; cache/lock files remain non-symlink regular files, user-owned, 0600,
  single-link. The confirmation key remains private. Root paths and run-lock
  behavior keep the strict policy. The shared restrictive-umask retry is also
  used during user-cache directory creation. Changing egid on an open
  non-root handle is refused just like changing euid.
- An otherwise trusted empty cache file loads as Missing, with fresh data and
  key, and is atomically replaceable. Nonempty wrong-magic files are preserved.
  Wire format v5, its sections, size bounds, and replacement protocol are
  unchanged.
- VM coverage adds owned/root-owned/foreign-owned links, nested and relative
  targets, unsafe target ancestors, dangling links, cycles, final-directory
  links, retargeting during save, 0775 effective-group acceptance, rejection
  of other writable groups and nonprivate final directories, strict root and
  run-lock behavior, and empty-file reset with ownership enforcement. The
  existing XDG refusal fixture now uses a different group. Unknown-policy
  preservation uses current policy version + 1 instead of a stale constant.

Validation: changed-file rustfmt, library Clippy (`--all-features -D warnings`),
rustdoc (`-D warnings`), diff whitespace, and `deeds check` pass. The cache-
focused VM run passes all 27 tests (including CLI cache tests). The full VM
run passes all storage, shared-helper/run-lock, and apply-lock tests; overall
239 pass, 5 fail, 1 is ignored. Failures are in CLI signal/unprivileged
reporting, hardening concurrent-writer/space-exhaustion checks, and partial
sampling-policy migration, amid concurrent CLI/events/extent changes.
`scripts/check` stops on formatting in `src/cli/report.rs` and `sampling.rs`.
Running stages directly: all-target Clippy and host tests are blocked by
missing new Totals/Sampling fields in `src/events/tests.rs`. An earlier host
cache run had 19 passes and two sampling-policy version assertions made stale
by the concurrent version bump. Those out-of-scope files were left untouched.

Documentation follow-up: the design's Cache trust and Locks bullets should
distinguish these user-cache exceptions from strict root/run-lock paths and
qualify wrong-magic preservation with the empty-file reset exception. No
design or integration changes were made here; no commit was created.

Closed: User caches accept owned symlinks, gid==egid group-writable dirs, empty-file reset; root and run lock strict.
