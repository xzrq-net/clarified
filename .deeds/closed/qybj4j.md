---
blocked-by: [8d8my3, kbh2ak, tp38x2]
---
# M5: Hardening and user docs

Concurrent-writer stress, error injection (EBADE, ENOSPC, EIO where feasible),
signals, scale test, README/man-style usage docs.

From the walker (32ake7):
- P2 observer gap: walk tests use inotify `IN_OPEN` (successful opens of
  special files, any flags) plus a structural guard (`sys::reopen` panics on
  non-regular, non-directory pins). Open *attempts* the driver refuses are
  unobserved. fanotify `FAN_OPEN_PERM` can't help: without FID mode it drops
  path events for anything but regular files and directories
  (fs/notify/fanotify/fanotify.c:322-324), and FID mode is refused for
  permission classes (fanotify_user.c:1639). Options: run the walk under
  `strace -e openat,openat2,open_by_handle_at` in the VM and check the flags
  used on special paths, or a BPF LSM `file_open` probe.
- Write-lease scenario is covered (`write_leases_do_not_stall_the_walk`).

Closed: Hardening tests, README, acceptance passes done.
