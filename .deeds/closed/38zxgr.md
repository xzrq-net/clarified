# M0: VM test harness

Reproducible, fast-cycle VM for running tests as root against real btrfs. The
dev container has /dev/kvm and sudo but no loop devices on the host. Pinned
kernel/initrd/qemu via the flake; host /nix/store and project dir shared into
the guest so cargo-built test binaries run without a nix rebuild. Plus in-guest
fixture helpers (fresh fs per test with chosen mkfs/mount options, test uid for
unprivileged scenarios).

Closed: Harness committed (nix/vm, vm CMD). In-guest Rust fixture helpers moved into hb6rpq.
