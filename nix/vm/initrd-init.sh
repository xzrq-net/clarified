#!/bin/busybox sh
# Stage 1 (PID 1 in the initramfs): load virtio/9p modules, mount the host's
# /nix/store, exec the real init from it. Any failure here exits PID 1, which
# panics the kernel and ends the VM; the host then reports the console log.
set -eu
bb=/bin/busybox

$bb mkdir -p /proc /sys /dev /nix/store
$bb mount -t proc proc /proc
$bb mount -t sysfs sysfs /sys
$bb mount -t devtmpfs devtmpfs /dev

for m in /modules/*.ko; do
  $bb insmod "$m"
done

$bb mount -t 9p -o ro,trans=virtio,version=9p2000.L,msize=512000,cache=loose nixstore /nix/store
exec @guestInit@
