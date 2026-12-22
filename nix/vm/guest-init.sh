# Stage 2 (PID 1, exec'd from the initramfs with /nix/store mounted).
#
# Runs one command described by the host in the "run" 9p share, spools its
# stdout/stderr into files in that share (the host streams them), writes its
# exit status back, and powers off. Any error in this script exits PID 1, which
# panics the kernel and ends the VM without a status; the host treats that as
# a harness failure.

mkdir -p /tmp /run /dev/shm /dev/pts
mount -t tmpfs -o mode=1777 tmpfs /tmp
mount -t tmpfs -o mode=755 tmpfs /run
mount -t tmpfs -o mode=1777 tmpfs /dev/shm
mount -t devpts devpts /dev/pts
mount -t cgroup2 cgroup2 /sys/fs/cgroup
ln -s /proc/self/fd /dev/fd
ln -s /proc/self/fd/0 /dev/stdin
ln -s /proc/self/fd/1 /dev/stdout
ln -s /proc/self/fd/2 /dev/stderr

mkdir -p /etc /root /lib /usr/bin
ln -s "$(command -v bash)" /bin/sh
ln -s "$(command -v env)" /usr/bin/env
echo 'root:x:0:0:root:/root:/bin/sh' >/etc/passwd
echo 'root:x:0:' >/etc/group
ln -s /proc/self/mounts /etc/mtab

# Full module tree from the store, for explicit loads and kernel autoloading
# (e.g. btrfs requesting crypto-xxhash64 at mount time).
ln -s "$MODULES" /lib/modules
command -v modprobe >/proc/sys/kernel/modprobe

# Written data stays in memory until something syncs it, so that how a test
# file is split into allocations doesn't depend on timing or load.
echo 95 >/proc/sys/vm/dirty_ratio
echo 90 >/proc/sys/vm/dirty_background_ratio
echo 0 >/proc/sys/vm/dirty_writeback_centisecs
modprobe -a btrfs loop

ninep=trans=virtio,version=9p2000.L,msize=512000
mkdir -p /run/vm
# cache=none: every write is a synchronous round trip to the host, so the spool
# files are complete, or a write has failed visibly, by the time we report.
mount -t 9p -o "$ninep,cache=none" run /run/vm

IFS= read -r -d '' share </run/vm/share
IFS= read -r -d '' cwd </run/vm/cwd
mapfile -d '' argv </run/vm/argv
mapfile -d '' envs </run/vm/env

mkdir -p "$share"
mount -t 9p -o "$ninep,cache=mmap" share "$share"

# The command writes to pipes, as it would on a host; relays copy them into the
# spool files and are the ones to notice if that fails.
mkfifo /run/stdout /run/stderr
exec 3>>/run/vm/stdout 4>>/run/vm/stderr
cat /run/stdout >&3 3>&- 4>&- &
out_relay=$!
cat /run/stderr >&4 3>&- 4>&- &
err_relay=$!
exec 3>&- 4>&-

# Replace our environment with the command's; keep what we still need unexported.
poweroff=$POWEROFF
path=$GUEST_PATH
mapfile -d '' ourenv < <(env -0)
for kv in "${ourenv[@]}"; do unset -v "${kv%%=*}"; done
export PATH=$path HOME=/root USER=root
# shellcheck disable=SC2163 # kv is NAME=VALUE
for kv in "${envs[@]}"; do export "$kv"; done
cd -- "$cwd"

# The command and everything it spawns live in their own cgroup, so they can
# all be killed once it exits; otherwise a leftover holding a pipe would keep
# the relays from ever seeing EOF.
mkdir /sys/fs/cgroup/command
echo $$ >/sys/fs/cgroup/command/cgroup.procs
set +e
# Only the exec itself can fail in here (126/127, as in any shell).
(exec -- "${argv[@]}") </dev/null >/run/stdout 2>/run/stderr
status=$?
set -e
echo $$ >/sys/fs/cgroup/cgroup.procs
echo 1 >/sys/fs/cgroup/command/cgroup.kill

# A killed process can linger (e.g. in D state on a frozen filesystem); give up
# rather than wait forever, since its pipe ends keep the relays open.
leftovers_gone() { grep -qx 'populated 0' /sys/fs/cgroup/command/cgroup.events; }
for ((i = 0; i < 500; i++)); do
  if leftovers_gone; then break; fi
  sleep 0.01
done
if leftovers_gone; then
  out_rc=0 err_rc=0
  wait "$out_relay" || out_rc=$?
  wait "$err_relay" || err_rc=$?
  if ((out_rc != 0 || err_rc != 0)); then
    status="output relay failed (stdout $out_rc, stderr $err_rc)"
  fi
else
  status="processes left by the command survived SIGKILL for 5s; output may be incomplete"
fi

# Flush mmap writes to the project share; scratch filesystems are discarded,
# and a global sync could hang on them.
sync -f "$share"
echo "$status" >/run/vm/status
"$poweroff" -f
