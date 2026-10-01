# vm [--] COMMAND [ARG...]
#
# Boot a throwaway VM and run COMMAND as root in it. The guest sees the host's
# /nix/store (read-only) and the project directory (read-write, same absolute
# path); cwd is the host cwd. stdin is /dev/null; stdout and stderr stream to
# ours; our exit status is the command's.
#
# Exit status 125 means the harness failed: setup failed, the guest died
# without reporting a status, or the command's output could not be delivered.
# The reason (and the guest console log, if any) goes to stderr.
#
# Env:  VM_CPUS (4), VM_MEM (4G), VM_DEBUG=1 (kernel console on stderr).
#       CARGO_* and RUST_* are forwarded to the command; nothing else is.

harness_fail() {
  echo "vm: $*" >&2
  exit 125
}
trap 'harness_fail "setup failed at line $LINENO"' ERR

if [[ ${1-} == -- ]]; then shift; fi
if [[ $# -eq 0 ]]; then
  echo "usage: vm [--] COMMAND [ARG...]" >&2
  exit 2
fi

# The project directory is the nearest ancestor of cwd holding a flake.nix.
cd -P .
cwd=$PWD
share=$cwd
until [[ -e $share/flake.nix ]]; do
  [[ $share != / ]] || harness_fail "no flake.nix in $cwd or its ancestors"
  share=${share%/*}
  share=${share:-/}
done

# shellcheck disable=SC2329 # invoked by trap
cleanup() {
  trap '' HUP INT TERM
  pkill -KILL -P $$ || true
  [[ -z ${run-} ]] || rm -rf -- "$run"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

# Per-run directory, shared with the guest as "run": the command goes in; its
# output (spooled here, so its size is bounded by this filesystem) and exit
# status come back.
run=$(mktemp -d "${XDG_RUNTIME_DIR:-/tmp}/vm.XXXXXX")

printf '%s\0' "$@" >"$run/argv"
printf '%s\0' "$cwd" >"$run/cwd"
printf '%s\0' "$share" >"$run/share"
while IFS= read -r -d '' kv; do
  case ${kv%%=*} in CARGO_* | RUST_*) printf '%s\0' "$kv" ;; esac
done < <(env -0) >"$run/env"
: >"$run/stdout"
: >"$run/stderr"

# Paths embedded in qemu's comma-separated options need commas doubled.
share_q=${share//,/,,}
run_q=${run//,/,,}

cmdline="console=ttyS0 panic=-1"
if [[ ${VM_DEBUG-} == 1 ]]; then
  console_q=/proc/self/fd/2
else
  console_q=$run_q/console.log
  cmdline+=" quiet"
fi

qemu-system-x86_64 \
  -nodefaults -no-user-config -display none -no-reboot \
  -machine q35,accel=kvm -cpu host -smp "${VM_CPUS:-4}" -m "${VM_MEM:-4G}" \
  -kernel "$VM_KERNEL" -initrd "$VM_INITRD" -append "$cmdline" \
  -chardev file,id=console,path="$console_q",append=on -serial chardev:console \
  -virtfs local,path=/nix/store,mount_tag=nixstore,security_model=none,readonly=on,multidevs=remap \
  -virtfs local,path="$share_q",mount_tag=share,security_model=none,multidevs=remap \
  -virtfs local,path="$run_q",mount_tag=run,security_model=none \
  </dev/null &
qemu=$!

# follow FILE: copy what the guest appends to FILE to our stdout, until qemu
# has exited and FILE is copied in full. Exits with dd's status if writing fails.
follow() {
  local file=$1 copied=0 size final
  while :; do
    # Checked before measuring: once qemu is gone, the size measured is final.
    final=false
    [[ ! -e $run/qemu-exited ]] || final=true
    size=$(stat -c %s -- "$file")
    if ((size > copied)); then
      dd if="$file" iflag=skip_bytes,count_bytes,fullblock bs=1M status=none \
        skip="$copied" count=$((size - copied)) || exit
      copied=$size
    elif $final; then
      exit 0
    else
      sleep 0.02
    fi
  done
}
follow "$run/stdout" &
out_relay=$!
follow "$run/stderr" >&2 &
err_relay=$!

# A relay dying of SIGPIPE while the guest runs means our reader is gone: stop,
# as a pipeline would. Any other relay failure means lost output.
live=("$qemu" "$out_relay" "$err_relay")
while ((${#live[@]})); do
  wait -n -p exited "${live[@]}" && status=0 || status=$?
  for i in "${!live[@]}"; do [[ ${live[i]} != "$exited" ]] || unset 'live[i]'; done
  if [[ $exited == "$qemu" ]]; then
    qemu_status=$status
    : >"$run/qemu-exited"
  elif ((status == 128 + 13)); then
    [[ -v qemu_status ]] || exit "$status"
  elif ((status != 0)); then
    harness_fail "output relay failed ($status)"
  fi
done

# The guest writes the command's exit status, or a message if it couldn't
# deliver the command's output.
status=$(cat "$run/status" 2>/dev/null) || status=
[[ ! $status =~ ^[0-9]+$ ]] || exit "$status"
[[ ! -e $run/console.log ]] || tail -n 50 "$run/console.log" >&2
harness_fail "${status:-guest did not report a status (qemu exit $qemu_status)}"
