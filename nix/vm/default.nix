# Disposable VM for running commands as root against a real kernel.
#
# Everything here is pinned by the flake and rebuilt only when this directory
# or nixpkgs changes. Per-run inputs (the command, cwd, env) travel through a
# 9p share at runtime, so host-built binaries run without a nix rebuild.
{pkgs}: let
  inherit (pkgs) lib;

  kernel = pkgs.linuxPackages_latest.kernel;
  modulesTree = kernel.modules;

  # Just enough to mount the 9p shares. Everything else (btrfs, loop, crypto,
  # ...) is modprobed from the full tree in the store.
  initrdModules = pkgs.makeModulesClosure {
    kernel = modulesTree;
    firmware = pkgs.emptyDirectory;
    rootModules = ["virtio_pci" "9pnet_virtio" "9p"];
  };

  # Tools on PATH inside the guest.
  guestPath = [
    pkgs.attr # getfattr, setfattr
    pkgs.bashInteractive
    pkgs.btrfs-progs
    pkgs.coreutils
    pkgs.diffutils
    pkgs.e2fsprogs
    pkgs.findutils
    pkgs.gnugrep
    pkgs.gnused
    pkgs.kmod
    pkgs.procps
    pkgs.strace
    pkgs.util-linux
    pkgs.xfsprogs # xfs_io: reflink, dedupe, fiemap
  ];

  guestInit = pkgs.writeShellApplication {
    name = "guest-init";
    runtimeInputs = guestPath;
    inheritPath = false; # PID 1 starts with no PATH
    runtimeEnv = {
      GUEST_PATH = lib.makeBinPath guestPath;
      MODULES = "${modulesTree}/lib/modules";
      POWEROFF = "${pkgs.pkgsStatic.busybox}/bin/poweroff";
    };
    text = builtins.readFile ./guest-init.sh;
  };

  # Uncompressed cpio: a static busybox, the module closure above (decompressed,
  # in load order), and /init, which mounts /nix/store and hands off to
  # guestInit. The store path reference keeps guestInit alive as a runtime dep
  # of the initrd without copying its closure in. Entries are owned by root, as
  # on a real system (the build user's uid would own `/` otherwise).
  initrd = pkgs.runCommand "vm-initrd" {nativeBuildInputs = [pkgs.cpio pkgs.xz];} ''
    mkdir -p root/bin root/modules
    cp ${pkgs.pkgsStatic.busybox}/bin/busybox root/bin/busybox
    i=0
    while read -r ko; do
      i=$((i + 1))
      xz -dc "$ko" > root/modules/$(printf %02d $i)-$(basename "$ko" .ko.xz).ko
    done < ${initrdModules}/insmod-list
    substitute ${./initrd-init.sh} root/init --subst-var-by guestInit ${lib.getExe guestInit}
    chmod +x root/init
    (cd root && find . | sort | cpio --quiet -o -H newc --reproducible --owner=0:0) > $out
  '';
in
  pkgs.writeShellApplication {
    name = "vm";
    runtimeInputs = [pkgs.qemu_kvm pkgs.coreutils pkgs.procps];
    runtimeEnv = {
      VM_KERNEL = "${kernel}/bzImage";
      VM_INITRD = "${initrd}";
    };
    text = builtins.readFile ./run.sh;
  }
