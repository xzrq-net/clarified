{
  description = "btrfs deduper";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    crane.url = "github:ipetkov/crane";
  };

  outputs = {
    nixpkgs,
    crane,
    ...
  }: let
    pkgs = import nixpkgs {system = "x86_64-linux";};
    craneLib = crane.mkLib pkgs;
    clarified = craneLib.buildPackage {src = craneLib.cleanCargoSource ./.;};
    vm = import ./nix/vm {inherit pkgs;};
  in {
    packages.x86_64-linux = {
      default = clarified;
      inherit clarified vm;
    };

    apps.x86_64-linux.vm = {
      type = "app";
      program = "${vm}/bin/vm";
    };

    checks.x86_64-linux.clarified-rust = clarified;

    devShells.x86_64-linux.default = pkgs.mkShell {
      RUST_SRC_PATH = "${pkgs.rustPlatform.rustLibSrc}";

      packages = [
        pkgs.cargo
        pkgs.clippy
        pkgs.rust-analyzer
        pkgs.rustc
        pkgs.rustfmt
        vm
      ];
    };
  };
}
