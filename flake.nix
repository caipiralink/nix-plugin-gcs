{
  description = "Nix plugin for gs:// binary caches authenticated via GCE metadata or Workload Identity Federation";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      supportedNix = [
        "nix_2_35"
        "nix_2_36"
      ];
      each = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
      checkSrc =
        lib:
        lib.fileset.toSource {
          root = ./.;
          fileset = lib.fileset.unions [
            ./.clang-tidy
            ./meson.build
            ./meson_options.txt
            ./src
            ./test/unit.cc
          ];
        };

      mkUnit =
        pkgs: nix:
        pkgs.stdenv.mkDerivation {
          name = "nix-plugin-gcs-unit";
          src = checkSrc pkgs.lib;
          nativeBuildInputs = [
            pkgs.meson
            pkgs.ninja
            pkgs.pkg-config
          ];
          buildInputs = [ nix ];
          # Disable default fortify hardening that conflicts with -O1/ASan.
          hardeningDisable = [ "fortify" ];
          mesonBuildType = "debugoptimized";
          mesonFlags = [
            "-Dtests=true"
            "-Dwerror=true"
            "-Db_sanitize=address,undefined"
          ];
          doCheck = true;
          checkPhase = ''
            runHook preCheck
            ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 \
            UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 \
              meson test --print-errorlogs
            runHook postCheck
          '';
          installPhase = "touch $out";
        };

      mkLint =
        pkgs: nix:
        pkgs.stdenv.mkDerivation {
          name = "nix-plugin-gcs-lint";
          src = checkSrc pkgs.lib;
          nativeBuildInputs = [
            pkgs.meson
            pkgs.ninja
            pkgs.pkg-config
            pkgs.clang-tools
          ];
          buildInputs = [ nix ];
          mesonFlags = [
            "-Dtests=true"
            "-Dwerror=true"
          ];
          doCheck = true;
          checkPhase = ''
            runHook preCheck
            clang-tidy -p . ../src/gcs.cc ../test/unit.cc
            runHook postCheck
          '';
          installPhase = "touch $out";
        };

      mkStore =
        pkgs: nix:
        pkgs.testers.runNixOSTest {
          imports = [ (import ./test/store.nix { module = self.nixosModules.default; }) ];
          nodes.machine.nix.package = nix;
        };
    in
    {
      packages = each (
        pkgs:
        let
          defaultPkg = pkgs.callPackage ./package.nix { };
          byNix = pkgs.lib.genAttrs supportedNix (
            name: pkgs.callPackage ./package.nix { nix = pkgs.nixVersions.${name}; }
          );
        in
        byNix
        // {
          nix-plugin-gcs = defaultPkg;
          default = defaultPkg;
        }
      );

      nixosModules.default = import ./module.nix;

      checks = each (
        pkgs:
        let
          byNix = pkgs.lib.concatMapAttrs (
            name: nix: {
              "unit-${name}" = mkUnit pkgs nix;
              "lint-${name}" = mkLint pkgs nix;
              "store-${name}" = mkStore pkgs nix;
            }
          ) (pkgs.lib.genAttrs supportedNix (name: pkgs.nixVersions.${name}));
        in
        byNix
        // {
          unit = mkUnit pkgs pkgs.nix;
          lint = mkLint pkgs pkgs.nix;
          store = mkStore pkgs pkgs.nix;
        }
      );
    };
}
