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
    in
    {
      packages = each (pkgs: rec {
        nix-plugin-gcs = pkgs.callPackage ./package.nix { };
        default = nix-plugin-gcs;
      });

      nixosModules.default = import ./module.nix;

      checks = each (
        pkgs:
        let
          nix = pkgs.nix;
          src = checkSrc pkgs.lib;
        in
        {
          # Pure C++ helpers built and executed under ASan + UBSan.
          unit = pkgs.stdenv.mkDerivation {
            name = "nix-plugin-gcs-unit";
            inherit src;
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

          # Strict -Werror build plus clang-tidy over plugin and unit test sources.
          lint = pkgs.stdenv.mkDerivation {
            name = "nix-plugin-gcs-lint";
            inherit src;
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

          # Two-VM NixOS integration test (GCE metadata + WIF + nix-daemon).
          store = pkgs.testers.runNixOSTest (import ./test/store.nix { module = self.nixosModules.default; });
        }
      );
    };
}
