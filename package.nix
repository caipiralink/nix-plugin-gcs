{
  lib,
  stdenv,
  meson,
  ninja,
  pkg-config,
  nix,
}:

stdenv.mkDerivation {
  pname = "nix-plugin-gcs";
  version = "0.1.0";

  src = lib.fileset.toSource {
    root = ./.;
    fileset = lib.fileset.unions [
      ./meson.build
      ./meson_options.txt
      ./src
    ];
  };

  nativeBuildInputs = [
    meson
    ninja
    pkg-config
  ];

  # Must match the exact Nix package that loads the plugin; transitive header
  # dependencies (Boost, nlohmann_json) come from Nix's propagated inputs.
  buildInputs = [ nix ];

  passthru = {
    inherit nix;
  };

  meta = {
    description = "Nix plugin for gs:// binary caches authenticated via GCE metadata or Workload Identity Federation";
    homepage = "https://github.com/caipiralink/nix-plugin-gcs";
    license = lib.licenses.lgpl21Plus;
    platforms = lib.platforms.linux;
  };
}
