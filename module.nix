# NixOS module that builds nix-plugin-gcs against the system's Nix package and loads it.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.nix.gcs;
in
{
  options.nix.gcs = {
    enable = lib.mkEnableOption "gs:// binary caches authenticated via GCE metadata or Workload Identity Federation";

    credentialsFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "/run/secrets/gcp-wif.json";
      description = "Absolute path to a Google Cloud Workload Identity Federation (`external_account`) credential configuration file. Sets `gcs-credentials-file` in `nix.conf` so both `nix-daemon` and Nix CLI commands use it without modifying `GOOGLE_APPLICATION_CREDENTIALS` for other programs. When null, the plugin falls back to `GOOGLE_APPLICATION_CREDENTIALS` and then the GCE metadata server.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = lib.versionAtLeast (lib.getVersion config.nix.package) "2.35";
        message = "nix-plugin-gcs requires Nix >= 2.35 (got ${lib.getVersion config.nix.package}); set nix.package to Nix 2.35 or newer.";
      }
    ];

    nix.settings = {
      plugin-files = [
        "${pkgs.callPackage ./package.nix { nix = config.nix.package; }}/lib/nix/plugins"
      ];
    }
    // lib.optionalAttrs (cfg.credentialsFile != null) {
      gcs-credentials-file = cfg.credentialsFile;
    };
  };
}
