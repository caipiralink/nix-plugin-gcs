# Two-VM NixOS test: one VM runs Nix with the plugin enabled, and the other
# mocks GCE metadata, Cloud Storage XML API, Google STS (global and regional),
# IAM Credentials (global and regional), and external OIDC/redirect hosts under
# real hostnames using a test CA.
{ module }:
{ pkgs, lib, ... }:
let
  hosts = lib.concatStringsSep " " [
    "storage.googleapis.com"
    "sts.googleapis.com"
    "sts.asia-northeast1.rep.googleapis.com"
    "iamcredentials.googleapis.com"
    "iamcredentials.asia-northeast1.rep.googleapis.com"
    "metadata.google.internal"
    "oidc.example"
    "elsewhere.example"
  ];

  sans = lib.concatStringsSep "," [
    "DNS:storage.googleapis.com"
    "DNS:sts.googleapis.com"
    "DNS:sts.asia-northeast1.rep.googleapis.com"
    "DNS:iamcredentials.googleapis.com"
    "DNS:iamcredentials.asia-northeast1.rep.googleapis.com"
    "DNS:oidc.example"
    "DNS:elsewhere.example"
  ];

  pki = pkgs.runCommand "pki" { nativeBuildInputs = [ pkgs.openssl ]; } ''
    mkdir $out && cd $out
    openssl ecparam -name prime256v1 -genkey -noout -out ca.key
    openssl req -x509 -new -key ca.key -days 3650 -subj "/CN=nix-plugin-gcs test CA" -out ca.pem \
      -addext "keyUsage=critical,keyCertSign"
    openssl ecparam -name prime256v1 -genkey -noout -out server.key
    openssl req -new -key server.key -subj "/CN=storage.googleapis.com" -out server.csr
    printf 'subjectAltName=${sans}\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n' > server.ext
    openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 3650 -extfile server.ext -out server.pem
  '';
in
{
  name = "nix-plugin-gcs";

  nodes.google =
    { pkgs, ... }:
    {
      networking.firewall.allowedTCPPorts = [
        80
        443
      ];
      systemd.services.google = {
        wantedBy = [ "multi-user.target" ];
        # Restarted before each subtest to reset in-memory tokens.
        startLimitIntervalSec = 0;
        serviceConfig = {
          StateDirectory = "google";
          ExecStart = "${pkgs.python3}/bin/python3 -u ${./google.py} /var/lib/google ${pki}/server.pem ${pki}/server.key";
        };
      };
    };

  nodes.machine =
    { nodes, pkgs, ... }:
    {
      imports = [ module ];

      nix.gcs.enable = true;
      nix.package = lib.mkDefault pkgs.nix;
      nix.settings = {
        substituters = lib.mkForce [ "gs://releases/cache" ];
        trusted-substituters = [
          "gs://readonly/cache"
          "gs://isolated/cache?credentials-file=/run/wif/isolated.json"
        ];
        experimental-features = [ "nix-command" ];
        # Serialize downloads so request ordering in assertions is deterministic.
        max-substitution-jobs = 1;
        # Disable narinfo caching so each subtest hits the mock server.
        narinfo-cache-negative-ttl = 0;
        narinfo-cache-positive-ttl = 0;
        connect-timeout = 5;
        # Smaller than test NARs so downloads pause and trigger unpauseTransfer.
        download-buffer-size = 65536;
      };

      # Specialisation to exercise nix.gcs.credentialsFile -> nix.conf gcs-credentials-file.
      specialisation.wif.configuration = {
        nix.gcs.credentialsFile = "/run/wif/credentials.json";
      };

      networking.extraHosts = "${nodes.google.networking.primaryIPAddress} ${hosts}";
      security.pki.certificateFiles = [ "${pki}/ca.pem" ];

      # Unprivileged user so store operations go through nix-daemon.
      users.users.alice.isNormalUser = true;

      environment.systemPackages = [ pkgs.curl ];
      virtualisation.writableStore = true;
      virtualisation.memorySize = 2048;
    };

  testScript = builtins.readFile ./store.py;
}
