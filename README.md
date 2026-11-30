# nix-plugin-gcs

A [Nix](https://nixos.org/) plugin that adds `gs://` binary cache support backed by short-lived Google Cloud tokens from Workload Identity Federation (`external_account`) or the Compute Engine instance metadata server.

Access tokens stay in memory and refresh before expiry, with bucket permissions governed by Google Cloud IAM rather than stored service account keys, HMAC secrets, or `gcloud` logins.

```console
$ nix copy --to gs://my-bucket/cache /nix/store/…-hello-2.12.2
$ nix-store --realise /nix/store/…-hello-2.12.2 --option substituters gs://my-bucket/cache
```

Standard HTTP binary cache query parameters (such as `?compression=zstd` or `?secret-key=/path/to/key`) work as usual, along with `?credentials-file=/path/to/wif.json` for per-store Workload Identity Federation.

## Requirements

- Nix 2.35 or later. Earlier releases map HTTP 401 to a cache miss, so an expired or revoked token looks like a missing path.
- One of:
  - A Compute Engine instance with a service account whose access scopes cover Cloud Storage.
  - A Google Cloud Workload Identity Federation (`external_account`) credential configuration file with a `file` or `url` credential source.
- `storage.objects.get` on the bucket for reading; `storage.objects.create` (and `storage.objects.delete` when overwriting objects) for writing.

## Usage

On NixOS with flakes:

```nix
{
  inputs.nix-plugin-gcs.url = "github:caipiralink/nix-plugin-gcs";

  outputs = { nixpkgs, nix-plugin-gcs, ... }: {
    nixosConfigurations.machine = nixpkgs.lib.nixosSystem {
      modules = [
        nix-plugin-gcs.nixosModules.default
        ({ pkgs, ... }: {
          nix.gcs.enable = true;
          # Optional: use Workload Identity Federation instead of the GCE metadata server.
          # nix.gcs.credentialsFile = "/run/secrets/gcp-wif.json";
          # Ensure Nix >= 2.35 (default on nixos-unstable; on NixOS 26.05 set pkgs.nixVersions.latest).
          nix.settings.substituters = [ "gs://my-bucket/cache" ];
          nix.settings.trusted-public-keys = [ "my-key:…" ];
        })
      ];
    };
  };
}
```

The NixOS module builds the plugin against `config.nix.package` and adds its plugin directory to `nix.settings.plugin-files`. When `nix.gcs.credentialsFile` is set, it writes `gcs-credentials-file` to `nix.conf`, so both `nix-daemon` and Nix CLI commands read it automatically without modifying `GOOGLE_APPLICATION_CREDENTIALS` for other programs.

Outside NixOS, build `package.nix` with your Nix package as the `nix` argument and configure `nix.conf` so both the CLI and `nix-daemon` pick it up:

```ini
plugin-files = /path/to/result/lib/nix/plugins
# Optional: Workload Identity Federation credential config file
gcs-credentials-file = /run/secrets/gcp-wif.json
```

## How it works

The plugin uses Nix's `plugin-files` hook to register a store implementation for the `gs` URI scheme and a `gcs-credentials-file` setting in `nix.conf`. It subclasses Nix's built-in `HttpBinaryCacheStoreConfig` and opens `HttpBinaryCacheStore` with two additions:

- `gs://bucket/prefix` maps to `https://storage.googleapis.com/bucket/prefix` (the Cloud Storage XML API path-style endpoint).
- A `FileTransfer` decorator attaches `Authorization: Bearer <token>` to requests targeting `https://storage.googleapis.com` and forwards everything else unchanged.

Retries, uploads, compression, `nix-cache-info`, and narinfo signature verification are all handled directly by Nix's HTTP binary cache store, with no local proxy process in the data path.

Credential resolution order:

1. Per-store URI query parameter: `gs://bucket/prefix?credentials-file=/abs/path/to/wif.json`
2. `nix.conf` setting: `gcs-credentials-file = /abs/path/to/wif.json`
3. Environment variable: `GOOGLE_APPLICATION_CREDENTIALS=/abs/path/to/wif.json` (for tools such as `google-github-actions/auth`)
4. Compute Engine metadata server: `http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token` with `Metadata-Flavor: Google`

Token acquisition:

- For Workload Identity Federation, the plugin reads the `external_account` JSON configuration, loads the subject token from `credential_source.file` or `credential_source.url` (supporting `text` and `json` formats plus custom request headers), exchanges it at `token_url` (Google STS, RFC 8693), and optionally exchanges the federated token for a service account token at `service_account_impersonation_url` (Google IAM Credentials). Both URLs are restricted to HTTPS endpoints on Google's global or regional `sts.googleapis.com` and `iamcredentials.googleapis.com` hosts.
- Tokens are cached in memory per credential source while at least five minutes remain before expiry and refreshed automatically afterwards. If Cloud Storage returns HTTP 401, the plugin invalidates that cached token and retries the request once with a fresh token. A second 401 propagates as an error.

Token scoping:

- A `.narinfo` `URL:` field can point to an arbitrary URL. Requests to another host, or to `storage.googleapis.com` over plain HTTP, go without the `Authorization` header. Requests to another bucket on `https://storage.googleapis.com` carry the token and are governed by IAM.
- On cross-host redirects from Cloud Storage, libcurl strips the `Authorization` header (default behavior since libcurl 7.58.0, which Nix preserves).

## Limitations

- GCE metadata server and Workload Identity Federation (`external_account` with `file` or `url` sources) only. Service account private-key JSON files (`type: "service_account"`), `gcloud` user credentials, AWS IMDSv2 SigV4 (`environment_id: "aws1"`), and `executable` credential sources are not supported.
- Store URIs only. `gs://` URLs in `builtins.fetchurl` or other fetchers are unaffected.
- Nix's C++ plugin ABI is unstable across releases, so the plugin must be compiled against the exact Nix version that loads it.
- Uploads use single-request `PUT` operations, matching Nix's HTTP binary cache store, with no resumable or multipart uploads.
- A download that receives HTTP 401 after data has already been delivered to Nix's sink callback (for example, a broken connection resumed via HTTP `Range` after the token expired) is not retried, because previously delivered bytes cannot be rolled back. Rerunning the fetch succeeds with a fresh token.
- `nix-cache-info` errors with HTTP 403 surface directly as errors, so an account with no bucket access gets HTTP 403. For individual `.narinfo` and NAR reads after `nix-cache-info` succeeds, Nix's HTTP store treats HTTP 403 as a missing object.
- Token caching is per process. Because `nix-daemon` forks a handler per client connection, each daemon connection fetches a token once.

## Tests

`nix flake check` runs three checks:

- `checks.<system>.unit` builds and runs standalone C++ unit tests (`test/unit.cc`) for credential resolution, URL validation, RFC 3339 parsing, form encoding, and credential config/response parsing under AddressSanitizer and UndefinedBehaviorSanitizer (`-Dwerror=true -Db_sanitize=address,undefined`).
- `checks.<system>.lint` compiles the plugin and unit tests with `-Dwerror=true` and runs `clang-tidy` (`.clang-tidy`, warnings as errors).
- `checks.<system>.store` runs a two-VM NixOS integration test (`test/store.nix`) against a local mock (`test/google.py`) modeling GCE metadata, Cloud Storage XML API (with per-bucket IAM and error XML), global and regional Google STS, and global and regional IAM Credentials under Google's real hostnames with no test-only plugin flags. It covers `nix-daemon` and CLI uploads/fetches, bucket IAM errors (`403`, `404 NoSuchBucket`), token refresh under five minutes, single-retry HTTP 401 handling, token scoping across hosts and schemes, missing service accounts, `nix.conf` `gcs-credentials-file`, per-store `?credentials-file=` token isolation, and `GOOGLE_APPLICATION_CREDENTIALS` fallback.

Both authentication paths have also been verified against live Google Cloud APIs: GCE metadata on a Compute Engine `c4a-standard-1` (aarch64) instance, and Workload Identity Federation (direct STS, `gcloud`-generated `external_account` JSON with service account impersonation, regional STS, `gcs-credentials-file`, per-store `?credentials-file=`, and `GOOGLE_APPLICATION_CREDENTIALS`) against live Cloud Storage buckets (read-write, read-only, isolated/unauthorized, and nonexistent).

## License

LGPL-2.1-or-later, matching Nix. See `COPYING`.
