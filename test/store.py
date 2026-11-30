import json

STORE = "gs://releases/cache"
METADATA = "metadata.google.internal"
STORAGE = "storage.googleapis.com"
STS = "sts.googleapis.com"
STS_REGIONAL = "sts.asia-northeast1.rep.googleapis.com"
IAM = "iamcredentials.googleapis.com"
OIDC = "oidc.example"
ELSEWHERE = "elsewhere.example"
OBJECTS = "/var/lib/google/objects"
MISSING = "does not exist in binary cache"
AUDIENCE = "//iam.googleapis.com/projects/123456/locations/global/workloadIdentityPools/ci/providers/oidc"
AUDIENCE_ISOLATED = "//iam.googleapis.com/projects/123456/locations/global/workloadIdentityPools/isolated/providers/oidc"
SUBJECT_TOKEN = "eyJ.mock-oidc-subject-token"
SUBJECT_TOKEN_ISOLATED = "eyJ.mock-isolated-subject-token"
WIF_PATH = "/run/wif/credentials.json"
WIF_ISOLATED_PATH = "/run/wif/isolated.json"


def log_entries():
    return [json.loads(line) for line in google.succeed("cat /var/lib/google/log").splitlines()]


def by_host(entries, host):
    return [entry for entry in entries if entry["host"] == host]


def nar_gets(entries):
    return [entry for entry in entries if "/nar/" in entry["path"] and entry["method"] == "GET"]


def format_log(entries):
    return "\n".join(
        f"{entry['host'].split('.')[0]:14} {entry['method']:4} {entry['path'][-44:]:44} {entry.get('range', ''):14}"
        f" token={entry['token']}{('(' + entry['token_kind'] + ')') if 'token_kind' in entry else ''}"
        f" -> {entry['status']}" + (f" (issued {entry['issued']})" if "issued" in entry else "")
        for entry in entries
    )


def reset_mock(**cfg):
    """Restart the mock server with fresh token state and the given fault config."""
    google.succeed(f"rm -f /var/lib/google/config*; echo '{json.dumps(cfg)}' > /var/lib/google/config")
    google.succeed("systemctl restart google")
    google.wait_for_open_port(443)
    google.wait_for_open_port(80)
    return len(log_entries())


def make_store_path(name, megabytes=0):
    machine.succeed(f"head -c {megabytes}M /dev/urandom > /tmp/{name}; echo {name} >> /tmp/{name}")
    path = machine.succeed(f"nix-store --add /tmp/{name}").strip()
    return path, machine.succeed(f"sha256sum < {path}").split()[0]


def upload(*paths, store=STORE, env=""):
    prefix = f"{env} " if env else ""
    machine.succeed(f"{prefix}nix copy --to '{store}' " + " ".join(paths))


def try_upload(*paths, store=STORE, env=""):
    prefix = f"{env} " if env else ""
    status, output = machine.execute(f"{prefix}nix copy --to '{store}' {' '.join(paths)} 2>&1")
    return status == 0, output


def delete_paths(*paths):
    machine.succeed("nix-store --delete " + " ".join(paths))
    for path in paths:
        machine.fail(f"test -e {path}")


def seed_bucket(*paths, store=STORE, env=""):
    upload(*paths, store=store, env=env)
    delete_paths(*paths)


def fetch(*paths, extra=""):
    status, output = machine.execute(f"su alice -c 'timeout 120 nix-store --realise {extra} {' '.join(paths)}' 2>&1")
    return status == 0, output


def verify_path(path, digest):
    return machine.execute(f"test -e {path}")[0] == 0 and machine.succeed(f"sha256sum < {path}").split()[0] == digest


def narinfo_path(store_path):
    return f"{OBJECTS}/releases/cache/{store_path[len('/nix/store/'):][:32]}.narinfo"


def write_wif(config, path=WIF_PATH):
    machine.succeed(f"mkdir -p /run/wif && cat <<'EOF' > {path}\n{json.dumps(config)}\nEOF")


start_all()
google.wait_for_unit("google.service")
machine.wait_for_unit("multi-user.target")

# --- GCE metadata server & Cloud Storage IAM tests ---

with subtest("upload and daemon fetch authenticate every request with one cached token per process"):
    since = reset_mock()
    small, small_hash = make_store_path("small")
    large, large_hash = make_store_path("large", 8)

    upload(small, large)
    entries = log_entries()[since:]
    print(format_log(entries))
    meta, storage = by_host(entries, METADATA), by_host(entries, STORAGE)
    assert len(meta) == 1 and meta[0]["status"] == 200, meta
    puts = [entry["path"] for entry in storage if entry["method"] == "PUT"]
    assert len([p for p in puts if p.endswith(".narinfo")]) == 2, puts
    assert len([p for p in puts if "/nar/" in p]) == 2, puts
    assert all(entry["token"] == meta[0]["issued"] for entry in storage), storage
    assert all(entry["status"] in (200, 404) for entry in storage), storage
    assert all(entry["path"].startswith("/releases/cache/") for entry in storage), storage

    delete_paths(small, large)
    since = len(log_entries())
    ok, output = fetch(small, large)
    assert ok, output
    assert verify_path(small, small_hash) and verify_path(large, large_hash)
    entries = log_entries()[since:]
    print(format_log(entries))
    meta, storage = by_host(entries, METADATA), by_host(entries, STORAGE)
    assert meta and all(entry["status"] == 200 for entry in meta), meta
    assert len(nar_gets(storage)) == 2, storage
    assert all(entry["token"] == meta[0]["issued"] and entry["status"] == 200 for entry in storage), storage

with subtest("Cloud Storage bucket IAM and error responses match real GCS"):
    cmd = "curl -s -o /dev/null -w '%{http_code}' https://storage.googleapis.com/releases/cache/nix-cache-info"
    assert machine.succeed(cmd).strip() == "403"
    assert machine.succeed(cmd + " -H 'Authorization: Bearer ya29.invalid'").strip() == "401"

    # Seed readonly bucket on the server side: reads succeed, uploads fail with 403.
    google.succeed(f"rm -rf {OBJECTS}/readonly && cp -r {OBJECTS}/releases {OBJECTS}/readonly")
    reset_mock()
    ro_item, ro_hash = make_store_path("ro-item")
    ok, output = try_upload(ro_item, store="gs://readonly/cache")
    assert not ok and "403" in output, output

    delete_paths(small)
    ok, output = fetch(small, extra="--option substituters gs://readonly/cache")
    assert ok and verify_path(small, small_hash), output

    # Nonexistent bucket returns 404 NoSuchBucket, which Nix reports as not a binary cache (same as live GCS).
    since = len(log_entries())
    ok, output = try_upload(ro_item, store="gs://nonexistent/cache")
    assert not ok and "does not appear to be a binary cache" in output, output
    nonexistent_reqs = by_host(log_entries()[since:], STORAGE)
    assert nonexistent_reqs and all(e["status"] == 404 for e in nonexistent_reqs), nonexistent_reqs

with subtest("token is refreshed when less than five minutes remain"):
    reset_mock()
    first, first_hash = make_store_path("first", 1)
    second, second_hash = make_store_path("second", 1)
    seed_bucket(first, second)

    # Token expires in 303 s; 4 s NAR delay puts it inside the 300 s refresh window before the second NAR.
    since = reset_mock(life=303, slow=4)
    ok, output = fetch(first, second)
    assert ok, output
    assert verify_path(first, first_hash) and verify_path(second, second_hash)
    entries = log_entries()[since:]
    print(format_log(entries))
    meta, storage = by_host(entries, METADATA), by_host(entries, STORAGE)
    assert [entry["issued"] for entry in meta][:1] == [1] and meta[-1]["issued"] == 2, meta
    assert [entry["token"] for entry in nar_gets(storage)] == [1, 2], storage
    assert all(entry["status"] == 200 for entry in storage), storage

with subtest("HTTP 401 invalidates the cached token and retries once"):
    reset_mock()
    once, once_hash = make_store_path("once", 8)
    seed_bucket(once)

    since = reset_mock(refuse="once")
    ok, output = fetch(once)
    assert ok, output
    assert "HTTP error" not in output, output
    assert verify_path(once, once_hash)
    entries = log_entries()[since:]
    print(format_log(entries))
    assert [(entry["token"], entry["status"]) for entry in nar_gets(by_host(entries, STORAGE))] == [(1, 401), (2, 200)], format_log(entries)
    assert [entry["issued"] for entry in by_host(entries, METADATA)] == [1, 2], format_log(entries)

with subtest("repeated HTTP 401 fails as an error rather than a cache miss"):
    reset_mock()
    never, never_hash = make_store_path("never", 1)
    seed_bucket(never)

    since = reset_mock(refuse="always")
    ok, output = fetch(never)
    assert not ok, output
    assert "HTTP error 401" in output and MISSING not in output, output
    assert not verify_path(never, never_hash)
    entries = log_entries()[since:]
    print(format_log(entries))
    assert [(entry["token"], entry["status"]) for entry in nar_gets(by_host(entries, STORAGE))] == [(1, 401), (2, 401)], format_log(entries)
    assert [entry["issued"] for entry in by_host(entries, METADATA)] == [1, 2], format_log(entries)

with subtest("metadata 404 during 401 retry surfaces as a metadata error"):
    reset_mock()
    orphan, orphan_hash = make_store_path("orphan", 1)
    seed_bucket(orphan)

    since = reset_mock(refuse="and the account")
    ok, output = fetch(orphan)
    assert not ok, output
    assert METADATA in output and MISSING not in output, output
    assert not verify_path(orphan, orphan_hash)
    entries = log_entries()[since:]
    print(format_log(entries))
    assert [(entry["token"], entry["status"]) for entry in nar_gets(by_host(entries, STORAGE))] == [(1, 401)], format_log(entries)
    statuses = [entry["status"] for entry in by_host(entries, METADATA)]
    assert statuses[0] == 200 and set(statuses[1:]) == {404}, format_log(entries)

with subtest("HTTP 401 after partial body delivery is not retried"):
    reset_mock()
    part, part_hash = make_store_path("part", 1)
    seed_bucket(part)

    # First half arrives, socket closes, Nix resumes with Range and gets 401.
    since = reset_mock(cut=True)
    ok, output = fetch(part)
    assert not ok, output
    assert "HTTP error 401" in output and MISSING not in output, output
    assert not verify_path(part, part_hash)
    entries = log_entries()[since:]
    print(format_log(entries))
    [initial, resume] = nar_gets(by_host(entries, STORAGE))
    assert (initial["token"], initial["status"], "range" in initial) == (1, 200, False), format_log(entries)
    assert (resume["token"], resume["status"], "range" in resume) == (1, 401, True), format_log(entries)

with subtest("bearer token is not forwarded across cross-host redirects"):
    reset_mock()
    redir, redir_hash = make_store_path("redir", 1)
    seed_bucket(redir)

    since = reset_mock(elsewhere=True)
    ok, output = fetch(redir)
    assert ok, output
    assert verify_path(redir, redir_hash)
    entries = log_entries()[since:]
    print(format_log(entries))
    [at_gcs] = nar_gets(by_host(entries, STORAGE))
    [at_other] = nar_gets(by_host(entries, ELSEWHERE))
    assert (at_gcs["token"], at_gcs["status"]) == (1, 302), at_gcs
    assert (at_other["token"], at_other["status"]) == (None, 200), at_other
    assert at_other["path"] == at_gcs["path"]

with subtest("bearer token is omitted for narinfo URLs pointing to another host"):
    reset_mock()
    external, external_hash = make_store_path("external", 1)
    seed_bucket(external)
    google.succeed(f"sed -i 's|^URL: |URL: https://{ELSEWHERE}/releases/cache/|' {narinfo_path(external)}")

    since = reset_mock()
    ok, output = fetch(external)
    assert ok, output
    assert verify_path(external, external_hash)
    entries = log_entries()[since:]
    print(format_log(entries))
    assert nar_gets(by_host(entries, STORAGE)) == [], entries
    [at_other] = nar_gets(by_host(entries, ELSEWHERE))
    assert (at_other["token"], at_other["status"]) == (None, 200), at_other

with subtest("bearer token is attached for narinfo URLs pointing to another GCS bucket"):
    reset_mock()
    other_bucket, other_bucket_hash = make_store_path("other-bucket", 1)
    seed_bucket(other_bucket)
    google.succeed(
        f"mkdir -p {OBJECTS}/another && mv {OBJECTS}/releases/cache/nar {OBJECTS}/another/nar"
        f" && sed -i 's|^URL: |URL: /another/|' {narinfo_path(other_bucket)}"
    )

    since = reset_mock()
    ok, output = fetch(other_bucket)
    assert ok, output
    assert verify_path(other_bucket, other_bucket_hash)
    entries = log_entries()[since:]
    print(format_log(entries))
    [in_other] = nar_gets(by_host(entries, STORAGE))
    assert in_other["path"].startswith("/another/nar/"), in_other
    assert (in_other["token"], in_other["status"]) == (1, 200), in_other
    google.succeed(f"mv {OBJECTS}/another/nar {OBJECTS}/releases/cache/nar")

with subtest("bearer token is omitted for plain HTTP URLs on storage.googleapis.com"):
    reset_mock()
    plain, plain_hash = make_store_path("plain", 1)
    seed_bucket(plain)
    google.succeed(f"sed -i 's|^URL: |URL: http://{STORAGE}/releases/cache/|' {narinfo_path(plain)}")

    since = reset_mock()
    ok, output = fetch(plain)
    assert not ok, output
    assert not verify_path(plain, plain_hash)
    entries = log_entries()[since:]
    print(format_log(entries))
    [unencrypted] = nar_gets(by_host(entries, STORAGE))
    assert (unencrypted["secure"], unencrypted["token"]) == (False, None), unencrypted
    assert all(entry["secure"] for entry in by_host(entries, STORAGE) if entry is not unencrypted), entries

with subtest("missing service account fails with metadata error without contacting storage"):
    reset_mock()
    lone, lone_hash = make_store_path("lone")
    seed_bucket(lone)

    since = reset_mock(account=False)
    ok, output = fetch(lone)
    assert not ok, output
    assert METADATA in output and MISSING not in output, output
    entries = log_entries()[since:]
    print(format_log(entries))
    assert by_host(entries, STORAGE) == [], entries
    assert not verify_path(lone, lone_hash)

with subtest("GOOGLE_APPLICATION_CREDENTIALS works as fallback when gcs-credentials-file is unset"):
    machine.succeed(f"mkdir -p /run/wif && printf '%s\\n' '{SUBJECT_TOKEN}' > /run/wif/token")
    write_wif({
        "type": "external_account",
        "audience": AUDIENCE,
        "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
        "token_url": f"https://{STS}/v1/token",
        "credential_source": {"file": "/run/wif/token"},
    })
    since = reset_mock()
    env_item, env_hash = make_store_path("wif-env")
    upload(env_item, env=f"GOOGLE_APPLICATION_CREDENTIALS={WIF_PATH}")
    entries = log_entries()[since:]
    print(format_log(entries))
    assert by_host(entries, METADATA) == [], entries
    sts = by_host(entries, STS)
    storage = by_host(entries, STORAGE)
    assert len(sts) == 1 and sts[0]["status"] == 200, sts
    assert all(entry["token"] == sts[0]["issued"] and entry["token_kind"] == "sts" for entry in storage), storage

# --- Workload Identity Federation via nix.conf gcs-credentials-file & ?credentials-file= ---
# Switch to the specialisation that sets nix.gcs.credentialsFile = "/run/wif/credentials.json".
machine.succeed("/run/current-system/specialisation/wif/bin/switch-to-configuration test")
machine.wait_for_unit("nix-daemon.socket")
machine.succeed(f"grep -F 'gcs-credentials-file = {WIF_PATH}' /etc/nix/nix.conf")
assert machine.succeed("sh -lc 'printf %s \"${GOOGLE_APPLICATION_CREDENTIALS:-}\"'") == "", "leaked into shell env"
assert "GOOGLE_APPLICATION_CREDENTIALS" not in machine.succeed("systemctl show nix-daemon -p Environment"), "set on daemon env"

with subtest("nix.conf gcs-credentials-file authenticates both CLI upload and daemon fetch without env vars"):
    since = reset_mock()
    wif_file, wif_file_hash = make_store_path("wif-file", 1)
    # No GOOGLE_APPLICATION_CREDENTIALS passed: CLI reads gcs-credentials-file from /etc/nix/nix.conf.
    upload(wif_file)
    entries = log_entries()[since:]
    print(format_log(entries))
    assert by_host(entries, METADATA) == [], entries
    sts = by_host(entries, STS)
    storage = by_host(entries, STORAGE)
    assert len(sts) == 1 and sts[0]["status"] == 200, sts
    assert all(entry["token"] == sts[0]["issued"] and entry["token_kind"] == "sts" for entry in storage), storage

    delete_paths(wif_file)
    since = len(log_entries())
    ok, output = fetch(wif_file)
    assert ok, output
    assert verify_path(wif_file, wif_file_hash)
    entries = log_entries()[since:]
    print(format_log(entries))
    assert by_host(entries, METADATA) == [], entries
    sts = by_host(entries, STS)
    storage = by_host(entries, STORAGE)
    assert len(sts) == 1 and sts[0]["status"] == 200, sts
    assert all(entry["token_kind"] == "sts" and entry["status"] == 200 for entry in storage), storage

with subtest("WIF URL JSON source with custom header and service account impersonation"):
    write_wif({
        "type": "external_account",
        "audience": AUDIENCE,
        "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
        "token_url": f"https://{STS}/v1/token",
        "service_account_impersonation_url": f"https://{IAM}/v1/projects/-/serviceAccounts/builder@proj.iam.gserviceaccount.com:generateAccessToken",
        "service_account_impersonation": {"token_lifetime_seconds": 1800},
        "credential_source": {
            "url": f"https://{OIDC}/token",
            "headers": {"Metadata": "true"},
            "format": {"type": "json", "subject_token_field_name": "value"},
        },
    })

    since = reset_mock(oidc_header="true", oidc_format="json")
    wif_imp, wif_imp_hash = make_store_path("wif-imp", 1)
    seed_bucket(wif_imp)

    since = len(log_entries())
    ok, output = fetch(wif_imp)
    assert ok, output
    assert verify_path(wif_imp, wif_imp_hash)
    entries = log_entries()[since:]
    print(format_log(entries))
    assert by_host(entries, METADATA) == [], entries
    oidc = by_host(entries, OIDC)
    sts = by_host(entries, STS)
    iam = by_host(entries, IAM)
    storage = by_host(entries, STORAGE)
    assert len(oidc) == 1 and oidc[0]["status"] == 200, oidc
    assert len(sts) == 1 and sts[0]["status"] == 200, sts
    assert len(iam) == 1 and iam[0]["status"] == 200 and iam[0]["token_kind"] == "sts" and iam[0].get("lifetime") == "1800s", iam
    assert all(
        entry["token"] == iam[0]["issued"]
        and entry["token_kind"] == "impersonated"
        and entry["principal"] == "builder@proj.iam.gserviceaccount.com"
        and entry["status"] == 200
        for entry in storage
    ), storage

with subtest("per-store ?credentials-file= overrides gcs-credentials-file with regional STS and isolated token cache"):
    machine.succeed(f"printf '%s\\n' '{SUBJECT_TOKEN_ISOLATED}' > /run/wif/isolated-token")
    write_wif(
        {
            "universe_domain": "googleapis.com",
            "type": "external_account",
            "audience": AUDIENCE_ISOLATED,
            "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
            "token_url": f"https://{STS_REGIONAL}/v1/token",
            "service_account_impersonation_url": f"https://{IAM}/v1/projects/-/serviceAccounts/isolated@proj.iam.gserviceaccount.com:generateAccessToken",
            "credential_source": {"file": "/run/wif/isolated-token"},
        },
        path=WIF_ISOLATED_PATH,
    )

    reset_mock(oidc_header="true", oidc_format="json")
    iso_item, iso_hash = make_store_path("iso-item", 1)

    # Default gcs-credentials-file (builder@...) is denied on gs://isolated.
    ok, output = try_upload(iso_item, store="gs://isolated/cache")
    assert not ok and "403" in output, output

    # Per-store ?credentials-file= uses isolated@... via regional STS + IAM Credentials.
    iso_store = f"gs://isolated/cache?credentials-file={WIF_ISOLATED_PATH}"
    since = reset_mock(oidc_header="true", oidc_format="json")
    seed_bucket(iso_item, store=iso_store)
    entries = log_entries()[since:]
    print(format_log(entries))
    assert len(by_host(entries, STS_REGIONAL)) == 1, entries
    assert len(by_host(entries, IAM)) == 1, entries
    assert all(e["principal"] == "isolated@proj.iam.gserviceaccount.com" for e in by_host(entries, STORAGE)), entries

    # Fetch one path from gs://releases/cache and one from gs://isolated/cache?credentials-file=...
    # in a single daemon session to confirm tokens stay isolated per credential file.
    delete_paths(wif_imp)
    since = reset_mock(oidc_header="true", oidc_format="json")
    ok, output = fetch(wif_imp, iso_item, extra=f"--option extra-substituters '{iso_store}'")
    assert ok, output
    assert verify_path(wif_imp, wif_imp_hash) and verify_path(iso_item, iso_hash)
    entries = log_entries()[since:]
    print(format_log(entries))
    rel_nars = [e for e in nar_gets(by_host(entries, STORAGE)) if e["path"].startswith("/releases/")]
    iso_nars = [e for e in nar_gets(by_host(entries, STORAGE)) if e["path"].startswith("/isolated/")]
    assert len(rel_nars) == 1 and rel_nars[0]["principal"] == "builder@proj.iam.gserviceaccount.com", rel_nars
    assert len(iso_nars) == 1 and iso_nars[0]["principal"] == "isolated@proj.iam.gserviceaccount.com", iso_nars
    assert rel_nars[0]["token"] != iso_nars[0]["token"], (rel_nars, iso_nars)

with subtest("WIF impersonated token refreshes before expiry and retries once on HTTP 401"):
    reset_mock(oidc_header="true", oidc_format="json")
    w1, w1_hash = make_store_path("wif-r1", 1)
    w2, w2_hash = make_store_path("wif-r2", 1)
    seed_bucket(w1, w2)

    since = reset_mock(oidc_header="true", oidc_format="json", life=303, slow=4)
    ok, output = fetch(w1, w2)
    assert ok, output
    assert verify_path(w1, w1_hash) and verify_path(w2, w2_hash)
    entries = log_entries()[since:]
    print(format_log(entries))
    nars = nar_gets(by_host(entries, STORAGE))
    assert len(nars) == 2 and nars[0]["token"] != nars[1]["token"], format_log(entries)
    assert all(e["token_kind"] == "impersonated" and e["status"] == 200 for e in nars), format_log(entries)

    delete_paths(w1)
    since = reset_mock(oidc_header="true", oidc_format="json", refuse="once")
    ok, output = fetch(w1)
    assert ok, output
    assert verify_path(w1, w1_hash)
    entries = log_entries()[since:]
    print(format_log(entries))
    nars = nar_gets(by_host(entries, STORAGE))
    assert [(e["token_kind"], e["status"]) for e in nars] == [("impersonated", 401), ("impersonated", 200)], format_log(entries)
    assert nars[0]["token"] != nars[1]["token"], format_log(entries)

with subtest("WIF rejects untrusted endpoints, unsupported credential types, and missing token files"):
    # 1. Non-Google token_url must be refused before reading/sending anything.
    write_wif({
        "type": "external_account",
        "audience": AUDIENCE,
        "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
        "token_url": f"https://{ELSEWHERE}/v1/token",
        "credential_source": {"url": f"https://{OIDC}/token"},
    })
    since = reset_mock()
    delete_paths(w2)
    ok, output = fetch(w2)
    assert not ok and "token_url" in output and MISSING not in output, output
    entries = log_entries()[since:]
    assert by_host(entries, ELSEWHERE) == [] and by_host(entries, OIDC) == [] and by_host(entries, STORAGE) == [], entries

    # 2. Non-Google service_account_impersonation_url must be refused before calling STS.
    write_wif({
        "type": "external_account",
        "audience": AUDIENCE,
        "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
        "token_url": f"https://{STS}/v1/token",
        "service_account_impersonation_url": f"https://{ELSEWHERE}/v1/projects/-/serviceAccounts/a@b:generateAccessToken",
        "credential_source": {"file": "/run/wif/token"},
    })
    since = reset_mock()
    ok, output = fetch(w2)
    assert not ok and "service_account_impersonation_url" in output and MISSING not in output, output
    entries = log_entries()[since:]
    assert by_host(entries, STS) == [] and by_host(entries, ELSEWHERE) == [] and by_host(entries, STORAGE) == [], entries

    # 3. Unsupported credential type must fail and never fall back to metadata.
    write_wif({"type": "service_account", "project_id": "p"})
    since = reset_mock()
    ok, output = fetch(w2)
    assert not ok and "external_account" in output and MISSING not in output, output
    entries = log_entries()[since:]
    assert by_host(entries, METADATA) == [] and by_host(entries, STORAGE) == [], entries

    # 4. Missing subject token file must surface as an error, not a cache miss.
    write_wif({
        "type": "external_account",
        "audience": AUDIENCE,
        "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
        "token_url": f"https://{STS}/v1/token",
        "credential_source": {"file": "/run/wif/does-not-exist"},
    })
    since = reset_mock()
    ok, output = fetch(w2)
    assert not ok and "does-not-exist" in output and MISSING not in output, output
    entries = log_entries()[since:]
    assert by_host(entries, STORAGE) == [], entries
