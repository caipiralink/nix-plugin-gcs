"""Local mock for GCE metadata (HTTP port 80), Cloud Storage XML API, Google
STS (global and regional), IAM Credentials (global and regional), an OIDC
endpoint (`oidc.example`), and an external redirect target (`elsewhere.example`)
on HTTPS port 443.

Wire formats, status codes, headers, and bucket IAM responses match captured
responses from live Google Cloud endpoints. Every request is appended as a JSON
line to `<state>/log`. Fault injection options are read from `<state>/config` on
each request:
  "life": override token lifetime in seconds (default 3600);
  "account": false to simulate an instance with no service account (HTTP 404);
  "slow": delay in seconds before serving a NAR;
  "refuse": "once" to revoke the token on the next NAR GET, "always" to revoke
    on every NAR GET, or "and the account" to revoke once and remove the
    service account afterwards;
  "cut": true to send half of a NAR, close the connection, and return 401 on
    the subsequent Range resume request;
  "elsewhere": true to redirect NAR GETs (302) to `elsewhere.example`;
  "oidc_header": expected `Metadata` header value on `oidc.example` (optional);
  "oidc_format": "json" (default) or "text" for `oidc.example`.
"""

import base64
import datetime
import hashlib
import http.server
import json
import os
import re
import secrets
import ssl
import sys
import threading
import time
import urllib.parse

STATE, CERT, KEY = sys.argv[1:4]
OBJECTS = os.path.join(STATE, "objects")
LOG = os.path.join(STATE, "log")
CONFIG = os.path.join(STATE, "config")

STORAGE = "storage.googleapis.com"
STS_RE = re.compile(r"^sts(\.[a-z0-9-]+\.rep)?\.googleapis\.com$")
IAM_RE = re.compile(r"^iamcredentials(\.[a-z0-9-]+\.rep)?\.googleapis\.com$")
IAM_PATH_RE = re.compile(r"^/v1/projects/-/serviceAccounts/([^/:]+):generateAccessToken$")
LIFETIME_RE = re.compile(r"^(\d+)s$")
METADATA = "metadata.google.internal"
OIDC = "oidc.example"
ELSEWHERE = "elsewhere.example"
TOKEN_PATH = "/computeMetadata/v1/instance/service-accounts/default/token"
REFRESH_WINDOW = 300
MAX_IMPERSONATION_LIFETIME = 43200
WWW_AUTH_INVALID = 'Bearer realm="https://accounts.google.com/", error="invalid_token"'

DEFAULT_SA = "default@compute.internal"
BUILDER_SA = "builder@proj.iam.gserviceaccount.com"
ISOLATED_SA = "isolated@proj.iam.gserviceaccount.com"

AUDIENCE_CI = "//iam.googleapis.com/projects/123456/locations/global/workloadIdentityPools/ci/providers/oidc"
AUDIENCE_ISOLATED = "//iam.googleapis.com/projects/123456/locations/global/workloadIdentityPools/isolated/providers/oidc"
SUBJECT_TOKEN_CI = "eyJ.mock-oidc-subject-token"
SUBJECT_TOKEN_ISOLATED = "eyJ.mock-isolated-subject-token"

WIF_PRINCIPALS = {
    (AUDIENCE_CI, SUBJECT_TOKEN_CI): "sts:ci",
    (AUDIENCE_ISOLATED, SUBJECT_TOKEN_ISOLATED): "sts:isolated",
}

# Maps STS principal -> service accounts it is allowed to impersonate.
IMPERSONATION_ACL = {
    "sts:ci": {BUILDER_SA},
    "sts:isolated": {ISOLATED_SA},
}

# Per-bucket IAM policy: bucket -> {principal: {"read", "write"}}.
# Any bucket absent from this map returns 404 NoSuchBucket like live GCS.
BUCKETS = {
    "releases": {
        DEFAULT_SA: {"read", "write"},
        "sts:ci": {"read", "write"},
        BUILDER_SA: {"read", "write"},
    },
    "another": {
        DEFAULT_SA: {"read", "write"},
    },
    "readonly": {
        DEFAULT_SA: {"read"},
        "sts:ci": {"read"},
        BUILDER_SA: {"read"},
    },
    "isolated": {
        ISOLATED_SA: {"read", "write"},
    },
}

lock = threading.Lock()
tokens = []  # [{"value", "expires_at", "revoked", "kind", "principal"}]


def load_config():
    try:
        with open(CONFIG) as f:
            return json.load(f)
    except FileNotFoundError:
        return {}


def log_request(entry):
    with lock:
        with open(LOG, "a") as f:
            f.write(json.dumps(entry) + "\n")


def issue_metadata_token(life):
    with lock:
        now = time.monotonic()
        meta = [t for t in tokens if t["kind"] == "metadata"]
        if not meta or meta[-1]["revoked"] or meta[-1]["expires_at"] - now < REFRESH_WINDOW:
            tokens.append(
                {
                    "value": "ya29.meta." + secrets.token_urlsafe(32),
                    "expires_at": now + life,
                    "revoked": False,
                    "kind": "metadata",
                    "principal": DEFAULT_SA,
                }
            )
            return len(tokens), tokens[-1]["value"], int(tokens[-1]["expires_at"] - now)
        idx = tokens.index(meta[-1]) + 1
        return idx, meta[-1]["value"], int(meta[-1]["expires_at"] - now)


def issue_new_token(kind, principal, life):
    with lock:
        now = time.monotonic()
        tokens.append(
            {
                "value": f"ya29.{kind}." + secrets.token_urlsafe(32),
                "expires_at": now + life,
                "revoked": False,
                "kind": kind,
                "principal": principal,
            }
        )
        return len(tokens), tokens[-1]["value"]


def verify_auth(header):
    """Returns (token_index_or_None, is_valid, kind_or_None, principal_or_None)."""
    if header is None:
        return None, False, None, None
    with lock:
        for index, token in enumerate(tokens, start=1):
            if header == "Bearer " + token["value"]:
                valid = not token["revoked"] and token["expires_at"] > time.monotonic()
                return index, valid, token["kind"], token["principal"]
    return 0, False, None, None


def revoke_token(index):
    with lock:
        tokens[index - 1]["revoked"] = True


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def respond(self, status, body=b"", content_type="application/xml; charset=UTF-8", headers=()):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        return status

    def xml_error(self, status, code, message="", details="", extra_headers=()):
        detail_xml = f"<Details>{details}</Details>" if details else ""
        msg_xml = f"<Message>{message}</Message>" if message else ""
        body = (
            f"<?xml version='1.0' encoding='UTF-8'?>"
            f"<Error><Code>{code}</Code>{msg_xml}{detail_xml}</Error>"
        ).encode()
        headers = [("Server", "UploadServer"), ("Cache-Control", "private, max-age=0"), *extra_headers]
        return self.respond(status, body, "application/xml; charset=UTF-8", headers)

    def oauth_error(self, status, error, description, server="scaffolding on HTTPServer2"):
        body = json.dumps({"error": error, "error_description": description}).encode()
        return self.respond(status, body, "application/json; charset=UTF-8", [("Server", server)])

    def google_api_error(self, status, status_name, message, extra_headers=()):
        body = json.dumps({"error": {"code": status, "message": message, "status": status_name}}).encode()
        headers = [("Server", "scaffolding on HTTPServer2"), *extra_headers]
        return self.respond(status, body, "application/json; charset=UTF-8", headers)

    def read_body(self):
        remaining = int(self.headers.get("Content-Length", "0"))
        chunks = []
        while remaining:
            chunk = self.rfile.read(min(remaining, 1 << 20))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def handle_request(self):
        host = self.headers.get("Host", "").split(":")[0]
        path = self.path.split("?")[0]
        token_id, valid, token_kind, principal = verify_auth(self.headers.get("Authorization"))
        secure = isinstance(self.connection, ssl.SSLSocket)
        entry = {"host": host, "secure": secure, "method": self.command, "path": path, "token": token_id}
        if token_kind:
            entry["token_kind"] = token_kind
        if principal:
            entry["principal"] = principal
        if self.headers.get("Range"):
            entry["range"] = self.headers["Range"]
        body = self.read_body() if self.command in ("PUT", "POST") else None

        if host == METADATA:
            entry["status"] = self.handle_metadata(path, secure, entry)
        elif STS_RE.match(host):
            entry["status"] = self.handle_sts(host, path, secure, body, entry)
        elif IAM_RE.match(host):
            entry["status"] = self.handle_iam(path, secure, valid, token_kind, principal, body, entry)
        elif host == OIDC:
            entry["status"] = self.handle_oidc(path)
        elif host == STORAGE:
            entry["status"] = self.handle_storage(path, token_id, valid, principal, body)
        elif host == ELSEWHERE:
            entry["status"] = self.handle_object(path, None)
        else:
            entry["status"] = self.xml_error(404, "NoSuchHost", "Unknown host.")
        log_request(entry)

    do_GET = do_HEAD = do_PUT = do_POST = handle_request

    def handle_metadata(self, path, secure, entry):
        meta_headers = [("Metadata-Flavor", "Google"), ("Server", "Metadata Server for VM")]
        if secure:
            return self.respond(400, b"GCE metadata server is HTTP-only", "text/plain", meta_headers)
        if self.headers.get("Metadata-Flavor") != "Google":
            return self.respond(
                403, b"Missing Metadata-Flavor:Google header.", "text/html; charset=UTF-8", meta_headers
            )
        if path != TOKEN_PATH or self.command != "GET":
            return self.respond(404, b"Not Found", "text/html", meta_headers)
        if load_config().get("account") is False:
            # Matches live GCE metadata 404 body and text/html Content-Type.
            body = json.dumps(
                {"error": "invalid_request", "error_description": "Service account not enabled on this instance"}
            ).encode()
            return self.respond(404, body, "text/html", meta_headers)
        token_id, value, remaining = issue_metadata_token(load_config().get("life", 3600))
        entry["issued"] = token_id
        payload = {"access_token": value, "expires_in": remaining, "token_type": "Bearer"}
        return self.respond(200, json.dumps(payload).encode(), "application/json", meta_headers)

    def handle_oidc(self, path):
        if self.command != "GET" or path != "/token":
            return self.oauth_error(404, "not_found", "unknown OIDC endpoint")
        cfg = load_config()
        expected = cfg.get("oidc_header")
        if expected is not None and self.headers.get("Metadata") != expected:
            return self.oauth_error(403, "access_denied", "missing expected Metadata header")
        if cfg.get("oidc_format") == "text":
            return self.respond(200, (SUBJECT_TOKEN_CI + "\n").encode(), "text/plain")
        return self.respond(200, json.dumps({"value": SUBJECT_TOKEN_CI}).encode(), "application/json")

    def handle_sts(self, host, path, secure, body, entry):
        server = "envoy" if ".rep." in host else "scaffolding on HTTPServer2"
        if not secure:
            return self.oauth_error(400, "invalid_request", "HTTPS required", server)
        if self.command != "POST" or path != "/v1/token":
            return self.oauth_error(404, "not_found", "unknown STS path", server)
        ctype = self.headers.get("Content-Type", "")
        if not ctype.startswith("application/x-www-form-urlencoded"):
            return self.oauth_error(400, "invalid_request", f"unexpected Content-Type: {ctype}", server)
        params = urllib.parse.parse_qs(body.decode("utf-8"), keep_blank_values=True)
        get1 = lambda k: (params.get(k) or [""])[0]
        if not get1("subject_token"):
            return self.oauth_error(400, "invalid_request", "subject_token must be nonempty.", server)
        if get1("grant_type") != "urn:ietf:params:oauth:grant-type:token-exchange":
            return self.oauth_error(400, "unsupported_grant_type", "Unsupported grant_type.", server)
        if get1("requested_token_type") != "urn:ietf:params:oauth:token-type:access_token":
            return self.oauth_error(400, "invalid_request", "Invalid requested_token_type.", server)
        if not get1("subject_token_type") or not get1("scope"):
            return self.oauth_error(400, "invalid_request", "Missing subject_token_type or scope.", server)
        # Live Google STS returns HTTP 400 invalid_grant (RFC 6749 §5.2), not 401.
        principal = WIF_PRINCIPALS.get((get1("audience"), get1("subject_token")))
        if not principal:
            return self.oauth_error(400, "invalid_grant", "Unable to parse the ID Token.", server)
        life = load_config().get("life", 3600)
        token_id, value = issue_new_token("sts", principal, life)
        entry["issued"] = token_id
        entry["issued_principal"] = principal
        payload = {
            "access_token": value,
            "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "token_type": "Bearer",
            "expires_in": life,
        }
        return self.respond(200, json.dumps(payload).encode(), "application/json; charset=UTF-8", [("Server", server)])

    def handle_iam(self, path, secure, valid, token_kind, principal, body, entry):
        if not secure:
            return self.google_api_error(400, "INVALID_ARGUMENT", "HTTPS required")
        match = IAM_PATH_RE.match(path) if self.command == "POST" else None
        if not match:
            return self.google_api_error(404, "NOT_FOUND", "unknown IAM Credentials path")
        target_sa = match.group(1)
        if not valid or token_kind != "sts":
            return self.google_api_error(
                401,
                "UNAUTHENTICATED",
                "Request had invalid authentication credentials.",
                [("WWW-Authenticate", WWW_AUTH_INVALID)],
            )
        if target_sa not in IMPERSONATION_ACL.get(principal, set()):
            return self.google_api_error(
                403,
                "PERMISSION_DENIED",
                "Permission 'iam.serviceAccounts.getAccessToken' denied on resource (or it may not exist).",
            )
        ctype = self.headers.get("Content-Type", "")
        if not ctype.startswith("application/json"):
            return self.google_api_error(400, "INVALID_ARGUMENT", f"unexpected Content-Type: {ctype}")
        req = json.loads(body.decode("utf-8"))
        if not isinstance(req.get("scope"), list) or not req["scope"]:
            return self.google_api_error(400, "INVALID_ARGUMENT", "scope must be a non-empty list")
        requested_life = 3600
        if "lifetime" in req:
            m = LIFETIME_RE.match(str(req["lifetime"]))
            if not m or int(m.group(1)) <= 0 or int(m.group(1)) > MAX_IMPERSONATION_LIFETIME:
                return self.google_api_error(
                    400, "INVALID_ARGUMENT", "Lifetime of access token can not be larger than 12h"
                )
            requested_life = int(m.group(1))
            entry["lifetime"] = req["lifetime"]
        life = load_config().get("life", requested_life)
        token_id, value = issue_new_token("impersonated", target_sa, life)
        entry["issued"] = token_id
        entry["issued_principal"] = target_sa
        expire_dt = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=life)
        payload = {
            "accessToken": value,
            "expireTime": expire_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        return self.respond(
            200,
            json.dumps(payload).encode(),
            "application/json; charset=UTF-8",
            [("Server", "scaffolding on HTTPServer2")],
        )

    def handle_storage(self, path, token_id, valid, principal, body):
        parts = [part for part in path.split("/") if part]
        if not parts or any(part in (".", "..") for part in parts):
            return self.xml_error(400, "InvalidURI", "Invalid object path.")
        bucket = parts[0]
        obj_key = "/".join(parts[1:])

        is_nar = "/nar/" in path and self.command == "GET"
        cfg = load_config()
        if is_nar and token_id and cfg.get("refuse"):
            revoke_token(token_id)
            if cfg["refuse"] == "once":
                os.rename(CONFIG, CONFIG + ".used")
            if cfg["refuse"] == "and the account":
                with open(CONFIG + ".next", "w") as f:
                    json.dump({"account": False}, f)
                os.rename(CONFIG + ".next", CONFIG)
            return self.xml_error(
                401, "AuthenticationRequired", "Authentication required.", extra_headers=[("WWW-Authenticate", WWW_AUTH_INVALID)]
            )
        if is_nar and token_id and cfg.get("cut") and self.headers.get("Range"):
            revoke_token(token_id)
            return self.xml_error(
                401, "AuthenticationRequired", "Authentication required.", extra_headers=[("WWW-Authenticate", WWW_AUTH_INVALID)]
            )

        # Matches live GCS ordering: invalid bearer -> 401; unknown bucket -> 404; missing IAM -> 403.
        if token_id is not None and not valid:
            return self.xml_error(
                401, "AuthenticationRequired", "Authentication required.", extra_headers=[("WWW-Authenticate", WWW_AUTH_INVALID)]
            )
        policy = BUCKETS.get(bucket)
        if policy is None:
            return self.xml_error(404, "NoSuchBucket", "The specified bucket does not exist.")
        perm = "storage.objects.create" if self.command == "PUT" else "storage.objects.get"
        needed = "write" if self.command == "PUT" else "read"
        resource = f"//storage.googleapis.com/projects/_/buckets/{bucket}/objects/{obj_key}"
        if token_id is None:
            return self.xml_error(
                403,
                "AccessDenied",
                "Access denied.",
                f"Anonymous caller does not have {perm} access to the Google Cloud Storage object. "
                f"Permission '{perm}' denied on resource '{resource}' (or it may not exist).",
            )
        if needed not in policy.get(principal, set()):
            return self.xml_error(
                403,
                "AccessDenied",
                "Access denied.",
                f"{principal} does not have {perm} access to the Google Cloud Storage object. "
                f"Permission '{perm}' denied on resource '{resource}' (or it may not exist).",
            )

        if is_nar and cfg.get("elsewhere"):
            return self.respond(302, headers=[("Location", f"https://{ELSEWHERE}{path}"), ("Server", "UploadServer")])
        if is_nar and cfg.get("slow"):
            time.sleep(cfg["slow"])
        return self.handle_object(path, body, cut=is_nar and bool(cfg.get("cut")))

    def handle_object(self, path, body, cut=False):
        parts = [part for part in path.split("/") if part]
        if not parts or any(part in (".", "..") for part in parts):
            return self.xml_error(400, "InvalidURI", "Invalid object path.")
        target = os.path.join(OBJECTS, *parts)
        if self.command == "PUT":
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with open(target + ".tmp", "wb") as f:
                f.write(body)
            os.rename(target + ".tmp", target)
            md5 = hashlib.md5(body)
            headers = [
                ("Server", "UploadServer"),
                ("ETag", f'"{md5.hexdigest()}"'),
                ("x-goog-generation", str(int(time.time() * 1_000_000))),
                ("x-goog-metageneration", "1"),
                ("x-goog-hash", "md5=" + base64.b64encode(md5.digest()).decode("ascii")),
                ("x-goog-stored-content-length", str(len(body))),
                ("x-goog-stored-content-encoding", "identity"),
            ]
            # Live GCS returns empty 200 with Content-Type: text/html; charset=UTF-8 on XML API PUT.
            return self.respond(200, b"", "text/html; charset=UTF-8", headers)
        if not os.path.isfile(target):
            return self.xml_error(
                404, "NoSuchKey", "The specified key does not exist.", f"No such object: {'/'.join(parts)}"
            )
        with open(target, "rb") as f:
            data = f.read()
        md5 = hashlib.md5(data)
        base_headers = [
            ("Server", "UploadServer"),
            ("Cache-Control", "private, max-age=0"),
            ("Accept-Ranges", "bytes"),
            ("ETag", f'"{md5.hexdigest()}"'),
            ("x-goog-generation", "1"),
            ("x-goog-metageneration", "1"),
            ("x-goog-hash", "md5=" + base64.b64encode(md5.digest()).decode("ascii")),
            ("x-goog-stored-content-length", str(len(data))),
            ("x-goog-stored-content-encoding", "identity"),
            ("x-goog-storage-class", "STANDARD"),
        ]
        if cut:
            # Advertise full Content-Length, send half, then close the socket.
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(data)))
            for name, value in base_headers:
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(data[: len(data) // 2])
            self.wfile.flush()
            self.close_connection = True
            return 200
        range_header = self.headers.get("Range", "")
        range_match = re.match(r"^bytes=(\d+)-(\d*)$", range_header)
        if range_match:
            start = int(range_match.group(1))
            end = int(range_match.group(2)) if range_match.group(2) else len(data) - 1
            if start >= len(data) or end < start:
                return self.respond(416, headers=base_headers + [("Content-Range", f"bytes */{len(data)}")])
            end = min(end, len(data) - 1)
            headers = base_headers + [("Content-Range", f"bytes {start}-{end}/{len(data)}")]
            return self.respond(206, data[start : end + 1], "application/octet-stream", headers)
        return self.respond(200, data, "application/octet-stream", base_headers)


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True


os.makedirs(OBJECTS, exist_ok=True)
open(LOG, "a").close()

http_server = Server(("0.0.0.0", 80), Handler)
https_server = Server(("0.0.0.0", 443), Handler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(CERT, KEY)
https_server.socket = ctx.wrap_socket(https_server.socket, server_side=True)

threading.Thread(target=http_server.serve_forever, daemon=True).start()
print("ready", flush=True)
https_server.serve_forever()
