#!/usr/bin/env python3
"""Deploy mashangqu (码上取) as a Pages project.
- creates project mashangqu (tolerates already-exists)
- patches deployment_configs (production+preview) with KV + R2 bindings
- seeds KV: config:admin {passwordHash} and config:spaces [default]
- uploads _worker.js via the Pages Direct Upload assets pipeline
- creates a production deployment

Auth: CLOUDFLARE_API_TOKEN env var (Account | Cloudflare Pages | Edit).
Set CLOUDFLARE_ACCOUNT_ID to deploy to a different account.
CI runs with --no-seed (deploy only, never touches the admin password hash).

Usage: pages_deploy_mashangqu.py <password_sha256_hex>
The plaintext password is NEVER passed here, only its SHA-256 hex.
"""
import base64
import json
import os
import sys
import time
import urllib.request
import urllib.error
import uuid as uuid_mod

from blake3 import blake3  # noqa: E402

HOST = "api.cloudflare.com"
BASE = "https://api.cloudflare.com/client/v4"
ACCOUNT = os.environ.get("CLOUDFLARE_ACCOUNT_ID", "4eb411a17ce2d8d6b1ad53c8e99fcfc5")
CF_TOKEN = os.environ.get("CLOUDFLARE_API_TOKEN", "")
KV_ID = "08e4e3a56b9b455eb7726bcce249327f"
BUCKET = "aisou-pan"
PROJECT = "mashangqu"
DIR = os.path.dirname(os.path.abspath(__file__))
PW_HASH = None
NO_SEED = "--no-seed" in sys.argv
if not NO_SEED:
    if len(sys.argv) < 2:
        sys.exit("usage: pages_deploy_mashangqu.py <password_sha256_hex> | pages_deploy_mashangqu.py --no-seed")
    PW_HASH = sys.argv[1]
    assert len(PW_HASH) == 64 and all(c in "0123456789abcdef" for c in PW_HASH), "bad sha256 hex"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise RuntimeError("redirect refused")


def request(method, url, body=None, headers=None, surrogate=False, timeout=120):
    data = body
    hdrs = dict(headers or {})
    if surrogate:
        if not CF_TOKEN:
            sys.exit("CLOUDFLARE_API_TOKEN env var is not set")
        hdrs.setdefault("Authorization", f"Bearer {CF_TOKEN}")
    if isinstance(body, (dict, list)):
        data = json.dumps(body).encode()
        hdrs.setdefault("Content-Type", "application/json")
    elif isinstance(body, str):
        data = body.encode()
    req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
    try:
        with urllib.request.build_opener(NoRedirect()).open(req, timeout=timeout) as resp:
            raw = resp.read()
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, {"raw": raw[:400].decode("utf-8", "replace")}


def multipart(parts):
    boundary = "----pagesboundary" + uuid_mod.uuid4().hex
    out = []
    for name, filename, ctype, data in parts:
        head = f"--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\""
        if filename:
            head += f"; filename=\"{filename}\""
        head += f"\r\nContent-Type: {ctype}\r\n\r\n"
        out.append(head.encode() + data + b"\r\n")
    out.append(f"--{boundary}--\r\n".encode())
    return b"".join(out), f"multipart/form-data; boundary={boundary}"


def kv_put(key, value_obj):
    status, payload = request(
        "PUT",
        f"{BASE}/accounts/{ACCOUNT}/storage/kv/namespaces/{KV_ID}/values/{key}",
        json.dumps(value_obj),
        headers={"Content-Type": "application/json"},
        surrogate=True,
    )
    print(f"kv seed {key}:", status, payload.get("success"), payload.get("errors"))
    if status not in (200, 201):
        sys.exit(f"kv seed {key} failed")


def main():
    # 1. create project (tolerate already-exists), then read its subdomain
    status, payload = request("POST", f"{BASE}/accounts/{ACCOUNT}/pages/projects",
                              {"name": PROJECT, "production_branch": "main"}, surrogate=True)
    print("create project:", status, payload.get("success"), payload.get("errors"))
    status, payload = request("GET", f"{BASE}/accounts/{ACCOUNT}/pages/projects/{PROJECT}",
                              surrogate=True)
    subdomain = (payload.get("result") or {}).get("subdomain")
    print("project subdomain:", subdomain)
    if not subdomain:
        sys.exit("could not read project subdomain")

    # 2. seed KV: admin password hash + default space (skip with --no-seed)
    if not NO_SEED:
        kv_put("config:admin", {"passwordHash": PW_HASH, "createdAt": int(time.time() * 1000)})
        kv_put("config:spaces", [{"id": "default", "name": "默认空间", "prefix": "default/"}])
    else:
        print("skip KV seeding (--no-seed)")

    # 3. read worker file
    with open(f"{DIR}/_worker.js", "rb") as f:
        code = f.read()
    print("worker bytes:", len(code))

    # 4. production + preview deployment config (KV + R2 bindings)
    cfg = {"deployment_configs": {}}
    for env in ("production", "preview"):
        cfg["deployment_configs"][env] = {
            "compatibility_date": "2025-06-01",
            "compatibility_flags": ["nodejs_compat"],
            "kv_namespaces": {"KV": {"namespace_id": KV_ID}},
            "r2_buckets": {"BUCKET": {"name": BUCKET}},
            "fail_open": True,
            "always_use_latest_compatibility_date": False,
            "usage_model": "standard",
        }
    status, payload = request("PATCH", f"{BASE}/accounts/{ACCOUNT}/pages/projects/{PROJECT}",
                              cfg, surrogate=True)
    print("patch config:", status, payload.get("success"), payload.get("errors"))
    if not payload.get("success"):
        sys.exit("patch config failed")

    # 5. assets pipeline
    file_hash = blake3((base64.b64encode(code).decode() + "js").encode()).hexdigest()[:32]
    print("asset hash:", file_hash)
    status, payload = request("GET", f"{BASE}/accounts/{ACCOUNT}/pages/projects/{PROJECT}/upload-token",
                              surrogate=True)
    jwt = payload["result"]["jwt"]
    auth = {"Authorization": f"Bearer {jwt}"}
    status, payload = request("POST", f"{BASE}/pages/assets/check-missing",
                              {"hashes": [file_hash]}, headers=auth)
    missing = payload.get("result") or []
    print("check-missing:", status, "missing:", missing)
    if file_hash in missing:
        status, payload = request("POST", f"{BASE}/pages/assets/upload",
                                  [{"key": file_hash,
                                    "value": base64.b64encode(code).decode(),
                                    "metadata": {"contentType": "application/javascript"},
                                    "base64": True}],
                                  headers=auth, timeout=300)
        print("assets upload:", status, payload.get("success"), payload.get("errors"))
    status, payload = request("POST", f"{BASE}/pages/assets/upsert-hashes",
                              {"hashes": [file_hash]}, headers=auth)
    print("upsert-hashes:", status, payload.get("success"))

    # 6. deployment
    inner_body, inner_ctype = multipart([
        ("metadata", None, "application/json",
         json.dumps({"main_module": "_worker.js"}).encode()),
        ("_worker.js", "_worker.js", "application/javascript+module", code),
    ])
    outer_body, outer_ctype = multipart([
        ("manifest", None, "application/json", json.dumps({"/_worker.js": file_hash}).encode()),
        ("_worker.bundle", "_worker.bundle", inner_ctype, inner_body),
        ("branch", None, "text/plain", b"main"),
    ])
    status, payload = request("POST", f"{BASE}/accounts/{ACCOUNT}/pages/projects/{PROJECT}/deployments",
                              outer_body, headers={"Content-Type": outer_ctype},
                              surrogate=True, timeout=300)
    print("create deployment:", status, payload.get("success"), payload.get("errors"))
    result = payload.get("result") or {}
    print("deployment url:", result.get("url"), "| env:", result.get("environment"))
    if not payload.get("success"):
        sys.exit("deployment failed")


if __name__ == "__main__":
    main()
