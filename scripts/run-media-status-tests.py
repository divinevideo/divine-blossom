#!/usr/bin/env python3
# ABOUTME: Runs the internal media status edge tests under Viceroy with a synthetic KV origin
# ABOUTME: Checks token scope, origin freshness, quarantine reporting and fail-closed behavior
"""Execute the internal media status handler against synthetic Viceroy KV, origin and secrets."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# Origin statuses by repeated hex digit. "1" is active but held for review in the
# local quarantine store; "3" is banned at the origin while the POP copy says active;
# "4" is active but its owner made it private; "2" does not exist at the origin.
ORIGIN_STATUS = {
    "a": "active",
    "b": "pending",
    "c": "banned",
    "d": "deleted",
    "e": "restricted",
    "f": "age_restricted",
    "1": "active",
    "3": "banned",
    "4": "active",
}
KEY_PREFIX = "/resources/stores/kv/synthetic-store/keys/blob:"


class Origin(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        assert self.headers.get("Fastly-Key") == "synthetic-origin-token"
        assert self.path.startswith(KEY_PREFIX), self.path
        media_hash = self.path[len(KEY_PREFIX):]
        self.server.reads += 1
        status = ORIGIN_STATUS.get(media_hash[0]) if media_hash == media_hash[0] * 64 else None
        if status is None:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        record = {
            "sha256": media_hash, "size": 10, "type": "video/mp4",
            "uploaded": "2026-01-01T00:00:00Z", "owner": "b" * 64, "status": status,
        }
        if media_hash[0] == "4":
            record["owner_private"] = True
        payload = json.dumps(record).encode()
        self.send_response(200)
        self.send_header("generation", "1")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


def run(repo, root, server, *, origin_configured, test_filter, extra, expected):
    kv = root / "kv.json"
    kv.write_text(json.dumps({
        "quarantine:v1:" + "1" * 64: json.dumps(
            {"version": 1, "holds": {"review": {"version": 1, "active": True}}}
        ),
    }))
    settings = {"local_mode": "false"}
    if origin_configured:
        settings["metadata_kv_store_id"] = "synthetic-store"
    (root / "settings.json").write_text(json.dumps(settings))
    config = root / "fastly.toml"
    config.write_text(f'''manifest_version = 3
name = "media-status-test"
language = "rust"
[local_server.backends.kv-origin-api]
url = "http://127.0.0.1:{server.server_port}"
[local_server.config_stores.blossom_config]
file = "{root / 'settings.json'}"
format = "json"
[local_server.kv_stores.blossom_metadata]
file = "{kv}"
format = "json"
[local_server.secret_stores]
blossom_secrets = [{{key="media_status_read_token",data="synthetic-status-token"}},{{key="webhook_secret",data="synthetic-webhook"}},{{key="admin_token",data="synthetic-admin"}},{{key="kv_origin_read_token",data="synthetic-origin-token"}}]
''')
    env = os.environ.copy()
    env.pop("CARGO_TARGET_WASM32_WASIP1_RUNNER", None)
    runner = json.dumps([env.get("VICEROY", "viceroy"), "run", "-C", str(config), "--"])
    result = subprocess.run([
        "cargo", "--config", f"target.wasm32-wasip1.runner={runner}", "test", "--locked",
        "--target", "wasm32-wasip1", "--bin", "fastly-blossom", test_filter, "--",
        "--include-ignored", "--nocapture", *extra],
        cwd=repo, env=env, capture_output=True, text=True, timeout=900)
    if result.returncode or f"test result: ok. {expected} passed; 0 failed; 0 ignored;" not in result.stdout:
        raise RuntimeError(result.stdout + result.stderr)


server = ThreadingHTTPServer(("127.0.0.1", 0), Origin)
server.reads = 0
threading.Thread(target=server.serve_forever, daemon=True).start()
repo = Path(__file__).resolve().parent.parent
with tempfile.TemporaryDirectory(prefix="media-status-") as directory:
    run(repo, Path(directory), server, origin_configured=True, test_filter="media_status_",
        extra=["--skip", "media_status_unconfigured"], expected=7)
    assert server.reads > 0, "status reads never reached the origin"
with tempfile.TemporaryDirectory(prefix="media-status-unconfigured-") as directory:
    before = server.reads
    run(repo, Path(directory), server, origin_configured=False,
        test_filter="media_status_unconfigured", extra=[], expected=1)
    assert server.reads == before, "an unconfigured origin must not be contacted"
print("PASS media status token scope, origin freshness, quarantine and fail-closed contracts")
