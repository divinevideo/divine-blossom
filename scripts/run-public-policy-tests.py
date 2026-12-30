#!/usr/bin/env python3
# ABOUTME: Runs internal public-policy and ordered Bunny policy-cache purge tests under Viceroy
# ABOUTME: Verifies token isolation, cache headers, simple_cache bypass, and policy-before-delivery purge order
"""Execute public-policy endpoint and ordered Bunny policy-cache purge tests under Viceroy."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
from urllib.parse import parse_qs, unquote, urlsplit

HASH_A = "a" * 64
POLICY_ZONE = "policy-cache.b-cdn.net"
DELIVERY_ZONE = "media.divine.video"
ORIGIN_PREFIX = "/resources/stores/kv/synthetic-store/keys/"


def make_record(digit, status, mime="video/mp4", owner_private=False):
    rec = {
        "sha256": digit * 64,
        "size": 10,
        "type": mime,
        "uploaded": "2026-01-01T00:00:00Z",
        "owner": "b" * 64,
        "status": status,
    }
    if owner_private:
        rec["owner_private"] = True
    return json.dumps(rec)


def build_origin_kv():
    return {
        "blob:" + "a" * 64: make_record("a", "active"),
        "blob:" + "b" * 64: make_record("b", "pending"),
        "blob:" + "c" * 64: make_record("c", "banned"),
        "blob:" + "d" * 64: make_record("d", "deleted"),
        "blob:" + "e" * 64: make_record("e", "restricted"),
        "blob:" + "f" * 64: make_record("f", "age_restricted"),
        "blob:" + "1" * 64: make_record("1", "active"),
        "quarantine:v1:" + "1" * 64: json.dumps(
            {"version": 1, "holds": {"review": {"version": 1, "active": True}}}
        ),
        "blob:" + "3" * 64: make_record("3", "banned"),
        "blob:" + "4" * 64: make_record("4", "active", owner_private=True),
        "blob:" + "5" * 64: make_record("5", "active"),
        "quarantine:v1:" + "5" * 64: json.dumps(
            {"version": 1, "holds": {"review": {"version": 1, "active": True}}}
        ),
        "blob:" + "6" * 64: make_record("6", "active"),
        "b2-sync:v1:" + "6" * 64: json.dumps({"state": "erasing"}),
        "blob:" + "8" * 64: make_record("8", "active", mime="audio/mp4"),
        "audio_refs:" + "8" * 64: json.dumps(["0" * 64]),
        "blob:" + "9" * 64: make_record("9", "active", mime="application/octet-stream"),
    }


class Provider(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        if self.path.startswith(ORIGIN_PREFIX):
            assert self.headers.get("Fastly-Key") == "synthetic-origin-token"
            key = unquote(self.path[len(ORIGIN_PREFIX):])
            with self.server.lock:
                self.server.origin_reads += 1
                value = self.server.origin_kv.get(key)
            if value is None:
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            payload = value.encode()
            self.send_response(200)
            self.send_header("generation", "1")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        self.send_response(404)
        self.end_headers()

    def do_POST(self):
        parsed = urlsplit(self.path)
        if parsed.path == "/purge":
            url = parse_qs(parsed.query).get("url", [""])[0]
            with self.server.lock:
                self.server.bunny_purges.append(url)
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")
            return
        if parsed.path.startswith("/service/"):
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")
            return
        self.send_response(404)
        self.end_headers()


def run_suite(repo, server, *, origin_configured, test_filter, extra, expected):
    with tempfile.TemporaryDirectory(prefix="public-policy-") as directory:
        root = Path(directory)
        # Edge KV intentionally carries stale `active` records for "3" (banned at origin)
        # and "5" (quarantined at origin) so tests prove public-policy reads KV origin.
        edge_kv = {
            "blob:" + "a" * 64: make_record("a", "active"),
            "blob:" + "3" * 64: make_record("3", "active"),
            "blob:" + "5" * 64: make_record("5", "active"),
            "blob:" + "6" * 64: make_record("6", "active"),
        }
        (root / "kv.json").write_text(json.dumps(edge_kv))
        settings = {
            "local_mode": "false",
            "bunny_delivery_zones": DELIVERY_ZONE,
            "bunny_policy_cache_zone": POLICY_ZONE,
        }
        if origin_configured:
            settings["metadata_kv_store_id"] = "synthetic-store"
        (root / "settings.json").write_text(json.dumps(settings))
        config = root / "fastly.toml"
        config.write_text(
            f'''manifest_version = 3
name = "public-policy-test"
language = "rust"
[local_server.backends.kv-origin-api]
url = "http://127.0.0.1:{server.server_port}"
[local_server.backends.bunny_api]
url = "http://127.0.0.1:{server.server_port}"
[local_server.backends.fastly_api]
url = "http://127.0.0.1:{server.server_port}"
[local_server.config_stores.blossom_config]
file = "{root / 'settings.json'}"
format = "json"
[local_server.kv_stores.blossom_metadata]
file = "{root / 'kv.json'}"
format = "json"
[local_server.secret_stores]
blossom_secrets = [
  {{key="bunny_policy_read_token",data="synthetic-policy-token"}},
  {{key="media_status_read_token",data="synthetic-status-token"}},
  {{key="kv_origin_read_token",data="synthetic-origin-token"}},
  {{key="webhook_secret",data="synthetic-webhook"}},
  {{key="admin_token",data="synthetic-admin"}},
  {{key="bunny_api_key",data="synthetic-bunny-key"}},
  {{key="fastly_api_token",data="synthetic-fastly-token"}}
]
'''
        )
        env = os.environ.copy()
        env.pop("CARGO_TARGET_WASM32_WASIP1_RUNNER", None)
        runner = json.dumps([env.get("VICEROY", "viceroy"), "run", "-C", str(config), "--"])
        result = subprocess.run(
            [
                "cargo",
                "--config",
                f"target.wasm32-wasip1.runner={runner}",
                "test",
                "--locked",
                "--target",
                "wasm32-wasip1",
                "--bin",
                "fastly-blossom",
                test_filter,
                "--",
                "--include-ignored",
                "--nocapture",
                *extra,
            ],
            cwd=repo,
            env=env,
            capture_output=True,
            text=True,
            timeout=900,
        )
        if (
            result.returncode
            or f"test result: ok. {expected} passed; 0 failed; 0 ignored;" not in result.stdout
        ):
            raise RuntimeError(result.stdout + result.stderr)


def run():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Provider)
    server.lock = threading.Lock()
    server.bunny_purges = []
    server.origin_reads = 0
    server.origin_kv = build_origin_kv()
    threading.Thread(target=server.serve_forever, daemon=True).start()

    repo = Path(__file__).resolve().parent.parent
    run_suite(
        repo,
        server,
        origin_configured=True,
        test_filter="public_policy_",
        extra=["--skip", "public_policy_unconfigured_origin"],
        expected=4,
    )
    assert server.origin_reads > 0, "public policy reads never reached the KV origin"

    policy_url = f"https://{POLICY_ZONE}/internal/public-policy/{HASH_A}"
    delivery_url = f"https://{DELIVERY_ZONE}/{HASH_A}*"
    expected = [policy_url, delivery_url, policy_url, delivery_url]
    if server.bunny_purges != expected:
        raise AssertionError(
            f"expected ordered 2-round Bunny purges {expected!r}, got {server.bunny_purges!r}"
        )

    before_reads = server.origin_reads
    run_suite(
        repo,
        server,
        origin_configured=False,
        test_filter="public_policy_unconfigured_origin",
        extra=[],
        expected=1,
    )
    assert server.origin_reads == before_reads, "unconfigured KV origin must not be contacted"
    print("PASS public policy endpoint and ordered Bunny policy-cache purge contracts")


if __name__ == "__main__":
    run()
