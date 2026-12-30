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
from urllib.parse import parse_qs, urlsplit

HASH_A = "a" * 64
POLICY_ZONE = "policy-cache.b-cdn.net"
DELIVERY_ZONE = "media.divine.video"


class Provider(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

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


def run():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Provider)
    server.lock = threading.Lock()
    server.bunny_purges = []
    threading.Thread(target=server.serve_forever, daemon=True).start()

    repo = Path(__file__).resolve().parent.parent
    with tempfile.TemporaryDirectory(prefix="public-policy-") as directory:
        root = Path(directory)
        kv = {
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
            "blob:" + "4" * 64: make_record("4", "active", owner_private=True),
            "blob:" + "8" * 64: make_record("8", "active", mime="audio/mp4"),
            "audio_refs:" + "8" * 64: json.dumps(["0" * 64]),
            "blob:" + "9" * 64: make_record("9", "active", mime="application/octet-stream"),
        }
        (root / "kv.json").write_text(json.dumps(kv))
        (root / "settings.json").write_text(
            json.dumps(
                {
                    "local_mode": "false",
                    "bunny_delivery_zones": DELIVERY_ZONE,
                    "bunny_policy_cache_zone": POLICY_ZONE,
                }
            )
        )
        config = root / "fastly.toml"
        config.write_text(
            f'''manifest_version = 3
name = "public-policy-test"
language = "rust"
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
                "public_policy_",
                "--",
                "--include-ignored",
                "--nocapture",
            ],
            cwd=repo,
            env=env,
            capture_output=True,
            text=True,
            timeout=900,
        )
        if (
            result.returncode
            or "test result: ok. 4 passed; 0 failed; 0 ignored;" not in result.stdout
        ):
            raise RuntimeError(result.stdout + result.stderr)

    policy_url = f"https://{POLICY_ZONE}/internal/public-policy/{HASH_A}"
    delivery_url = f"https://{DELIVERY_ZONE}/{HASH_A}*"
    expected = [policy_url, delivery_url, policy_url, delivery_url]
    if server.bunny_purges != expected:
        raise AssertionError(
            f"expected ordered 2-round Bunny purges {expected!r}, got {server.bunny_purges!r}"
        )
    print("PASS public policy endpoint and ordered Bunny policy-cache purge contracts")


if __name__ == "__main__":
    run()
