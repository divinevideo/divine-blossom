#!/usr/bin/env python3
"""Exercise the owner visibility route against loopback KV, storage and CDN purge."""
import json
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# The first eviction of this hash is rejected: two services, two rounds.
FAILING_HASH = "f" * 64
FAILING_REQUESTS = 4
PURGE_SERVICES = {"ML7R82HKfmTaqTpHExIDVN", "pOvEEWykEbpnylqst1KTrR"}


class Provider(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def answer(self, status, body):
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        assert self.headers.get("Authorization", "").startswith("AWS4-HMAC-SHA256 ")
        if self.path.endswith(".m3u8"):
            body = b"#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=1\nstream_720p.m3u8\n"
        elif self.path.endswith(".vtt"):
            body = b"WEBVTT\n\n00:00.000 --> 00:01.000\nsynthetic\n"
        else:
            body = b"0123456789"
        self.answer(200, body)

    do_HEAD = do_GET

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", "0")))
        assert self.headers.get("Fastly-Key") == "synthetic-purge"
        _, _, service, action = self.path.split("/")
        assert service in PURGE_SERVICES and action == "purge", self.path
        purges = self.server.purges.setdefault(self.headers["Surrogate-Key"], [])
        purges.append(service)
        rejected = self.headers["Surrogate-Key"] == FAILING_HASH and len(purges) <= FAILING_REQUESTS
        self.answer(503 if rejected else 200, b"{}")


def main():
    repo = Path(__file__).resolve().parent.parent
    with ThreadingHTTPServer(("127.0.0.1", 0), Provider) as server:
        server.purges = {}
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory(prefix="owner-visibility-") as directory:
                root = Path(directory)
                config, kv, settings = (root / name for name in ("fastly.toml", "kv.json", "settings.json"))
                kv.write_text("{}")
                settings.write_text(json.dumps({"gcs_bucket": "owner-visibility", "local_mode": "false"}))
                config.write_text(f'''manifest_version = 3
name = "owner-visibility-test"
language = "rust"
[local_server.backends.gcs_storage]
url = "http://127.0.0.1:{server.server_port}"
[local_server.backends.fastly_api]
url = "http://127.0.0.1:{server.server_port}"
[local_server.kv_stores.blossom_metadata]
file = "{kv}"
format = "json"
[local_server.config_stores.blossom_config]
file = "{settings}"
format = "json"
[local_server.secret_stores]
blossom_secrets = [{{key="fastly_api_token",data="synthetic-purge"}},{{key="gcs_access_key",data="synthetic"}},{{key="gcs_secret_key",data="synthetic"}}]
''')
                env = os.environ.copy()
                env["CARGO_TARGET_WASM32_WASIP1_RUNNER"] = shlex.join([
                    env.get("VICEROY", "viceroy"), "run", "-C", str(config), "--"])
                result = subprocess.run([
                    "cargo", "test", "--locked", "--target", "wasm32-wasip1", "--bin", "fastly-blossom",
                    "visibility_tests::owner_visibility_", "--", "--ignored", "--nocapture",
                    "--skip", "owner_visibility_cdn_failure"],
                    cwd=repo, env=env, text=True, capture_output=True, timeout=900)
                if result.returncode or "test result: ok. 4 passed; 0 failed; 0 ignored;" not in result.stdout:
                    raise RuntimeError(result.stdout + result.stderr + f"\nSynthetic purges: {server.purges}")
                # Every accepted change evicts both services twice, also a repeated one.
                changes = {"a": 3, "b": 2, "c": 2, "d": 1, "f": 2}
                expected = {digit * 64: sorted([*PURGE_SERVICES] * 2 * count) for digit, count in changes.items()}
                actual = {media_hash: sorted(services) for media_hash, services in server.purges.items()}
                assert actual == expected, actual
                print("PASS owner visibility hides every route, keeps moderation, and evicts or fails closed")
        finally:
            server.shutdown()
            thread.join()


if __name__ == "__main__":
    main()
