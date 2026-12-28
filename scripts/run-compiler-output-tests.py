#!/usr/bin/env python3
"""Check that finished compilations register without starting derivative jobs."""
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading

# Pubkeys of the synthetic secret keys COMPILER_ROTATED and COMPILER in
# src/compiler_output_tests.rs.
COMPILER_ROTATED_PUBKEY = "0f0fb9a244ad31a369ee02b7abfbbb0bfa3812b9a39ed93346d03d67d412d177"
COMPILER_PUBKEY = "552c630b64b54bf50210c9e253d38bd4949c72e22873500f6285c2bede312a84"
VIDEO = b"synthetic video"


class Backend(BaseHTTPRequestHandler):
    """Upload service, transcoder, moderation API and object storage in one."""

    def log_message(self, *_):
        pass

    def reply(self, status, body=b"", content_type="application/json"):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        # Originals exist; no transcript has ever been written.
        if len(self.path.split("?")[0].strip("/").split("/")) == 2:
            return self.reply(200, VIDEO, "video/mp4")
        self.reply(404)

    def do_PUT(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        if self.path == "/upload":
            return self.reply(200, json.dumps({
                "sha256": hashlib.sha256(body).hexdigest(),
                "size": len(body), "content_type": self.headers["Content-Type"],
            }).encode())
        # Object storage accepts an inline upload.
        self.reply(200)

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))) or b"{}")
        if self.path.endswith("/complete"):
            # Without a requested hash, the session ID is the hash of what it stored.
            return self.reply(200, json.dumps({
                "sha256": body.get("sha256") or self.path.split("/")[2],
                "size": 64, "contentType": "video/mp4",
            }).encode())
        self.server.jobs.append((
            self.path,
            body.get("hash") or body.get("sha256"),
            bool(body.get("verify_existing_vtt", False)),
            self.headers.get("Authorization"),
        ))
        self.reply(202, b"{}")


def write_manifest(root, port, backends):
    (root / "kv.json").write_text("{}")
    (root / "settings.json").write_text(json.dumps({
        "local_mode": "false", "gcs_bucket": "synthetic",
        "compiler_output_pubkeys": f"{COMPILER_ROTATED_PUBKEY}, {COMPILER_PUBKEY}",
    }))
    tables = "\n".join(
        f'[local_server.backends.{name}]\nurl = "http://127.0.0.1:{port}"' for name in backends
    )
    config = root / "fastly.toml"
    config.write_text(f'''manifest_version = 3
name = "compiler-output-test"
language = "rust"
{tables}
[local_server.config_stores.blossom_config]
file = "{root / 'settings.json'}"
format = "json"
[local_server.kv_stores.blossom_metadata]
file = "{root / 'kv.json'}"
format = "json"
[local_server.secret_stores]
blossom_secrets = [{{key="gcs_access_key",data="synthetic"}},{{key="gcs_secret_key",data="synthetic"}},{{key="moderation_api_token",data="synthetic"}},{{key="webhook_secret",data="synthetic"}}]
''')
    return config


def run(config, expected, *selection):
    env = os.environ.copy()
    env.pop("CARGO_TARGET_WASM32_WASIP1_RUNNER", None)
    runner = json.dumps([env.get("VICEROY", "viceroy"), "run", "-C", str(config), "--"])
    result = subprocess.run([
        "cargo", "--config", f"target.wasm32-wasip1.runner={runner}", "test", "--locked",
        "--target", "wasm32-wasip1", "--bin", "fastly-blossom",
        *selection, "--include-ignored", "--nocapture"],
        cwd=Path(__file__).resolve().parent.parent, env=env, capture_output=True, text=True,
        timeout=900)
    if result.returncode or f"test result: ok. {expected} passed; 0 failed; 0 ignored;" not in result.stdout:
        raise RuntimeError(result.stdout + result.stderr)


def main():
    with ThreadingHTTPServer(("127.0.0.1", 0), Backend) as server:
        server.jobs = []
        threading.Thread(target=server.serve_forever, daemon=True).start()
        backends = ["upload_service", "moderation_api", "gcs_storage"]
        with tempfile.TemporaryDirectory(prefix="compiler-output-") as directory:
            config = write_manifest(
                Path(directory), server.server_port, [*backends, "cloud_run_transcoder"])
            run(config, 9, "compiler_output_tests", "--", "--skip", "unreachable_transcoder")
        jobs = {path: Counter(digest[0] for sent, digest, _, _ in server.jobs if sent == path)
                for path, _, _, _ in server.jobs}
        # Hashes 1-4 are compiler outputs nobody else uploaded, and f and 0 are
        # ordinary media whose upload stopped at init. The others were
        # uploaded by someone else, or under a signature for a different file, and
        # are transcribed exactly once. The direct video PUT (d) is ordinary too.
        assert jobs == {
            "/transcribe": Counter("5789abcd"),
            "/api/v1/scan": Counter("1234578ad"),
        }, jobs
        # Verify every eager edge-claimed /transcribe dispatch (5, 7, 8, a, b, d)
        # sends authenticated `verify_existing_vtt: true` so queue saturation
        # recovers even when a primary VTT already exists, while missing-VTT
        # playback dispatches (9, c) keep `verify_existing_vtt: false`.
        transcribe_by_prefix = {
            digest[0]: (verify, auth)
            for path, digest, verify, auth in server.jobs
            if path == "/transcribe"
        }
        for eager_prefix in "578abd":
            assert transcribe_by_prefix[eager_prefix] == (True, "Bearer synthetic"), (
                eager_prefix,
                transcribe_by_prefix[eager_prefix],
            )
        for missing_vtt_prefix in "9c":
            assert transcribe_by_prefix[missing_vtt_prefix] == (False, None), (
                missing_vtt_prefix,
                transcribe_by_prefix[missing_vtt_prefix],
            )
        with tempfile.TemporaryDirectory(prefix="compiler-output-") as directory:
            config = write_manifest(Path(directory), server.server_port, backends)
            run(config, 1, "unreachable_transcoder", "--")
        server.shutdown()
    print("PASS compiler outputs register without derivative jobs; ordinary uploads are unchanged")


if __name__ == "__main__":
    main()
