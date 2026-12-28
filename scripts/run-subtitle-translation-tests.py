#!/usr/bin/env python3
"""Exercise translated VTT routes using synthetic storage and transcoder backends."""
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SOURCE = b"WEBVTT\n\n00:00:00.000 --> 00:00:01.000\nOriginal\n"
REPAIRED = SOURCE.replace(b"Original", b"Repaired")
SECRET = "synthetic-translation-test-secret"


class Backend(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def reply(self, status, body=b""):
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        marker = path.split("/")[2][0]
        self.server.reads.append(path)
        if marker in "ab0":
            return self.reply(404)
        if marker == "f":
            return self.reply(503)
        if path.endswith("/main.vtt"):
            source = SOURCE
            if marker == "c":
                self.server.source_reads += 1
                if self.server.source_reads > 1:
                    source = REPAIRED
            return self.reply(200, source)
        if marker == "c" and path.endswith(".vtt"):
            digest = hashlib.sha256(REPAIRED if self.server.source_reads > 1 else SOURCE).hexdigest()
            assert f"/translations/{digest}/pt-BR.vtt" in path, path
            text = b"Repaired translation" if self.server.source_reads > 1 else b"Original translation"
            return self.reply(200, b"WEBVTT\n\nNOTE\nMachine-translated\n\n00:00:00.000 --> 00:00:01.000\n" + text)
        if marker in "6789" and path.endswith(".vtt"):
            assert path.startswith("/test-b2/"), path
            return self.reply(200, SOURCE.replace(b"Original", b"B2 translation"))
        if path.endswith(".json"):
            if marker in "6789":
                assert path.startswith("/test/"), path
                if marker == "9":
                    return self.reply(503)
                if marker == "6" and any(body["hash"][0] == "6" for _, body, _ in self.server.posts):
                    return self.reply(404)
                if marker == "8":
                    job = {"status": "processing", "retry_at": 4102444800, "publication_pending": True}
                else:
                    job = {
                        "status": "failed", "code": "translation_unavailable",
                        "retry_at": 0 if marker == "6" else 4102444800,
                    }
                return self.reply(200, json.dumps(job).encode())
            if marker == "d":
                return self.reply(200, json.dumps({"status": "failed", "code": "translation_rejected", "retry_at": None}).encode())
            if marker == "e":
                return self.reply(200, json.dumps({"status": "processing", "retry_at": 4102444800}).encode())
        self.reply(404)

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.posts.append((self.path, body, self.headers.get("X-Divine-Translate-Secret")))
        self.reply(403 if body["hash"][0] == "2" else 200, b"{}")


def main():
    repo = Path(__file__).resolve().parent.parent
    with ThreadingHTTPServer(("127.0.0.1", 0), Backend) as server:
        server.reads, server.posts, server.source_reads = [], [], 0
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory(prefix="subtitle-translation-") as directory:
                root = Path(directory)
                (root / "kv.json").write_text("{}")
                storage_config = {
                    "gcs_bucket": "test", "local_mode": "false",
                    "b2_media_bucket": "test-b2", "b2_media_region": "us-west-004",
                }
                (root / "config.json").write_text(json.dumps(storage_config))
                config = root / "fastly.toml"
                config.write_text(f'''manifest_version = 3
name = "subtitle-translation-test"
language = "rust"
[local_server.backends.gcs_storage]
url = "http://127.0.0.1:{server.server_port}"
[local_server.backends.b2_storage]
url = "http://127.0.0.1:{server.server_port}"
[local_server.backends.cloud_run_transcoder]
url = "http://127.0.0.1:{server.server_port}"
[local_server.kv_stores.blossom_metadata]
file = "{root / 'kv.json'}"
format = "json"
[local_server.config_stores.blossom_config]
file = "{root / 'config.json'}"
format = "json"
[local_server.secret_stores]
blossom_secrets = [{{ key = "gcs_access_key", data = "synthetic-key" }}, {{ key = "gcs_secret_key", data = "synthetic-secret" }}, {{ key = "translate_shared_secret", data = "{SECRET}" }}, {{ key = "b2_media_access_key", data = "test-b2-key" }}, {{ key = "b2_media_secret_key", data = "test-b2-secret" }}, {{ key = "admin_token", data = "synthetic-admin-token" }}, {{ key = "webhook_secret", data = "synthetic-webhook-secret" }}, {{ key = "kv_origin_read_token", data = "synthetic-kv-origin-token" }}]
''')
                env = os.environ.copy()
                env["CARGO_TARGET_WASM32_WASIP1_RUNNER"] = shlex.join([env.get("VICEROY", "viceroy"), "run", "-C", str(config), "--"])
                result = subprocess.run(["cargo", "test", "--locked", "--target", "wasm32-wasip1", "--bin", "fastly-blossom", "subtitle_translation_routes", "--", "--ignored", "--nocapture"], cwd=repo, env=env, check=True, timeout=180, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                print(result.stdout, end="")
                if not re.search(r"test result: ok\. 1 passed; 0 failed; 0 ignored;", result.stdout):
                    raise RuntimeError("expected the subtitle routing test to execute")
                storage_config["derived_media_read_primary"] = "b2"
                storage_config["metadata_kv_store_id"] = "synthetic-kv-store"
                (root / "config.json").write_text(json.dumps(storage_config))
                repair = subprocess.run(["cargo", "test", "--locked", "--target", "wasm32-wasip1", "--bin", "fastly-blossom", "subtitle_translation_b2_visible_output", "--", "--ignored", "--nocapture"], cwd=repo, env=env, check=True, timeout=180, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                print(repair.stdout, end="")
                assert "test result: ok. 1 passed; 0 failed; 0 ignored;" in repair.stdout
                repair_posts = [body for path, body, _ in server.posts if path == "/translate" and body["hash"][0] in "6789"]
                assert repair_posts == [{"hash": "6" * 64, "source_digest": hashlib.sha256(SOURCE).hexdigest(), "lang": "pt-BR"}], repair_posts
                missing_b2_gcs_transcribe = [body for path, body, _ in server.posts if path == "/transcribe" and body["hash"] == "0" * 64]
                assert len(missing_b2_gcs_transcribe) == 1, missing_b2_gcs_transcribe
                missing_b2_gcs_reads = [path for path in server.reads if path.split("/")[2] == "0" * 64]
                assert any(path.startswith("/test-b2/") for path in missing_b2_gcs_reads), missing_b2_gcs_reads
                assert any(path.startswith("/test/") for path in missing_b2_gcs_reads), missing_b2_gcs_reads
                config.write_text(config.read_text().replace(f', {{ key = "translate_shared_secret", data = "{SECRET}" }}', ""))
                reads_before = len(server.reads)
                posts_before = len(server.posts)
                disabled = subprocess.run(["cargo", "test", "--locked", "--target", "wasm32-wasip1", "--bin", "fastly-blossom", "subtitle_translation_disabled", "--", "--ignored", "--nocapture"], cwd=repo, env=env, check=True, timeout=180, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                print(disabled.stdout, end="")
                assert "test result: ok. 1 passed; 0 failed; 0 ignored;" in disabled.stdout
                assert len(server.reads) == reads_before, server.reads[reads_before:]
                assert len(server.posts) == posts_before, server.posts[posts_before:]
                transcription = [body for path, body, _ in server.posts if path == "/transcribe" and body["hash"] != "0" * 64]
                translation = [(body, secret) for path, body, secret in server.posts if path == "/translate" and body["hash"][0] == "1"]
                rejected = [body for path, body, _ in server.posts if path == "/translate" and body["hash"][0] == "2"]
                assert len(rejected) == 1, server.posts
                assert not any(body["hash"][0] == "5" for _, body, _ in server.posts)
                assert not any(path.split("/")[2][0] == "3" for path in server.reads)
                assert len(transcription) == 1 and transcription[0]["hash"] == "a" * 64, server.posts
                assert len(translation) == 1, server.posts
                body, secret = translation[0]
                assert body == {"hash": "1" * 64, "source_digest": hashlib.sha256(SOURCE).hexdigest(), "lang": "pt-BR"}, body
                assert secret == SECRET
                assert not any("/translations/" in path for path in server.reads if path.split("/")[2][0] in "ab")
        finally:
            server.shutdown()
            thread.join()


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as error:
        print(error.stdout or "", end="")
        raise SystemExit(error.returncode)
