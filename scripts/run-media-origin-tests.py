#!/usr/bin/env python3
"""Verify B2 origin selection and GCS fallback against synthetic local backends."""
import json
import os
from pathlib import Path
import shlex
import socket
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Storage(BaseHTTPRequestHandler):
    restored_audio_hash = "bf639d89a3de0c2e761d336fc7bf954cd615c5a65aad89915421e9e95179507e"

    def log_message(self, *_):
        pass

    def do_HEAD(self):
        bucket, key = self.path.strip("/").split("/", 1)
        self.server.reads.append(("HEAD", bucket, key))
        scope = "/us-west-004/s3/aws4_request" if bucket == "b2" else "/auto/s3/aws4_request"
        assert scope in self.headers.get("Authorization", "")
        if key == "disconnect" or (bucket == "b2" and key in (
            "transport", "transport_b2_only", "f" * 64, "5" * 64, "1" * 64, "e" * 64,
        )):
            self.connection.shutdown(socket.SHUT_RDWR)
            self.connection.close()
            return
        if bucket == "b2":
            status = {
                "missing": 404,
                "absent_everywhere": 404,
                "transient": 503,
                "transient_b2_only": 503,
                "forbidden": 403,
                "3" * 64: 404,
                "8" * 64: 404,
            }.get(key, 200)
            if key == self.restored_audio_hash:
                # Simulate Platform restoring the object after GET and HEAD miss.
                before_restore = self.server.reads.count(("HEAD", "b2", key)) <= 2
                status = 404 if before_restore else 200
        else:
            status = {
                "absent_everywhere": 404,
                "transient_b2_only": 404,
                "transport_b2_only": 404,
                "forbidden": 403,
                "unavailable": 503,
                "f" * 64: 403,
                "5" * 64: 503,
                "8" * 64: 404,
            }.get(key, 200)
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_DELETE(self):
        bucket, key = self.path.strip("/").split("/", 1)
        self.server.reads.append(("DELETE", bucket, key))
        self.send_response(204)
        self.end_headers()

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path == "/audio/extract":
            self.server.reads.append(("POST", "extract", body["sha256"]))
            return self.reply_json(422, {"error": "no_audio_track"})
        if self.path == "/migrate":
            # Report the source URL's last segment as the fetched blob's hash.
            sha256 = body.get("expected_hash") or body["source_url"].rsplit("/", 1)[1]
            self.server.reads.append(("POST", "migrate", sha256))
            return self.reply_json(200, {"sha256": sha256, "size": 15, "type": "video/mp4"})
        if self.path == "/upload/synthetic-session/complete":
            assert self.headers["Authorization"].startswith("Nostr ")
            self.server.reads.append(("POST", "complete", body["sha256"]))
            return self.reply_json(200, {
                "sha256": body["sha256"], "size": 15, "contentType": "video/mp4",
            })
        assert self.path == "/upload/init"
        assert self.headers["Authorization"].startswith("Nostr ")
        self.server.reads.append(("POST", "upload", body["sha256"]))
        self.reply_json(200, {
            "uploadId": "synthetic-session",
            "uploadUrl": "https://media.example.com/upload/synthetic-session",
            "expiresAt": "2026-12-01T00:00:00Z",
            "chunkSize": 1024,
            "nextOffset": 0,
        })

    def reply_json(self, status, payload):
        response = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)

    def do_GET(self):
        bucket, key = self.path.strip("/").split("/", 1)
        self.server.reads.append((bucket, key, self.headers.get("Range")))
        scope = "/us-west-004/s3/aws4_request" if bucket == "b2" else "/auto/s3/aws4_request"
        assert scope in self.headers.get("Authorization", "")
        if key == "disconnect" or (bucket == "b2" and key == "transport"):
            self.connection.shutdown(socket.SHUT_RDWR)
            self.connection.close()
            return
        status = 200
        if bucket == "b2":
            status = 404 if key.startswith("fixture/fallback/") else {"missing": 404, "transient": 503, "forbidden": 403}.get(key, 200)
        elif key == "transient":
            status = 206
        else:
            status = {"forbidden": 403, "unavailable": 503, "invalid-range": 416}.get(key, 200)
        body = f"{bucket} bytes".encode()
        if bucket == "b2" and key == self.restored_audio_hash:
            body = b"synthetic audio"
        derived_range = bucket == "b2" and key == "fixture/hls/720p.mp4" and self.headers.get("Range") == "bytes=1-3"
        if derived_range:
            status, body = 206, body[1:4]
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Divine-Source", "untrusted-origin-label")
        if bucket == "b2":
            self.send_header("x-amz-meta-c2pa-manifest-id", "synthetic-manifest")
            self.send_header("x-amz-meta-source-sha256", "a" * 64)
        if status == 206:
            self.send_header("Content-Range", "bytes 1-3/8" if derived_range else "bytes 1-3/9")
        self.end_headers()
        self.wfile.write(body)


def main():
    repo = Path(__file__).resolve().parent.parent
    with ThreadingHTTPServer(("127.0.0.1", 0), Storage) as server:
        server.reads = []
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory(prefix="media-origins-") as directory:
                root = Path(directory)
                config = root / "fastly.toml"
                settings = root / "settings.json"
                backends = f'''manifest_version = 3
name = "media-origins-test"
language = "rust"
[local_server.backends.gcs_storage]
url = "http://127.0.0.1:{server.server_port}"
[local_server.backends.b2_storage]
url = "http://127.0.0.1:{server.server_port}"
[local_server.backends.fos_storage]
url = "http://127.0.0.1:{server.server_port}"
[local_server.backends.upload_service]
url = "http://127.0.0.1:{server.server_port}"
[local_server.backends.cloud_run_upload]
url = "http://127.0.0.1:{server.server_port}"
[local_server.backends.cloud_run_transcoder]
url = "http://127.0.0.1:{server.server_port}"
[local_server.kv_stores]
blossom_metadata = []
'''
                bindings = f'''
[local_server.config_stores.blossom_config]
file = "{settings}"
format = "json"
[local_server.secret_stores]
blossom_secrets = [{{key="gcs_access_key",data="synthetic"}},{{key="gcs_secret_key",data="synthetic"}},{{key="b2_media_access_key",data="synthetic"}},{{key="b2_media_secret_key",data="synthetic"}},{{key="fos_access_key",data="synthetic"}},{{key="fos_secret_key",data="synthetic"}},{{key="webhook_secret",data="synthetic"}}]
'''
                env = os.environ.copy()
                env["CARGO_TARGET_WASM32_WASIP1_RUNNER"] = shlex.join([
                    env.get("VICEROY", "viceroy"), "run", "-C", str(config), "--"
                ])
                cases = [
                    ("derived_origin_b2_without_gcs_contract", "gcs", "true"),
                    ("derived_body_cache_source_contract", "gcs", "true"),
                    ("derived_body_fallback_source_contract", "gcs", "true"),
                    ("derived_origin_default_independent_contract", "b2", "true"),
                    ("derived_origin_fallback_contract", "gcs", "true"),
                    ("derived_origin_invalid_config_contract", "gcs", "true"),
                    ("media_origin_routing_contract", "b2", "true"),
                    ("media_origin_disabled_fallback_contract", "b2", "false"),
                    ("blob_exists_b2_without_gcs_contract", "b2", "false"),
                    ("blob_exists_b2_with_gcs_fallback_contract", "b2", "true"),
                    ("media_origin_invalid_config_contract", "invalid", "true"),
                    ("media_origin_gcs_errors_contract", None, "true"),
                    ("media_origin_gcs_missing_config_contract", None, "true"),
                    ("upload_dedup_gcs_status_contract", None, "false"),
                    ("blob_exists_unavailable_config_contract", None, "false"),
                    ("creator_storage_cleanup_remains_mandatory_contract", "b2", "false"),
                    ("upload_dedup_b2_transport_contract", "b2", "true"),
                    ("upload_dedup_b2_visibility_contract", "b2", "false"),
                    ("vanish_lock_contract", "b2", "false"),
                    ("upload_vanishing_uploader_refused_contract", "b2", "false"),
                    ("upload_hidden_media_refused_contract", "b2", "false"),
                    ("mirror_hidden_media_refused_contract", "b2", "false"),
                    ("audio_route_single_origin_miss_contract", "b2", "false"),
                    ("audio_route_confirmed_absence_contract", "b2", "true"),
                ]
                for test, primary, fallback in cases:
                    values = {
                        "media_read_primary": primary, "gcs_fallback_enabled": fallback,
                        "gcs_bucket": "gcs", "b2_media_bucket": "b2",
                        "b2_media_region": "us-west-004",
                    }
                    if primary is None:
                        del values["media_read_primary"]
                    if test == "media_origin_gcs_missing_config_contract":
                        del values["gcs_bucket"]
                    if test in ("derived_origin_b2_without_gcs_contract", "derived_body_cache_source_contract"):
                        values.update(derived_media_read_primary="b2", derived_media_gcs_fallback_enabled="false")
                        del values["gcs_bucket"]
                    elif test == "blob_exists_b2_without_gcs_contract":
                        del values["gcs_bucket"]
                    elif test == "creator_storage_cleanup_remains_mandatory_contract":
                        values.update(
                            derived_media_read_primary="b2",
                            derived_media_gcs_fallback_enabled="false",
                            upload_service_all_uploads="true",
                            b2_replica_enabled="true",
                            local_mode="true",
                            fos_bucket="fos",
                        )
                    elif test in ("derived_origin_fallback_contract", "derived_body_fallback_source_contract"):
                        values.update(derived_media_read_primary="b2", derived_media_gcs_fallback_enabled="true")
                    elif test == "derived_origin_invalid_config_contract":
                        values["derived_media_read_primary"] = "invalid"
                    elif test.startswith("audio_route_"):
                        values["local_mode"] = "true"
                    settings.write_text(json.dumps(values))
                    config.write_text(backends + ("" if test == "blob_exists_unavailable_config_contract" else bindings))
                    before = len(server.reads)
                    result = subprocess.run([
                        "cargo", "test", "--locked", "--target", "wasm32-wasip1",
                        "--bin", "fastly-blossom", test, "--", "--ignored", "--nocapture"
                    ], cwd=repo, env=env, capture_output=True, text=True, timeout=180)
                    if result.returncode or "test result: ok. 1 passed; 0 failed; 0 ignored;" not in result.stdout:
                        raise RuntimeError(result.stdout + result.stderr)
                    if test == "media_origin_routing_contract":
                        assert "primary=b2 fallback=gcs cause=transport" in result.stdout + result.stderr
                    reads = server.reads[before:]
                    if test == "derived_origin_b2_without_gcs_contract":
                        assert reads == [("b2", "fixture.jpg", None),
                            ("b2", "fixture/hls/720p.mp4", "bytes=1-3"),
                            ("b2", "fixture/vtt/main.vtt", None),
                            ("b2", "fixture/vtt/main.vtt", None),
                            ("b2", "fixture/audio/analysis.json", None),
                            ("b2", "missing", None), ("b2", "forbidden", None)], reads
                    elif test == "derived_body_cache_source_contract":
                        assert reads == [("b2", "fixture/hls/master.m3u8", None),
                                         ("b2", "fixture/vtt/main.vtt", None)], reads
                    elif test == "derived_body_fallback_source_contract":
                        assert reads == [(bucket, key, None)
                            for key in ("fixture/fallback/master.m3u8", "fixture/fallback/main.vtt")
                            for bucket in ("b2", "gcs")], reads
                    elif test == "derived_origin_default_independent_contract":
                        assert reads == [("gcs", "fixture/hls/720p.mp4", None)], reads
                    elif test == "derived_origin_fallback_contract":
                        assert reads == [("b2", "missing", None), ("gcs", "missing", None),
                            ("b2", "forbidden", None), ("gcs", "fixture/vtt/job.json", None)], reads
                    elif test == "media_origin_routing_contract":
                        assert reads == [
                            ("b2", "hit", None), ("b2", "missing", None), ("gcs", "missing", None),
                            ("b2", "transient", "bytes=1-3"), ("gcs", "transient", "bytes=1-3"),
                            ("b2", "forbidden", None),
                            ("b2", "transport", None), ("gcs", "transport", None),
                        ], reads
                    elif test == "media_origin_disabled_fallback_contract":
                        assert reads == [("b2", "missing", None)], reads
                    elif test == "blob_exists_b2_without_gcs_contract":
                        assert reads == [
                            ("HEAD", "b2", "hit"),
                            ("HEAD", "b2", "missing"),
                            ("HEAD", "b2", "forbidden"),
                            ("HEAD", "b2", "transient"),
                        ], reads
                    elif test == "blob_exists_b2_with_gcs_fallback_contract":
                        assert reads == [
                            ("HEAD", "b2", "hit"),
                            ("HEAD", "b2", "missing"),
                            ("HEAD", "gcs", "missing"),
                            ("HEAD", "b2", "absent_everywhere"),
                            ("HEAD", "gcs", "absent_everywhere"),
                            ("HEAD", "b2", "transient"),
                            ("HEAD", "gcs", "transient"),
                            ("HEAD", "b2", "transient_b2_only"),
                            ("HEAD", "gcs", "transient_b2_only"),
                            ("HEAD", "b2", "transport"),
                            ("HEAD", "gcs", "transport"),
                            ("HEAD", "b2", "transport_b2_only"),
                            ("HEAD", "gcs", "transport_b2_only"),
                            ("HEAD", "b2", "forbidden"),
                            ("HEAD", "b2", "missing"),
                            ("HEAD", "b2", "transient"),
                        ], reads
                    elif test == "media_origin_gcs_errors_contract":
                        assert reads == [("gcs", key, None) for key in
                                         ("forbidden", "unavailable", "invalid-range", "disconnect")], reads
                    elif test == "upload_dedup_gcs_status_contract":
                        assert reads == [
                            ("HEAD", "gcs", "f" * 64), ("POST", "upload", "f" * 64),
                            ("HEAD", "gcs", "5" * 64), ("POST", "upload", "5" * 64),
                            ("HEAD", "gcs", "a" * 64),
                            *(("HEAD", "gcs", key) for key in
                              ("forbidden", "forbidden", "unavailable", "unavailable", "disconnect")),
                        ], reads
                    elif test == "upload_dedup_b2_transport_contract":
                        assert reads == [("HEAD", bucket, key * 64) for key in "f51"
                                        for bucket in ("b2", "gcs")], reads
                    elif test == "upload_dedup_b2_visibility_contract":
                        assert reads == [
                            ("HEAD", "b2", "a" * 64),
                            *(("POST", "upload", key * 64) for key in "de024"),
                            ("HEAD", "b2", "3" * 64), ("POST", "upload", "3" * 64),
                            ("HEAD", "b2", "ab" * 32), ("POST", "upload", "ab" * 32),
                            ("HEAD", "b2", "ac" * 32),
                        ], reads
                    elif test == "vanish_lock_contract":
                        assert reads == [], reads
                    elif test == "upload_vanishing_uploader_refused_contract":
                        # Refused uploads never reach the upload service. A session
                        # opened before the vanish completes within the drain, a later
                        # completion is refused, and uploads resume after the vanish.
                        assert reads == [
                            ("POST", "upload", "6" * 64), ("POST", "complete", "6" * 64),
                            ("POST", "upload", "4" * 64),
                        ], reads
                    elif test == "upload_hidden_media_refused_contract":
                        # Refused media never reaches the upload service, at init or
                        # at completion. Only the allowed cases do.
                        assert reads == [
                            ("HEAD", "b2", "3" * 64), ("POST", "upload", "3" * 64),
                            ("POST", "upload", "6" * 64), ("POST", "complete", "6" * 64),
                            ("POST", "upload", "4" * 64), ("POST", "complete", "4" * 64),
                            ("HEAD", "b2", "a" * 64),
                        ], reads
                    elif test == "mirror_hidden_media_refused_contract":
                        # A signed hash stops before the fetch. An unsigned mirror is
                        # fetched, then refused before it attaches. Allowed media mirrors.
                        assert reads == [
                            ("POST", "migrate", key * 64) for key in "bcd9e2784"
                        ], reads
                    elif test == "audio_route_single_origin_miss_contract":
                        audio = Storage.restored_audio_hash
                        probe = ("HEAD", "b2", audio)
                        assert reads == [
                            probe, probe, probe, ("b2", audio, None), probe,
                        ], reads
                    elif test == "audio_route_confirmed_absence_contract":
                        assert reads == [
                            ("HEAD", "b2", "8" * 64), ("HEAD", "gcs", "8" * 64),
                            ("POST", "extract", "6" * 64),
                            ("HEAD", "b2", "8" * 64), ("HEAD", "gcs", "8" * 64),
                            ("HEAD", "b2", "3" * 64), ("HEAD", "gcs", "3" * 64),
                        ], reads
                    elif test == "creator_storage_cleanup_remains_mandatory_contract":
                        hash_value = "a" * 64
                        assert reads == [
                            ("DELETE", "gcs", hash_value),
                            ("DELETE", "gcs", hash_value + ".jpg"),
                            *(("DELETE", "gcs", f"{hash_value}/{path}") for path in (
                                "hls/master.m3u8", "hls/stream_720p.m3u8", "hls/stream_720p.ts",
                                "hls/stream_480p.m3u8", "hls/stream_480p.ts", "hls/stream_720p.mp4",
                                "hls/stream_480p.mp4", "vtt/main.vtt",
                            )),
                            ("DELETE", "fos", hash_value),
                        ], reads
                    else:
                        assert reads == [], reads
                    print(f"PASS {test}")
        finally:
            server.shutdown()
            thread.join()


if __name__ == "__main__":
    main()
