#!/usr/bin/env python3
"""The camera-proof check never touches an upload, end to end.

Serves the production WASM against synthetic upload and transcoder services.
Every upload is answered the same with the check off, on, and failing.
"""
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

REPO = Path(__file__).resolve().parent.parent
SECRET = "synthetic-camera-proof"
# The app's proof headers, by their name in the log.
PROOF_HEADERS = {
    "c2pa": "X-ProofMode-C2PA",
    "signature": "X-ProofMode-Signature",
    "public_key": "X-ProofMode-PublicKey",
    "attestation": "X-ProofMode-Attestation",
    "manifest": "X-ProofMode-Manifest",
}
PROOF_VALUE = "synthetic-proof-value"

# BIP-340 signing with a synthetic key, enough for Nostr upload authorization.
P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def add(a, b):
    if a is None or b is None:
        return a or b
    if a[0] == b[0] and a[1] != b[1]:
        return None
    if a == b:
        slope = 3 * a[0] * a[0] * pow(2 * a[1], P - 2, P)
    else:
        slope = (b[1] - a[1]) * pow(b[0] - a[0], P - 2, P)
    x = (slope * slope - a[0] - b[0]) % P
    return x, (slope * (a[0] - x) - a[1]) % P


def multiply(scalar):
    result, point = None, G
    while scalar:
        if scalar & 1:
            result = add(result, point)
        point, scalar = add(point, point), scalar >> 1
    return result


def sign(message):
    def tagged(tag, data):
        prefix = hashlib.sha256(tag).digest()
        return int.from_bytes(hashlib.sha256(prefix * 2 + data).digest(), "big")

    key = int.from_bytes(b"\x07" * 32, "big")
    public = multiply(key)
    if public[1] % 2:
        key = N - key
    x = public[0].to_bytes(32, "big")
    nonce = tagged(b"BIP0340/nonce", key.to_bytes(32, "big") + x + message) % N
    point = multiply(nonce)
    if point[1] % 2:
        nonce = N - nonce
    r = point[0].to_bytes(32, "big")
    challenge = tagged(b"BIP0340/challenge", r + x + message) % N
    return (r + ((nonce + challenge * key) % N).to_bytes(32, "big")).hex()


PUBKEY = multiply(int.from_bytes(b"\x07" * 32, "big"))[0].to_bytes(32, "big").hex()


def authorization():
    now = int(time.time())
    tags = [["t", "upload"], ["expiration", str(now + 300)]]
    body = [0, PUBKEY, now, 24242, tags, ""]
    digest = hashlib.sha256(json.dumps(body, separators=(",", ":")).encode()).digest()
    event = {
        "id": digest.hex(), "pubkey": PUBKEY, "created_at": now, "kind": 24242,
        "tags": tags, "content": "", "sig": sign(digest),
    }
    return "Nostr " + base64.b64encode(json.dumps(event).encode()).decode()


class Services(BaseHTTPRequestHandler):
    """The upload service, storage and the transcoder, told apart by path."""

    def log_message(self, *_):
        pass

    def answer(self, status, payload=None):
        body = b"" if payload is None else json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def check(self, request):
        upload = self.server.uploads[request["hash"]]
        upload.checks.append((dict(self.headers), request))
        if upload.transcoder == "hang":
            # No answer until the client holds its complete upload response.
            assert upload.answered.wait(20)
        if upload.transcoder == "drop":
            self.close_connection = True
            self.connection.shutdown(socket.SHUT_RDWR)
            return
        self.answer(upload.transcoder if isinstance(upload.transcoder, int) else 202)

    def store(self, digest):
        upload = self.server.uploads[digest]
        if upload.fails:
            self.answer(500, {"error": "synthetic failure"})
            return
        self.answer(200, {
            "sha256": digest, "size": len(upload.media),
            "type": "video/quicktime", "content_type": "video/quicktime",
        })

    def handle_any(self):
        self.connection.settimeout(20)
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path == "/camera-proof":
            self.check(json.loads(body))
        elif self.path == "/upload":
            self.store(hashlib.sha256(body).hexdigest())
        elif self.path.startswith("/upload/"):
            self.store(json.loads(body)["sha256"])
        elif self.path == "/migrate":
            self.store(json.loads(body)["source_url"].rsplit("/", 1)[1])
        else:
            self.answer(200, {})

    do_GET = do_HEAD = do_PUT = do_POST = handle_any


class Upload:
    """One upload of its own bytes, so no upload meets another one's record."""

    ROUTES = {
        "proxied direct upload": ("video/mp4", "direct_put", set(PROOF_HEADERS)),
        "inline direct upload": ("application/octet-stream", "direct_put", {"attestation"}),
        "resumable completion": (
            "video/quicktime", "resumable_complete", {"c2pa", "signature", "public_key"},
        ),
        "mirror": ("video/quicktime", "mirror", set()),
    }

    def __init__(self, route, transcoder=202, fails=False):
        self.route, self.transcoder, self.fails = route, transcoder, fails
        self.declared_type, self.logged_route, self.proof = self.ROUTES[route]
        name = f"{route}/{transcoder}/{fails}".ljust(64).encode()
        self.media = b"\x00\x00\x00\x18ftypmp42" + name
        self.hash = hashlib.sha256(self.media).hexdigest()
        self.checks = []
        self.answered = threading.Event()

    def request(self):
        if self.route == "resumable completion":
            body = json.dumps({"sha256": self.hash}).encode()
            return "POST", "/upload/synthetic/complete", "application/json", body
        if self.route == "mirror":
            body = json.dumps({"url": "https://origin.example/" + self.hash}).encode()
            return "PUT", "/mirror", "application/json", body
        return "PUT", "/upload", self.declared_type, self.media

    def send(self, base):
        """The complete answer, without what differs between any two uploads."""
        method, path, content_type, body = self.request()
        request = Request(base + path, method=method, data=body, headers={
            "Host": "media.divine.video", "Content-Type": content_type,
            "Authorization": authorization(),
            **{PROOF_HEADERS[name]: PROOF_VALUE for name in self.proof},
        })
        try:
            with urlopen(request, timeout=15) as response:
                status, answer = response.status, response.read()
        except HTTPError as error:
            status, answer = error.code, error.read()
        self.answered.set()
        answer = json.loads(answer.decode().replace(self.hash, "HASH"))
        answer.pop("uploaded", None)
        return status, answer


class Edge:
    """One Viceroy process serving the production WASM with fresh stores."""

    def __init__(self, services, root, mode, secret=SECRET):
        self.services = services
        settings = {"gcs_bucket": "synthetic"}
        if mode is not None:
            settings["camera_proof_check"] = mode
        (root / "settings.json").write_text(json.dumps(settings))
        (root / "kv.json").write_text("{}")
        names = {"gcs_access_key": "synthetic", "gcs_secret_key": "synthetic"}
        if secret:
            names["camera_proof_secret"] = secret
        secrets = ",".join(f'{{key="{key}",data="{value}"}}' for key, value in names.items())
        backends = "".join(
            f'[local_server.backends.{name}]\nurl = "http://127.0.0.1:{services.server_port}"\n'
            for name in ("upload_service", "gcs_storage", "cloud_run_transcoder")
        )
        (root / "fastly.toml").write_text(f"""manifest_version = 3
name = "camera-proof-test"
language = "rust"
{backends}[local_server.kv_stores.blossom_metadata]
file = "{root / 'kv.json'}"
format = "json"
[local_server.config_stores.blossom_config]
file = "{root / 'settings.json'}"
format = "json"
[local_server.secret_stores]
blossom_secrets = [{secrets}]
""")
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        self.base = f"http://127.0.0.1:{port}"
        self.log_path = root / "viceroy.log"
        self.log = self.log_path.open("w")
        self.process = subprocess.Popen(
            [os.environ.get("VICEROY", "viceroy"), "serve", "--addr", f"127.0.0.1:{port}",
             "-C", str(root / "fastly.toml"),
             str(REPO / "target/wasm32-wasip1/debug/fastly-blossom.wasm")],
            cwd=REPO, stdout=self.log, stderr=subprocess.STDOUT,
        )

    def __enter__(self):
        deadline = time.monotonic() + 45
        while True:
            try:
                urlopen(self.base + "/version", timeout=10).close()
                return self
            except HTTPError:
                return self
            except (URLError, OSError):
                if self.process.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError("Viceroy did not start:\n" + self.log_path.read_text())
                time.sleep(0.1)

    def __exit__(self, *_):
        self.process.terminate()
        self.process.wait()
        self.log.close()

    def upload(self, *args, **kwargs):
        upload = Upload(*args, **kwargs)
        self.services.uploads[upload.hash] = upload
        return upload, upload.send(self.base)

    def not_sent(self, upload):
        return f"[CAMERA-PROOF] Check not sent for {upload.hash}" in self.log_path.read_text()


def run(services, root, mode, uploads, secret=SECRET):
    """Sends `uploads` through one edge and waits until their guests are done."""
    root.mkdir()
    with Edge(services, root, mode, secret) as edge:
        results = [edge.upload(*upload) for upload in uploads]
        # Guests keep running after their answer. Allow for a late request
        # where none is expected, and for the last retry where some are.
        time.sleep(2)
        return [(upload, answer, edge.not_sent(upload)) for upload, answer in results]


def main():
    subprocess.run(
        ["cargo", "build", "--locked", "--target", "wasm32-wasip1", "--bin", "fastly-blossom"],
        cwd=REPO, check=True,
    )
    routes = list(Upload.ROUTES)
    # How the transcoder behaves, and how many requests it gets. A dropped
    # connection may also be retried by the HTTP client underneath.
    attempts = {202: 1, "hang": 1, "drop": None, 500: 2, 401: 1, 429: 1}
    with ThreadingHTTPServer(("127.0.0.1", 0), Services) as services, \
            tempfile.TemporaryDirectory(prefix="camera-proof-") as directory, \
            ThreadPoolExecutor(max_workers=2) as pool:
        services.daemon_threads = True
        services.uploads = {}
        threading.Thread(target=services.serve_forever, daemon=True).start()

        plain = [(route,) for route in routes]
        # Every edge sends the same bytes, so the closed ones share one table
        # of uploads and are judged together: none of them may send a check.
        closed = {
            "unset": pool.submit(run, services, Path(directory, "unset"), None, plain),
            "off": pool.submit(run, services, Path(directory, "off"), "off", plain),
            "enforce": pool.submit(run, services, Path(directory, "enforce"), "enforce", plain),
            "no secret": pool.submit(run, services, Path(directory, "secret"), "log", plain, None),
        }
        closed = {name: result.result() for name, result in closed.items()}
        untouched = {}
        for upload, answer, _ in closed["unset"]:
            assert answer[0] in (200, 201) and answer[1]["sha256"] == "HASH", (upload.route, answer)
            untouched[upload.route] = answer
        for name, results in closed.items():
            for upload, answer, not_sent in results:
                assert answer == untouched[upload.route], (name, upload.route, answer)
                assert upload.checks == [], (name, upload.route, upload.checks)
                assert not_sent == (name == "no secret"), (name, upload.route)
        print("PASS camera proof stays off unless set to log with a secret", flush=True)

        uploads = [(route, transcoder) for transcoder in attempts for route in routes]
        failing = [(route, 202, True) for route in routes if route != "inline direct upload"]
        results = run(services, Path(directory, "log"), "log", uploads + failing)
        for upload, answer, not_sent in results:
            case = (upload.route, upload.transcoder)
            if upload.fails:
                assert answer[0] >= 500 and upload.checks == [], (case, answer, upload.checks)
                continue
            assert answer == untouched[upload.route], (case, answer)
            assert upload.checks, case
            expected = attempts[upload.transcoder]
            assert expected in (None, len(upload.checks)), (case, len(upload.checks))
            assert not_sent == (upload.transcoder not in (202, "hang")), case
            headers, request = upload.checks[0]
            assert request == {
                "hash": upload.hash, "declared_type": upload.declared_type,
                "upload_route": upload.logged_route,
                "claimed_unverified_proof_headers": {
                    name: name in upload.proof for name in PROOF_HEADERS
                },
            }, (case, request)
            headers = {key.lower(): value for key, value in headers.items()}
            assert headers["x-divine-camera-proof-secret"] == SECRET, case
            sent = json.dumps([headers, request])
            assert PUBKEY not in sent, "names the uploader"
            assert PROOF_VALUE not in sent, "passes on a proof header's value"
        print("PASS camera proof leaves every upload answer untouched", flush=True)
        services.shutdown()


if __name__ == "__main__":
    main()
