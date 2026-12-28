"""Executable tests for all /admin/api/backfill-vtt caller scripts and dashboard JS."""

import http.server
import json
import os
import pathlib
import subprocess
import threading
import unittest
import urllib.parse

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
RECOVER_HASH = "a" * 64
RECOVER_CLAIM_ID = "disp_1800000000_0_1_deadbeef"


class _MockBackfillServer:
    def __init__(self, responses):
        self.responses = list(responses)
        self.requests = []
        server_ref = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                parsed = urllib.parse.urlparse(self.path)
                params = {
                    k: v[0]
                    for k, v in urllib.parse.parse_qs(parsed.query, keep_blank_values=True).items()
                }
                server_ref.requests.append(
                    {
                        "path": parsed.path,
                        "params": params,
                        "cookie": self.headers.get("Cookie", ""),
                        "authorization": self.headers.get("Authorization", ""),
                    }
                )
                if server_ref.responses:
                    status, body = server_ref.responses.pop(0)
                else:
                    status, body = 500, '{"error":"unexpected extra request"}'
                payload = body.encode("utf-8") if isinstance(body, str) else json.dumps(body).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, format, *args):
                pass

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, exc_type, exc, tb):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)


def _batch_response(
    *,
    has_more,
    next_offset,
    next_hash_offset=None,
    recover_hash=None,
    recover_claim_id=None,
    triggered=1,
    errors=0,
):
    return (
        200,
        {
            "success": True,
            "batch": {
                "scope": "users",
                "offset": 0,
                "hash_offset": 0,
                "limit": 50,
                "processed_users": 1,
                "processed_hashes": 1,
                "next_offset": next_offset,
                "next_hash_offset": next_hash_offset,
                "recover_hash": recover_hash,
                "recover_claim_id": recover_claim_id,
                "has_more": has_more,
            },
            "results": {
                "dry_run": False,
                "triggered": triggered,
                "already_complete": 0,
                "already_processing": 0,
                "cooling_down": 0,
                "not_transcribable": 0,
                "reset_from_processing": 0,
                "errors": errors,
                "hit_trigger_limit": has_more,
                "candidates": [],
            },
        },
    )


class BackfillCallerTests(unittest.TestCase):
    def test_backfill_vtt_direct_exits_nonzero_without_dropping_recovery_on_503s(self):
        responses = [
            _batch_response(
                has_more=True,
                next_offset=0,
                next_hash_offset=13,
                recover_hash=RECOVER_HASH,
                recover_claim_id=RECOVER_CLAIM_ID,
                errors=1,
            ),
            (503, {"error": "Service Unavailable"}),
            (503, {"error": "Service Unavailable"}),
            (503, {"error": "Service Unavailable"}),
        ]
        with _MockBackfillServer(responses) as srv:
            env = os.environ.copy()
            env.update(
                {
                    "ADMIN_URL": srv.url,
                    "WEBHOOK_SECRET": "test-secret",
                    "DELAY": "0",
                }
            )
            proc = subprocess.run(
                ["bash", str(REPO_ROOT / "cloud-run-transcoder/backfill-vtt-direct.sh")],
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertEqual(len(srv.requests), 4)
            for retry_req in srv.requests[1:]:
                self.assertEqual(retry_req["params"]["offset"], "0")
                self.assertEqual(retry_req["params"]["hash_offset"], "13")
                self.assertEqual(retry_req["params"]["recover_hash"], RECOVER_HASH)
                self.assertEqual(retry_req["params"]["recover_claim_id"], RECOVER_CLAIM_ID)
            self.assertIn(f"OFFSET=0 HASH_OFFSET=13 RECOVER_HASH={RECOVER_HASH} RECOVER_CLAIM_ID={RECOVER_CLAIM_ID}", proc.stderr)

    def test_backfill_vtt_force_exits_nonzero_without_dropping_recovery_on_503s_and_bad_json(self):
        responses = [
            _batch_response(
                has_more=True,
                next_offset=0,
                next_hash_offset=13,
                recover_hash=RECOVER_HASH,
                recover_claim_id=RECOVER_CLAIM_ID,
                triggered=0,
                errors=1,
            ),
            (503, {"error": "Service Unavailable"}),
            (200, "not-valid-json"),
            (503, "Service Unavailable"),
        ]
        with _MockBackfillServer(responses) as srv:
            env = os.environ.copy()
            env.update(
                {
                    "URL": f"{srv.url}/admin/api/backfill-vtt",
                    "WEBHOOK_SECRET": "test-secret",
                    "RETRY_DELAY": "0",
                    "MAX_CONSECUTIVE_ERRORS": "3",
                }
            )
            proc = subprocess.run(
                ["bash", str(REPO_ROOT / "cloud-run-transcoder/backfill-vtt-force.sh")],
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertEqual(len(srv.requests), 4)
            for retry_req in srv.requests[1:]:
                self.assertEqual(retry_req["params"]["offset"], "0")
                self.assertEqual(retry_req["params"]["hash_offset"], "13")
                self.assertEqual(retry_req["params"]["recover_hash"], RECOVER_HASH)
                self.assertEqual(retry_req["params"]["recover_claim_id"], RECOVER_CLAIM_ID)
            self.assertIn(f"OFFSET=0 HASH_OFFSET=13 RECOVER_HASH={RECOVER_HASH} RECOVER_CLAIM_ID={RECOVER_CLAIM_ID}", proc.stderr)

    def test_cookie_callers_send_admin_session_and_propagate_continuation(self):
        responses = [
            _batch_response(
                has_more=True,
                next_offset=0,
                next_hash_offset=13,
                recover_hash=RECOVER_HASH,
                recover_claim_id=RECOVER_CLAIM_ID,
            ),
            _batch_response(has_more=False, next_offset=None),
        ]
        with _MockBackfillServer(responses) as srv:
            env = os.environ.copy()
            env.update(
                {
                    "ADMIN_URL": srv.url,
                    "ADMIN_COOKIE": "cookie-val-123",
                }
            )
            proc = subprocess.run(
                ["bash", str(REPO_ROOT / "cloud-run-transcoder/backfill-vtt.sh")],
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertEqual(len(srv.requests), 2)
            self.assertEqual(srv.requests[0]["cookie"], "admin_session=cookie-val-123")
            self.assertEqual(srv.requests[1]["params"]["offset"], "0")
            self.assertEqual(srv.requests[1]["params"]["hash_offset"], "13")
            self.assertEqual(srv.requests[1]["params"]["recover_hash"], RECOVER_HASH)
            self.assertEqual(srv.requests[1]["params"]["recover_claim_id"], RECOVER_CLAIM_ID)

    def test_scripts_backfill_missing_transcripts_propagates_and_exits_with_resume_args(self):
        responses = [
            _batch_response(
                has_more=True,
                next_offset=0,
                next_hash_offset=7,
                recover_hash=RECOVER_HASH,
                recover_claim_id=RECOVER_CLAIM_ID,
            ),
            (503, "Service Unavailable"),
        ]
        with _MockBackfillServer(responses) as srv:
            env = os.environ.copy()
            env.update({"ADMIN_BEARER_TOKEN": "tok-123"})
            proc = subprocess.run(
                [
                    "bash",
                    str(REPO_ROOT / "scripts/backfill_missing_transcripts.sh"),
                    "--admin-url",
                    srv.url,
                    "--scope",
                    "users",
                    "--sleep",
                    "0",
                ],
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertEqual(len(srv.requests), 2)
            self.assertEqual(srv.requests[1]["params"]["offset"], "0")
            self.assertEqual(srv.requests[1]["params"]["hash_offset"], "7")
            self.assertEqual(srv.requests[1]["params"]["recover_hash"], RECOVER_HASH)
            self.assertEqual(srv.requests[1]["params"]["recover_claim_id"], RECOVER_CLAIM_ID)
            self.assertIn(
                f"--offset 0 --hash-offset 7 --recover-hash {RECOVER_HASH} --recover-claim-id {RECOVER_CLAIM_ID}",
                proc.stderr,
            )

    def test_admin_dashboard_preserves_continuation_across_250_batch_pause(self):
        admin_rs = (REPO_ROOT / "src/admin.rs").read_text(encoding="utf-8")
        start = admin_rs.index("let transcriptBackfillCursor = null;")
        end = admin_rs.index("async function loadTabContent(", start)
        fn_src = admin_rs[start:end]

        node_harness = f"""
const urls = [];
let callNum = 0;
global.confirm = () => true;
global.setTimeout = (fn) => {{ fn(); return 0; }};
global.document = {{
    getElementById: () => ({{ textContent: '', style: {{}}, disabled: false }}),
}};
function setTranscriptBackfillStatus() {{}}
function authHeaders() {{ return {{}}; }}
function showError(msg) {{ throw new Error('unexpected error: ' + msg); }}
global.fetch = async (url) => {{
    urls.push(url);
    callNum += 1;
    if (callNum < 250) {{
        return {{
            ok: true,
            json: async () => ({{
                batch: {{
                    has_more: true,
                    next_offset: 0,
                    next_hash_offset: callNum,
                    recover_hash: null,
                    recover_claim_id: null,
                }},
                results: {{ triggered: 1 }},
            }}),
        }};
    }}
    if (callNum === 250) {{
        return {{
            ok: true,
            json: async () => ({{
                batch: {{
                    has_more: true,
                    next_offset: 0,
                    next_hash_offset: 250,
                    recover_hash: "{RECOVER_HASH}",
                    recover_claim_id: "{RECOVER_CLAIM_ID}",
                }},
                results: {{ triggered: 0, errors: 1 }},
            }}),
        }};
    }}
    return {{
        ok: true,
        json: async () => ({{
            batch: {{ has_more: false, next_offset: null }},
            results: {{ triggered: 1 }},
        }}),
    }};
}};
{fn_src}
(async () => {{
    await backfillPendingTranscripts();
    await backfillPendingTranscripts();
    console.log(JSON.stringify({{ count: urls.length, resumed: urls[250] }}));
}})();
"""
        proc = subprocess.run(
            ["node", "-e", node_harness],
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        result = json.loads(proc.stdout.strip())
        self.assertEqual(result["count"], 251)
        parsed = urllib.parse.urlparse(result["resumed"])
        params = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query).items()}
        self.assertEqual(params["offset"], "0")
        self.assertEqual(params["hash_offset"], "250")
        self.assertEqual(params["recover_hash"], RECOVER_HASH)
        self.assertEqual(params["recover_claim_id"], RECOVER_CLAIM_ID)


if __name__ == "__main__":
    unittest.main()
