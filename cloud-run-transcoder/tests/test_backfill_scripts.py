"""Executable tests for all /admin/api/backfill-vtt caller scripts and dashboard JS."""

import http.server
import json
import os
import pathlib
import shlex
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
                    "BACKFILL_VTT_URL": f"{srv.url}/admin/api/backfill-vtt",
                    "ALLOW_LOOPBACK_BACKFILL_URL": "true",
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

        # Replay emitted resume args for BOTH a non-production dry run AND a
        # live users-scope force+reset invocation, confirming destination,
        # scope, dry_run, reset_processing, force_retranscribe, offsets, and
        # recovery params are preserved (and credentials are never printed).
        for label, extra_args, expect_params in [
            (
                "dry-run non-prod users scope",
                ["--scope", "users", "--dry-run", "--offset", "2", "--hash-offset", "7", "--limit", "25", "--max-triggers", "4", "--sleep", "0"],
                {
                    "scope": "users",
                    "dry_run": "true",
                    "offset": "2",
                    "hash_offset": "7",
                    "limit": "25",
                    "max_triggers": "4",
                    "reset_processing": "false",
                    "force_retranscribe": "false",
                },
            ),
            (
                "live users scope with reset+force+recovery",
                ["--scope", "users", "--reset-processing", "--force-retranscribe", "--offset", "3", "--hash-offset", "5", "--recover-hash", RECOVER_HASH, "--recover-claim-id", RECOVER_CLAIM_ID, "--sleep", "0"],
                {
                    "scope": "users",
                    "dry_run": "false",
                    "offset": "3",
                    "hash_offset": "5",
                    "reset_processing": "true",
                    "force_retranscribe": "true",
                    "recover_hash": RECOVER_HASH,
                    "recover_claim_id": RECOVER_CLAIM_ID,
                },
            ),
        ]:
            with self.subTest(resume_replay=label), _MockBackfillServer(
                [(503, "Service Unavailable"), _batch_response(has_more=False, next_offset=None, triggered=0)]
            ) as srv:
                env = os.environ.copy()
                env.update({"ADMIN_BEARER_TOKEN": "super-secret-token"})
                failed = subprocess.run(
                    [
                        "bash",
                        str(REPO_ROOT / "scripts/backfill_missing_transcripts.sh"),
                        "--admin-url",
                        srv.url,
                        *extra_args,
                    ],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
                self.assertNotEqual(failed.returncode, 0)
                self.assertNotIn("super-secret-token", failed.stderr)
                resume_lines = [
                    line for line in failed.stderr.splitlines() if line.startswith("Resume with: ")
                ]
                self.assertEqual(len(resume_lines), 1, failed.stderr)
                replayed_args = shlex.split(resume_lines[0].removeprefix("Resume with: "))
                resumed = subprocess.run(
                    [
                        "bash",
                        str(REPO_ROOT / "scripts/backfill_missing_transcripts.sh"),
                        *replayed_args,
                    ],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
                self.assertEqual(resumed.returncode, 0, resumed.stdout + resumed.stderr)
                self.assertEqual(len(srv.requests), 2)
                for key, expected_val in expect_params.items():
                    self.assertEqual(
                        srv.requests[1]["params"].get(key),
                        expected_val,
                        f"{label}: replayed param {key} mismatch ({srv.requests[1]['params']})",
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
                success: true,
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
                success: true,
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
            success: true,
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

    def test_inconclusive_startup_recovery_bounds_retries_across_all_shell_callers(self):
        stalled = _batch_response(
            has_more=True,
            next_offset=0,
            next_hash_offset=13,
            recover_hash=RECOVER_HASH,
            recover_claim_id=RECOVER_CLAIM_ID,
            triggered=0,
            errors=1,
        )
        # 1 initial handoff + 3 stalled inconclusive recovery responses (never reaches 5th).
        responses_template = [stalled, stalled, stalled, stalled, _batch_response(has_more=False, next_offset=None)]

        cases = [
            (
                "backfill-vtt-direct.sh",
                ["bash", str(REPO_ROOT / "cloud-run-transcoder/backfill-vtt-direct.sh")],
                lambda url: {"ADMIN_URL": url, "WEBHOOK_SECRET": "sec", "DELAY": "0", "MAX_RETRIES": "3"},
                f"OFFSET=0 HASH_OFFSET=13 RECOVER_HASH={RECOVER_HASH} RECOVER_CLAIM_ID={RECOVER_CLAIM_ID}",
            ),
            (
                "backfill-vtt-force.sh",
                ["bash", str(REPO_ROOT / "cloud-run-transcoder/backfill-vtt-force.sh")],
                lambda url: {
                    "BACKFILL_VTT_URL": f"{url}/admin/api/backfill-vtt",
                    "ALLOW_LOOPBACK_BACKFILL_URL": "true",
                    "WEBHOOK_SECRET": "sec",
                    "RETRY_DELAY": "0",
                    "MAX_CONSECUTIVE_ERRORS": "3",
                },
                f"OFFSET=0 HASH_OFFSET=13 RECOVER_HASH={RECOVER_HASH} RECOVER_CLAIM_ID={RECOVER_CLAIM_ID}",
            ),
            (
                "backfill-vtt.sh",
                ["bash", str(REPO_ROOT / "cloud-run-transcoder/backfill-vtt.sh")],
                lambda url: {"ADMIN_URL": url, "ADMIN_COOKIE": "c", "DELAY": "0", "MAX_RECOVERY_RETRIES": "3"},
                f"OFFSET=0 HASH_OFFSET=13 RECOVER_HASH={RECOVER_HASH} RECOVER_CLAIM_ID={RECOVER_CLAIM_ID}",
            ),
            (
                "backfill_missing_transcripts.sh",
                [
                    "bash",
                    str(REPO_ROOT / "scripts/backfill_missing_transcripts.sh"),
                    "--scope",
                    "users",
                    "--sleep",
                    "0",
                ],
                lambda url: {"ADMIN_URL": url, "ADMIN_BEARER_TOKEN": "tok", "MAX_RECOVERY_RETRIES": "3"},
                f"--offset 0 --hash-offset 13 --recover-hash {RECOVER_HASH} --recover-claim-id {RECOVER_CLAIM_ID}",
            ),
        ]

        for name, cmd, env_fn, expected_hint in cases:
            with self.subTest(caller=name), _MockBackfillServer(responses_template) as srv:
                env = os.environ.copy()
                env.update(env_fn(srv.url))
                proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=20)
                self.assertNotEqual(proc.returncode, 0, f"{name} must exit nonzero on stalled recovery")
                self.assertEqual(len(srv.requests), 4, f"{name} must stop after 3 stalled retries")
                self.assertIn(expected_hint, proc.stderr, f"{name} must print resumable cursor")

    def test_malformed_and_inconsistent_responses_preserve_resumable_state_in_all_callers(self):
        # 1. backfill-vtt.sh under set -e prints resume hint to stderr on invalid JSON after recovery token.
        with _MockBackfillServer(
            [
                _batch_response(
                    has_more=True,
                    next_offset=0,
                    next_hash_offset=9,
                    recover_hash=RECOVER_HASH,
                    recover_claim_id=RECOVER_CLAIM_ID,
                ),
                (200, "{truncated"),
            ]
        ) as srv:
            env = os.environ.copy()
            env.update({"ADMIN_URL": srv.url, "ADMIN_COOKIE": "c", "DELAY": "0"})
            proc = subprocess.run(
                ["bash", str(REPO_ROOT / "cloud-run-transcoder/backfill-vtt.sh")],
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn(
                f"OFFSET=0 HASH_OFFSET=9 RECOVER_HASH={RECOVER_HASH} RECOVER_CLAIM_ID={RECOVER_CLAIM_ID}",
                proc.stderr,
            )

        # 2. All 4 shell callers reject `has_more=true` with `next_offset=null` instead of reporting completion.
        bad_continuation = _batch_response(has_more=True, next_offset=None)
        shell_callers = [
            (
                "backfill-vtt.sh",
                ["bash", str(REPO_ROOT / "cloud-run-transcoder/backfill-vtt.sh")],
                lambda url: {"ADMIN_URL": url, "ADMIN_COOKIE": "c", "DELAY": "0"},
                [bad_continuation],
            ),
            (
                "backfill-vtt-direct.sh",
                ["bash", str(REPO_ROOT / "cloud-run-transcoder/backfill-vtt-direct.sh")],
                lambda url: {"ADMIN_URL": url, "WEBHOOK_SECRET": "sec", "DELAY": "0", "MAX_RETRIES": "1"},
                [bad_continuation],
            ),
            (
                "backfill-vtt-force.sh",
                ["bash", str(REPO_ROOT / "cloud-run-transcoder/backfill-vtt-force.sh")],
                lambda url: {
                    "BACKFILL_VTT_URL": f"{url}/admin/api/backfill-vtt",
                    "ALLOW_LOOPBACK_BACKFILL_URL": "true",
                    "WEBHOOK_SECRET": "sec",
                    "RETRY_DELAY": "0",
                    "MAX_CONSECUTIVE_ERRORS": "1",
                },
                [bad_continuation],
            ),
            (
                "backfill_missing_transcripts.sh",
                ["bash", str(REPO_ROOT / "scripts/backfill_missing_transcripts.sh"), "--scope", "users", "--sleep", "0"],
                lambda url: {"ADMIN_URL": url, "ADMIN_BEARER_TOKEN": "tok"},
                [bad_continuation],
            ),
        ]
        for name, cmd, env_fn, responses in shell_callers:
            with self.subTest(bad_continuation=name), _MockBackfillServer(responses) as srv:
                env = os.environ.copy()
                env.update(env_fn(srv.url))
                proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=20)
                self.assertNotEqual(
                    proc.returncode,
                    0,
                    f"{name} must reject has_more=true with next_offset=null",
                )

        # 3. Admin dashboard preserves transcriptBackfillCursor on truncated 200 JSON (never clears or reports completion).
        admin_rs = (REPO_ROOT / "src/admin.rs").read_text(encoding="utf-8")
        start = admin_rs.index("let transcriptBackfillCursor = null;")
        end = admin_rs.index("async function loadTabContent(", start)
        fn_src = admin_rs[start:end]
        node_harness = f"""
const urls = [];
const errors = [];
let callNum = 0;
global.confirm = () => true;
global.setTimeout = (fn) => {{ fn(); return 0; }};
global.document = {{
    getElementById: () => ({{ textContent: '', style: {{}}, disabled: false }}),
}};
function setTranscriptBackfillStatus() {{}}
function authHeaders() {{ return {{}}; }}
function showError(msg) {{ errors.push(msg); }}
global.fetch = async (url) => {{
    urls.push(url);
    callNum += 1;
    if (callNum === 1) {{
        return {{
            ok: true,
            json: async () => ({{
                success: true,
                batch: {{
                    has_more: true,
                    next_offset: 0,
                    next_hash_offset: 11,
                    recover_hash: "{RECOVER_HASH}",
                    recover_claim_id: "{RECOVER_CLAIM_ID}",
                }},
                results: {{ triggered: 1 }},
            }}),
        }};
    }}
    if (callNum === 2) {{
        return {{
            ok: true,
            json: async () => {{ throw new SyntaxError('Unexpected end of JSON input'); }},
        }};
    }}
    return {{
        ok: true,
        json: async () => ({{
            success: true,
            batch: {{ has_more: false, next_offset: null }},
            results: {{ triggered: 1 }},
        }}),
    }};
}};
{fn_src}
(async () => {{
    await backfillPendingTranscripts();
    await backfillPendingTranscripts();
    console.log(JSON.stringify({{ errors, resumed: urls[2], cursorAfterDone: transcriptBackfillCursor }}));
}})();
"""
        proc = subprocess.run(["node", "-e", node_harness], capture_output=True, text=True, timeout=15)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        res = json.loads(proc.stdout.strip())
        self.assertEqual(len(res["errors"]), 1)
        parsed = urllib.parse.urlparse(res["resumed"])
        params = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query).items()}
        self.assertEqual(params["offset"], "0")
        self.assertEqual(params["hash_offset"], "11")
        self.assertEqual(params["recover_hash"], RECOVER_HASH)
        self.assertEqual(params["recover_claim_id"], RECOVER_CLAIM_ID)
        self.assertIsNone(res["cursorAfterDone"])

    def test_ordinary_multipage_and_recovery_to_ordinary_transitions_across_all_shell_callers(self):
        # Page 1: ordinary page (NO recovery fields -> empty columns must NOT collapse!)
        # Page 2: recovery handoff (next_offset=1, next_hash_offset=4, recover_hash/claim_id set)
        # Page 3: recovery clears back to ordinary pagination (next_offset=2, next_hash_offset=None, recover_* None)
        # Page 4: final page (has_more=false, next_offset=None, triggered=4)
        # Total triggered across 4 pages = 3 + 1 + 2 + 4 = 10.
        pages = [
            _batch_response(has_more=True, next_offset=1, next_hash_offset=None, triggered=3, errors=0),
            _batch_response(
                has_more=True,
                next_offset=1,
                next_hash_offset=4,
                recover_hash=RECOVER_HASH,
                recover_claim_id=RECOVER_CLAIM_ID,
                triggered=1,
                errors=1,
            ),
            _batch_response(has_more=True, next_offset=2, next_hash_offset=None, triggered=2, errors=0),
            _batch_response(has_more=False, next_offset=None, next_hash_offset=None, triggered=4, errors=0),
        ]

        callers = [
            (
                "backfill-vtt.sh",
                ["bash", str(REPO_ROOT / "cloud-run-transcoder/backfill-vtt.sh")],
                lambda url: {"ADMIN_URL": url, "ADMIN_COOKIE": "c", "DELAY": "0"},
                "Total triggered: 10",
            ),
            (
                "backfill-vtt-direct.sh",
                ["bash", str(REPO_ROOT / "cloud-run-transcoder/backfill-vtt-direct.sh")],
                lambda url: {"ADMIN_URL": url, "WEBHOOK_SECRET": "sec", "DELAY": "0"},
                "Triggered: 10",
            ),
            (
                "backfill-vtt-force.sh",
                ["bash", str(REPO_ROOT / "cloud-run-transcoder/backfill-vtt-force.sh")],
                lambda url: {
                    "BACKFILL_VTT_URL": f"{url}/admin/api/backfill-vtt",
                    "ALLOW_LOOPBACK_BACKFILL_URL": "true",
                    "WEBHOOK_SECRET": "sec",
                    "RETRY_DELAY": "0",
                },
                "Total transcriptions triggered: 10",
            ),
            (
                "backfill_missing_transcripts.sh",
                [
                    "bash",
                    str(REPO_ROOT / "scripts/backfill_missing_transcripts.sh"),
                    "--scope",
                    "users",
                    "--sleep",
                    "0",
                ],
                lambda url: {"ADMIN_URL": url, "ADMIN_BEARER_TOKEN": "tok"},
                "Triggered: 10",
            ),
        ]

        for name, cmd, env_fn, expected_total in callers:
            with self.subTest(caller=name), _MockBackfillServer(pages) as srv:
                env = os.environ.copy()
                env.update(env_fn(srv.url))
                proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=30)
                self.assertEqual(proc.returncode, 0, f"{name} failed: {proc.stdout}\n{proc.stderr}")
                self.assertEqual(len(srv.requests), 4, f"{name} expected 4 requests")
                # Request 2 (after ordinary page 1): offset=1, hash_offset=0, NO recovery params!
                self.assertEqual(srv.requests[1]["params"]["offset"], "1")
                self.assertEqual(srv.requests[1]["params"]["hash_offset"], "0")
                self.assertNotIn("recover_hash", srv.requests[1]["params"])
                self.assertNotIn("recover_claim_id", srv.requests[1]["params"])
                # Request 3 (after recovery handoff page 2): offset=1, hash_offset=4, BOTH recovery params!
                self.assertEqual(srv.requests[2]["params"]["offset"], "1")
                self.assertEqual(srv.requests[2]["params"]["hash_offset"], "4")
                self.assertEqual(srv.requests[2]["params"]["recover_hash"], RECOVER_HASH)
                self.assertEqual(srv.requests[2]["params"]["recover_claim_id"], RECOVER_CLAIM_ID)
                # Request 4 (after recovery cleared on page 3): offset=2, hash_offset=0, NO recovery params!
                self.assertEqual(srv.requests[3]["params"]["offset"], "2")
                self.assertEqual(srv.requests[3]["params"]["hash_offset"], "0")
                self.assertNotIn("recover_hash", srv.requests[3]["params"])
                self.assertNotIn("recover_claim_id", srv.requests[3]["params"])
                # Final-page totals are exact (not shifted by collapsed empty fields).
                self.assertIn(
                    expected_total,
                    [line.strip() for line in proc.stdout.splitlines()],
                    f"{name} stdout: {proc.stdout}",
                )

    def test_backfill_vtt_force_ignores_generic_url_env_and_rejects_unapproved_override(self):
        # 1. Unapproved BACKFILL_VTT_URL is rejected before any HTTP call or credential send.
        with _MockBackfillServer([]) as srv:
            env = os.environ.copy()
            env.update(
                {
                    "BACKFILL_VTT_URL": f"{srv.url}/admin/api/backfill-vtt",
                    # ALLOW_LOOPBACK_BACKFILL_URL intentionally unset!
                    "WEBHOOK_SECRET": "do-not-send",
                }
            )
            proc = subprocess.run(
                ["bash", str(REPO_ROOT / "cloud-run-transcoder/backfill-vtt-force.sh")],
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("Refusing unapproved BACKFILL_VTT_URL", proc.stderr)
            self.assertEqual(srv.requests, [])

        # 2. Unrelated generic URL env var is ignored when BACKFILL_VTT_URL points at the approved test target.
        with _MockBackfillServer([_batch_response(has_more=False, next_offset=None, triggered=0)]) as approved_srv, \
                _MockBackfillServer([]) as decoy_srv:
            env = os.environ.copy()
            env.update(
                {
                    "URL": f"{decoy_srv.url}/admin/api/backfill-vtt",
                    "BACKFILL_VTT_URL": f"{approved_srv.url}/admin/api/backfill-vtt",
                    "ALLOW_LOOPBACK_BACKFILL_URL": "true",
                    "WEBHOOK_SECRET": "test-secret",
                    "RETRY_DELAY": "0",
                }
            )
            proc = subprocess.run(
                ["bash", str(REPO_ROOT / "cloud-run-transcoder/backfill-vtt-force.sh")],
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertEqual(decoy_srv.requests, [])
            self.assertEqual(len(approved_srv.requests), 1)

    def test_admin_dashboard_retrigger_transcript_distinguishes_202_and_200_retry_time(self):
        admin_rs = (REPO_ROOT / "src/admin.rs").read_text(encoding="utf-8")
        start = admin_rs.index("async function retriggerTranscript(hash)")
        end = admin_rs.index("async function showUserBlobs(", start)
        fn_src = admin_rs[start:end]

        node_harness = f"""
const messages = [];
const replies = [
    {{ status: 202, ok: true, json: async () => ({{ status: 'processing' }}) }},
    {{ status: 200, ok: true, json: async () => ({{ status: 'failed', next_retry_at_unix: 1800000300 }}) }},
];
function authHeaders() {{ return {{}}; }}
function setTranscriptBackfillStatus(msg) {{ messages.push(msg); }}
async function showBlobDetail() {{}}
function showError(msg) {{ throw new Error('unexpected error: ' + msg); }}
global.fetch = async () => replies.shift();
{fn_src}
(async () => {{
    await retriggerTranscript('{"a" * 64}');
    await retriggerTranscript('{"b" * 64}');
    console.log(JSON.stringify(messages));
}})();
"""
        proc = subprocess.run(["node", "-e", node_harness], capture_output=True, text=True, timeout=15)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        messages = json.loads(proc.stdout.strip())
        self.assertEqual(len(messages), 2)
        self.assertIn("Queued transcript regeneration for aaaaaaaaaaaa...", messages[0])
        self.assertIn("Transcript regeneration deferred for bbbbbbbbbbbb...: status=failed (retry after ", messages[1])

    def test_all_backfill_scripts_reject_url_credentials_without_leaking_them(self):
        secret_pw = "synthetic-url-password-do-not-leak"
        with _MockBackfillServer([]) as srv:
            port = srv.httpd.server_address[1]
            url_variants = [
                ("valid authority with credentials", f"http://operator:{secret_pw}@127.0.0.1:{port}"),
                ("malformed unicode NFKC authority with credentials", f"http://operator:{secret_pw}@127.0.0.1\u2100:{port}"),
                ("malformed IPv6 bracket authority with credentials", f"http://operator:{secret_pw}@[::1"),
                ("malformed port with credentials", f"http://operator:{secret_pw}@127.0.0.1:notaport"),
            ]
            for variant_label, cred_base in url_variants:
                cases = [
                    (
                        "backfill_missing_transcripts.sh",
                        [
                            "bash",
                            str(REPO_ROOT / "scripts/backfill_missing_transcripts.sh"),
                            "--admin-url",
                            cred_base,
                            "--sleep",
                            "0",
                        ],
                        {"ADMIN_BEARER_TOKEN": "tok"},
                    ),
                    (
                        "backfill-vtt.sh",
                        ["bash", str(REPO_ROOT / "cloud-run-transcoder/backfill-vtt.sh")],
                        {"ADMIN_URL": cred_base, "ADMIN_COOKIE": "c", "DELAY": "0"},
                    ),
                    (
                        "backfill-vtt-direct.sh",
                        ["bash", str(REPO_ROOT / "cloud-run-transcoder/backfill-vtt-direct.sh")],
                        {"ADMIN_URL": cred_base, "WEBHOOK_SECRET": "sec", "DELAY": "0"},
                    ),
                    (
                        "backfill-vtt-force.sh",
                        ["bash", str(REPO_ROOT / "cloud-run-transcoder/backfill-vtt-force.sh")],
                        {
                            "BACKFILL_VTT_URL": f"{cred_base}/admin/api/backfill-vtt",
                            "ALLOW_LOOPBACK_BACKFILL_URL": "true",
                            "WEBHOOK_SECRET": "sec",
                        },
                    ),
                ]
                for name, cmd, extra_env in cases:
                    with self.subTest(caller=name, variant=variant_label):
                        env = os.environ.copy()
                        env.update(extra_env)
                        proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=15)
                        self.assertNotEqual(
                            proc.returncode,
                            0,
                            f"{name} ({variant_label}) must reject credential-bearing URL",
                        )
                        self.assertNotIn(
                            secret_pw,
                            proc.stdout,
                            f"{name} ({variant_label}) leaked URL password to stdout",
                        )
                        self.assertNotIn(
                            secret_pw,
                            proc.stderr,
                            f"{name} ({variant_label}) leaked URL password to stderr",
                        )
            self.assertEqual(srv.requests, [])


if __name__ == "__main__":
    unittest.main()
