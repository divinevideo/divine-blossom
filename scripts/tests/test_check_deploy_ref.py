"""Unit and workflow contract tests for scripts/check_deploy_ref.py."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import check_deploy_ref as guard  # noqa: E402


WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"


def _git(repo: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", *args],
        cwd=str(repo),
        text=True,
        capture_output=True,
        check=True,
    )
    return result.stdout.strip()


def _commit_file(repo: Path, rel_path: str, content: str, message: str) -> str:
    target = repo / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    _git(repo, "add", rel_path)
    _git(repo, "commit", "-m", message)
    return _git(repo, "rev-parse", "HEAD")


def _extract_job(workflow: str, job_name: str) -> str:
    match = re.search(
        rf"^  {re.escape(job_name)}:\n(?P<body>.*?)(?=^  \S|\Z)",
        workflow,
        re.DOTALL | re.MULTILINE,
    )
    if match is None:
        raise AssertionError(f"{job_name} job is missing")
    return match.group("body")


def _healthy_cloud_run_service(
    *,
    generation: int = 59,
    observed_generation: int = 59,
    ready_rev: str = "blossom-upload-rust-00054-abc",
    created_rev: str = "blossom-upload-rust-00054-abc",
    spec_traffic: list[dict] | None = None,
) -> dict:
    if spec_traffic is None:
        spec_traffic = [
            {"latestRevision": True, "percent": 100},
            {"revisionName": "blossom-upload-rust-00033-vtc", "tag": "contract-v252"},
        ]
    return {
        "metadata": {
            "generation": generation,
            "labels": {"cloud.googleapis.com/location": "us-central1"},
        },
        "spec": {"traffic": spec_traffic},
        "status": {
            "observedGeneration": observed_generation,
            "latestCreatedRevisionName": created_rev,
            "latestReadyRevisionName": ready_rev,
            "conditions": [
                {"type": "Ready", "status": "True"},
                {"type": "RoutesReady", "status": "True"},
            ],
            "traffic": [
                {
                    "revisionName": "blossom-upload-rust-00033-vtc",
                    "tag": "contract-v252",
                },
                {
                    "latestRevision": True,
                    "percent": 100,
                    "revisionName": ready_rev,
                },
            ],
        },
    }


def _healthy_cloud_run_revision(
    tree_hash: str | None,
    *,
    name: str = "blossom-upload-rust-00054-abc",
    ready: str = "True",
) -> dict:
    env = [{"name": "GCS_BUCKET", "value": "divine-blossom-media"}]
    if tree_hash is not None:
        env.append({"name": "UPLOAD_TREE_SHA", "value": tree_hash})
    return {
        "metadata": {"name": name},
        "spec": {"containers": [{"env": env}]},
        "status": {"conditions": [{"type": "Ready", "status": ready}]},
    }


def _healthy_ready_payload(
    tree_hash: str | None,
    *,
    revision: str | None = "blossom-upload-rust-00054-abc",
) -> dict:
    payload: dict = {
        "status": "ready",
        "contract": "vanish-batch-v2",
        "private_family_cleanup": "all-versions-v1",
        "max_hashes": 20,
        "deadline_seconds": 30,
        "vanish_audit": "authenticated-v1",
        "bunny_pilot_worker": "verified-v2",
        "delivery_probe": "authenticated-v1",
    }
    if tree_hash is not None:
        payload["upload_tree_sha"] = tree_hash
    if revision is not None:
        payload["revision"] = revision
    return payload


class CheckDeployRefGitTests(unittest.TestCase):
    def _make_origin_and_clone(
        self, tmp: str, *, shallow: bool = False
    ) -> tuple[Path, Path, str]:
        root = Path(tmp)
        bare = root / "origin.git"
        work = root / "seed"
        bare.mkdir()
        work.mkdir()
        _git(bare, "init", "--bare", "-b", "main")
        _git(work, "init", "-b", "main")
        _git(work, "config", "user.name", "Test Bot")
        _git(work, "config", "user.email", "test@example.invalid")
        _git(work, "remote", "add", "origin", str(bare))
        _commit_file(work, "cloud-run-upload/src/main.rs", "// upload v1\n", "upload v1")
        _commit_file(work, "blossom-core/src/lib.rs", "// core v1\n", "core v1")
        sha1 = _commit_file(work, "src/lib.rs", "// edge v1\n", "edge v1")
        _git(work, "push", "origin", "main")

        clone = root / "clone"
        clone_args = ["clone"]
        if shallow:
            clone_args.extend(["--depth=1", f"file://{bare}", str(clone)])
        else:
            clone_args.extend([f"file://{bare}", str(clone)])
        subprocess.run(["git", *clone_args], check=True, capture_output=True, text=True)
        return work, clone, sha1

    def test_exact_match_allows_deploy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _work, clone, sha1 = self._make_origin_and_clone(tmp)
            decision = guard.check_deploy_ref(
                sha=sha1,
                cwd=clone,
                attempts=1,
                backoff_seconds=0,
            )
            self.assertTrue(decision.should_deploy)
            self.assertEqual(decision.remote_head, sha1)
            self.assertEqual(decision.reason, "matches_remote_head")

    def test_superseded_commit_skips_deploy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work, clone, sha1 = self._make_origin_and_clone(tmp)
            sha2 = _commit_file(work, "src/lib.rs", "// edge v2\n", "edge v2")
            _git(work, "push", "origin", "main")

            decision = guard.check_deploy_ref(
                sha=sha1,
                cwd=clone,
                attempts=1,
                backoff_seconds=0,
            )
            self.assertFalse(decision.should_deploy)
            self.assertEqual(decision.remote_head, sha2)
            self.assertEqual(decision.reason, "superseded_by_remote_head")

    def test_fails_closed_when_remote_ref_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _work, clone, sha1 = self._make_origin_and_clone(tmp)
            with self.assertRaises(guard.DeployRefError):
                guard.check_deploy_ref(
                    sha=sha1,
                    ref="refs/heads/does-not-exist",
                    cwd=clone,
                    attempts=1,
                    backoff_seconds=0,
                )

    def test_rejects_invalid_sha_and_flag_like_arguments(self) -> None:
        with self.assertRaises(guard.DeployRefError):
            guard.check_deploy_ref(sha="not-a-sha", attempts=1, backoff_seconds=0)
        with self.assertRaises(guard.DeployRefError):
            guard.check_deploy_ref(
                sha="a" * 40,
                remote="--upload-pack=evil",
                attempts=1,
                backoff_seconds=0,
            )
        with self.assertRaises(guard.DeployRefError):
            guard.check_deploy_ref(
                sha="a" * 40,
                ref="--all",
                attempts=1,
                backoff_seconds=0,
            )

    def test_tree_hash_tracks_only_specified_paths_and_works_on_shallow_clone(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work, clone, sha1 = self._make_origin_and_clone(tmp, shallow=True)
            h1 = guard.compute_tree_hash(
                sha=sha1,
                paths=("cloud-run-upload", "blossom-core"),
                cwd=clone,
            )
            h1_reordered = guard.compute_tree_hash(
                sha=sha1,
                paths=("blossom-core/", "cloud-run-upload", "blossom-core"),
                cwd=clone,
            )
            self.assertEqual(len(h1), 32)
            self.assertEqual(h1, h1_reordered)

            sha_unrelated = _commit_file(work, "src/lib.rs", "// edge v2\n", "edge v2")
            h_unrelated = guard.compute_tree_hash(
                sha=sha_unrelated,
                paths=("cloud-run-upload", "blossom-core"),
                cwd=work,
            )
            self.assertEqual(h1, h_unrelated)

            sha_core = _commit_file(work, "blossom-core/src/lib.rs", "// core v2\n", "core v2")
            h_core = guard.compute_tree_hash(
                sha=sha_core,
                paths=("cloud-run-upload", "blossom-core"),
                cwd=work,
            )
            self.assertNotEqual(h1, h_core)

            _git(work, "checkout", "-b", "feature", sha1)
            _commit_file(work, "cloud-run-upload/src/main.rs", "// feature upload\n", "feature")
            _git(work, "checkout", "main")
            _git(work, "merge", "--no-ff", "feature", "-m", "merge feature")
            sha_merge = _git(work, "rev-parse", "HEAD")
            h_merge = guard.compute_tree_hash(
                sha=sha_merge,
                paths=("cloud-run-upload", "blossom-core"),
                cwd=work,
            )
            self.assertNotEqual(h_core, h_merge)

    def test_tree_hash_fails_closed_on_missing_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _work, clone, sha1 = self._make_origin_and_clone(tmp)
            with self.assertRaises(guard.DeployRefError):
                guard.compute_tree_hash(
                    sha=sha1,
                    paths=("cloud-run-upload", "does-not-exist"),
                    cwd=clone,
                )

    def test_cli_check_writes_github_output_and_notice_on_superseded_commit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work, clone, sha1 = self._make_origin_and_clone(tmp)
            sha2 = _commit_file(work, "src/lib.rs", "// v2\n", "second")
            _git(work, "push", "origin", "main")

            output_file = Path(tmp) / "github_output.txt"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts" / "check_deploy_ref.py"),
                    "check",
                    "--sha",
                    sha1,
                    "--ref",
                    "refs/heads/main",
                    "--github-output",
                    str(output_file),
                ],
                cwd=str(clone),
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("::notice::Skipping deploy:", proc.stdout)
            output_text = output_file.read_text(encoding="utf-8")
            self.assertIn("should_deploy=false\n", output_text)
            self.assertIn(f"remote_head={sha2}\n", output_text)
            self.assertIn("reason=superseded_by_remote_head\n", output_text)

    def test_cli_returns_nonzero_with_error_annotation_on_invalid_sha(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = guard.main(["check", "--sha", "bad"])
        self.assertEqual(code, 1)
        self.assertIn("::error::invalid candidate SHA", stderr.getvalue())


class CloudRunReconciliationTests(unittest.TestCase):
    EXPECTED = "0123456789abcdef0123456789abcdef"
    OTHER = "fedcba9876543210fedcba9876543210"

    def test_skips_deploy_when_service_revision_and_baked_image_match(self) -> None:
        decision = guard.evaluate_cloud_run_service(
            _healthy_cloud_run_service(),
            revision=_healthy_cloud_run_revision(self.EXPECTED),
            ready=_healthy_ready_payload(self.EXPECTED),
            expected_tree_hash=self.EXPECTED,
        )
        self.assertFalse(decision.should_deploy)
        self.assertEqual(decision.reason, "already_live")
        self.assertEqual(decision.live_tree_hash, self.EXPECTED)
        self.assertEqual(decision.serving_revision, "blossom-upload-rust-00054-abc")

    def test_fails_closed_when_observed_generation_lags_metadata_generation(self) -> None:
        with self.assertRaises(guard.DeployRefError) as ctx:
            guard.evaluate_cloud_run_service(
                _healthy_cloud_run_service(generation=60, observed_generation=59),
                revision=_healthy_cloud_run_revision(self.EXPECTED),
                ready=_healthy_ready_payload(self.EXPECTED),
                expected_tree_hash=self.EXPECTED,
            )
        self.assertIn("still reconciling", str(ctx.exception))

    def test_fails_fast_when_spec_traffic_pins_same_or_older_revision_or_failed_rev(self) -> None:
        pinned_same = _healthy_cloud_run_service(
            spec_traffic=[
                {"revisionName": "blossom-upload-rust-00054-abc", "percent": 100}
            ]
        )
        with self.assertRaises(guard.DeployRefError) as ctx:
            guard.evaluate_cloud_run_service(
                pinned_same,
                revision=_healthy_cloud_run_revision(self.OTHER),
                ready=None,
                expected_tree_hash=self.EXPECTED,
            )
        self.assertIn("spec.traffic", str(ctx.exception))
        self.assertIn("--to-latest", str(ctx.exception))

        pinned_with_failed_rev = _healthy_cloud_run_service(
            created_rev="blossom-upload-rust-00055-bad",
            spec_traffic=[
                {"revisionName": "blossom-upload-rust-00053-old", "percent": 100}
            ],
        )
        with self.assertRaises(guard.DeployRefError) as ctx2:
            guard.evaluate_cloud_run_service(
                pinned_with_failed_rev,
                revision=_healthy_cloud_run_revision(self.OTHER),
                ready=None,
                expected_tree_hash=self.EXPECTED,
            )
        self.assertIn("spec.traffic", str(ctx2.exception))

    def test_ambiguous_404_503_fails_closed_when_matching_revision_is_ready_and_repairs_on_drift(
        self,
    ) -> None:
        # When control-plane revision already matches expected hash and is Ready,
        # ambiguous 404/5xx must fail closed rather than blindly redeploying.
        for ambiguous in (404, 500, 502, 503, 504):
            with self.subTest(ambiguous=ambiguous):
                with self.assertRaises(guard.DeployRefError) as ctx:
                    guard.evaluate_cloud_run_service(
                        _healthy_cloud_run_service(),
                        revision=_healthy_cloud_run_revision(self.EXPECTED),
                        ready=None,
                        ready_http_status=ambiguous,
                        expected_tree_hash=self.EXPECTED,
                    )
                self.assertIn(f"HTTP {ambiguous}", str(ctx.exception))

        # When control-plane revision env is drifted (e.g. legacy revision), 404/503
        # allows repair deploy.
        for repairable in (404, 503):
            with self.subTest(repairable_on_drift=repairable):
                decision = guard.evaluate_cloud_run_service(
                    _healthy_cloud_run_service(),
                    revision=_healthy_cloud_run_revision(None),
                    ready=None,
                    ready_http_status=repairable,
                    expected_tree_hash=self.EXPECTED,
                )
                self.assertTrue(decision.should_deploy)
                self.assertEqual(decision.reason, "tree_hash_mismatch")

        for forbidden in (401, 403, 429):
            with self.subTest(http_status=forbidden):
                for service in (
                    _healthy_cloud_run_service(),
                    _healthy_cloud_run_service(created_rev="blossom-upload-rust-00055-bad"),
                    {
                        **_healthy_cloud_run_service(),
                        "status": {
                            **_healthy_cloud_run_service()["status"],
                            "conditions": [{"type": "Ready", "status": "False"}],
                        },
                    },
                ):
                    with self.assertRaises(guard.DeployRefError) as ctx:
                        guard.evaluate_cloud_run_service(
                            service,
                            revision=_healthy_cloud_run_revision(self.EXPECTED),
                            ready=None,
                            ready_http_status=forbidden,
                            expected_tree_hash=self.EXPECTED,
                        )
                    self.assertIn(f"HTTP {forbidden}", str(ctx.exception))

        for restriction in (
            {"run.googleapis.com/ingress": "internal"},
            {"run.googleapis.com/ingress-status": "internal-and-cloud-load-balancing"},
            {"run.googleapis.com/default-url-disabled": "true"},
        ):
            with self.subTest(restriction=restriction):
                restricted = _healthy_cloud_run_service()
                restricted["metadata"]["annotations"] = restriction
                with self.assertRaises(guard.DeployRefError) as ctx:
                    guard.evaluate_cloud_run_service(
                        restricted,
                        revision=_healthy_cloud_run_revision(None),
                        ready=None,
                        ready_http_status=404,
                        expected_tree_hash=self.EXPECTED,
                    )
                self.assertIn("restricted or the default URL is disabled", str(ctx.exception))

        # Post-probe 404 restriction must also fail closed even when pre-probe was unrestricted.
        restricted_after = _healthy_cloud_run_service()
        restricted_after["metadata"]["annotations"] = {"run.googleapis.com/ingress": "internal"}
        with self.assertRaises(guard.DeployRefError) as ctx_after:
            guard.evaluate_cloud_run_service(
                _healthy_cloud_run_service(),
                revision=_healthy_cloud_run_revision(None),
                ready=None,
                ready_http_status=404,
                service_after=restricted_after,
                expected_tree_hash=self.EXPECTED,
            )
        self.assertIn("restricted or the default URL is disabled", str(ctx_after.exception))

    def test_fails_closed_when_service_generation_or_routing_changes_during_probe(self) -> None:
        pinned_after = _healthy_cloud_run_service(
            generation=60,
            observed_generation=60,
            spec_traffic=[{"revisionName": "blossom-upload-rust-00054-abc", "percent": 100}],
        )
        # Must fail closed on both matching-provenance AND repair (drifted-env) paths.
        for live_env in (self.EXPECTED, None):
            with self.subTest(live_env=live_env):
                with self.assertRaises(guard.DeployRefError) as ctx:
                    guard.evaluate_cloud_run_service(
                        _healthy_cloud_run_service(),
                        revision=_healthy_cloud_run_revision(live_env),
                        ready=_healthy_ready_payload(self.EXPECTED),
                        service_after=pinned_after,
                        expected_tree_hash=self.EXPECTED,
                    )
                self.assertIn("changed during the readiness probe", str(ctx.exception))

        # Second snapshot reporting Ready=Unknown must also fail closed even if
        # generation and traffic match.
        unknown_after = _healthy_cloud_run_service()
        unknown_after["status"]["conditions"] = [{"type": "Ready", "status": "Unknown"}]
        with self.assertRaises(guard.DeployRefError) as ctx2:
            guard.evaluate_cloud_run_service(
                _healthy_cloud_run_service(),
                revision=_healthy_cloud_run_revision(self.EXPECTED),
                ready=_healthy_ready_payload(self.EXPECTED),
                service_after=unknown_after,
                expected_tree_hash=self.EXPECTED,
            )
        self.assertIn("changed during the readiness probe", str(ctx2.exception))

        # Ready=True without latestReadyRevisionName or latestCreatedRevisionName is incomplete state.
        for incomplete in (
            _healthy_cloud_run_service(ready_rev=""),
            _healthy_cloud_run_service(created_rev=""),
        ):
            with self.assertRaises(guard.DeployRefError) as ctx3:
                guard.evaluate_cloud_run_service(
                    incomplete,
                    revision=None,
                    ready=None,
                    expected_tree_hash=self.EXPECTED,
                )
            self.assertIn("incomplete service state", str(ctx3.exception))

    def test_fails_closed_on_incomplete_service_or_non_terminal_ready_condition(self) -> None:
        with self.assertRaises(guard.DeployRefError):
            guard.evaluate_cloud_run_service(
                {"metadata": {"generation": 1}, "spec": {"traffic": []}},
                revision=_healthy_cloud_run_revision(self.EXPECTED),
                ready=_healthy_ready_payload(self.EXPECTED),
                expected_tree_hash=self.EXPECTED,
            )

        unknown_service = _healthy_cloud_run_service()
        unknown_service["status"]["conditions"] = [{"type": "Ready", "status": "Unknown"}]
        with self.assertRaises(guard.DeployRefError) as ctx:
            guard.evaluate_cloud_run_service(
                unknown_service,
                revision=_healthy_cloud_run_revision(self.EXPECTED),
                ready=_healthy_ready_payload(self.EXPECTED),
                expected_tree_hash=self.EXPECTED,
            )
        self.assertIn("non-terminal", str(ctx.exception))

        unknown_rev = _healthy_cloud_run_revision(self.EXPECTED, ready="Unknown")
        with self.assertRaises(guard.DeployRefError) as ctx2:
            guard.evaluate_cloud_run_service(
                _healthy_cloud_run_service(),
                revision=unknown_rev,
                ready=_healthy_ready_payload(self.EXPECTED),
                expected_tree_hash=self.EXPECTED,
            )
        self.assertIn("non-terminal", str(ctx2.exception))

    def test_rejects_readiness_response_from_different_revision_for_retry(self) -> None:
        # Must fail closed for retry on BOTH matching and drifted revision env.
        for live_env in (self.EXPECTED, None):
            with self.subTest(live_env=live_env):
                with self.assertRaises(guard.DeployRefError) as ctx:
                    guard.evaluate_cloud_run_service(
                        _healthy_cloud_run_service(),
                        revision=_healthy_cloud_run_revision(live_env),
                        ready=_healthy_ready_payload(
                            self.EXPECTED, revision="blossom-upload-rust-00053-old"
                        ),
                        expected_tree_hash=self.EXPECTED,
                    )
                self.assertIn("refresh snapshots and retry", str(ctx.exception))

    def test_deploys_when_revision_env_missing_cleared_or_mismatched(self) -> None:
        for live_env in (None, "", self.OTHER):
            with self.subTest(live_env=live_env):
                decision = guard.evaluate_cloud_run_service(
                    _healthy_cloud_run_service(),
                    revision=_healthy_cloud_run_revision(live_env),
                    ready=_healthy_ready_payload(self.EXPECTED),
                    expected_tree_hash=self.EXPECTED,
                )
                self.assertTrue(decision.should_deploy)
                self.assertEqual(decision.reason, "tree_hash_mismatch")

    def test_deploys_when_baked_image_hash_mismatches_despite_inherited_env(self) -> None:
        for baked in (None, "", self.OTHER):
            with self.subTest(baked=baked):
                decision = guard.evaluate_cloud_run_service(
                    _healthy_cloud_run_service(),
                    revision=_healthy_cloud_run_revision(self.EXPECTED),
                    ready=_healthy_ready_payload(baked),
                    expected_tree_hash=self.EXPECTED,
                )
                self.assertTrue(decision.should_deploy)
                self.assertEqual(decision.reason, "baked_image_hash_mismatch")

    def test_deploys_when_latest_created_revision_not_ready(self) -> None:
        decision = guard.evaluate_cloud_run_service(
            _healthy_cloud_run_service(created_rev="blossom-upload-rust-00055-bad"),
            revision=_healthy_cloud_run_revision(self.EXPECTED),
            ready=_healthy_ready_payload(self.EXPECTED),
            expected_tree_hash=self.EXPECTED,
        )
        self.assertTrue(decision.should_deploy)
        self.assertEqual(decision.reason, "latest_revision_not_ready")

    def test_deploys_only_on_configuration_failure_and_fails_closed_on_route_failure(self) -> None:
        config_failed = _healthy_cloud_run_service()
        config_failed["status"]["conditions"] = [
            {"type": "Ready", "status": "False"},
            {"type": "ConfigurationsReady", "status": "False"},
            {"type": "RoutesReady", "status": "True"},
        ]
        decision = guard.evaluate_cloud_run_service(
            config_failed,
            revision=_healthy_cloud_run_revision(self.EXPECTED),
            ready=_healthy_ready_payload(self.EXPECTED),
            expected_tree_hash=self.EXPECTED,
        )
        self.assertTrue(decision.should_deploy)
        self.assertEqual(decision.reason, "service_failed")

        route_failed = _healthy_cloud_run_service()
        route_failed["status"]["conditions"] = [
            {"type": "Ready", "status": "False"},
            {"type": "ConfigurationsReady", "status": "True"},
            {"type": "RoutesReady", "status": "False"},
        ]
        with self.assertRaises(guard.DeployRefError) as ctx:
            guard.evaluate_cloud_run_service(
                route_failed,
                revision=_healthy_cloud_run_revision(self.EXPECTED),
                ready=_healthy_ready_payload(self.EXPECTED),
                expected_tree_hash=self.EXPECTED,
            )
        self.assertIn("non-configuration", str(ctx.exception))

        # ConfigurationsReady flipping from False -> True (now a route failure)
        # between snapshots must fail closed for retry rather than authorizing repair.
        with self.assertRaises(guard.DeployRefError) as ctx_flip:
            guard.evaluate_cloud_run_service(
                config_failed,
                service_after=route_failed,
                revision=_healthy_cloud_run_revision(self.EXPECTED),
                ready=None,
                ready_http_status=503,
                expected_tree_hash=self.EXPECTED,
            )
        self.assertIn("changed during the readiness probe", str(ctx_flip.exception))

        # A brand-new service with Ready=False, ConfigurationsReady=False, and no
        # latestReadyRevisionName still authorizes repair when stable across snapshots.
        initial_failed = _healthy_cloud_run_service()
        initial_failed["status"]["conditions"] = [
            {"type": "Ready", "status": "False"},
            {"type": "ConfigurationsReady", "status": "False"},
        ]
        initial_failed["status"]["latestReadyRevisionName"] = ""
        initial_failed["status"]["traffic"] = []
        initial_decision = guard.evaluate_cloud_run_service(
            initial_failed,
            service_after=initial_failed,
            revision=None,
            ready=None,
            ready_http_status=503,
            expected_tree_hash=self.EXPECTED,
        )
        self.assertTrue(initial_decision.should_deploy)
        self.assertEqual(initial_decision.reason, "service_failed")

    def test_early_repair_paths_validate_both_traffic_snapshots_and_ready_revision(self) -> None:
        # 1. latestCreated != latestReady must reject pre-probe traffic split/drift.
        split_pre = _healthy_cloud_run_service(created_rev="blossom-upload-rust-00055-bad")
        split_pre["status"]["traffic"] = [
            {
                "revisionName": "blossom-upload-rust-00054-ok",
                "latestRevision": True,
                "percent": 50,
            },
            {
                "revisionName": "blossom-upload-rust-00053-old",
                "latestRevision": False,
                "percent": 50,
            },
        ]
        with self.assertRaises(guard.DeployRefError) as ctx_pre:
            guard.evaluate_cloud_run_service(
                split_pre,
                service_after=split_pre,
                revision=_healthy_cloud_run_revision(self.EXPECTED),
                ready=_healthy_ready_payload(self.EXPECTED),
                expected_tree_hash=self.EXPECTED,
            )
        self.assertIn("status.traffic is not 100%", str(ctx_pre.exception))

        # 2. latestCreated != latestReady must reject post-probe traffic change.
        healthy_pre = _healthy_cloud_run_service(created_rev="blossom-upload-rust-00055-bad")
        with self.assertRaises(guard.DeployRefError) as ctx_post:
            guard.evaluate_cloud_run_service(
                healthy_pre,
                service_after=split_pre,
                revision=_healthy_cloud_run_revision(self.EXPECTED),
                ready=_healthy_ready_payload(self.EXPECTED),
                expected_tree_hash=self.EXPECTED,
            )
        self.assertIn("status.traffic changed", str(ctx_post.exception))

        # 3. Explicit HTTP 200 K_REVISION contradiction must fail closed before
        # latest_revision_not_ready, serving_revision_not_ready, and service_failed.
        wrong_rev_ready = _healthy_ready_payload(
            self.EXPECTED, revision="blossom-upload-rust-00053-other"
        )
        with self.assertRaises(guard.DeployRefError) as ctx_latest:
            guard.evaluate_cloud_run_service(
                healthy_pre,
                service_after=healthy_pre,
                revision=_healthy_cloud_run_revision(self.EXPECTED),
                ready=wrong_rev_ready,
                ready_http_status=200,
                expected_tree_hash=self.EXPECTED,
            )
        self.assertIn("refresh snapshots and retry", str(ctx_latest.exception))

        with self.assertRaises(guard.DeployRefError) as ctx_rev:
            guard.evaluate_cloud_run_service(
                _healthy_cloud_run_service(),
                service_after=_healthy_cloud_run_service(),
                revision=_healthy_cloud_run_revision(self.EXPECTED, ready="False"),
                ready=wrong_rev_ready,
                ready_http_status=200,
                expected_tree_hash=self.EXPECTED,
            )
        self.assertIn("refresh snapshots and retry", str(ctx_rev.exception))

        # 4. Legacy bootstrap response with no 'revision' field still allows repair.
        legacy_decision = guard.evaluate_cloud_run_service(
            healthy_pre,
            service_after=healthy_pre,
            revision=_healthy_cloud_run_revision(self.EXPECTED),
            ready={"status": "ready"},
            ready_http_status=200,
            expected_tree_hash=self.EXPECTED,
        )
        self.assertTrue(legacy_decision.should_deploy)
        self.assertEqual(legacy_decision.reason, "latest_revision_not_ready")

    def test_fails_closed_when_revision_payload_missing_or_mismatched(self) -> None:
        with self.assertRaises(guard.DeployRefError):
            guard.evaluate_cloud_run_service(
                _healthy_cloud_run_service(),
                revision=None,
                ready=_healthy_ready_payload(self.EXPECTED),
                expected_tree_hash=self.EXPECTED,
            )
        with self.assertRaises(guard.DeployRefError):
            guard.evaluate_cloud_run_service(
                _healthy_cloud_run_service(),
                revision=_healthy_cloud_run_revision(
                    self.EXPECTED, name="blossom-upload-rust-00053-old"
                ),
                ready=_healthy_ready_payload(self.EXPECTED),
                expected_tree_hash=self.EXPECTED,
            )

    def test_cli_require_live_rejects_stale_baked_image_and_succeeds_when_live(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            service_file = Path(tmp) / "service.json"
            revision_file = Path(tmp) / "revision.json"
            ready_file = Path(tmp) / "ready.json"
            output_file = Path(tmp) / "github_output.txt"
            service_file.write_text(
                json.dumps(_healthy_cloud_run_service()), encoding="utf-8"
            )
            revision_file.write_text(
                json.dumps(_healthy_cloud_run_revision(self.EXPECTED)), encoding="utf-8"
            )
            ready_file.write_text(
                json.dumps(_healthy_ready_payload(self.EXPECTED)), encoding="utf-8"
            )
            code = guard.main(
                [
                    "check-cloud-run",
                    "--require-live",
                    "--expected-tree-hash",
                    self.EXPECTED,
                    "--service-json",
                    str(service_file),
                    "--revision-json",
                    str(revision_file),
                    "--ready-json",
                    str(ready_file),
                    "--github-output",
                    str(output_file),
                ]
            )
            self.assertEqual(code, 0)
            output = output_file.read_text(encoding="utf-8")
            self.assertIn("deploy=false\n", output)
            self.assertIn("reason=already_live\n", output)

            ready_file.write_text(
                json.dumps(_healthy_ready_payload(self.OTHER)), encoding="utf-8"
            )
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                stale_code = guard.main(
                    [
                        "check-cloud-run",
                        "--require-live",
                        "--expected-tree-hash",
                        self.EXPECTED,
                        "--service-json",
                        str(service_file),
                        "--revision-json",
                        str(revision_file),
                        "--ready-json",
                        str(ready_file),
                    ]
                )
            self.assertEqual(stale_code, 1)
            self.assertIn("reported upload_tree_sha", stderr.getvalue())

            # JSON null in --service-after-json must fail closed, never skip validation.
            null_after = Path(tmp) / "null_after.json"
            null_after.write_text("null", encoding="utf-8")
            ready_file.write_text(
                json.dumps(_healthy_ready_payload(self.EXPECTED)), encoding="utf-8"
            )
            stderr2 = io.StringIO()
            with redirect_stderr(stderr2):
                null_code = guard.main(
                    [
                        "check-cloud-run",
                        "--require-live",
                        "--expected-tree-hash",
                        self.EXPECTED,
                        "--service-json",
                        str(service_file),
                        "--service-after-json",
                        str(null_after),
                        "--revision-json",
                        str(revision_file),
                        "--ready-json",
                        str(ready_file),
                    ]
                )
            self.assertEqual(null_code, 1)
            self.assertIn("must be a JSON object", stderr2.getvalue())


class CiWorkflowDeployRaceContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.workflow = WORKFLOW.read_text(encoding="utf-8")

    def test_top_level_concurrency_does_not_evict_dispatches(self) -> None:
        self.assertIn(
            "group: ${{ github.workflow }}-${{ github.event_name == 'pull_request' && github.ref || github.run_id }}",
            self.workflow,
        )

    def test_test_job_publishes_main_head_gate_without_blocking_manual_purge(self) -> None:
        test_job = _extract_job(self.workflow, "test")
        self.assertIn("outputs:", test_job)
        self.assertIn("is_main_head: ${{ steps.deploy-ref.outputs.should_deploy }}", test_job)
        self.assertIn(
            "inputs.publish_compute && !inputs.purge_cache",
            test_job,
        )
        self.assertIn(
            'python3 scripts/check_deploy_ref.py check --sha "$GITHUB_SHA" --ref refs/heads/main',
            test_job,
        )

    def test_all_deploy_and_purge_concurrency_groups_preserve_queue(self) -> None:
        expected = {
            "docker": "docker-publish",
            "deploy": "fastly-deploy",
            "purge-cache": "fastly-deploy",
            "deploy-process-blob": "deploy-process-blob",
        }
        for job_name, group in expected.items():
            with self.subTest(job=job_name):
                job = _extract_job(self.workflow, job_name)
                self.assertIn(f"group: {group}", job)
                self.assertIn("cancel-in-progress: false", job)
                self.assertIn("queue: max", job)

    def test_all_deploy_jobs_require_live_main_head_before_mutating(self) -> None:
        expected = {
            "docker": "uses: docker/build-push-action@v6",
            "deploy": "fastly compute publish",
            "deploy-process-blob": "gcloud run deploy process-blob",
        }
        for job_name, mutation_marker in expected.items():
            with self.subTest(job=job_name):
                job = _extract_job(self.workflow, job_name)
                self.assertIn("needs.test.outputs.is_main_head == 'true'", job)
                self.assertIn("id: deploy-ref", job)
                self.assertIn(
                    'python3 scripts/check_deploy_ref.py check --sha "$GITHUB_SHA" --ref refs/heads/main',
                    job,
                )
                self.assertLess(
                    job.index("scripts/check_deploy_ref.py check"),
                    job.index(mutation_marker),
                )
                self.assertIn("steps.deploy-ref.outputs.should_deploy == 'true'", job)

    def test_single_release_lock_covers_upload_and_fastly_without_always(self) -> None:
        self.assertNotIn("\n  deploy-upload:\n", self.workflow)
        deploy_job = _extract_job(self.workflow, "deploy")
        self.assertNotIn("always()", deploy_job)
        self.assertIn("id-token: write", deploy_job)
        self.assertIn("scripts/check_deploy_ref.py tree-hash", deploy_job)
        self.assertIn("--paths cloud-run-upload blossom-core", deploy_job)
        self.assertIn("gcloud run services describe blossom-upload-rust", deploy_job)
        self.assertIn("gcloud run revisions describe", deploy_job)
        self.assertIn("--ready-json", deploy_job)
        self.assertIn("--ready-http-status", deploy_job)
        self.assertIn("--service-after-json", deploy_job)
        self.assertIn("--connect-timeout 5 --max-time 15", deploy_job)
        self.assertIn("id: deploy-ref-upload", deploy_job)
        self.assertNotIn("Fail loudly on partial release", deploy_job)
        self.assertIn("FASTLY_CLI_SHA256:", deploy_job)
        self.assertIn("sha256sum -c -", deploy_job)
        self.assertIn("UPLOAD_TREE_SHA: ${{ steps.upload-tree.outputs.tree_hash }}", deploy_job)
        self.assertIn('PRESERVE_IAM_POLICY: "true"', deploy_job)
        self.assertIn("id: deploy-ref-final", deploy_job)
        self.assertLess(
            deploy_job.index("name: Verify required outer VCL is active"),
            deploy_job.index("name: Install Fastly CLI"),
        )
        self.assertLess(
            deploy_job.index("name: Install Fastly CLI"),
            deploy_job.index("id: deploy-ref-upload"),
        )
        self.assertLess(
            deploy_job.index("id: deploy-ref-upload"),
            deploy_job.index("run: ./deploy.sh"),
        )
        self.assertLess(
            deploy_job.index("run: ./deploy.sh"),
            deploy_job.index("name: Verify deployed upload revision is serving 100% traffic"),
        )
        self.assertLess(
            deploy_job.index(
                "name: Verify serving upload revision and batch cleanup contract before publish"
            ),
            deploy_job.index("id: deploy-ref-final"),
        )
        self.assertLess(
            deploy_job.index("id: deploy-ref-final"),
            deploy_job.index("fastly compute publish"),
        )


if __name__ == "__main__":
    unittest.main()
