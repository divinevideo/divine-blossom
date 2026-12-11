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
) -> dict:
    return {
        "metadata": {
            "generation": generation,
            "labels": {"cloud.googleapis.com/location": "us-central1"},
        },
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

    def test_skips_deploy_when_generation_ready_traffic_and_revision_env_match(self) -> None:
        decision = guard.evaluate_cloud_run_service(
            _healthy_cloud_run_service(),
            revision=_healthy_cloud_run_revision(self.EXPECTED),
            expected_tree_hash=self.EXPECTED,
        )
        self.assertFalse(decision.should_deploy)
        self.assertEqual(decision.reason, "already_live")
        self.assertEqual(decision.live_tree_hash, self.EXPECTED)
        self.assertEqual(decision.serving_revision, "blossom-upload-rust-00054-abc")

    def test_deploys_when_observed_generation_lags_metadata_generation(self) -> None:
        decision = guard.evaluate_cloud_run_service(
            _healthy_cloud_run_service(generation=60, observed_generation=59),
            revision=_healthy_cloud_run_revision(self.EXPECTED),
            expected_tree_hash=self.EXPECTED,
        )
        self.assertTrue(decision.should_deploy)
        self.assertEqual(decision.reason, "generation_not_observed")

    def test_deploys_when_revision_env_missing_cleared_or_mismatched(self) -> None:
        for live_env in (None, "", self.OTHER):
            with self.subTest(live_env=live_env):
                decision = guard.evaluate_cloud_run_service(
                    _healthy_cloud_run_service(),
                    revision=_healthy_cloud_run_revision(live_env),
                    expected_tree_hash=self.EXPECTED,
                )
                self.assertTrue(decision.should_deploy)
                self.assertEqual(decision.reason, "tree_hash_mismatch")

    def test_deploys_when_latest_created_revision_not_ready(self) -> None:
        decision = guard.evaluate_cloud_run_service(
            _healthy_cloud_run_service(created_rev="blossom-upload-rust-00055-bad"),
            revision=_healthy_cloud_run_revision(self.EXPECTED),
            expected_tree_hash=self.EXPECTED,
        )
        self.assertTrue(decision.should_deploy)
        self.assertEqual(decision.reason, "latest_revision_not_ready")

    def test_deploys_when_ready_condition_false(self) -> None:
        service = _healthy_cloud_run_service()
        service["status"]["conditions"] = [{"type": "Ready", "status": "False"}]
        decision = guard.evaluate_cloud_run_service(
            service,
            revision=_healthy_cloud_run_revision(self.EXPECTED),
            expected_tree_hash=self.EXPECTED,
        )
        self.assertTrue(decision.should_deploy)
        self.assertEqual(decision.reason, "service_not_ready")

    def test_deploys_when_traffic_pinned_to_older_revision(self) -> None:
        service = _healthy_cloud_run_service()
        service["status"]["traffic"] = [
            {"revisionName": "blossom-upload-rust-00053-old", "percent": 100}
        ]
        decision = guard.evaluate_cloud_run_service(
            service,
            revision=_healthy_cloud_run_revision(self.EXPECTED),
            expected_tree_hash=self.EXPECTED,
        )
        self.assertTrue(decision.should_deploy)
        self.assertEqual(decision.reason, "traffic_not_on_latest_ready")

    def test_fails_closed_when_revision_payload_missing_or_mismatched(self) -> None:
        with self.assertRaises(guard.DeployRefError):
            guard.evaluate_cloud_run_service(
                _healthy_cloud_run_service(),
                revision=None,
                expected_tree_hash=self.EXPECTED,
            )
        with self.assertRaises(guard.DeployRefError):
            guard.evaluate_cloud_run_service(
                _healthy_cloud_run_service(),
                revision=_healthy_cloud_run_revision(
                    self.EXPECTED, name="blossom-upload-rust-00053-old"
                ),
                expected_tree_hash=self.EXPECTED,
            )

    def test_cli_require_live_fails_on_pinned_traffic_and_succeeds_when_live(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            service_file = Path(tmp) / "service.json"
            revision_file = Path(tmp) / "revision.json"
            output_file = Path(tmp) / "github_output.txt"
            service_file.write_text(
                json.dumps(_healthy_cloud_run_service()), encoding="utf-8"
            )
            revision_file.write_text(
                json.dumps(_healthy_cloud_run_revision(self.EXPECTED)), encoding="utf-8"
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
                    "--github-output",
                    str(output_file),
                ]
            )
            self.assertEqual(code, 0)
            output = output_file.read_text(encoding="utf-8")
            self.assertIn("deploy=false\n", output)
            self.assertIn("reason=already_live\n", output)

            pinned = _healthy_cloud_run_service()
            pinned["status"]["traffic"] = [
                {"revisionName": "blossom-upload-rust-00053-old", "percent": 100}
            ]
            service_file.write_text(json.dumps(pinned), encoding="utf-8")
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                pin_code = guard.main(
                    [
                        "check-cloud-run",
                        "--require-live",
                        "--expected-tree-hash",
                        self.EXPECTED,
                        "--service-json",
                        str(service_file),
                        "--revision-json",
                        str(revision_file),
                    ]
                )
            self.assertEqual(pin_code, 1)
            self.assertIn("::error::Cloud Run traffic is not 100%", stderr.getvalue())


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
            "deploy-upload": "deploy-upload",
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
            "deploy-upload": "run: ./deploy.sh",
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

    def test_upload_reconciliation_and_fastly_publish_boundary_verification(self) -> None:
        upload_job = _extract_job(self.workflow, "deploy-upload")
        self.assertIn("inputs.publish_compute && !inputs.purge_cache", upload_job)
        self.assertIn("scripts/check_deploy_ref.py tree-hash", upload_job)
        self.assertIn("--paths cloud-run-upload blossom-core", upload_job)
        self.assertIn("gcloud run services describe blossom-upload-rust", upload_job)
        self.assertIn("gcloud run revisions describe", upload_job)
        self.assertIn("scripts/check_deploy_ref.py check-cloud-run", upload_job)
        self.assertIn("--require-live", upload_job)
        self.assertIn("UPLOAD_TREE_SHA: ${{ steps.upload-tree.outputs.tree_hash }}", upload_job)
        self.assertLess(
            upload_job.index("run: ./deploy.sh"),
            upload_job.index("--require-live"),
        )

        deploy_job = _extract_job(self.workflow, "deploy")
        self.assertIn("id-token: write", deploy_job)
        self.assertIn("needs.deploy-upload.result == 'success'", deploy_job)
        self.assertNotIn("needs.deploy-upload.result == 'skipped'", deploy_job)
        self.assertIn("id: deploy-ref-final", deploy_job)
        self.assertIn("--require-live", deploy_job)
        self.assertLess(
            deploy_job.index("id: deploy-ref-final"),
            deploy_job.index("fastly compute publish"),
        )
        self.assertLess(
            deploy_job.index("--require-live"),
            deploy_job.index("fastly compute publish"),
        )


if __name__ == "__main__":
    unittest.main()
