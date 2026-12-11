"""Unit and workflow contract tests for scripts/check_deploy_ref.py."""

from __future__ import annotations

import io
from contextlib import redirect_stderr, redirect_stdout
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
        sha1 = _commit_file(work, "src/lib.rs", "// v1\n", "initial")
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
            sha2 = _commit_file(work, "src/lib.rs", "// v2\n", "second")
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

    def test_path_scoped_allows_ancestor_when_newer_commits_do_not_touch_paths(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work, clone, _sha1 = self._make_origin_and_clone(tmp)
            sha_upload = _commit_file(
                work, "cloud-run-upload/src/main.rs", "// upload v1\n", "upload change"
            )
            _git(work, "push", "origin", "main")
            _git(clone, "fetch", "origin", "main")
            _git(clone, "checkout", sha_upload)

            sha_edge = _commit_file(work, "src/storage.rs", "// edge fix\n", "edge fix")
            _git(work, "push", "origin", "main")

            decision = guard.check_deploy_ref(
                sha=sha_upload,
                paths=("cloud-run-upload", "blossom-core"),
                cwd=clone,
                attempts=1,
                backoff_seconds=0,
            )
            self.assertTrue(decision.should_deploy)
            self.assertEqual(decision.remote_head, sha_edge)
            self.assertEqual(decision.reason, "no_newer_path_changes")

    def test_path_scoped_skips_when_newer_commit_touches_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work, clone, _sha1 = self._make_origin_and_clone(tmp)
            sha_upload1 = _commit_file(
                work, "cloud-run-upload/src/main.rs", "// upload v1\n", "upload v1"
            )
            _git(work, "push", "origin", "main")
            _git(clone, "fetch", "origin", "main")
            _git(clone, "checkout", sha_upload1)

            sha_upload2 = _commit_file(
                work, "blossom-core/src/lib.rs", "// core v2\n", "core v2"
            )
            _git(work, "push", "origin", "main")

            decision = guard.check_deploy_ref(
                sha=sha_upload1,
                paths=("cloud-run-upload", "blossom-core"),
                cwd=clone,
                attempts=1,
                backoff_seconds=0,
            )
            self.assertFalse(decision.should_deploy)
            self.assertEqual(decision.remote_head, sha_upload2)
            self.assertEqual(decision.reason, "superseded_by_newer_path_changes")

    def test_path_scoped_unshallows_shallow_clone(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work, clone, sha1 = self._make_origin_and_clone(tmp, shallow=True)
            self.assertEqual(
                _git(clone, "rev-parse", "--is-shallow-repository"), "true"
            )
            _commit_file(work, "README.md", "doc1\n", "doc1")
            sha3 = _commit_file(work, "README.md", "doc2\n", "doc2")
            _git(work, "push", "origin", "main")

            decision = guard.check_deploy_ref(
                sha=sha1,
                paths=("cloud-run-upload", "blossom-core"),
                cwd=clone,
                attempts=1,
                backoff_seconds=0,
            )
            self.assertTrue(decision.should_deploy)
            self.assertEqual(decision.remote_head, sha3)
            self.assertEqual(decision.reason, "no_newer_path_changes")

    def test_path_scoped_skips_non_ancestor_commit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work, clone, sha1 = self._make_origin_and_clone(tmp)
            _git(work, "checkout", "-b", "side")
            side_sha = _commit_file(
                work, "cloud-run-upload/src/main.rs", "// side\n", "side branch"
            )
            _git(work, "push", "origin", "side")
            _git(clone, "fetch", "origin", "side")
            _git(clone, "checkout", side_sha)

            _git(work, "checkout", "main")
            main_sha = _commit_file(work, "src/lib.rs", "// main v2\n", "main v2")
            _git(work, "push", "origin", "main")

            decision = guard.check_deploy_ref(
                sha=side_sha,
                paths=("cloud-run-upload", "blossom-core"),
                cwd=clone,
                attempts=1,
                backoff_seconds=0,
            )
            self.assertFalse(decision.should_deploy)
            self.assertEqual(decision.remote_head, main_sha)
            self.assertEqual(decision.reason, "not_ancestor_of_remote_head")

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

    def test_cli_writes_github_output_and_notice_on_superseded_commit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work, clone, sha1 = self._make_origin_and_clone(tmp)
            sha2 = _commit_file(work, "src/lib.rs", "// v2\n", "second")
            _git(work, "push", "origin", "main")

            output_file = Path(tmp) / "github_output.txt"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts" / "check_deploy_ref.py"),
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
            code = guard.main(["--sha", "bad"])
        self.assertEqual(code, 1)
        self.assertIn("::error::invalid candidate SHA", stderr.getvalue())


class CiWorkflowDeployRaceContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.workflow = WORKFLOW.read_text(encoding="utf-8")

    def test_test_job_publishes_deploy_gate_outputs(self) -> None:
        test_job = _extract_job(self.workflow, "test")
        self.assertIn("outputs:", test_job)
        self.assertIn("is_main_head: ${{ steps.deploy-ref.outputs.should_deploy }}", test_job)
        self.assertIn(
            "upload_deploy_needed: ${{ steps.upload-deploy-ref.outputs.should_deploy }}",
            test_job,
        )
        self.assertIn("fetch-depth: 0", test_job)
        self.assertIn(
            'python3 scripts/check_deploy_ref.py --sha "$GITHUB_SHA" --ref refs/heads/main',
            test_job,
        )
        self.assertIn("--paths cloud-run-upload blossom-core", test_job)

    def test_main_head_deploy_jobs_are_serialized_and_double_checked(self) -> None:
        expected = {
            "docker": ("docker-publish", "uses: docker/build-push-action@v6"),
            "deploy": ("fastly-deploy", "fastly compute publish"),
            "deploy-process-blob": ("deploy-process-blob", "gcloud run deploy process-blob"),
        }
        for job_name, (group, mutation_marker) in expected.items():
            with self.subTest(job=job_name):
                job = _extract_job(self.workflow, job_name)
                self.assertIn("needs.test.outputs.is_main_head == 'true'", job)
                self.assertIn(f"group: {group}", job)
                self.assertIn("cancel-in-progress: false", job)
                self.assertIn("id: deploy-ref", job)
                self.assertIn(
                    'python3 scripts/check_deploy_ref.py --sha "$GITHUB_SHA" --ref refs/heads/main',
                    job,
                )
                self.assertLess(
                    job.index("scripts/check_deploy_ref.py"),
                    job.index(mutation_marker),
                )
                self.assertIn("steps.deploy-ref.outputs.should_deploy == 'true'", job)

    def test_deploy_upload_is_serialized_and_path_scoped(self) -> None:
        job = _extract_job(self.workflow, "deploy-upload")
        self.assertIn("needs.test.outputs.upload_deploy_needed == 'true'", job)
        self.assertIn("group: deploy-upload", job)
        self.assertIn("cancel-in-progress: false", job)
        self.assertIn("fetch-depth: 0", job)
        self.assertIn("scripts/check_deploy_ref.py", job)
        self.assertIn("--paths cloud-run-upload blossom-core", job)
        self.assertLess(
            job.index("scripts/check_deploy_ref.py"),
            job.index("./deploy.sh"),
        )
        self.assertIn(
            "steps.upload-changes.outputs.deploy == 'true' && steps.deploy-ref.outputs.should_deploy == 'true'",
            job,
        )

    def test_fastly_deploy_accepts_skipped_upload_job_only_with_success(self) -> None:
        deploy_job = _extract_job(self.workflow, "deploy")
        self.assertIn(
            "(needs.deploy-upload.result == 'success' || needs.deploy-upload.result == 'skipped')",
            deploy_job,
        )


if __name__ == "__main__":
    unittest.main()
