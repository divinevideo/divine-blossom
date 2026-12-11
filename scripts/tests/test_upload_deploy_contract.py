"""Safety contracts for the upload-service Cloud Run deployment."""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
DEPLOY_SCRIPT = ROOT / "cloud-run-upload/deploy.sh"


class UploadDeployContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.script = DEPLOY_SCRIPT.read_text(encoding="utf-8")

    def test_build_context_contains_only_worker_and_shared_sources(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            subprocess.run(["bash", str(DEPLOY_SCRIPT.with_name("prepare-build-context.sh")), directory], check=True)
            staged = Path(directory)
            self.assertEqual({p.name for p in staged.iterdir()},
                             {"Cargo.toml", "Cargo.lock", "Dockerfile", "src", "blossom-core"})
            self.assertEqual((staged / "src/bunny_worker.rs").read_bytes(),
                             (ROOT / "cloud-run-upload/src/bunny_worker.rs").read_bytes())
            self.assertEqual((staged / "blossom-core/src/bunny_worker.rs").read_bytes(),
                             (ROOT / "blossom-core/src/bunny_worker.rs").read_bytes())
            self.assertIn("COPY blossom-core /blossom-core", (staged / "Dockerfile").read_text())
            self.assertIn("COPY upload-tree-sha.tx[t] /app/", (staged / "Dockerfile").read_text())
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        self.assertIn("--paths cloud-run-upload blossom-core", workflow)
        self.assertIn('and .bunny_pilot_worker == "verified-v2"', workflow)
        self.assertIn('--source "${BUILD_CONTEXT}"', self.script)

    def test_deploy_owns_the_cleanup_bucket_configuration(self) -> None:
        self.assertIn('GCS_BUCKET="${GCS_BUCKET:-divine-blossom-media}"', self.script)
        self.assertIn("GCS_BUCKET=${GCS_BUCKET}", self.script)
        self.assertIn("--update-env-vars", self.script)
        self.assertNotIn("--set-env-vars", self.script)

    def test_production_deploy_rejects_a_different_bucket(self) -> None:
        self.assertIn('PRODUCTION_PROJECT_ID="rich-compiler-479518-d2"', self.script)
        self.assertIn('PRODUCTION_SERVICE_NAME="blossom-upload-rust"', self.script)
        self.assertIn('PRODUCTION_GCS_BUCKET="divine-blossom-media"', self.script)
        self.assertIn("Refusing production deploy: GCS_BUCKET must be", self.script)

    def test_deploy_preserves_unmanaged_secrets(self) -> None:
        self.assertIn("--update-secrets", self.script)
        self.assertNotIn("--set-secrets", self.script)

    def test_production_deploy_inherits_omitted_derivative_settings(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            gcloud = Path(directory) / "gcloud"
            gcloud.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n', encoding="utf-8")
            gcloud.chmod(0o755)
            env = dict(os.environ)
            for binding in ("TRANSCODER_URL", "TRANSCRIBER_URL", "TRANSCODE_QUEUE",
                            "TRANSCODE_QUEUE_INVOKER_SA"):
                env.pop(binding, None)
            env.update(
                PATH=f"{directory}:{env['PATH']}",
                PROJECT_ID="rich-compiler-479518-d2",
                SERVICE_NAME="blossom-upload-rust",
                GCS_BUCKET="divine-blossom-media",
                TRANSCODE_QUEUE="",
            )
            result = subprocess.run(
                ["bash", str(DEPLOY_SCRIPT)], text=True, capture_output=True, env=env, check=True,
            )
            env_update = result.stdout.split("--update-env-vars\n", 1)[1].splitlines()[0]
            self.assertIn(",TRANSCODE_QUEUE=", env_update)
            self.assertNotIn("TRANSCODER_URL=", env_update)
            self.assertNotIn("TRANSCRIBER_URL=", env_update)
            self.assertNotIn("TRANSCODE_QUEUE_INVOKER_SA=", env_update)
            self.assertIn(",UPLOAD_TREE_SHA=,", f"{env_update},")

    def test_deploy_sets_or_clears_upload_tree_sha_revision_env(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            gcloud = Path(directory) / "gcloud"
            gcloud.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n', encoding="utf-8")
            gcloud.chmod(0o755)
            base_env = dict(os.environ)
            base_env.update(
                PATH=f"{directory}:{base_env['PATH']}",
                PROJECT_ID="rich-compiler-479518-d2",
                SERVICE_NAME="blossom-upload-rust",
                GCS_BUCKET="divine-blossom-media",
            )

            # Manual deploy (no UPLOAD_TREE_SHA) succeeds and clears revision env.
            manual_env = dict(base_env)
            manual_env.pop("UPLOAD_TREE_SHA", None)
            manual_result = subprocess.run(
                ["bash", str(DEPLOY_SCRIPT)], text=True, capture_output=True, env=manual_env, check=True,
            )
            manual_update = manual_result.stdout.split("--update-env-vars\n", 1)[1].splitlines()[0]
            self.assertIn(",UPLOAD_TREE_SHA=,", f"{manual_update},")

            # Malformed or stale/arbitrary UPLOAD_TREE_SHA is rejected.
            bad_env = dict(base_env, UPLOAD_TREE_SHA="INVALID,VALUE")
            bad_result = subprocess.run(
                ["bash", str(DEPLOY_SCRIPT)], text=True, capture_output=True, env=bad_env, check=False,
            )
            self.assertNotEqual(bad_result.returncode, 0)
            self.assertIn("invalid UPLOAD_TREE_SHA", bad_result.stderr)

            stale_env = dict(base_env, UPLOAD_TREE_SHA="0123456789abcdef0123456789abcdef")
            stale_result = subprocess.run(
                ["bash", str(DEPLOY_SCRIPT)], text=True, capture_output=True, env=stale_env, check=False,
            )
            self.assertNotEqual(stale_result.returncode, 0)
            self.assertIn("Refusing deploy:", stale_result.stderr)

            # Clean Git checkout with the exact matching tree hash succeeds.
            clean_repo = Path(directory) / "repo"
            subprocess.run(
                ["git", "init", "-b", "main", str(clean_repo)],
                check=True,
                capture_output=True,
                text=True,
            )
            subprocess.run(["git", "-C", str(clean_repo), "config", "user.name", "Test"], check=True)
            subprocess.run(["git", "-C", str(clean_repo), "config", "user.email", "t@example.invalid"], check=True)
            for rel in (
                "cloud-run-upload/deploy.sh",
                "cloud-run-upload/prepare-build-context.sh",
                "cloud-run-upload/Cargo.toml",
                "cloud-run-upload/Cargo.lock",
                "cloud-run-upload/Dockerfile",
                "cloud-run-upload/src/main.rs",
                "blossom-core/Cargo.toml",
                "blossom-core/src/lib.rs",
                "scripts/check_deploy_ref.py",
            ):
                dst = clean_repo / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes((ROOT / rel).read_bytes())
                dst.chmod((ROOT / rel).stat().st_mode)
            subprocess.run(["git", "-C", str(clean_repo), "add", "."], check=True)
            subprocess.run(["git", "-C", str(clean_repo), "commit", "-m", "seed"], check=True, capture_output=True)
            head_sha = subprocess.run(
                ["git", "-C", str(clean_repo), "rev-parse", "HEAD"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
            exact_hash = subprocess.run(
                [
                    "python3",
                    str(clean_repo / "scripts/check_deploy_ref.py"),
                    "tree-hash",
                    "--sha",
                    head_sha,
                    "--paths",
                    "cloud-run-upload",
                    "blossom-core",
                ],
                cwd=str(clean_repo),
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
            ci_env = dict(base_env, UPLOAD_TREE_SHA=exact_hash)
            ci_result = subprocess.run(
                ["bash", str(clean_repo / "cloud-run-upload/deploy.sh")],
                text=True,
                capture_output=True,
                env=ci_env,
                check=True,
            )
            ci_update = ci_result.stdout.split("--update-env-vars\n", 1)[1].splitlines()[0]
            self.assertIn(f",UPLOAD_TREE_SHA={exact_hash}", ci_update)


if __name__ == "__main__":
    unittest.main()
