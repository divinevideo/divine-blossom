#!/usr/bin/env python3
"""Guard CI deploys against out-of-order execution and stale service state.

Subcommands:
- ``check``: verify that a candidate commit SHA is still the live tip of the
  target remote branch (fails closed on remote/git errors).
- ``tree-hash``: compute a deterministic 32-char lowercase hex SHA-256 digest
  over the Git tree OIDs of one or more repository paths at a commit SHA.
- ``check-cloud-run``: inspect ``gcloud run services describe --format=json``,
  the serving revision's ``gcloud run revisions describe --format=json``, and
  the live ``/delete-blobs/ready`` JSON response to verify whether the live
  service is reconciled, Ready, serving 100% traffic from
  ``latestReadyRevisionName``, and running a built image whose baked
  ``upload_tree_sha`` and revision ``UPLOAD_TREE_SHA`` env var both match the
  expected tree hash. Fails closed on active traffic pins/splits or
  in-progress Cloud Run generation reconciliation.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from typing import Any, Callable, NamedTuple, Sequence


HEX_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
TREE_HASH_RE = re.compile(r"^[0-9a-f]{32}$")
DEFAULT_ATTEMPTS = 3
DEFAULT_BACKOFF_SECONDS = 2.0
DEFAULT_GIT_TIMEOUT_SECONDS = 30.0
DEFAULT_REVISION_ENV_VAR = "UPLOAD_TREE_SHA"


class DeployRefError(RuntimeError):
    """Raised when live git or Cloud Run state cannot be verified safely."""


class DeployRefDecision(NamedTuple):
    should_deploy: bool
    remote_head: str
    reason: str
    message: str


class CloudRunDecision(NamedTuple):
    should_deploy: bool
    live_tree_hash: str
    serving_revision: str
    reason: str
    message: str


def _validate_sha(value: str, label: str) -> str:
    normalized = value.strip().lower()
    if not HEX_SHA_RE.fullmatch(normalized):
        raise DeployRefError(f"invalid {label} SHA: {value!r}")
    return normalized


def _validate_tree_hash(value: str, label: str = "tree hash") -> str:
    normalized = value.strip().lower()
    if not TREE_HASH_RE.fullmatch(normalized):
        raise DeployRefError(f"invalid {label}: {value!r}")
    return normalized


def _validate_git_arg(value: str, label: str) -> str:
    if not value or value.startswith("-") or any(ch.isspace() for ch in value):
        raise DeployRefError(f"invalid {label}: {value!r}")
    return value


def _run_git(
    args: Sequence[str],
    *,
    cwd: Path | None = None,
    check: bool = True,
    timeout_seconds: float = DEFAULT_GIT_TIMEOUT_SECONDS,
) -> subprocess.CompletedProcess[str]:
    try:
        result = subprocess.run(
            ["git", *args],
            cwd=str(cwd) if cwd is not None else None,
            text=True,
            capture_output=True,
            check=False,
            timeout=timeout_seconds,
        )
    except subprocess.TimeoutExpired as exc:
        raise DeployRefError(
            f"git {' '.join(args)} timed out after {timeout_seconds}s"
        ) from exc
    if check and result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip() or f"exit {result.returncode}"
        raise DeployRefError(f"git {' '.join(args)} failed: {detail}")
    return result


def _run_git_with_retries(
    args: Sequence[str],
    *,
    cwd: Path | None = None,
    attempts: int = DEFAULT_ATTEMPTS,
    backoff_seconds: float = DEFAULT_BACKOFF_SECONDS,
    sleep: Callable[[float], None] = time.sleep,
) -> subprocess.CompletedProcess[str]:
    if attempts < 1:
        raise ValueError("attempts must be >= 1")
    last_error: DeployRefError | None = None
    for attempt in range(1, attempts + 1):
        try:
            return _run_git(args, cwd=cwd, check=True)
        except DeployRefError as exc:
            last_error = exc
            if attempt < attempts and backoff_seconds > 0:
                sleep(backoff_seconds * attempt)
    assert last_error is not None
    raise last_error


def resolve_remote_head(
    *,
    remote: str,
    ref: str,
    cwd: Path | None = None,
    attempts: int = DEFAULT_ATTEMPTS,
    backoff_seconds: float = DEFAULT_BACKOFF_SECONDS,
    sleep: Callable[[float], None] = time.sleep,
) -> str:
    remote = _validate_git_arg(remote, "remote")
    ref = _validate_git_arg(ref, "ref")
    result = _run_git_with_retries(
        ["ls-remote", "--exit-code", remote, ref],
        cwd=cwd,
        attempts=attempts,
        backoff_seconds=backoff_seconds,
        sleep=sleep,
    )
    matches: list[str] = []
    for raw_line in result.stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split("\t")
        if len(parts) == 2 and parts[1] == ref:
            matches.append(parts[0])
    if len(matches) != 1:
        raise DeployRefError(
            f"expected exactly 1 match for {ref} on {remote}, got {len(matches)}"
        )
    return _validate_sha(matches[0], f"{remote} {ref}")


def check_deploy_ref(
    *,
    sha: str,
    ref: str = "refs/heads/main",
    remote: str = "origin",
    cwd: Path | None = None,
    attempts: int = DEFAULT_ATTEMPTS,
    backoff_seconds: float = DEFAULT_BACKOFF_SECONDS,
    sleep: Callable[[float], None] = time.sleep,
) -> DeployRefDecision:
    normalized_sha = _validate_sha(sha, "candidate")
    remote_head = resolve_remote_head(
        remote=remote,
        ref=ref,
        cwd=cwd,
        attempts=attempts,
        backoff_seconds=backoff_seconds,
        sleep=sleep,
    )

    if normalized_sha == remote_head:
        return DeployRefDecision(
            should_deploy=True,
            remote_head=remote_head,
            reason="matches_remote_head",
            message=f"Commit {normalized_sha} matches {ref}; proceeding with deploy.",
        )

    return DeployRefDecision(
        should_deploy=False,
        remote_head=remote_head,
        reason="superseded_by_remote_head",
        message=(
            f"Skipping deploy: commit {normalized_sha} is superseded by "
            f"{ref} at {remote_head}."
        ),
    )


def compute_tree_hash(
    *,
    sha: str,
    paths: Sequence[str],
    cwd: Path | None = None,
) -> str:
    normalized_sha = _validate_sha(sha, "candidate")
    if not paths:
        raise DeployRefError("at least one path is required for tree-hash")

    canonical_paths: list[str] = []
    for raw_path in paths:
        cleaned = raw_path.strip().strip("/")
        if not cleaned or cleaned.startswith("-") or ":" in cleaned or "\n" in cleaned:
            raise DeployRefError(f"invalid path: {raw_path!r}")
        canonical_paths.append(cleaned)

    hasher = hashlib.sha256()
    for path in sorted(set(canonical_paths)):
        rev = _run_git(["rev-parse", "--verify", f"{normalized_sha}:{path}"], cwd=cwd)
        tree_oid = _validate_sha(rev.stdout, f"tree OID for {path}")
        hasher.update(f"{path}={tree_oid}\n".encode("utf-8"))
    return hasher.hexdigest()[:32]


def _condition_status(conditions: Any, cond_type: str) -> str:
    if not isinstance(conditions, list):
        return ""
    for cond in conditions:
        if isinstance(cond, dict) and cond.get("type") == cond_type:
            raw = cond.get("status")
            return raw.strip() if isinstance(raw, str) else ""
    return ""


def _ready_condition_status(conditions: Any) -> str:
    return _condition_status(conditions, "Ready")


def _check_404_platform_restriction(metadata: dict[str, Any], label: str) -> None:
    annotations = metadata.get("annotations")
    annotations_dict = annotations if isinstance(annotations, dict) else {}
    ingress = annotations_dict.get("run.googleapis.com/ingress")
    ingress_status = annotations_dict.get("run.googleapis.com/ingress-status")
    default_url_disabled = annotations_dict.get(
        "run.googleapis.com/default-url-disabled"
    )
    if (
        (isinstance(ingress, str) and ingress.strip() and ingress.strip() != "all")
        or (
            isinstance(ingress_status, str)
            and ingress_status.strip()
            and ingress_status.strip() != "all"
        )
        or (
            isinstance(default_url_disabled, str)
            and default_url_disabled.strip().lower() == "true"
        )
    ):
        raise DeployRefError(
            f"Cloud Run /delete-blobs/ready returned HTTP 404 while {label} ingress is "
            "restricted or the default URL is disabled; refusing to treat a "
            "platform access restriction as a missing route."
        )


REPAIRABLE_READY_HTTP_STATUSES = frozenset({404, 500, 502, 503, 504})


def _status_traffic_100_on_latest(status: dict[str, Any], latest_ready: str) -> bool:
    traffic = status.get("traffic")
    return isinstance(traffic, list) and any(
        isinstance(entry, dict)
        and entry.get("latestRevision") is True
        and entry.get("revisionName") == latest_ready
        and entry.get("percent") == 100
        for entry in traffic
    )


def _check_ready_revision_consistency(
    ready: dict[str, Any] | None, latest_ready: Any
) -> None:
    if ready is None:
        return
    if not isinstance(ready, dict):
        raise DeployRefError("Cloud Run readiness payload must be a JSON object")
    raw_ready_rev = ready.get("revision")
    if raw_ready_rev is None:
        return
    if not isinstance(raw_ready_rev, str):
        raise DeployRefError("Cloud Run readiness payload 'revision' must be a string")
    ready_rev = raw_ready_rev.strip()
    if not ready_rev:
        return
    expected_rev = latest_ready.strip() if isinstance(latest_ready, str) else ""
    if ready_rev != expected_rev:
        raise DeployRefError(
            f"Live /delete-blobs/ready responded from revision {ready_rev!r} "
            f"instead of expected serving revision {expected_rev or 'unset'!r}; "
            "refresh snapshots and retry."
        )


def _extract_revision_env(revision: dict[str, Any], env_var: str) -> str:
    spec = revision.get("spec")
    if not isinstance(spec, dict):
        return ""
    containers = spec.get("containers")
    if not isinstance(containers, list) or not containers:
        return ""
    first = containers[0]
    if not isinstance(first, dict):
        return ""
    env_entries = first.get("env")
    if not isinstance(env_entries, list):
        return ""
    for entry in env_entries:
        if isinstance(entry, dict) and entry.get("name") == env_var:
            raw = entry.get("value")
            return raw.strip().lower() if isinstance(raw, str) else ""
    return ""


def evaluate_cloud_run_service(
    service: dict[str, Any],
    *,
    expected_tree_hash: str,
    revision: dict[str, Any] | None = None,
    ready: dict[str, Any] | None = None,
    ready_http_status: int | None = None,
    service_after: dict[str, Any] | None = None,
    env_var: str = DEFAULT_REVISION_ENV_VAR,
) -> CloudRunDecision:
    expected = _validate_tree_hash(expected_tree_hash, "expected tree hash")
    if not isinstance(service, dict):
        raise DeployRefError("Cloud Run service payload must be a JSON object")

    metadata = service.get("metadata")
    spec = service.get("spec")
    status = service.get("status")
    if (
        not isinstance(metadata, dict)
        or not isinstance(spec, dict)
        or not isinstance(status, dict)
    ):
        raise DeployRefError(
            "Cloud Run service payload is missing metadata, spec, or status; "
            "refusing to deploy without complete service state."
        )

    if ready_http_status is not None and ready_http_status != 200:
        if ready_http_status not in REPAIRABLE_READY_HTTP_STATUSES:
            raise DeployRefError(
                f"Cloud Run /delete-blobs/ready probe returned HTTP {ready_http_status}; "
                "refusing to redeploy over an authentication, IAM policy, or unexpected HTTP error."
            )
        if ready_http_status == 404:
            _check_404_platform_restriction(metadata, "pre-probe")

    spec_traffic = spec.get("traffic")
    spec_routes_100_to_latest = isinstance(spec_traffic, list) and any(
        isinstance(entry, dict)
        and entry.get("latestRevision") is True
        and entry.get("percent") == 100
        for entry in spec_traffic
    )
    if not spec_routes_100_to_latest:
        raise DeployRefError(
            "Cloud Run spec.traffic does not route 100% to latestRevision; "
            "an operator traffic pin or split is active and gcloud run deploy will preserve it. "
            "Verify the intended revision and restore traffic with "
            "'gcloud run services update-traffic blossom-upload-rust --to-latest "
            "--project=rich-compiler-479518-d2 --region=us-central1' before retrying."
        )

    generation = metadata.get("generation")
    observed_generation = status.get("observedGeneration")
    if (
        not isinstance(generation, int)
        or isinstance(generation, bool)
        or generation <= 0
        or observed_generation != generation
    ):
        raise DeployRefError(
            f"Cloud Run status.observedGeneration ({observed_generation!r}) does not "
            f"match metadata.generation ({generation!r}); service is still reconciling. "
            "Wait for reconciliation to settle and retry."
        )

    ready_status = _ready_condition_status(status.get("conditions"))
    if ready_status not in ("True", "False"):
        raise DeployRefError(
            f"Cloud Run service Ready condition is {ready_status or 'missing'!r} (non-terminal); "
            "service is still reconciling. Wait for a terminal Ready state and retry."
        )
    config_ready = _condition_status(status.get("conditions"), "ConfigurationsReady")

    latest_ready = status.get("latestReadyRevisionName")
    latest_created = status.get("latestCreatedRevisionName")

    after_status: dict[str, Any] | None = None
    if service_after is not None:
        if not isinstance(service_after, dict):
            raise DeployRefError("post-probe Cloud Run service payload must be a JSON object")
        after_meta = service_after.get("metadata")
        after_spec = service_after.get("spec")
        after_status_raw = service_after.get("status")
        if (
            not isinstance(after_meta, dict)
            or not isinstance(after_spec, dict)
            or not isinstance(after_status_raw, dict)
        ):
            raise DeployRefError("post-probe Cloud Run service payload is incomplete")
        after_status = after_status_raw
        if ready_http_status == 404:
            _check_404_platform_restriction(after_meta, "post-probe")
        after_gen = after_meta.get("generation")
        after_obs = after_status.get("observedGeneration")
        after_ready_status = _ready_condition_status(after_status.get("conditions"))
        after_config_ready = _condition_status(
            after_status.get("conditions"), "ConfigurationsReady"
        )
        after_ready_rev = after_status.get("latestReadyRevisionName")
        after_created_rev = after_status.get("latestCreatedRevisionName")
        after_spec_traffic = after_spec.get("traffic")
        after_spec_ok = isinstance(after_spec_traffic, list) and any(
            isinstance(entry, dict)
            and entry.get("latestRevision") is True
            and entry.get("percent") == 100
            for entry in after_spec_traffic
        )
        if not after_spec_ok:
            raise DeployRefError(
                "Cloud Run spec.traffic changed during the readiness probe and no longer "
                "routes 100% to latestRevision; refresh snapshots and verify routing."
            )
        if (
            after_gen != generation
            or after_obs != generation
            or after_ready_status != ready_status
            or after_config_ready != config_ready
            or after_ready_rev != latest_ready
            or after_created_rev != latest_created
        ):
            raise DeployRefError(
                "Cloud Run service generation, Ready status, ConfigurationsReady status, "
                "or revisions changed during the readiness probe; refresh snapshots and retry."
            )

    if ready_status == "True":
        if (
            not isinstance(latest_ready, str)
            or not latest_ready.strip()
            or not isinstance(latest_created, str)
            or not latest_created.strip()
        ):
            raise DeployRefError(
                "Cloud Run service reports Ready=True without both latestReadyRevisionName "
                "and latestCreatedRevisionName; incomplete service state."
            )

    if isinstance(latest_ready, str) and latest_ready.strip():
        if not _status_traffic_100_on_latest(status, latest_ready):
            raise DeployRefError(
                f"Cloud Run status.traffic is not 100% on latestRevision ({latest_ready}); "
                "wait for traffic migration to settle or verify traffic routing with "
                "'gcloud run services update-traffic blossom-upload-rust --to-latest "
                "--project=rich-compiler-479518-d2 --region=us-central1' before retrying."
            )
        if after_status is not None and not _status_traffic_100_on_latest(
            after_status, latest_ready
        ):
            raise DeployRefError(
                "Cloud Run status.traffic changed during the readiness probe; "
                "refresh snapshots and retry."
            )
    elif after_status is not None and after_status.get("traffic") != status.get("traffic"):
        raise DeployRefError(
            "Cloud Run status.traffic changed during the readiness probe; "
            "refresh snapshots and retry."
        )

    _check_ready_revision_consistency(ready, latest_ready)

    if ready_status == "False":
        if config_ready != "False":
            raise DeployRefError(
                f"Cloud Run service Ready is False while ConfigurationsReady is "
                f"{config_ready or 'missing'!r}; refusing to redeploy over a non-configuration "
                "(e.g., routing/TLS) failure."
            )
        return CloudRunDecision(
            should_deploy=True,
            live_tree_hash="",
            serving_revision=latest_ready if isinstance(latest_ready, str) else "",
            reason="service_failed",
            message=(
                "Cloud Run service Ready and ConfigurationsReady are False "
                "(terminal configuration failure); deploy required."
            ),
        )

    assert isinstance(latest_ready, str) and isinstance(latest_created, str)

    if latest_created != latest_ready:
        return CloudRunDecision(
            should_deploy=True,
            live_tree_hash="",
            serving_revision=latest_ready,
            reason="latest_revision_not_ready",
            message=(
                f"Cloud Run latestCreatedRevisionName ({latest_created!r}) does not match "
                f"latestReadyRevisionName ({latest_ready!r}); deploy required."
            ),
        )

    if revision is None:
        raise DeployRefError(
            f"serving revision payload is required to verify {latest_ready}"
        )
    if not isinstance(revision, dict):
        raise DeployRefError("Cloud Run revision payload must be a JSON object")

    rev_meta = revision.get("metadata")
    rev_name = rev_meta.get("name") if isinstance(rev_meta, dict) else None
    if rev_name != latest_ready:
        raise DeployRefError(
            f"revision payload {rev_name!r} does not match serving revision {latest_ready!r}"
        )

    rev_status = revision.get("status")
    rev_ready_status = (
        _ready_condition_status(rev_status.get("conditions"))
        if isinstance(rev_status, dict)
        else ""
    )
    if rev_ready_status not in ("True", "False"):
        raise DeployRefError(
            f"Cloud Run revision {latest_ready} Ready condition is "
            f"{rev_ready_status or 'missing'!r} (non-terminal); wait for reconciliation and retry."
        )
    if rev_ready_status == "False":
        return CloudRunDecision(
            should_deploy=True,
            live_tree_hash="",
            serving_revision=latest_ready,
            reason="serving_revision_not_ready",
            message=f"Cloud Run revision {latest_ready} Ready condition is False; deploy required.",
        )

    live_hash = _extract_revision_env(revision, env_var)
    if live_hash != expected:
        return CloudRunDecision(
            should_deploy=True,
            live_tree_hash=live_hash,
            serving_revision=latest_ready,
            reason="tree_hash_mismatch",
            message=(
                f"Serving revision {latest_ready} {env_var} ({live_hash or 'unset'}) "
                f"differs from desired ({expected}); deploy required."
            ),
        )

    if ready_http_status is not None and ready_http_status != 200:
        raise DeployRefError(
            f"Serving revision {latest_ready} is Ready with {env_var}={live_hash}, "
            f"but /delete-blobs/ready returned HTTP {ready_http_status}; refusing to "
            "redeploy over an ambiguous upstream HTTP error."
        )

    if ready is None:
        raise DeployRefError(
            f"live readiness payload is required to verify {latest_ready} when HTTP status is 200"
        )

    raw_ready_rev = ready.get("revision")
    ready_rev = raw_ready_rev.strip() if isinstance(raw_ready_rev, str) else ""
    if ready_rev != latest_ready:
        raise DeployRefError(
            f"Live /delete-blobs/ready responded from revision {ready_rev or 'unset'!r} "
            f"instead of expected serving revision {latest_ready!r}; refresh snapshots and retry."
        )

    raw_baked = ready.get("upload_tree_sha")
    baked_hash = raw_baked.strip().lower() if isinstance(raw_baked, str) else ""
    if baked_hash != expected:
        return CloudRunDecision(
            should_deploy=True,
            live_tree_hash=baked_hash,
            serving_revision=latest_ready,
            reason="baked_image_hash_mismatch",
            message=(
                f"Live /delete-blobs/ready from {latest_ready} reported upload_tree_sha "
                f"({baked_hash or 'unset'}) != desired ({expected}); deploy required."
            ),
        )

    return CloudRunDecision(
        should_deploy=False,
        live_tree_hash=baked_hash,
        serving_revision=latest_ready,
        reason="already_live",
        message=(
            f"Cloud Run revision {latest_ready} (generation {generation}) is Ready "
            f"with 100% traffic, {env_var}={live_hash}, and baked upload_tree_sha={baked_hash}."
        ),
    )


def _write_outputs(path: Path, values: dict[str, str]) -> None:
    with path.open("a", encoding="utf-8") as handle:
        for key, value in values.items():
            handle.write(f"{key}={value}\n")


def _load_json(path_arg: str, label: str) -> Any:
    if path_arg == "-":
        raw = sys.stdin.read()
    else:
        raw = Path(path_arg).read_text(encoding="utf-8")
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise DeployRefError(f"invalid {label} JSON: {exc}") from exc


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Guard CI deploys against out-of-order execution and stale service state."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    check_parser = subparsers.add_parser(
        "check",
        help="Verify that a candidate commit SHA is still the live remote branch head.",
    )
    check_parser.add_argument(
        "--sha",
        default=os.environ.get("GITHUB_SHA", ""),
        help="Candidate 40-character commit SHA (defaults to $GITHUB_SHA).",
    )
    check_parser.add_argument(
        "--ref",
        default="refs/heads/main",
        help="Remote ref to compare against (default: refs/heads/main).",
    )
    check_parser.add_argument(
        "--remote",
        default="origin",
        help="Git remote name (default: origin).",
    )
    check_parser.add_argument(
        "--github-output",
        default=os.environ.get("GITHUB_OUTPUT", ""),
        help="Path to write GitHub Actions step outputs (defaults to $GITHUB_OUTPUT).",
    )

    tree_parser = subparsers.add_parser(
        "tree-hash",
        help="Compute a deterministic build-input tree hash for one or more repo paths.",
    )
    tree_parser.add_argument(
        "--sha",
        default=os.environ.get("GITHUB_SHA", ""),
        help="Commit SHA to hash (defaults to $GITHUB_SHA).",
    )
    tree_parser.add_argument(
        "--paths",
        nargs="+",
        required=True,
        help="Repository paths whose Git tree OIDs define the build inputs.",
    )
    tree_parser.add_argument(
        "--github-output",
        default=os.environ.get("GITHUB_OUTPUT", ""),
        help="Path to write GitHub Actions step outputs (defaults to $GITHUB_OUTPUT).",
    )

    cr_parser = subparsers.add_parser(
        "check-cloud-run",
        help="Verify whether a Cloud Run service and its serving revision match a tree hash.",
    )
    cr_parser.add_argument(
        "--expected-tree-hash",
        required=True,
        help="Desired 32-char lowercase hex tree hash.",
    )
    cr_parser.add_argument(
        "--env-var",
        default=DEFAULT_REVISION_ENV_VAR,
        help=f"Immutable revision env var holding the tree hash (default: {DEFAULT_REVISION_ENV_VAR}).",
    )
    cr_parser.add_argument(
        "--service-json",
        default="-",
        help="Path to `gcloud run services describe --format=json` output, or '-' for stdin.",
    )
    cr_parser.add_argument(
        "--service-after-json",
        default="",
        help="Optional post-probe `gcloud run services describe --format=json` output to verify generation and routing stability.",
    )
    cr_parser.add_argument(
        "--revision-json",
        default="",
        help="Path to `gcloud run revisions describe --format=json` output for latestReadyRevisionName.",
    )
    cr_parser.add_argument(
        "--ready-json",
        default="",
        help="Path to live `/delete-blobs/ready` JSON response verifying the built image hash.",
    )
    cr_parser.add_argument(
        "--ready-http-status",
        type=int,
        default=None,
        help="HTTP status code returned by `/delete-blobs/ready` (fails closed on 401/403 or other non-repairable statuses).",
    )
    cr_parser.add_argument(
        "--require-live",
        action="store_true",
        help="Exit non-zero if the expected tree hash is not actively serving 100%% traffic.",
    )
    cr_parser.add_argument(
        "--github-output",
        default=os.environ.get("GITHUB_OUTPUT", ""),
        help="Path to write GitHub Actions step outputs (defaults to $GITHUB_OUTPUT).",
    )

    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        if args.command == "check":
            decision = check_deploy_ref(
                sha=args.sha,
                ref=args.ref,
                remote=args.remote,
            )
            if args.github_output:
                _write_outputs(
                    Path(args.github_output),
                    {
                        "should_deploy": "true" if decision.should_deploy else "false",
                        "remote_head": decision.remote_head,
                        "reason": decision.reason,
                    },
                )
            if decision.should_deploy:
                print(decision.message)
            else:
                print(f"::notice::{decision.message}")
            return 0

        if args.command == "tree-hash":
            digest = compute_tree_hash(sha=args.sha, paths=args.paths)
            if args.github_output:
                _write_outputs(Path(args.github_output), {"tree_hash": digest})
            print(digest)
            return 0

        if args.command == "check-cloud-run":
            service_payload = _load_json(args.service_json, "Cloud Run service")
            if not isinstance(service_payload, dict):
                raise DeployRefError("Cloud Run service payload must be a JSON object")
            revision_payload = None
            if args.revision_json:
                revision_payload = _load_json(args.revision_json, "Cloud Run revision")
                if not isinstance(revision_payload, dict):
                    raise DeployRefError("Cloud Run revision payload must be a JSON object")
            ready_payload = None
            if args.ready_json:
                ready_payload = _load_json(args.ready_json, "Cloud Run readiness")
                if not isinstance(ready_payload, dict):
                    raise DeployRefError("Cloud Run readiness payload must be a JSON object")
            service_after_payload = None
            if args.service_after_json:
                service_after_payload = _load_json(
                    args.service_after_json, "post-probe Cloud Run service"
                )
                if not isinstance(service_after_payload, dict):
                    raise DeployRefError(
                        "post-probe Cloud Run service payload must be a JSON object"
                    )
            decision = evaluate_cloud_run_service(
                service_payload,
                expected_tree_hash=args.expected_tree_hash,
                revision=revision_payload,
                ready=ready_payload,
                ready_http_status=args.ready_http_status,
                service_after=service_after_payload,
                env_var=args.env_var,
            )
            if args.github_output:
                _write_outputs(
                    Path(args.github_output),
                    {
                        "deploy": "true" if decision.should_deploy else "false",
                        "live_tree_hash": decision.live_tree_hash,
                        "serving_revision": decision.serving_revision,
                        "reason": decision.reason,
                    },
                )
            if args.require_live and decision.should_deploy:
                print(f"::error::{decision.message}", file=sys.stderr)
                return 1
            print(decision.message)
            return 0

        raise DeployRefError(f"unknown command: {args.command!r}")
    except DeployRefError as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
