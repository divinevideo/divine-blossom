#!/usr/bin/env python3
"""Guard CI deploys against out-of-order execution and stale service state.

Subcommands:
- ``check``: verify that a candidate commit SHA is still the live tip of the
  target remote branch (fails closed on remote/git errors).
- ``tree-hash``: compute a deterministic 32-char lowercase hex SHA-256 digest
  over the Git tree OIDs of one or more repository paths at a commit SHA.
- ``check-cloud-run``: inspect ``gcloud run services describe --format=json``
  output and decide whether the live service is already serving 100% traffic
  from a ready revision matching the expected build-input tree hash.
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
DEFAULT_CLOUD_RUN_LABEL = "upload-tree-sha"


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
) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        ["git", *args],
        cwd=str(cwd) if cwd is not None else None,
        text=True,
        capture_output=True,
        check=False,
    )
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


def evaluate_cloud_run_service(
    service: dict[str, Any],
    *,
    expected_tree_hash: str,
    label_key: str = DEFAULT_CLOUD_RUN_LABEL,
) -> CloudRunDecision:
    expected = _validate_tree_hash(expected_tree_hash, "expected tree hash")
    if not isinstance(service, dict):
        raise DeployRefError("Cloud Run service payload must be a JSON object")

    metadata = service.get("metadata")
    labels = metadata.get("labels") if isinstance(metadata, dict) else None
    live_hash = ""
    if isinstance(labels, dict):
        raw_live = labels.get(label_key)
        if isinstance(raw_live, str):
            live_hash = raw_live.strip().lower()

    status = service.get("status")
    if not isinstance(status, dict):
        return CloudRunDecision(
            should_deploy=True,
            live_tree_hash=live_hash,
            reason="missing_service_status",
            message="Cloud Run service status is missing; deploying upload service.",
        )

    latest_ready = status.get("latestReadyRevisionName")
    latest_created = status.get("latestCreatedRevisionName")
    if not isinstance(latest_ready, str) or not latest_ready.strip():
        return CloudRunDecision(
            should_deploy=True,
            live_tree_hash=live_hash,
            reason="missing_ready_revision",
            message="Cloud Run has no latestReadyRevisionName; deploying upload service.",
        )

    if latest_created != latest_ready:
        return CloudRunDecision(
            should_deploy=True,
            live_tree_hash=live_hash,
            reason="latest_revision_not_ready",
            message=(
                f"Cloud Run latestCreatedRevisionName ({latest_created!r}) does not match "
                f"latestReadyRevisionName ({latest_ready!r}); deploying upload service."
            ),
        )

    conditions = status.get("conditions")
    ready_ok = isinstance(conditions, list) and any(
        isinstance(cond, dict)
        and cond.get("type") == "Ready"
        and cond.get("status") == "True"
        for cond in conditions
    )
    if not ready_ok:
        return CloudRunDecision(
            should_deploy=True,
            live_tree_hash=live_hash,
            reason="service_not_ready",
            message="Cloud Run service Ready condition is not True; deploying upload service.",
        )

    traffic = status.get("traffic")
    full_traffic_on_ready = isinstance(traffic, list) and any(
        isinstance(entry, dict)
        and entry.get("revisionName") == latest_ready
        and entry.get("percent") == 100
        for entry in traffic
    )
    if not full_traffic_on_ready:
        return CloudRunDecision(
            should_deploy=True,
            live_tree_hash=live_hash,
            reason="traffic_not_on_latest_ready",
            message=(
                f"Cloud Run traffic is not 100% on {latest_ready}; deploying upload service."
            ),
        )

    if live_hash != expected:
        return CloudRunDecision(
            should_deploy=True,
            live_tree_hash=live_hash,
            reason="tree_hash_mismatch",
            message=(
                f"Live Cloud Run {label_key} ({live_hash or 'unset'}) differs from "
                f"desired ({expected}); deploying upload service."
            ),
        )

    return CloudRunDecision(
        should_deploy=False,
        live_tree_hash=live_hash,
        reason="already_live",
        message=(
            f"Cloud Run revision {latest_ready} is Ready with 100% traffic and "
            f"{label_key}={live_hash}; skipping upload rebuild."
        ),
    )


def _write_outputs(path: Path, values: dict[str, str]) -> None:
    with path.open("a", encoding="utf-8") as handle:
        for key, value in values.items():
            handle.write(f"{key}={value}\n")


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
        help="Decide whether a Cloud Run service needs deployment for a desired tree hash.",
    )
    cr_parser.add_argument(
        "--expected-tree-hash",
        required=True,
        help="Desired 32-char lowercase hex tree hash.",
    )
    cr_parser.add_argument(
        "--label",
        default=DEFAULT_CLOUD_RUN_LABEL,
        help=f"Cloud Run service label key (default: {DEFAULT_CLOUD_RUN_LABEL}).",
    )
    cr_parser.add_argument(
        "--service-json",
        default="-",
        help="Path to `gcloud run services describe --format=json` output, or '-' for stdin.",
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
            if args.service_json == "-":
                raw = sys.stdin.read()
            else:
                raw = Path(args.service_json).read_text(encoding="utf-8")
            try:
                payload = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise DeployRefError(f"invalid Cloud Run service JSON: {exc}") from exc
            decision = evaluate_cloud_run_service(
                payload,
                expected_tree_hash=args.expected_tree_hash,
                label_key=args.label,
            )
            if args.github_output:
                _write_outputs(
                    Path(args.github_output),
                    {
                        "deploy": "true" if decision.should_deploy else "false",
                        "live_tree_hash": decision.live_tree_hash,
                        "reason": decision.reason,
                    },
                )
            print(decision.message)
            return 0

        raise DeployRefError(f"unknown command: {args.command!r}")
    except DeployRefError as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
