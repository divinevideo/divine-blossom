#!/usr/bin/env python3
"""Guard CI deploys against out-of-order execution on a moving branch.

Verifies that a candidate commit SHA is still the live tip of the target branch
(or, when ``--paths`` are supplied, that no newer commit on the target branch
modified any of those paths) before a serialized deploy job mutates production.
Fails closed if the remote branch head cannot be resolved.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from typing import Callable, NamedTuple, Sequence


HEX_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
DEFAULT_ATTEMPTS = 3
DEFAULT_BACKOFF_SECONDS = 2.0


class DeployRefError(RuntimeError):
    """Raised when the live remote ref cannot be verified safely."""


class DeployRefDecision(NamedTuple):
    should_deploy: bool
    remote_head: str
    reason: str
    message: str


def _validate_sha(value: str, label: str) -> str:
    normalized = value.strip().lower()
    if not HEX_SHA_RE.fullmatch(normalized):
        raise DeployRefError(f"invalid {label} SHA: {value!r}")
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


def _ensure_history_for_remote_ref(
    *,
    remote: str,
    ref: str,
    cwd: Path | None = None,
    attempts: int = DEFAULT_ATTEMPTS,
    backoff_seconds: float = DEFAULT_BACKOFF_SECONDS,
    sleep: Callable[[float], None] = time.sleep,
) -> None:
    shallow = _run_git(["rev-parse", "--is-shallow-repository"], cwd=cwd)
    if shallow.stdout.strip() == "true":
        _run_git_with_retries(
            ["fetch", "--no-tags", "--unshallow", remote, ref],
            cwd=cwd,
            attempts=attempts,
            backoff_seconds=backoff_seconds,
            sleep=sleep,
        )
    else:
        _run_git_with_retries(
            ["fetch", "--no-tags", remote, ref],
            cwd=cwd,
            attempts=attempts,
            backoff_seconds=backoff_seconds,
            sleep=sleep,
        )


def check_deploy_ref(
    *,
    sha: str,
    ref: str = "refs/heads/main",
    remote: str = "origin",
    paths: Sequence[str] = (),
    cwd: Path | None = None,
    attempts: int = DEFAULT_ATTEMPTS,
    backoff_seconds: float = DEFAULT_BACKOFF_SECONDS,
    sleep: Callable[[float], None] = time.sleep,
) -> DeployRefDecision:
    normalized_sha = _validate_sha(sha, "candidate")
    remote = _validate_git_arg(remote, "remote")
    ref = _validate_git_arg(ref, "ref")
    for path in paths:
        if not path or path.startswith("-"):
            raise DeployRefError(f"invalid path: {path!r}")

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

    if not paths:
        return DeployRefDecision(
            should_deploy=False,
            remote_head=remote_head,
            reason="superseded_by_remote_head",
            message=(
                f"Skipping deploy: commit {normalized_sha} is superseded by "
                f"{ref} at {remote_head}."
            ),
        )

    _ensure_history_for_remote_ref(
        remote=remote,
        ref=ref,
        cwd=cwd,
        attempts=attempts,
        backoff_seconds=backoff_seconds,
        sleep=sleep,
    )

    ancestor = _run_git(
        ["merge-base", "--is-ancestor", normalized_sha, remote_head],
        cwd=cwd,
        check=False,
    )
    if ancestor.returncode == 1:
        return DeployRefDecision(
            should_deploy=False,
            remote_head=remote_head,
            reason="not_ancestor_of_remote_head",
            message=(
                f"Skipping deploy: commit {normalized_sha} is not an ancestor of "
                f"{ref} at {remote_head}."
            ),
        )
    if ancestor.returncode != 0:
        detail = ancestor.stderr.strip() or ancestor.stdout.strip() or f"exit {ancestor.returncode}"
        raise DeployRefError(f"git merge-base --is-ancestor failed: {detail}")

    rev_count = _run_git(
        ["rev-list", "--count", f"{normalized_sha}..{remote_head}", "--", *paths],
        cwd=cwd,
    )
    try:
        newer_commits = int(rev_count.stdout.strip())
    except ValueError as exc:
        raise DeployRefError(
            f"unexpected git rev-list --count output: {rev_count.stdout!r}"
        ) from exc

    joined_paths = ", ".join(paths)
    if newer_commits == 0:
        return DeployRefDecision(
            should_deploy=True,
            remote_head=remote_head,
            reason="no_newer_path_changes",
            message=(
                f"Commit {normalized_sha} is an ancestor of {ref} ({remote_head}) "
                f"with no newer commits touching [{joined_paths}]; proceeding with deploy."
            ),
        )

    return DeployRefDecision(
        should_deploy=False,
        remote_head=remote_head,
        reason="superseded_by_newer_path_changes",
        message=(
            f"Skipping deploy: {newer_commits} newer commit(s) on {ref} "
            f"(up to {remote_head}) modify [{joined_paths}] after {normalized_sha}."
        ),
    )


def write_github_output(path: Path, decision: DeployRefDecision) -> None:
    with path.open("a", encoding="utf-8") as handle:
        handle.write(f"should_deploy={'true' if decision.should_deploy else 'false'}\n")
        handle.write(f"remote_head={decision.remote_head}\n")
        handle.write(f"reason={decision.reason}\n")


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Check whether a commit SHA is still current for deployment."
    )
    parser.add_argument(
        "--sha",
        default=os.environ.get("GITHUB_SHA", ""),
        help="Candidate 40-character commit SHA (defaults to $GITHUB_SHA).",
    )
    parser.add_argument(
        "--ref",
        default="refs/heads/main",
        help="Remote ref to compare against (default: refs/heads/main).",
    )
    parser.add_argument(
        "--remote",
        default="origin",
        help="Git remote name (default: origin).",
    )
    parser.add_argument(
        "--paths",
        nargs="*",
        default=[],
        help=(
            "Optional pathspecs; when given, allow deploying an ancestor commit if "
            "no newer commit on --ref touched any of these paths."
        ),
    )
    parser.add_argument(
        "--github-output",
        default=os.environ.get("GITHUB_OUTPUT", ""),
        help="Path to write GitHub Actions step outputs (defaults to $GITHUB_OUTPUT).",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        decision = check_deploy_ref(
            sha=args.sha,
            ref=args.ref,
            remote=args.remote,
            paths=args.paths,
        )
    except DeployRefError as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 1

    if args.github_output:
        write_github_output(Path(args.github_output), decision)

    if decision.should_deploy:
        print(decision.message)
    else:
        print(f"::notice::{decision.message}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
