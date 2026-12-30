#!/usr/bin/env python3
"""Run the loopback drivers that exercise the edge crate under Viceroy.

GROUPS is the single list of every driver invocation. `scripts/run-edge-tests.sh`
runs all of it in order. CI runs each group in its own job, so the groups are
balanced by measured time and no group may rely on another having run first.

Usage:
  VICEROY=<path> python3 scripts/run_edge_drivers.py              # every group
  VICEROY=<path> python3 scripts/run_edge_drivers.py --group cdn  # one group
"""

import argparse
import os
from pathlib import Path
import subprocess
import sys
import time

REPO_ROOT = Path(__file__).resolve().parent.parent
INVALIDATION = "run-b2-cdn-invalidation-tests.py"
# Both retained hosts must use the same modern outer-service URL endpoint.
PURGE_HOSTS = {
    "TEST_CDN_PURGE_HOSTS": "media-b2-cdn.divine.video,media-b2.divine.video"
}


def _invalidation(contract=None, **env):
    if contract is not None:
        env["TEST_CDN_CONTRACT"] = contract
    return (INVALIDATION, env)


# Each entry is (script under scripts/, extra environment). Seconds are from one
# CI run on a standard 4-core runner; rebalance when a group drifts.
GROUPS = {
    # 733s. Canary policy/readiness runs before every uncached pinned-version read.
    "canary": [
        ("run-b2-canary-tests.py", {}),
    ],
    # 701s. Bunny revocation, publication and purge, plus archive imports.
    "bunny": [
        ("run-bunny-pilot-revocation-tests.py", {}),
        ("run-bunny-pilot-publication-tests.py", {}),
        # Metered Bunny edge purge contracts against loopback backends.
        ("run-bunny-edge-purge-tests.py", {}),
        # Trusted archive imports register without media readback and share
        # erasure exclusion.
        ("run-archive-import-tests.py", {}),
    ],
    # 599s. B2 CDN routing, durable eviction and erasure.
    "cdn": [
        # Default-off production CDN routing admits only final verified B2 originals.
        ("run-b2-cdn-tests.py", {}),
        # Private control objects participate in the same bounded all-version erasure.
        ("run-private-family-erasure-tests.py", {}),
        # Durable eviction retries and physical erasure completion use real loopback KV.
        ("run-b2-cdn-purge-outbox-tests.py", {}),
        ("run-parent-gate-tests.py", {}),
        ("run-b2-cdn-phase-tests.py", {}),
        _invalidation("quarantine_cdn_purge_failure_remains_denied_and_idempotently_retries"),
        _invalidation("moderation_cdn_purge_failure_is_durable_and_same_status_retry_purges"),
        _invalidation("soft_delete_cdn_failure_cannot_be_acknowledged_before_eviction"),
        _invalidation("restore_cdn_failure_keeps_durable_retry_after_status_commits"),
        _invalidation("bulk_approve_skip_purge_reports_durable_pending_hashes"),
        _invalidation("owner_visibility_cdn_failure_is_durable_and_retry_purges"),
        _invalidation("cdn_purge_drain_requires_admin_and_rejects_oversized_batches"),
        _invalidation("cdn_drain_service_token_is_not_an_admin_credential"),
        _invalidation("creator_physical_delete_waits_for_final_purge_without_replaying_absent_bytes"),
        _invalidation("creator_physical_delete_retains_audio_discovery_until_both_final_receipts"),
        _invalidation("creator_physical_delete_unreadable_phase_fails_before_policy_mutation"),
        _invalidation(TEST_CDN_ADMISSION="false"),
        _invalidation("restore_without_cdn_keeps_existing_non_deleted_rejection", TEST_CDN_ABSENT="1"),
        _invalidation(
            "pending_cdn_intent_cannot_clear_when_purge_configuration_disappears",
            TEST_CDN_ABSENT="1",
        ),
        _invalidation(
            "unavailable_config_store_cannot_disable_durable_eviction",
            TEST_CDN_MISSING_STORE="1",
        ),
        _invalidation(
            "service_scoped_url_and_bulk_key_acknowledgements_complete_final_purge",
            TEST_CDN_URL_OK="1",
            **PURGE_HOSTS,
        ),
        _invalidation(
            "url_404_keeps_committed_final_purge_pending_without_ack",
            TEST_CDN_URL404="1",
            **PURGE_HOSTS,
        ),
        _invalidation(
            "missing_hash_key_purge_acknowledgement_is_not_success",
            TEST_CDN_KEY404="1",
            **PURGE_HOSTS,
        ),
        # Canonical B2 misses queue the verified mirror after GCS fallback, never on outage.
        ("run-b2-canonical-demand-tests.py", {}),
    ],
    # 728s. Request handling, playback delivery and its telemetry.
    "delivery": [
        # These exercise actual asynchronous host I/O against a delayed loopback backend.
        ("run-probe-deadline-tests.py", {}),
        # The upload service's thumbnail token is sent only when configured, and
        # never relayed from a viewer.
        ("run-thumbnail-token-tests.py", {}),
        # Exercise translated VTT routing against synthetic storage and worker backends.
        ("run-subtitle-translation-tests.py", {}),
        # Verify private origin selection, signed requests, and bounded migration fallback.
        ("run-media-origin-tests.py", {}),
        ("run-hls-alias-tests.py", {}),
        ("run-media-processing-policy-tests.py", {}),
        # Finished compilations register without a transcript job, even when moderation
        # asks for the transcript; ordinary uploads keep theirs.
        ("run-compiler-output-tests.py", {}),
        # The internal status read reveals exact moderation state only to its own token.
        ("run-media-status-tests.py", {}),
        # The internal public-policy endpoint and ordered Bunny policy-cache purge.
        ("run-public-policy-tests.py", {}),
        ("run-bunny-delivery-invalidation-tests.py", {}),
        # Streaming fills must outlive guest exit and remain safe under 1KiB fragmentation.
        ("run-b2-native-stream-tests.py", {}),
        ("run-b2-segmented-policy-races.py", {}),
        # Named media holds preserve base policy and enforce every derived route.
        ("run-quarantine-tests.py", {}),
        # An owner-private blob is hidden on every route and never enters a shared cache.
        ("run-owner-visibility-tests.py", {}),
        # A slow public origin read must not refill the CDN after a concurrent hold.
        ("run-quarantine-race-tests.py", {}),
        # Opt-in delivery correlation uses request-local observations and never
        # cache metadata.
        ("run-playback-telemetry-tests.py", {}),
        ("run-playback-origin-telemetry-tests.py", {}),
        ("run-playback-cache-telemetry-tests.py", {}),
        # Canonical direct uploads can reuse the provider-aware service for small images.
        ("run-upload-routing-tests.py", {}),
        # The log-only camera-proof check never changes or delays an upload's answer.
        ("run-camera-proof-tests.py", {}),
    ],
}


def run_group(name):
    drivers = GROUPS[name]
    for index, (script, extra) in enumerate(drivers, 1):
        label = " ".join([*(f"{k}={v}" for k, v in sorted(extra.items())), script])
        print(f"--- [{name} {index}/{len(drivers)}] {label}", flush=True)
        started = time.monotonic()
        # The first failure stops the group, as `set -e` did in the shell script.
        subprocess.run(
            [sys.executable, str(REPO_ROOT / "scripts" / script)],
            cwd=REPO_ROOT,
            env={**os.environ, **extra},
            check=True,
        )
        print(f"--- {script} finished in {time.monotonic() - started:.0f}s", flush=True)
    print(f"edge driver group {name}: all {len(drivers)} invocations passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--group", choices=sorted(GROUPS), help="run one group only")
    args = parser.parse_args()
    if not os.environ.get("VICEROY"):
        parser.error("set VICEROY to the viceroy binary")
    for name in [args.group] if args.group else GROUPS:
        try:
            run_group(name)
        except subprocess.CalledProcessError as error:
            print(f"error: {error}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
