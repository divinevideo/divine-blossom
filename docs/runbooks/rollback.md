# Fastly deploy and rollback

Use this runbook for the two Fastly services that serve `media.divine.video`.
The outer VCL service caches responses and forwards misses to the Compute service.

| Layer | Fastly name | Service ID |
| --- | --- | --- |
| Outer VCL | `Divine.Video's website` | `ML7R82HKfmTaqTpHExIDVN` |
| Compute | `fastly-blossom` | `pOvEEWykEbpnylqst1KTrR` |

`envchain` is an operator-workstation prerequisite; this repository does not
install it or create its namespaces. Before an incident, install it through the
approved workstation setup and create the two namespaces interactively:

```bash
envchain --set fastly-readonly FASTLY_API_TOKEN
envchain --set fastly-global FASTLY_API_TOKEN
```

Store a Fastly read-only token in `fastly-readonly` and a global-scope token in
`fastly-global`. `envchain --set` prompts for each value; never append a token to
either command. Run read-only commands with `envchain fastly-readonly`. Run
write commands with `envchain fastly-global` only after the operator approves
the exact change. If those namespaces are unavailable, stop and establish an
equivalent separately reviewed credential wrapper before continuing; do not
silently fall back to an ambient write-capable `FASTLY_API_TOKEN`.

The `fastly service version validate` command requires Fastly CLI 14.1 or newer;
the first recorded exercise used CLI 15.4.0. Check `fastly version` before
starting and upgrade only through the separately reviewed CLI upgrade process.

## Record rollback targets first

Do this before cloning, activating, or publishing anything:

```bash
envchain fastly-readonly fastly service version list \
  --service-id ML7R82HKfmTaqTpHExIDVN --json \
  | jq -r '.[] | select(.Active == true) | [.Number,.Comment,.UpdatedAt] | @tsv'

envchain fastly-readonly fastly service version list \
  --service-id pOvEEWykEbpnylqst1KTrR --json \
  | jq -r '.[] | select(.Active == true) | [.Number,.Comment,.UpdatedAt] | @tsv'
```

Record both active version numbers in the operator log. Do not assume that the
latest numbered version is active.

## Choose the deployment order

The compatible order depends on the change. When Compute emits metadata that a
new outer VCL version must remove, deploy outer VCL first and Compute second.
Rolling back that pair runs in reverse: Compute first and outer VCL second.

For cold-fill diagnostics, publishing Compute before the stripping VCL creates
a window where `X-Divine-Probe-*` headers can reach clients and shared cache.
The GitHub variable `FASTLY_OUTER_DIAGNOSTICS_ACTIVE=true` is only an operator
acknowledgement. CI does not inspect the live outer service.

For an edge change that depends on a new Cloud Run route or response contract,
deploy and verify the backward-compatible backend first. See
[Deployment](deployment.md#deploy-cleanup-dependencies-before-the-edge).
Rollback runs in reverse: activate an edge version that accepts the old contract
before rolling Cloud Run back. The vanish batch v2 edge requires the
`main_deleted_or_absent` result field and fails erasure closed if a v1 backend is
restored beneath it.

### Media its owner made private

`PUT /<sha256>/visibility` stores `owner_private` in the blob record. A Compute
version without that field serves such a blob to everyone and drops the field on
its next write to the record. Deploy Compute to every POP before a client can
call the route. Once owners have used it, do not roll Compute back past the
release that introduced it. Fix forward instead. Restoring a KV backup likewise
undoes every choice made after the backup was taken.

## Prepare an outer VCL version

For snippets managed in `vcl/snippets.json`, use the repository sync tool. It
clones the active version, reconciles every managed snippet, reads the draft
back, and validates it without activation:

```bash
envchain fastly-global python3 scripts/sync_outer_vcl.py apply
```

If the tool prints `already in sync with active VERSION`, it did not create a
draft. For a Compute-only deployment or rollback, continue without an outer VCL
activation. If this operation was supposed to change outer VCL, stop: the
intended change is not present in the checkout.

Otherwise, record the printed `DRAFT_VERSION`. Review the complete Fastly
version diff, not only the snippet that prompted the rollout. Stop if the draft
contains an unrelated change. See [Outer VCL snippets](outer-vcl.md) for drift
output and the manual workflow route. An untracked live snippet or a read-back
mismatch is a stop condition, not a reason to bypass the tool with a hand-built
draft.

## Define smoke checks before activation

Choose a currently public video that is safe for operational testing. Keep its
hash in the shell, not in the runbook or committed output:

```bash
SMOKE_BLOB_HASH=<known-public-video-hash>
```

The baseline and post-deploy checks are:

```bash
curl -sS -o /dev/null -D - \
  "https://media.divine.video/${SMOKE_BLOB_HASH}"

curl -sS -o /dev/null -D - -H 'Range: bytes=0-1023' \
  "https://media.divine.video/${SMOKE_BLOB_HASH}"

curl -sS -o /dev/null -D - https://media.divine.video/version
```

Require full playback `200`, warm ranged playback `206` with a valid
`Content-Range`, and `/version` `200`. Unmarked responses must contain no
`X-Divine-Probe-*` or `X-Divine-Diagnostic-*` headers.

For a diagnostics deployment, send a marked GET through the public host using a
fresh query key. The public response must never contain `X-Divine-Probe-*`:

```bash
MARKER="coldfill-smoke-$(date -u +%H%M%S)"
curl -sS -o /dev/null -D - \
  -H "X-Divine-Diagnostic-Probe: ${MARKER}" \
  "https://media.divine.video/${SMOKE_BLOB_HASH}?deploy-smoke=${MARKER}"
```

Do not use a marked response as collapse evidence until
`envchain fastly-readonly python3 scripts/sync_outer_vcl.py diff` confirms the
active outer `Client-facing headers` snippet matches this revision's
`vcl/deliver.vcl`.
Earlier revisions stripped the metadata at the shield before edge delivery and
could not produce fixed leader/follower labels. Follow
[Cold-fill validation](cold-fill-validation.md) and stop if the snippet is stale.

## Activate outer VCL

After explicit approval:

```bash
envchain fastly-global fastly service version activate \
  --service-id ML7R82HKfmTaqTpHExIDVN \
  --version <validated-draft-outer-version>
```

Read the active version back, then run all predefined smoke checks. Do not set a
GitHub acknowledgement variable until the live version and checks are correct.

## Publish Compute through CI

For the cold-fill diagnostics gate, set the acknowledgement only after the
outer version is active and verified:

```bash
gh variable set FASTLY_OUTER_DIAGNOSTICS_ACTIVE \
  --body true \
  --repo divinevideo/divine-blossom
```

If a push workflow failed only at that guard, its workflow revision includes
the `scripts/check_deploy_ref.py` deploy guard, and `main` has not advanced,
rerun failed jobs on the original commit rather than publishing a different
checkout:

```bash
gh run rerun <workflow-run-id> \
  --repo divinevideo/divine-blossom \
  --failed

gh run watch <workflow-run-id> \
  --repo divinevideo/divine-blossom \
  --exit-status
```

Do **not** use `gh run rerun --failed` on a pre-guard workflow run created
before the deploy-ref guard merged, because GitHub reruns execute the original
unguarded workflow revision (where `deploy-upload`, `docker`, and
`deploy-process-blob` also ran without the new serialization). Before merging
or starting the first guarded release, drain or cancel any stale queued or
running pre-guard runs, verify their `deploy-upload`, `deploy`, `docker`, and
`deploy-process-blob` jobs actually terminated (because pre-guard `deploy` used
`always()`, use GitHub's force-cancel endpoint if an already-started run keeps
going), and confirm both Cloud Run (`blossom-upload-rust`, `process-blob`) and
Fastly Compute have settled.

On guarded runs, upload reconciliation and Fastly Compute publish are serialized
under one `fastly-deploy` concurrency lock (with Fastly CLI and Rust tooling
installed before Cloud Run is touched):

- If another commit merged to `main` before the rerun executes, the deploy guard
  skips publishing with a notice and exits green.
- If a `deploy` job is cancelled or fails after `blossom-upload-rust` shifted
  traffic but before `fastly compute publish` succeeded, inspect both the active
  Fastly Compute version (`fastly service version list --service-id
  pOvEEWykEbpnylqst1KTrR --json`) and the serving `blossom-upload-rust`
  revision (`gcloud run services describe blossom-upload-rust
  --project=rich-compiler-479518-d2 --region=us-central1`). Because
  `blossom-upload-rust` stays backward-compatible with the prior edge, either
  converge both services to `main` by dispatching `CI` on `main` with
  `publish_compute=true` (after verifying outer VCL matches `main`) or pin/roll
  back `blossom-upload-rust` if the new upload revision itself is faulty.
- If an operator traffic pin or split is active on `blossom-upload-rust`, CI
  fails closed before building a new Cloud Run revision (because `gcloud run
  deploy` preserves active traffic pins). Verify the intended revision before
  restoring traffic: if the latest revision is healthy, restore traffic with
  `gcloud run services update-traffic blossom-upload-rust --to-latest
  --project=rich-compiler-479518-d2 --region=us-central1` and retry; if the
  latest revision is faulty, keep the healthy pin serving, deploy and verify the
  fixed revision at zero traffic with a Cloud Run tag (`gcloud run deploy
  blossom-upload-rust ... --no-traffic --tag=verify-fix`), confirm the tagged
  URL passes `/delete-blobs/ready` and smoke checks, and only then run
  `--to-latest` and resume CI.
- Before manually rolling back Cloud Run or Fastly while `main` CI is active,
  first delete `FASTLY_OUTER_DIAGNOSTICS_ACTIVE` (`gh variable delete
  FASTLY_OUTER_DIAGNOSTICS_ACTIVE --repo divinevideo/divine-blossom`). That
  fails the in-job gate inside `fastly-deploy` so runs still testing cannot
  mutate Cloud Run or Fastly once they reach `deploy`; because an already-running
  `deploy` job may have passed that gate, also drain or cancel any running or
  queued `main` CI runs and confirm submitted provider operations have settled
  before activating the rollback. Restore `FASTLY_OUTER_DIAGNOSTICS_ACTIVE=true`
  only after verifying outer VCL and deciding to resume automatic publishes.
- If `main` has advanced past a failed run (or after cancelling a pre-guard
  run), do **not** blindly dispatch `publish_compute=true` on `main`. First
  verify the active outer VCL matches current `main` (`envchain fastly-readonly
  python3 scripts/sync_outer_vcl.py diff`) and confirm no Cloud Run traffic pin
  is active; only then dispatch `CI` on `main` with `publish_compute=true`
  (which checks `FASTLY_OUTER_DIAGNOSTICS_ACTIVE`, reconciles
  `cloud-run-upload`, and publishes Compute from current `main`) and verify the
  active Compute version comment afterward
  (`fastly service version list --service-id pOvEEWykEbpnylqst1KTrR --json`).

The deploy job must run `fastly compute publish`. Do not replace it with separate
build and deploy commands. A routine publish does not purge the cache.

Treat every merge as a potential Compute deployment, even when no runtime source
changed. The Fastly CLI rebuilds the package and embeds build-time metadata in
the Wasm binary. That metadata can vary across builds and change the package
hash, so changed file paths do not reliably predict whether Fastly will skip an
identical package or activate a new version.

After CI succeeds, distinguish those outcomes explicitly. For a new version,
read the active Compute version and confirm its comment names the intended
commit. For an identical-package skip, confirm the previously active version is
still active; its comment will still name the commit that produced that package.
Both are valid outcomes for a merge with no runtime source changes. Run the
smoke checks in either case before proceeding. A failed job, unexpected active
version or comment, or smoke regression requires investigation. Allow several
minutes for all POPs to converge before treating one location as global
propagation evidence.

## Roll back Fastly

Rollback restores the exact versions recorded before deployment. Before
activating any rollback while `main` CI is active, pause automatic publishing
and drain in-flight runs so CI cannot overwrite the rollback:

1. Remove the CI publish acknowledgement so new `deploy` runs fail their
   in-job gate inside `fastly-deploy` before mutating Cloud Run or Fastly:

   ```bash
   gh variable delete FASTLY_OUTER_DIAGNOSTICS_ACTIVE \
     --repo divinevideo/divine-blossom
   ```

2. Because an already-running `deploy` job may have passed that gate, check for
   running or queued `main` CI runs (`test`, `edge-drivers` and `deploy` in
   `fastly-deploy`), cancel any active runs, and wait until any already-submitted
   Cloud Run or Fastly publish operations have settled (verify the live
   versions before continuing).

3. Restore Compute first so new Compute metadata stops before any non-stripping
   outer VCL is restored. If `transcode_overlay_writes_enabled=true` has been
   used in production, keep an overlay-read-aware Compute version active (or
   set `transcode_overlay_writes_enabled=false` on that version) so overlay-only
   transcode completions remain visible to descriptor generation:

   ```bash
   envchain fastly-global fastly service version activate \
     --service-id pOvEEWykEbpnylqst1KTrR \
     --version <previous-compute-version>
   ```

Confirm the Compute version is active and run the smoke checks. Then, only if
the outer VCL change also needs rollback (after confirming
`FASTLY_OUTER_DIAGNOSTICS_ACTIVE` is absent), restore the previous outer
version:

```bash
envchain fastly-global fastly service version activate \
  --service-id ML7R82HKfmTaqTpHExIDVN \
  --version <previous-outer-version>
```

Confirm both active versions and run the smoke checks again. Re-enable
`FASTLY_OUTER_DIAGNOSTICS_ACTIVE=true` only after verifying the active outer VCL
matches `main` and you are ready to resume automatic publishes. Do not globally
purge as a routine rollback step. Blob responses are content-addressed, and a
global purge forces the full catalogue cold.

## 2026-08-31 rehearsal record

This procedure was first exercised while deploying commit `47d7101`:

- Outer VCL moved from version 23 to 24 and Fastly recorded version 24 active at
  `00:55:50Z`. The activation API returned in three seconds, and observed
  playback checks passed 14 seconds after the API response.
- Compute moved from version 361 (`b64db50`) to version 362 (`47d7101`). The
  rerun was requested at `01:03:35Z`; the deploy job ran from `01:03:41Z` to
  `01:04:30Z`; Fastly recorded version 362 active at `01:04:26Z`.
- Full playback returned `200`, a ranged request returned `206`, and public
  marked and unmarked responses exposed no raw probe headers.
- Direct Compute verification established that version 362 emitted the expected
  probe metadata. The public outer service removed it.
- The outer backend was found to have shield `iad-va-us` enabled. The then-active
  delivery snippet stripped probe metadata at the shield, so fixed
  leader/follower labels did not appear. Observed public responses remained
  leak-safe and healthy; this revision guards the probe handling so a future
  activation can validate collapse without changing delivery topology.
- Exact global POP convergence time was not measured. The checks prove the
  observed POPs and active-version API state, not every POP worldwide.
- A follow-up docs-, scripts-, and tests-only merge (`a25cf75`) started CI at
  `01:29:41Z`. The deploy step ran from `01:32:23Z` to `01:32:41Z` and correctly
  skipped deployment because the local and active packages were identical.
  Compute remained on version 362 and outer VCL remained on version 24, so that
  pair also remained the rollback target.
- Post-merge checks at `01:35:41Z` returned `200` for full playback, `206` with
  `Content-Range: bytes 0-1023/1361423` for ranged playback, and `200` for
  `/version`. Unmarked public responses exposed no raw probe or diagnostic
  headers.
- A second docs-, scripts-, and tests-only merge (`3ccf053`) produced the
  opposite publish result despite leaving `src/`, `blossom-core/`, Cargo inputs,
  the Rust toolchain file, and `fastly.toml` unchanged. Fastly activated Compute
  version 363 at `01:40:24Z`; version 362 became its rollback target and outer
  VCL remained on version 24.
- Fastly package metadata identified varying generated content. Version 362 had
  `mem_heap_alloc: 10-20MB`, while version 363 had `mem_heap_alloc: 5-10MB`;
  their package `files_hash` values differed. The Fastly CLI adds this
  build-time annotation to the Wasm binary. Fastly's
  [heap-allocation metadata fix](https://github.com/fastly/cli/pull/1130)
  documents that the metric can fluctuate with zero code changes and alter the
  package hash; bucketing reduces but does not eliminate that risk. Therefore
  file paths must not be used to predict whether a merge will publish.
- Version 363 smoke checks returned `200` for full playback, `206` with
  `Content-Range: bytes 0-1023/1361423` for ranged playback, and `200` for
  `/version`. Unmarked public responses exposed no raw probe or diagnostic
  headers.

No previous-version rollback was executed during this deployment. The rollback
commands above still require a deliberate drill before rollback time can be
claimed as measured.
