# Approved original-video B2 mirror

This worker prepares private, verified originals for the internal playback
canary. GCS stays authoritative for uploads and default playback. Running the
worker does not activate a hostname or a mobile flag. No scheduler or deployment
is installed by this change.

## Preconditions

- Verify the source bucket against the existing upload configuration. Explicitly
  choose a separate private B2 destination; public delivery buckets are ineligible.
- Map that exact B2 bucket name **and** ID to the endpoint's delivery configuration
  and the existing all-version erasure configuration. The worker requires both
  mappings on its command line and rejects differences.
- Deploy and verify the shared `b2-sync:v1:{hash}` erasure gate before starting
  any mirror worker. Existing all-version deletion must hold the permanent
  `erasing` gate before deleting. A deployment without that gate is ineligible.
- Use GCS application default credentials with object-read/list permission only.
  Inject `B2_APPLICATION_KEY_ID`, `B2_APPLICATION_KEY`, and `FASTLY_API_TOKEN`
  through the approved credential runner. Do not paste values into commands,
  shell history, logs, or the repository. B2 needs read/write files, `listBuckets`,
  and `readBucketRetentions`; the worker does not need deletion permission.
  Fastly needs reads of authoritative policy and writes of mirror state in the
  configured metadata store. Its implementation permits writes only to
  `b2-ready:*` and owned `b2-sync:v1:*` copy gates; the token may have broader
  provider permissions, so use an approved restricted operator environment.
- The native preflight uses API v4. Keys created with the v4 `bucketIds`
  restriction require v4 authorization even when restricted to one bucket;
  older authorization endpoints reject them. Do not widen or replace a scoped
  key to work around an API-version mismatch.
- The native B2 preflight verifies exact name/ID, `allPrivate`, visible retention
  configuration, Object Lock disabled, and no default retention. Missing visibility
  fails closed. Every upload must return a nonempty immutable version ID.
- Use Python 3.11 or later, durable local state, one worker invocation per state
  directory, and a monitored periodic runner. The state directory contains media
  bytes and must be private. Its directory and files use owner-only permissions
  when created by the CLI. Do not share or commit it.

## Install and run a bounded pass

Create an isolated virtual environment and install the operator dependencies:

```sh
python3 -m venv .venv-b2-sync
.venv-b2-sync/bin/python -m pip install -r scripts/requirements-b2-sync.txt
```

The following names are operator-supplied variables, not committed account or
bucket assignments. Run only after verifying all preconditions:

```sh
.venv-b2-sync/bin/python scripts/sync_b2_originals.py \
  --source-bucket "$MIRROR_SOURCE_BUCKET" \
  --destination-bucket "$MIRROR_DESTINATION_BUCKET" \
  --destination-bucket-id "$MIRROR_DESTINATION_BUCKET_ID" \
  --erasure-bucket "$MIRROR_ERASURE_BUCKET" \
  --erasure-bucket-id "$MIRROR_ERASURE_BUCKET_ID" \
  --kv-store-id "$MIRROR_KV_STORE_ID" \
  --state-dir "$MIRROR_STATE_DIRECTORY" \
  --max-objects 10 --max-bytes 268435456 \
  --max-object-bytes 67108864 --max-spool-bytes 268435456
```

Each invocation lists at most one page of source names, then checks at most
`max-objects` known originals, oldest checked first. Only lowercase 64-character
SHA-256 object keys are candidates. Derivatives and aliases are skipped. Repeated
bounded invocations continue the persisted listing cursor and restart a full
scan at its end, discovering new uploads and repairing missed earlier uploads.
Keep the same SQLite database and spool directory across invocations. The
database is bound to the exact source/destination/store mapping and rejects reuse
for a different mapping. Run under a timer or job runner at an operator-chosen
interval; there is no automatic production schedule in this repository.

Known objects remain in the local schedule after disappearing from source
listings, so repeated passes remove readiness for missing originals and revoked
policy. Newly approved objects are reconsidered on later passes. The time to
complete a scan/reconciliation grows with the inventory, page size, scheduling
frequency, and backlog; monitor those rather than assuming a fixed deletion SLA.
Keep and back up the state database: rebuilding it from GCS alone cannot discover
an old readiness key whose source has already disappeared. Playback still checks
current policy independently of this reconciliation schedule.

`max-bytes` bounds reserved media traffic for source download, destination upload,
and independent destination verification in a pass. Failed operations consume
their reservation. Control requests and protocol overhead are excluded. All
provider retries for media transfer are disabled, and each bounded original uses
one S3 PUT with no multipart background workers. Source downloads resume at the
last fsynced chunk using generation preconditions; a changed generation discards
the partial file. Upload plus verification requires a reservation of twice the
object size, or the object waits for a later pass. The canary ceiling is 64 MiB
per original with at most 1 MiB read chunks. Spool bytes are separately bounded.

Output is aggregate JSON counts, including `errors`, `locked`, `pending`, and
`transfer_bytes_reserved`. An error count exits nonzero for operator alerting.
Provider exceptions are intentionally suppressed because they can contain signed
URLs, account identifiers, or credentials. `locked` requires investigation of the
shared gate; repeated retries will never steal an existing gate.
Control API redirects fail closed without forwarding authentication headers, and
the worker's HTTP client does not change the process-wide urllib opener.


After an acknowledged copy-gate or readiness write, confirmation makes at most
30 read attempts within one 30-second monotonic deadline, with at most one-second
read timeouts. Only actual HTTP 404 observations wait for visibility. A present
foreign owner, mismatched publication, null/malformed value, invalid generation,
HTTP error or transport failure stops confirmation. The write is never replayed,
and a late response cannot extend the deadline or authorize follow-up effects.
Unconfirmed operations retain their existing exclusion and durable retry state.

## Keep new uploads mirrored while backfilling

Both Blossom and the upload data plane currently finalize canonical bytes in GCS.
A dedicated OBJECT_FINALIZE notification subscription can feed this same verified
worker. No synchronous B2 write is added to upload responses: B2 outages leave
uploads successful in GCS and queued for retry. Notifications do not authorize
copying; authoritative moderation and erasure checks still run for every copy.

Add these optional arguments to a bounded scheduled invocation:

```sh
--notification-subscription "projects/$MIRROR_PROJECT/subscriptions/$MIRROR_UPLOAD_SUBSCRIPTION" \
--discovery-limit 1000
```

The source bucket must publish OBJECT_FINALIZE events to that dedicated topic.
The GCS service agent needs publisher permission only on that topic; the worker
needs subscriber permission only on its subscription. Event payloads may be NONE:
only bucketId, objectId, objectGeneration and eventType attributes are consumed.
This covers direct, resumable and migrated canonical uploads without separate
upload-service B2 credentials. Non-original keys and foreign events are ignored.
Canonical non-video metadata removes an item from the video priority queue.

Each pass makes one bounded immediate REST pull, commits valid upload identities
to SQLite, and only then acknowledges the batch. A failed commit leaves messages
unacknowledged. Lost acknowledgements and duplicate/out-of-order generations are
safe. Review holds, transfer budgets and transient errors defer the queued
video for five minutes; no successful copy is required to acknowledge Pub/Sub
because SQLite now owns the durable retry. Preserve/back up this database.
Changing subscription identity on existing state is rejected. Disabling event
intake does not discard previously queued work.

Upload, optional demand, and historical lanes rotate first access to the shared
object/byte budgets across persisted passes. Historical candidates exclude both
queues; unused slots are reclaimed without increasing the byte ceiling.
Notification mode requires at least two object slots. Discovery may list up to
1000 names per pass independently of the copy-object bound; no listing argument
increases media transfer limits. The old discovery default remains unchanged.
An hourly ten-object canary is a small test, not a catalogue-scale migration;
choose cadence, object and byte budgets from measured backlog, capacity and cost.

Aggregate reports include notifications_received, notifications_enqueued,
notifications_ignored, notification_errors and notification_pending. Intake
failures increment errors for alerting while already-durable queued work and
historical reconciliation continue. Enqueued counts include safe
duplicate deliveries. Monitor both Pub/Sub oldest unacknowledged age and SQLite
pending work: acknowledging into SQLite moves responsibility out of Pub/Sub.
The 64 MiB per-original canary limit remains; thumbnails/HLS/transcripts and
B2-authoritative upload sessions still need later migration work.

A scheduled bounded pull uses the supported returnImmediately option to avoid
holding an idle CronJob in a long poll. This API option is deprecated and
Google discourages it for high-throughput subscribers; a continuously running
subscriber should use streaming pull rather than increasing polling frequency.
See [Pub/Sub pull semantics](https://docs.cloud.google.com/pubsub/docs/reference/rest/v1/projects.subscriptions/pull)
and [GCS notification attributes](https://docs.cloud.google.com/storage/docs/pubsub-notifications).

## Policy and readiness contract

All policy comes from uncached Fastly metadata, never from GCS object metadata.
The independent `quarantine:v1:{hash}` record is checked on every policy read.
An active review hold, malformed hold state, or failed lookup cannot authorize
copying or readiness. Released holds permit only what the current base policy
allows; they never override a ban or deletion.
An original needs `blob:{hash}` with matching hash/size, `status: active` or
`status: pending`, a video MIME type, a valid owner, no `tombstone:{hash}`, and no
`vanish_in_progress:v1:{uploader}` for the owner or any known uploader in
`refs:{hash}`. Missing/malformed policy or a lookup failure cannot grant access.
Pending uploads are public under canonical reactive moderation. Mirroring does
not change their status or override any hold, restriction or deletion.

The worker checks policy before download, after obtaining the copy gate,
immediately before readiness, and after publication. It verifies the complete
source SHA-256 and that the live source generation did not change. It then reads
the complete destination using the returned immutable B2 version ID and verifies
SHA-256, range length, total size, and version. Only then does it publish
`b2-ready:{hash}` in the same Fastly metadata store:

```json
{
  "version": 1,
  "sha256": "<full original SHA-256>",
  "source_bucket": "<configured GCS bucket>",
  "source_generation": "<pinned GCS generation>",
  "bucket": "<configured private B2 bucket>",
  "key": "<full original SHA-256>",
  "size": 12345,
  "destination_version_id": "<verified immutable B2 version>",
  "verified_sha256": "<full original SHA-256>",
  "verified_at": 0
}
```

`verified_at` is Unix seconds. This record does not override moderation or
deletion. The canary endpoint independently checks current policy and pins every
GET/HEAD to `destination_version_id`. Missing readiness denies delivery. The
worker deletes readiness on revoked policy or disappearance, never GCS objects
or B2 versions. The existing scoped all-version erasure path owns B2 removal.

## Shared copy/erasure gate and recovery

Before PUT, the worker uses atomic add-only insertion for
`b2-sync:v1:{hash}` with `{"state":"copying","attempt_id":"<random UUID>"}`.
It rechecks policy after the claim. Erasure uses the same key, add-only, with
`{"state":"erasing"}` and keeps it permanently. Whichever claims first excludes
the other. A `copying` gate makes erasure retry rather than report completion;
an `erasing` gate prevents all later copies, including a worker whose earlier
policy reads raced with deletion. This prevents physical resurrection after an
all-version erase, beyond the endpoint's independent delivery gate.

The copying gate has **no TTL**. A successful, definitively completed PUT can
release its owned gate after verification/publication or a definitive failure
later in the process. A single-attempt S3 `PutObject` that returns an explicit
HTTP 4xx/5xx error response other than gateway `502`/`504`, or fails before
sending request bytes (connect timeout, pre-send TCP connection failure, DNS
failure, or TLS certificate verification failure), records
`destination_put_rejected` in `attempt_events` and releases its owned gate so
the next due retry pass can proceed. Release requires a matching attempt ID and
the generation marker returned with that ownership read; a concurrent
replacement rejects the conditional delete. Missing or malformed generation
markers also block release. A crash, HTTP `502`/`504` gateway failure, socket
read timeout, mid-response disconnect, or other uncertain PUT response keeps
the gate closed indefinitely. No scheduled task or retry is allowed to expire
or steal it.

For a stuck gate, stop and drain every writer for that destination and hash,
including any worker that could still resume. Confirm that no in-flight PUT can
commit later; a process timeout alone is not evidence of the remote outcome.
Inspect the scoped B2 version inventory and current authoritative deletion state
through the approved operator workflow. If deletion is pending, preserve the gate
until the writer is conclusively drained, transition it to permanent `erasing`
using a conditional generation-matched update, and rerun the existing all-version
erasure to verified completion. If the object remains approved, conclusively
resolve the upload outcome and version inventory before a conditional owned-gate
release and a fresh bounded pass. Do not blindly delete a gate, clear the whole
namespace, change it using an unconditional write, or restart copying during this
recovery. Automated recovery is deliberately absent because the worker cannot
prove that another process or a timed-out remote PUT has drained.

### Durable evidence for new attempts

The worker appends private `attempt_events` to its existing SQLite database.
An attempt starts with its UUID, content hash, source generation/size and the
accepted source/destination/store mapping. Intent is committed before the copy
claim, destination PUT, readiness PUT/deletion and gate release. Subsequent
events retain only observed receipts: claim ACK and confirmed generation,
returned immutable destination version, verified checksum, exact readiness
payload/confirmed generation, and conditional-release ACK. These reuse existing
responses without adding HTTP requests or changing the gate protocol.

SQLite uses `synchronous=FULL`; each evidence commit also syncs the state
directory. A failed evidence commit or directory sync prevents the next effect
and latches further journal writes off for that process. Startup migrates and
binds the database before any provider request, so migration failure cannot
start copying. Existing queued work and source/destination bindings survive
reopening. Older workers can reopen the database, but do not produce this
evidence. The worker never invents attempt records for pre-existing gates.

An intent without its receipt remains uncertain. An ACK records a returned
response, not a guarantee that a timed-out earlier request cannot finish later.
In particular, the release receipt's generation is the conditional update's
**input** generation; no new generation is inferred from its ACK. The journal
does not authorize takeover, release, replay, or automatic settlement. Existing
unproven gates still require the scoped recovery procedure above.

Keep the database and backups private alongside the spool. Journal entries
exclude credentials, blob owners, raw metadata and provider error text; public
reports remain numeric aggregates. Preserve the append-only evidence during
recovery and monitor PVC capacity; the worker does not truncate it automatically.

### Aggregate control API diagnostics

`failure_control_<operation>_<kind>` counters classify existing demand/readiness
exceptions without additional requests or retries. They are diagnostics, not a
provider repair or permission to replay work. Existing error totals, conditional
acknowledgements, retry deadlines and copy/erasure gates are unchanged. HTTP 404
snapshot absence and HTTP 409/412 conditional-ack conflicts remain normal outcomes.

The complete reporter whitelist is `CONTROL_DIAGNOSTIC_COUNTERS` in
`scripts/sync_b2_originals.py`: the Cartesian product of these fixed sets (115
possible names; only observed failures are emitted):

- Operations: `demand_list`, `demand_snapshot`, `demand_ack`, `demand_state`,
  `readiness_read`.
- Kinds: `http_400`, `http_401`, `http_403`, `http_404`, `http_409`, `http_412`,
  `http_429`, `http_5xx`, `http_other`, `timeout`, `dns`, `tls`, `transport`,
  `json_invalid`, `json_duplicate`, `response_too_large`, `generation_missing`,
  `generation_invalid`, `list_invalid`, `cursor_invalid`, `response_invalid`,
  `state_error`, `other`.

Labels come from HTTP status, exception types and fixed validation sites, never
exception text, response bodies/headers, URLs, cursors or identifiers. Transport
reasons supplied only as text remain `transport`; they are not parsed. The
`failure_control_readiness_read_timeout` counter covers both
transport timeouts and expiry of the existing post-write confirmation window,
including when reads succeed but readiness remains absent. If all 30 reads
finish before the deadline without a record, confirmation instead returns no
record and increments `failure_validation_readiness_publication`. Read these
two counters together when investigating delayed KV visibility: persistent
absence can take either path depending on read latency and sleep timing.
The timeout counter alone does not distinguish network failure from delayed
KV visibility. Neither counter authorizes replaying the write.

`response_invalid` can also include local request validation failures, such as
a malformed API-token header, and is not proof of a malformed provider response.
The worker does not normalize credentials or report their contents.

Counters reset each pass and retain demand diagnostics even if intake aborts after earlier
snapshot failures. Consequently they need not sum to the legacy error totals,
which historically discard partial intake reports. Readiness classification keeps
the first observed failure, even if later cleanup also fails.
Demand intake instead classifies the exception that escapes the operation:
if an HTTP 400 cursor rejection is followed by a failed SQLite cursor reset,
only `failure_control_demand_state_state_error` is retained, not the earlier
`failure_control_demand_list_http_400`.

For the scheduled consumer, the IaC reporter must whitelist these exact names
and vendor the reviewed worker through its normal source/hash pin update; this
repository does not activate that integration. First distinguish 401/403 credential
or scope failures, 400 cursor/request rejection, 429 throttling, typed transport
failures and malformed JSON/generation contracts before selecting a repair. No
diagnostic category authorizes changing a retained gate or discarding a request.

### Aggregate destination upload diagnostics

`failure_destination_upload_<kind>` counters classify single-attempt S3
`PutObject` exceptions from structured exception types and HTTP status codes
without formatting raw SDK errors, URLs, or hashes. The complete fixed
whitelist is `DESTINATION_UPLOAD_DIAGNOSTIC_COUNTERS` in
`scripts/sync_b2_originals.py`: `http_400`, `http_401`, `http_403`, `http_408`,
`http_429`, `http_5xx`, `http_other`, `connect_timeout`, `read_timeout`,
`dns`, `tls`, `transport`, and `other`. If `release_copy` also fails after a
definitively rejected upload, `failure_destination_upload` and its classified
counter remain the primary reported failure.

## Local validation

```sh
.venv-b2-sync/bin/python -m unittest scripts.tests.test_sync_b2_originals -v
```

The suite uses synthetic bytes, metadata, and identifiers. It covers durable
resume, changed source generation, transfer/spool bounds, corrupt copies,
revocation and vanish races, permanent erasure gates, uncertain upload outcomes,
native private-bucket preflight, and real GCS/S3 SDK traffic against a local HTTP
server. It does not perform cloud mutations or establish production readiness.

References: [GCS generation-pinned downloads](https://docs.cloud.google.com/python/docs/reference/storage/latest/google.cloud.storage.blob.Blob),
[version-pinned S3 reads](https://docs.aws.amazon.com/boto3/latest/reference/services/s3/client/get_object.html),
[B2 bucket privacy and retention metadata](https://www.backblaze.com/apidocs/b2-list-buckets),
and [Fastly atomic add-only operations](https://www.fastly.com/blog/beyond-crud-advanced-features-of-fastlys-kv-store).
Fastly's [official client implementation](https://github.com/fastly/go-fastly/blob/main/fastly/kv_store.go)
documents the `generation` response header and `if-generation-match` delete header.

## Demand intake and missing-version repair

### Archive originals

Before enabling [GCS archive registration](../contracts/archive-import-v1.md#gcs-backed-originals),
verify every reader and writer preserves the tagged receipt. Upgrade or stop
older inventory and upload-notification workers. Both can independently
discover the same hash in the canonical GCS bucket. This worker skips those
copies until a durable demand item is due. Check any object-finalization
handlers separately for processing and moderation side effects.

1. Verify B2 delivery and all-version erasure refer to the same private
   bucket. Keep `b2_replica_enabled=true` and check shared-gate compatibility
   across all erasers and writers before using `--released-parent-gates`.
   Without it a worker treats the released archive gate as locked.
2. Verify the consumer actually runs `--demand-intake --released-parent-gates`.
   Add `--demand-only` for a dedicated consumer. Enable
   `b2_demand_mirror_enabled=true` for eligible anonymous playback hints.
3. Use an approved canary hash. Verify registration and HEAD produce no
   demand and no B2 copy, even after notification and discovery. A cold GET
   or Range with missing readiness must serve the registered GCS generation
   and coalesce a hint. The worker must verify that generation and the
   copied B2 version, publish readiness and release the gate. Confirm later
   playback requests that exact B2 version. Verify quarantine and erasure
   still prevent replay and clear both storage locations as applicable.
4. To pause, stop new GCS admissions at the importer and drain in-flight
   writes before disabling `archive_import_gcs_enabled`. Keep the upgraded
   reader, GCS object, credentials and erasure path. Disabling new demand
   hints leaves existing queued work intact.

Tagged originals use this policy independently of global media origin flags.
An absent readiness record or a missing pinned version can trigger demand.
Canonical playback falls back to GCS without requesting a copy on stale
readiness, an incorrect B2 version response or an outage. The CDN and demand
canary reject an incorrect B2 version. A mismatched GCS generation fails closed.
The direct canary and CDN also check the registered source bucket and
generation. A B2-only canary returns unavailable for stale readiness.
GCS demand-cache entries include the registered generation in their identity.
For tagged originals only anonymous GETs can queue a copy. HEAD, cookies,
authorization headers and disabled demand intake at the edge suppress hints.

### Canonical B2-first serving

The main media origin can use the existing `media_read_primary=b2` and
`gcs_fallback_enabled=true` policy. With `b2_demand_mirror_enabled=true`, an
anonymous canonical original GET that confirms a B2 404 and successfully serves
verified-size GCS bytes also inserts the existing coalesced demand hint. The
copy is asynchronous; playback does not wait for transfer. B2 outages, auth or
configuration failures, failed GCS delivery, and credentialed requests do not
enqueue a copy. Current uncached public-video policy, size/reference limits and
copy/erase coordination still govern hint eligibility and worker execution.

The running worker must actually consume `--demand-intake` with durable state;
changing the serving flags alone does not start copying. Keep GCS and its reader
credentials available. Verify `fos_read_enabled` is off when selecting B2 as the
main origin, because a separately enabled FOS mirror otherwise precedes origin
selection. Original hints do not migrate derivative families or objects outside
the existing original-video limits; those retain their separate bulk/derived
origin migration. Existing edge hits require no GCS origin read and need not be
globally purged to change which origin is selected on a cache miss.

`--demand-intake` separately enables one bounded KV demand page per invocation.
It defaults off. The edge flag does not start this worker; the worker flag does
not enable a hostname. Committed demand is processed even when new intake is off.
Use `--max-pending-demand` (default 10,000; maximum 100,000) to bound local pending
requests. To run only requested copies alongside a separate bulk backfill,
use `--demand-intake --demand-only`. This mode does not list GCS or schedule
remembered history or upload-notification work; it permits one object slot.
It still preserves durable demand, retry deadlines, source/version verification,
and copy/erase gates. Upload notifications cannot be combined with this mode.
Keep its SQLite state durable and separate from any other running worker.
With demand, notifications and history configured, use at least three
object slots; demand and history require at least two. Object slots are capped
at 1,000; demand intake reads at most 100 keys, each value at most 4 KiB.

Fastly's list API rejects colons in prefixes. The adapter lists the supported
`b2-demand` prefix, then validates exact `b2-demand:v1:{lowercase-sha256}` keys
and version-1 payloads. Other names/future versions are counted and retained;
scanning continues. Its opaque cursor is persisted; an invalid cursor resets
for the next pass. Invalid known-version payloads may be conditionally removed.
Saturation leaves new work in KV for a later scan.

Every accepted request commits to SQLite before generation-conditional hint
removal. Missing generation, conflict and uncertain acknowledgement never fall
back to unconditional deletion. Duplicates coalesce without resetting a retry
deadline. Schema updates are additive and restart-safe. SQLite owns retry
responsibility after acknowledgement: retain and back up the state directory.
For a live backup, use Python's SQLite `Connection.backup()` to another private
filesystem, then verify `PRAGMA integrity_check` on the backup. Restore that
backup with the single writer stopped, preserve the mapping and copy/erase
namespace, and revalidate it before resuming. A fresh source listing cannot
replace lost acknowledged demand or historical readiness state.

Every due demand request reconciles current policy/source and the current pinned
B2 version, even when the first hint only reported missing readiness. A valid
version-pinned HEAD with matching size completes demand without another upload;
matching source generation and destination readiness can be adopted into a new
local database. Authentication, outage or integrity failures preserve readiness
and defer. Only a confirmed missing exact version permits repair. The worker
stages checksum-verified source bytes, claims the existing copy gate, rereads
policy/source/readiness, records retry responsibility and clears local completion,
then conditionally removes only the observed readiness generation and uses the
existing verified PUT path under that same gate. Changed readiness stops repair.
All readiness invalidation paths now carry the pre-policy/source observed
generation, claim the shared gate, and recheck the relevant policy/source decision
before conditional removal. A new source generation uses the normal verified
refresh path; it cannot be indefinitely blocked by older remote readiness.

Active quarantine and unavailable/malformed policy defer; public pending
originals remain eligible under canonical reactive moderation.
Permanent policy denial, vanish/tombstone, erasing, missing source and unsupported
media finish that demand request without copying. Historical reconciliation
remains able to reconsider later approval. Retries wait at least 300 seconds;
new hints cannot bypass an upload's backoff. Uncertain PUT still retains its
copying gate indefinitely; repair never removes an erasing gate or B2 versions.

Demand, upload and history lanes rotate first access to the shared object/byte
budgets across passes, reclaim unused slots and attempt each hash once. Existing
partial files get priority; a new download waits for unfinished ungated
downloads. Completed staged files and gated hashes reserve their actual occupied
bytes without blocking unrelated work when space permits. Additional spool-gate
probes are capped at 16 per pass. Positive gate observations persist for spool
admission until a fresh per-hash check clears them; the separate five-minute
retry deadline does not erase probe progress. History alternates resumable and
checked-order candidates independently of wall-clock cadence, preserving ordinary
work opportunities even on an hourly timer. This scheduling cache never grants
copy permission or expires/removes a remote gate. By default an overcommitted spool
recovers by discarding only the current
worker's incomplete local download before PUT, freeing space for another partial
to finish. Durable jobs, remote objects and gates remain intact.

### Isolated demand staging

For a single-pass demand-only job, set `--demand-scratch-dir` to a separate
writable, pod-local volume with room for one maximum-sized original. Complete
downloads can upload in place. For a partial download the worker copies
the prefix into a private temporary directory on the separate volume and
fetches only the missing tail. New downloads also use that volume so a
full spool of locked files cannot block unrelated requests.
Reserve at least three times the maximum object size in the transfer budget. Each new download needs room in that budget
for the read, upload and verification. The job processes one object at a time.

The temporary source copy is removed on return or error. Discard the scratch
volume with the pod after a crash. After interruption, retry from the
durable prefix, if any. Keep the state volume, queue and attempt journal
across runs. An uncertain PUT
still leaves its gate closed and requires the recovery procedure above.

In this mode a locked request is due for another gate check after one hour.
Other retries still wait five minutes. `locked` records the current pass,
`demand_gate_waiting` counts queued requests with a recorded gate observation
(including those between checks), and `demand_scratch_staged` counts staging
attempts. Check `copies_completed`, `ready` and queue depth for actual progress.
Removing the flag restores durable-only staging. Existing retry deadlines stand.

Intake/listing failures are reported without abandoning
already committed work. Aggregate output includes demand intake/errors/saturation,
pending queues and oldest ages, reconciliation age, copy results, spool bytes
and reserved transfer bytes. Migration of an old database starts age tracking at
the migration time; it cannot reconstruct historical queue age.

The existing suspended production runner remains operator-owned. Set its cadence
and budgets from measured pass duration, queue ages, spool use and fallback
latency; require monitored error/saturation/stuck-gate alerts and an off-volume
restore drill before activation. Merging this CLI adds no schedule or alert
routing. Never enable automatic copies solely because local tests passed.
