# Trusted archive import v1

Private control plane at `/internal/archive/v1/{operation}`. It accepts no media
bytes and performs no provider verification downloads. A dedicated
`archive_import_token` is required; admin and moderation credentials do not authorize
this interface. `archive_import_enabled=true` enables admissions. Existing
registration, reconciliation and settlement remain available when admissions pause.

`admit`, `admit-copy`, `check`, `register`, `register-gcs`, `reconcile`, `settle`, and
`settle-copy` accept:

```json
{"version":1,"items":[{"sha256":"<64 lowercase hex>","owner":"<64 lowercase hex>","attempt":"<32 lowercase hex>","source":"<immutable source identity>","provenance":"<approved archive manifest identity>","size":99,"content_type":"video/mp4"}]}
```

Maximum 16 items and 64 KiB per request. Submit exactly one item per `settle-copy`
request. A larger typed batch returns HTTP 400 before making any changes. One
typed item uses at most 30 Fastly KV origin requests, including up to four attempts to
retire the admission, within the 32-backend-request limit.
This bound does not cover legacy `settle` batches. Under contention, retry failed
legacy cleanup items individually or in smaller batches rather than replaying
acknowledged successes.
Results preserve input order and identify the
hash and owner; each contains `ok` and `result`, or `error` (`policy_denied`, `invalid`,
`retry`). Retrying one item does not replay successful items. The importer is trusted
to bind approved archive identity to its existing creator account; this is not a public
Blossom upload or a creator signature.

Admission returns a generation string for the shared `b2-sync:v1:<hash>` no-TTL gate.
`register` adds that `generation`, destination `bucket`, and immutable `file_id` to the
original item. It stores metadata, references, provenance and the registration receipt
before releasing the gate. `reconcile` returns any existing admission and owner receipt.
`check` validates the generation and current removal policy before a storage write.
`admit-copy` obtains exclusion for compatibility writes even when the owner is already
registered. `settle` releases only the matching attempt; the durable CloudSQL authority
must establish that all physical effects have finished or were explicitly rejected.
Never use settlement to time out an uncertain write.

### GCS-backed originals

New `register-gcs` receipts require `archive_import_gcs_enabled=true`. This
separate switch defaults off. The trusted importer must first create or
verify the canonical object in `gcs_bucket` under the lowercase SHA-256 key,
checking the actual bytes, size and generation while holding the admission.
Blossom makes no provider calls during registration. Send the original
admitted item plus these fields, keeping the two generations distinct.

```json
{"generation":"42","bucket":"synthetic-media","file_id":"123456789"}
```

`generation` identifies the parent gate. `file_id` is the canonical GCS
generation as a nonzero decimal u64 string. The request envelope remains v1.
The returned owner receipt has `version: 2`, adds the configured `bucket`, and
keeps the existing ID derivation, SHA-256, owner, size, content type, created
flag and file ID fields. A later admission for another owner returns the same
storage binding so the importer can reuse those bytes.

```json
{"provider":"gcs","bucket":"synthetic-media","file_id":"123456789"}
```

Existing B2 storage stays untagged and `register` returns v1 receipts. A
different provider or GCS generation cannot replace an existing binding.
Disable the GCS switch to pause new registrations. These return `retry` and
retain their gate. Existing receipt replay, reconciliation, settlement and
playback remain available. Keep the upgraded reader and metadata writers
deployed because older binaries can discard the provider tag or v2 bucket.

After a demand worker claims and releases the gate, replaying the original
`admit` or `register-gcs` can return its persisted v2 receipt without changing
the successor's release. A retry can finish the original release only while
that exact attempt and generation still own the gate. A competing copy
returns `retry` and erasure denies replay. This does not provide a settlement
proof for either writer.

### Settlement

Cleanup MUST continue to use legacy `settle` once the durable authority establishes
that physical effects have finished or were explicitly rejected. This includes
policy-denied copies (vanish, quarantine or tombstone) and partial admissions that
claimed a gate without returning a generation or retaining an admission. Legacy
settlement drains only its owning attempt without requiring serving policy or
returning a copy proof. `settle-copy` obtains proof before processing; it MUST NOT
replace this generic cleanup drain. A policy-denied proof request leaves its gate
for legacy settlement to drain if policy denies before release. Policy can also
deny after release, leaving no copying gate to drain; legacy settlement is then
an idempotent no-op. Neither denial authorizes processing. A generic response
does not confirm current gate state.
When origin reads are configured, generic settlement observes its gate at the
origin before draining it; origin failures return `retry` rather than treating
an edge miss as completed cleanup. Services without that configuration retain
the legacy edge-only cleanup behavior.

For `settle-copy`, add the `generation` returned by `admit-copy` to the original
admitted item. Every item field must match the admission, or the exact item retained
by an earlier copy settlement. Blossom records the copy marker when it creates the
admission through `admit-copy`. A replay cannot add or remove a marker. Use
generic cleanup or reconciliation for in-flight admissions created before the
upgrade. A new attempt can produce typed proof after the earlier attempt has been
safely closed. Admissions without a marker cannot produce a typed proof. The generation must be
a canonical, nonzero decimal `u64` string. Before retiring the attempt, the
operation requires either its exact copying gate or the released gate for that
same attempt and admission generation.

A successful item returns this object in `items[n].result`:

```json
{
  "settled": true,
  "copy_settlement": {
    "version": 1,
    "sha256": "<64 lowercase hex>",
    "owner": "<64 lowercase hex>",
    "attempt": "<32 lowercase hex>",
    "state": "released",
    "admission_generation": "<admitted generation>",
    "released_from_generation": "<same admitted generation>",
    "parent_generation": "<observed released-gate generation>"
  }
}
```

Retirement atomically retains the admitted item and clears the active admission.
The operation conditionally releases the owning gate, observes that exact
released gate at the origin, and then rechecks policy before returning proof.
The initial policy check, ownership checks during retirement, and gate and
binding reads also use the Fastly KV origin. A blob record cleared by erasure
denies proof. A new admission may have no blob record. Missing
`metadata_kv_store_id` or `kv_origin_read_token`, or an unavailable origin,
returns `retry`.
`owner` comes from the retained item.
Both `admission_generation` and `released_from_generation` equal the
supplied generation; `parent_generation` identifies the observed released gate.
All three are canonical, nonzero decimal `u64` strings used as equality fences.

The proof describes the gate when read, followed by a fresh policy check.
These reads use separate KV keys and do not form a transaction. A later attempt
can claim the released gate, making this attempt's proof unobtainable.
A delayed admission for the same attempt cannot reclaim its unchanged exact
release. Intervening gate transitions can change the release fence, so the
original proof can become unobtainable and require reconciliation.
Missing or changed admission/binding, or a gate that no longer matches the attempt
and generation, returns `invalid`. These permanent refusals require reconciliation,
not retrying the same proof request. `retry` remains for unavailable KV state and
conditional-update contention; policy refusal remains `policy_denied`.

Retry the identical item after a lost response; the retained binding is reused,
and proof still requires the exact released gate and current policy. A missing
gate, a different attempt or admission generation, or an erasing parent cannot
produce this proof. Retired copy attempts cannot be readmitted with `admit-copy`.
Legacy `settle` returns only `{"settled":true}`; that acknowledgment
is not a copy-release proof, and a historical settlement without a retained copy
item cannot be upgraded to one by replaying `settle-copy`.

Rollback compatibility: edge versions predating typed settlement drop the copy
marker and retained `settled_copies` bindings when they rewrite an archive record.
Rolling forward cannot restore them. An affected attempt returns `invalid` on the
typed proof path. Legacy `settle` keeps its existing cleanup behavior.

See the [archive handler and synthetic contract](../../src/archive_import.rs) and
[parent-gate helpers](../../src/parent_gate.rs) for the implementation.

Registration preserves moderation status and existing ownership. New records start
pending. Untagged `archive_storage` keeps original GET and Range on B2.
Tagged GCS storage prefers a verified, version-pinned B2 replica and falls
back to the registered GCS generation. Both paths preserve the normal access
checks and archive processing restrictions. See the
[demand rollout checks](../runbooks/b2-original-sync.md#archive-originals).
The public hash URL and Blossom descriptor format are unchanged.

`process-thumbnail`, `process-transcode`, `process-transcript`, `process-moderation`,
and `process-index` use the same item envelope. Submit processing one item per request;
these run in the separate durable followup fleet, after canonical GCS compatibility.
They check provider/service responses instead of silently discarding dispatch failures.

`aggregate` accepts a distinct body containing `version`, `previous`, `next`, `count`,
`bytes`, and `mime_counts`. A CloudSQL-journaled batch contains up to 1,000 newly created
originals. A single conditional global stats update records both the delta and the
monotonic batch cursor; replaying an acknowledged batch does not count it twice. This
work runs separately from registration. Drain the aggregate queue before a full admin
statistics rebuild. Existing status-change counters remain eventually consistent.

Owner unlink removes archive receipts, provenance and retained copy-settlement
bindings, and writes a permanent, non-identifying owner/hash removal fence.
Full metadata erasure removes the private
archive record. Neither ordinary retries nor enabling the feature can override erasure.

Run `scripts/run-archive-import-tests.py` with Viceroy for real synthetic KV, ownership,
replay, authorization, aggregate idempotency, erasure and signed Range tests. Registration
must generate no media reads. The fixture checks the exact cold and warm
Range requests. Run `scripts/run-b2-canonical-demand-tests.py` for rollback,
unavailable origins, invalid versions, and demand eligibility.

Archive ownership mutations check permanent owner/hash and account-erasure fences inside
the generation-conditional update. Starting account erasure retires archive authority
and advances the creator list generation before enumeration. Empty creator lists and
blob-reference arrays remain as generation fences, containing no ownership associations;
expiring/deleting those keys would allow a delayed add-only request to recreate them.
This retirement applies to archive import authority; ordinary signed uploads retain their
existing account policy.

Erased blob metadata is stored as JSON `null`, which public lookup treats as absent.
Archive admission records are cleared of identity and provenance while their KV
generation remains. These empty records prevent a request prepared before erasure
from succeeding as an add-only insertion after erasure. Admission and metadata
mutations check owner policy and the writer generation inside every CAS retry.
