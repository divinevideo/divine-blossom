# Blossom on Bunny: Native Edge Scripting Runtime (Track 2)

Native TypeScript/Deno implementation of the Divine Blossom edge service for **Bunny Edge
Scripting** (Standalone `bunny.ts` and Pull Zone Middleware `middleware.ts`), backed by private
Backblaze B2, indexed SQL metadata (`schema.sql`), Cloud Run streaming upload delegation, B2 Native
all-version erasure, and Bunny CDN targeted purging.

> **Production isolation:** Canonical `media.divine.video` DNS and Fastly Compute (`src/main.rs`)
> remain untouched until cutover is explicitly verified and authorized.

## Verify locally

```sh
cd experiments/bunny-blossom
deno task verify
deno bundle --platform=deno bunny.ts -o /tmp/bunny-blossom-standalone.js
deno bundle --platform=deno middleware.ts -o /tmp/bunny-blossom-middleware.js
deno bundle --platform=deno probe_bunny.ts -o /tmp/bunny-blossom-probe.js
```

## Test direct uploads through Bunny Volume

Create an isolated pull zone with the existing Blossom service as the origin. This mode forwards
HTTP directly and sets the public host that Blossom uses in response URLs. Origin middleware
returned 502 for uploads in a live transport probe. Direct forwarding preserved the original body,
authorization, and Content-Length through 2 MiB over HTTP/1.1 and HTTP/2.

```sh
python3 deploy_bunny_blossom.py --mode passthrough --name "$staging_zone" \
  --origin "$staging_origin" --public-host "$staging_zone.b-cdn.net"
```

Use an isolated HTTPS Blossom origin with synthetic storage. Test a signed direct PUT with
`nak blossom upload` and test HEAD plus PUT with `blossom-client-sdk`. Verify the descriptor's URL,
Unix timestamp, hash, and size. Repeat an upload to check 200 after the original 201, and retrieve
the blob at the returned URL to compare the bytes. Verify OPTIONS advertises PUT and that the origin
sees the original authorization and length. Use a synthetic clip and a separately uploaded JPEG,
both larger than 8 KiB.

This mode disables Bunny caching and downstream caching. Keep the zone off production DNS until
canonical-host auth, posting, cache admission, and durable revocation for every served hostname pass
in staging. Moderation and appeals continue through the authoritative Blossom origin and its
existing storage.

## Architecture

- **Entrypoints**:
  - `bunny.ts` — Standalone Bunny Edge Script (`ScriptType=0`, `BunnySDK.net.http.serve`)
  - `middleware.ts` — Pull Zone Middleware (`ScriptType=2`, `BunnySDK.net.http.servePullZone`) so
    cached public media HITs pay `$0` script compute while misses and authenticated/control routes
    run through `createApp`.
  - `probe_bunny.ts` — Ephemeral in-memory conformance probe (`GET/HEAD /health`).
- **Media delivery (`GET`/`HEAD`)**:
  - Originals `/<sha256>[.<ext>]`, video thumbnails `/<sha256>.jpg` & `/<sha256>/thumbnail`, HLS
    `/<sha256>.hls` & `/<sha256>/hls/*`, quality variants `/<sha256>/{1080p,720p,480p,360p}[.mp4]`,
    audio `/<sha256>.audio.m4a`, WebVTT transcripts `/<sha256>.vtt`, `/<sha256>.<lang>.vtt`,
    `/<sha256>/VTT`, sound analysis `/<sha256>/sound`, provenance `/<sha256>/provenance`.
  - Full `BlobMetadata::access_for` parity: `active`/`pending` public, `age_restricted` (`401`
    anonymous / `200 private, no-store` for NIP-98 or Blossom GET viewers including legacy optional
    expiry), `restricted` (owner/admin only), `banned`/`deleted`/quarantined (`404`).
  - Public CDN caching (`public, max-age=300, s-maxage=86400`) on unrestricted `active` media when
    `BLOSSOM_PUBLIC_CACHING=true`; `private, no-store` on `pending`, authenticated, restricted, and
    error responses.
- **Uploads, management & control plane**:
  - `HEAD /upload` (BUD-06), `PUT /upload` (streaming proxy to `BLOSSOM_UPLOAD_SERVICE_URL` or
    bounded direct B2 write; blocks legal holds/bans with `403`), `POST /upload/init` &
    `POST /upload/<id>/complete`, `POST /transcribe`.
  - `GET /list/<pubkey>` using indexed `blob_owners` join table with `?limit=&cursor=` pagination.
  - `DELETE /<sha256>` (multi-owner ref decrement, tombstone + durable `purge_outbox`),
    `DELETE /vanish` (GDPR erasure), `PUT /report` (BUD-09), `PUT /mirror` (BUD-04).
  - Subtitle jobs (`/v1/subtitles/jobs*`, `/v1/subtitles/by-hash/*`), transcode/transcript webhooks
    with monotonic generation checks, moderation (`/admin/moderate`, `/admin/api/moderate`,
    `/admin/api/delete`, `/admin/api/restore`, `/admin/api/quarantine`, `/admin/api/bulk-approve`,
    `/admin/api/vanish`), admin inspection (`/admin/api/stats`, `/recent`, `/users`, `/user/<pub>`,
    `/blob/<hash>[/content|/hls/*]`), `/internal/archive/v1/*`, `/api/bunny-playback/<parent>`, and
    `/admin/api/b2-cdn-purge/drain` (B2 Native all-version erasure + Bunny CDN URL/wildcard purge).
- **Migration & deployment tools**:
  - `migrate_kv_to_sql.py` — Idempotent Fastly KV (`blossom_metadata`) → SQL migration (supports
    `--from-backup` JSON or live `--kv-store-id`, `--sqlite-path` or `--sql-url`, `--dry-run`).
  - `deploy_bunny_blossom.py` — Bundles and deploys Standalone or Middleware script to Bunny Edge
    Scripting, binds runtime secrets, and configures Pull Zone `EnableCacheSlice=true` plus
    pre-cache bypass Edge Rules for `Authorization`, non-GET/HEAD, and control-plane routes.
  - `block_media_bots.py` — Compares or applies the Edge Rules that refuse media to AI crawlers and
    scrapers. It changes nothing else on the zone.

## Refusing media to AI crawlers

`media.divine.video` is Bunny Pull Zone `7067084`. The rules use Block Request, which runs before
the cache lookup, so cached files are refused too. Google, Bing, Apple and link previews keep
access. Only bots that identify themselves are stopped.

```bash
python3 block_media_bots.py --pull-zone-id 7067084           # compare, read-only
python3 block_media_bots.py --pull-zone-id 7067084 --apply   # operator step, changes production
```

If `--apply` fails partway, run it again. Then check a public clip that is already cached. The bots
cover both rules and a hyphenated name, and the browser request comes last, to show that viewers did
not inherit a refusal:

```bash
URL=https://media.divine.video/<sha256>
for UA in 'Mozilla/5.0' 'GPTBot/1.3' 'ClaudeBot/1.0' 'ChatGPT-User/1.0' 'OAI-SearchBot/1.3' \
  'Googlebot-Video/1.0' 'ShowyouBot' 'Mozilla/5.0'; do
  echo "$UA: $(curl -sI -A "$UA" "$URL" | grep -iE '^HTTP|^cdn-cache:' | tr -d '\r' | paste -sd' ' -)"
done   # the four AI bots are refused; everyone else gets 200
```

To undo it, disable or delete the rules whose description starts with `media-bots:`. The next
`--apply` puts them back.

## Admin vanish retries

Repeat the same account request with backoff until HTTP 200 and `vanished: true`. A 202 means
deferred work remains. A 5xx response with only errors also requires a retry. Alert on repeated
errors without progress. A failing catalog read can block later rows, so keep the separate purge
drain running.

Treat `pending` as a bounded count. SQL counts up to 100 owned blobs and 100 queued jobs for the
account in one snapshot. B2 counts observed deferred entries and a bounded page of outstanding
markers. An unscanned continuation contributes one until the scan reaches it. Failed attempts remain
retryable and count toward `errors` only on this route.

## Upgrade existing catalogs before enabling admin vanish

**Admin vanish requires B2-only storage.** With `BLOSSOM_GCS_BUCKET` (even without working read
credentials) or `BLOSSOM_UPLOAD_SERVICE_URL` configured, a valid admin vanish returns HTTP `503`
with `vanished: false` and zero deletions before changing ownership. The drain still invalidates CDN
caches but keeps physical cleanup queued. Bunny's B2 eraser only deletes from B2 and cannot verify
deletion of GCS originals or historical Fastly Object Storage (`divine-media-delivery`) replicas.

Before switching any writer, eraser or drain to B2-only mode and before enabling Bunny physical
erasure or admin vanish, freeze upstream writes, drain in-flight requests, disable Fastly Object
Storage reads and write-back (`fos_read_enabled=false`, `fos_write_back_enabled=false`), and
inventory every non-B2 store: historical GCS and delegated storage (including resumable uploads,
versions and derivatives) and Fastly Object Storage (`divine-media-delivery`, whose historical bulk
copies survive even when both feature flags are off). Preserve holds and ownership, verify migrated
media in B2, reconcile all upstream and Fastly Object Storage copies through authorized cleanup, and
require a verified empty Fastly Object Storage replica inventory (or verified authorized
reconciliation of all historical copies). Removing configuration or turning feature flags off alone
proves nothing. Keep cutover blocked while non-B2 copies remain, coverage is uncertain or new writes
can recreate them. Only then retire both settings on all instances and test erasure with a synthetic
account.

**Production admin vanish cutover also remains blocked on eight vanish-contract and runtime-budget
parity gates:**

- **Derived-audio references (`audio_map:*`, `audio_refs:*`):** Bunny does not yet track or enforce
  Fastly's source-video reference counts for shared derived audio during erasure. Both
  `migrate_kv_to_sql.py` and `migrate_kv_to_b2.py` fail closed if any `audio_map:` or `audio_refs:`
  keys exist in Fastly KV or a backup. Keep production admin vanish cutover blocked until
  derived-audio parity is implemented or all derived-audio relationships are reconciled before
  import.
- **Durable per-blob erasure evidence (`erasure:v1:<digest>`):** Bunny's cleanup completion path
  does not yet persist durable erasure evidence records (see
  [docs/erasure-evidence.md](../../docs/erasure-evidence.md)). Keep production admin vanish cutover
  blocked until durable evidence persistence is implemented and verified on failure paths before
  allowing terminal completion.
- **Authenticated vanish audit delivery (`/audit/vanish`):** Bunny's `POST /admin/api/vanish`
  completion path does not yet deliver retryable authorization and completion audit records (see
  [docs/api/vanish-contract.md](../../docs/api/vanish-contract.md)). Keep production admin vanish
  cutover blocked until retryable audit delivery is implemented and verified to block terminal HTTP
  `200` `vanished: true` when delivery fails.
- **B2 KV catalog version history, retained account metadata, and unconditional S3 PUT fencing
  (`B2Catalog` only):** `B2Catalog` purges all object versions and delete markers for `owners/`,
  `owner_cleanup/`, `vanish/`, `purge/`, `purge_cleanup/`, and `vanish_cursor/` keys, but
  overwriting canonical `blob/<hash>.json` (and ordinary deletes of auxiliary `owner_writes/` /
  `vanish_cursor_writers/` / `recent/` / `writers/` / `purge_writers/` / `purge_scan/` keys) leaves
  non-current versions in a versioned B2 KV bucket that can still link a vanished account to prior
  hashes, and `owner_generation/<owner>`, expired `owner_writes/<owner>/*` and
  `vanish_cursor_writers/<owner>/*` intent/claim keys (when best-effort cleanup fails),
  `purge_scan/vanish/<owner>/cursor.json` (when concurrent acknowledgements empty the queue), and
  `purge_scan/purge_cleanup/cursor.json` (if a concurrent global drain checkpoints on that account)
  can remain as current account-linked keys even on single-version storage. In addition, because
  Backblaze B2's S3 API lacks server-side conditional fencing tokens on `PutObject` (unlike
  `SqlCatalog`'s token-qualified conditional SQL `UPDATE`/`DELETE`), a `B2Catalog` HTTP `PUT` (such
  as `purge_cleanup/` or `vanish_cursor/`) delayed beyond the 120-second writer lease expiry can
  land after a competing retry takes over and returns `200 vanished: true`. Keep production
  `B2Catalog` vanish cutover blocked until storage-enforced fencing or durable reconciliation for
  uncertain writes, fenced cleanup of `owner_generation/<owner>`, expired `owner_writes/<owner>/*`
  and `vanish_cursor_writers/<owner>/*`, `purge_scan/vanish/<owner>/cursor.json`, and
  `purge_scan/purge_cleanup/cursor.json`, plus non-current `blob/` and auxiliary KV version cleanup
  are implemented and verified for both historical and future writes (or production uses
  `SqlCatalog`; verified single-version KV storage with reconciled historical metadata avoids
  non-current version history only and still requires the current-key cleanup and uncertain-write
  fencing), preserving holds and audit obligations.
- **Runtime subrequest and concurrency budgets (all catalogs):** Bunny Edge Scripting enforces a
  50-total-subrequest ceiling per inbound request and queues excess above 10 concurrent fetches
  FIFO. Multi-step catalog operations (`B2Catalog` S3 calls or `SqlCatalog` queries), B2 Native
  per-version deletions (listing up to 100 versions and deleting up to 20 versions individually per
  batch), and CDN purges can exceed 50 subrequests in one request. Keep production admin vanish and
  purge-drain cutover blocked until end-to-end retryable progress is proven within the deployed
  runtime's actual subrequest, concurrency, and wall-clock budgets across catalog, B2 Native
  deletions, and CDN purges — or until vanish/drain runs on a dedicated higher-limit erasure worker.
- **Legacy Fastly KV (`blossom_metadata`) account index, provenance, and archive receipt cleanup /
  retirement:** Because `FastlyKvOverlayCatalog` keeps legacy Fastly KV read-only and mutates only
  the Bunny primary catalog, admin vanish can return HTTP `200` `vanished: true` while Fastly KV
  still retains `list:<pubkey>`, `archive-list:v1:<pubkey>`, `index:users`, `index:recent`,
  `refs:*`, `blob:*`, signed upload/delete provenance (`auth:<hash>:upload`, `auth:<hash>:delete`),
  subtitle job records (`subtitle_hash:<hash>`, `subtitle_job:<job_id>`), and `archive:v1:<hash>`
  metadata (whereas [docs/api/vanish-contract.md](../../docs/api/vanish-contract.md) requires
  account-list and user-index removal, Fastly's vanish path deletes `list:<pubkey>`,
  `archive-list:v1:<pubkey>`, `auth:<hash>:upload`, `auth:<hash>:delete`, `subtitle_hash:<hash>`,
  and `subtitle_job:<job_id>` on sole-owner erasure, and
  [docs/contracts/archive-import-v1.md](../../docs/contracts/archive-import-v1.md) requires removing
  owner archive receipts/provenance/settlement bindings). Keep production admin vanish cutover
  blocked while the legacy Fastly KV store remains retained unless verified authorized retirement or
  retryable cleanup/reconciliation of `list:<pubkey>`, `archive-list:v1:<pubkey>`, `index:users`,
  `index:recent`, `refs:*`, `blob:*`, `auth:<hash>:upload`, `auth:<hash>:delete`,
  `subtitle_hash:<hash>`, `subtitle_job:<job_id>`, and `archive:v1:<hash>` metadata is enforced
  before certifying terminal completion — including a synthetic sole-owner cutover check verifying
  their absence (including `archive-list:v1:<pubkey>` with an archive-only entry,
  `auth:<hash>:upload`, and `auth:<hash>:delete`).
- **Archive import receipts and permanent re-registration fences:** On Bunny, unlinking a shared
  blob does not yet remove owner-linked archive receipts, provenance, or settlement bindings or
  enforce permanent owner/hash and account-erasure archive fences
  ([docs/contracts/archive-import-v1.md](../../docs/contracts/archive-import-v1.md)), so an
  authorized archive registration (`/internal/archive/v1/*`) can re-attach a vanished owner. Keep
  production admin vanish cutover blocked until historical `archive:v1:<hash>` records are
  reconciled and either archive registration writers (`/internal/archive/v1/*`) are retired/disabled
  or permanent archive fences are implemented and verified (including a cutover test with a shared
  archived blob confirming that the other owner survives and a delayed archive registration cannot
  restore the vanished owner).
- **Asynchronous derivative writers (transcode, thumbnail, subtitle/ASR, sound analysis, and
  translation workers — all catalogs):** Independent derivative workers (such as
  `cloud-run-transcoder/src/translation_jobs.rs`) can read a source blob or transcript, wait for
  processing, and later write derived objects into the same B2 `<hash>` prefix after admin vanish
  has verified the prefix empty, cleared `cleanupPending`, and returned HTTP `200` `vanished: true`,
  leaving late derived media undiscoverable on both `SqlCatalog` and `B2Catalog`. Keep production
  physical erasure and admin vanish cutover blocked until queued and in-flight derivative writers
  for affected hashes are drained and fenced against late publication, or durable reconciliation
  covers late derivative writes before terminal completion. Include a cutover acceptance test that
  pauses a derivative worker after its source read and verifies its output cannot survive successful
  erasure.

Pause writes and drain any outstanding erasures with the previous runtime before upgrading. Old
purge jobs have no account attribution. Because the previous runtime's drain skipped hyphenated
derivatives (such as `<hash>-thumbnail.jpg`) and permitted a missing CDN purger while still writing
a completed detached tombstone (`status: "deleted"`, `owners: []`, `gate: null`,
`cleanupPending: false`), legacy drain completions must also pass the media-bucket tombstone
inventory and CDN verification checks below. New catalogs can start directly with the current schema
and import tools.

**Block cutover on ownerless gated records, detached `cleanupPending` rows, unindexed legacy media,
and detached tombstones with residual media or unverified CDN purge.** Older direct uploads could
store bytes under a bare UUID gate before recording an owner, older `PUT /mirror` calls wrote bytes
to the media bucket before creating a catalog row, older B2 deletions wrote `cleanupPending: true`
before enqueueing the purge job (so a failed queue write left an ungated detached row with bytes
still stored and no outbox job), and older drains could leave hyphenated derivatives or unpurged CDN
copies behind a detached tombstone. Draining purge jobs or scanning catalog rows alone cannot catch
all four cases. Keep writers paused and admin vanish disabled until all applicable checks pass:

- SQL: run [preflight_vanish.sql](preflight_vanish.sql) against the primary before upgrading and
  again after imports and backfill. Require a successful query with zero rows. It checks both the
  gate and `cleanup_pending` / `$.cleanupPending` representations (including ungated detached rows
  with `cleanupPending: true`) and treats an explicit empty `owners: []` array as authoritative over
  any stale singular owner.
- B2: the owner backfill below fails on the first ownerless gated blob or detached row with
  `cleanupPending: true` and reports its hash. Only a successful full run counts. After
  reconciliation, restart from the beginning. The backfill can safely repeat index writes.
- Media bucket inventory: enumerate every stored file version in `BLOSSOM_B2_BUCKET`, including
  hidden and non-current versions and hyphenated derivatives such as `<hash>-thumbnail.jpg`. Cover
  the bucket root and all historical prefixes. Compare against the canonical catalog and any active
  overlay or import source. Block cutover on any hash without a catalog row or any version matching
  a detached tombstone (`status: "deleted"`, `owners: []`). Verified empty tombstones pass.
- Erasure coverage: **any media version outside the active eraser prefix blocks cutover**, even for
  a live owned row with an identical copy in the active prefix. The eraser lists only
  `<active-prefix><sha256>*` using `BLOSSOM_B2_PREFIX`, falling back to `SPIKE_B2_PREFIX` or the
  bucket root. Compare exact keys for each hash. A nested old prefix is outside that range even when
  the active prefix is the root. Stop old writers, preserve holds and ownership, verify any required
  migration, and reconcile and remove historical copies under authorization. Repeat the full
  inventory and require zero out-of-scope versions before cutover.
- For erasures drained by the previous runtime, verify CDN invalidation completed or cached copies
  have expired before cutover, and reconcile any pre-existing orphaned subtitle records (`subtitles`
  rows for already-deleted blobs in SQL, or `subtitles/by-job/*` objects in `B2Catalog` lacking a
  `subtitles/by-hash-jobs/<hash>/<job_id>` or `subtitles/by-hash/<hash>/<lang>.json` entry from
  historical single-version forced replacements or partial subtitle writes).

For each reported hash (ownerless gated row, detached `cleanupPending` row, unindexed media prefix,
or detached tombstone with residual stored versions), confirm all writers have stopped, including
in-flight storage requests. Reconcile trusted upload and mirror records, stored versions and
derivatives, legal and quarantine holds, and purge jobs. Never infer ownership from a stale index or
use `withdrawSettledWrite` on a bare UUID. Keep cutover blocked on missing evidence, inconsistent
metadata, or an unknown gate.

Repair offline in the primary catalog. For an existing gated or detached `cleanupPending` row, match
the exact hash, revision, empty owners and original gate/cleanup state against the evidence and use
`catalog.cas(hash, row.revision, next)` with a copy of the row, revision incremented by one and all
holds preserved. For an unindexed legacy mirror prefix with no catalog row, confirm no row exists
and create `next` with `catalog.cas(hash, null, next)` (`revision: 1`, verified metadata, preserving
any existing holds). Stop on conflicts. Two possible outcomes:

- For a confirmed interrupted legacy direct upload (bare UUID) or legacy mirror with verified
  ownership, set `owners` to the verified keys and `gate` to `withdrawn:upload:<original-uuid>` (or
  `withdrawn:mirror:<new-uuid>` with `status: "pending"` for an unindexed mirror) in that same
  write. This restores the owner index while keeping bytes hidden and allows erasure once holds are
  released. Restoring ownership alone on a bare UUID leaves it blocking erasure.
- Only after an authorized erasure with verified absence of all versions and derivatives, completed
  CDN purge, no pending work and no holds, record a detached tombstone (using `row.revision` for an
  existing row or `null` for an unindexed prefix). Keep `owners: []`, set `status: "deleted"`,
  `deletedAt` to the erasure time, `cleanupPending: false` and `gate: null`, omit `ownerDeleted` and
  pass `{ requireUnquarantined: true }` as the fourth CAS argument. This applies to reconciled
  detached `cleanupPending` rows and to fully erased ownerless rows retaining a withdrawn gate. For
  an existing detached tombstone with residual stored versions or derivatives, verify authorized
  erasure and absence of holds, delete all remaining versions and derivatives, and verify CDN purge
  or cache expiry; the verified empty tombstone then passes the inventory check unchanged (if a hold
  applies, preserve it and keep cutover blocked until resolved). Never clear a gate or
  `cleanupPending` on its own.

Read back the row and verify its owner index and holds. Repeat the full check before proceeding.

- For SQL databases without `purge_outbox.vanish_owner`, apply `upgrade_vanish.sql` once. For a
  preview database with `vanish_owner` but no `deletion_revision`, run
  `ALTER TABLE purge_outbox ADD COLUMN deletion_revision INTEGER;` instead of the upgrade script.
  For SQL databases created before versioned quarantine holds (`quarantine_holds.version` /
  `quarantine_holds.active`), apply `upgrade_quarantine.sql` once and re-import `quarantine:v1:*` so
  pre-existing rows receive their true Fastly versions and inactive releases. **Then apply
  `schema.sql` to every catalog**, even if those columns already exist. It restores missing indexes
  for array and legacy singular owners and respects explicitly empty arrays. The local SQLite
  importer handles these steps automatically.
- For an existing B2 metadata bucket, run `deno run --allow-env --allow-net backfill_owners.ts` with
  the runtime's metadata bucket settings. Verify the scanned count against the canonical blob
  inventory. The idempotent backfill restores all canonical owner keys, including those for hidden
  records without overwriting blob metadata.

With Fastly KV fallback, admin vanish returns 503 until a full legacy import has been verified.
Freeze legacy writes. Import all `blob:*`, `refs:*`, `tombstone:*` and `quarantine:v1:*` data into
the primary. Compare canonical owner and hold records with the source inventory, including a held
blob absent from its owner's list. Resolve skipped records and mismatches before setting
`BLOSSOM_FASTLY_KV_VANISH_IMPORT_VERIFIED=true`. Backfilling primary indexes alone cannot recover
unlisted legacy holds. Keep legacy owner lists read-only while the overlay is in use because its
cursors are offsets. Clear the verification flag before changing the import or fallback source.
Because overlay mutations never delete from Fastly KV, retiring or reconciling `list:<pubkey>`,
`archive-list:v1:<pubkey>`, `index:users`, `refs:*`, `blob:*`, and `archive:v1:<hash>` in legacy
Fastly KV (and retiring archive writers or enforcing permanent archive re-registration fences)
remains a hard gate before relying on production admin vanish completion.

For **every SQL or B2 catalog previously imported from KV**, including standalone catalogs without
fallback, compare every owner, owner index and hold with the frozen source before enabling deletes.
Check tombstone-only hashes against `refs:*`. Earlier importers could write an empty owner array
even when references existed. A schema upgrade cannot distinguish this case from a deliberate
detach. Replaying a SQL import checks source tombstones against stored holds, owners and indexes. If
they conflict, keep deletes off and reconcile any subsequent changes before rebuilding in a fresh
catalog from a complete source. After a failed remote import, also check for partial records from
earlier tools. A successful retry alone cannot verify the inventory.

Both importers accept a flat KV map or the JSON envelope from `scripts/backup_kv_store.py`. Restore
B2 backups into a fresh bucket or prefix. The B2 importer rejects `--skip-existing` with a backup or
a quarantine-only scan. The option applies only to live blob imports.

Use lowercase hash keys for live blobs and references. Start a fresh scan when upgrading the live B2
importer. Discard checkpoints from older versions. The live B2 importer processes all tombstones
before each blob scan, including on resume. A missing or null blob still gets a held record with any
owners from `refs:*`. With `--skip-existing`, matching records get their indexes repaired and
conflicting records stop the import. Run `backfill_owners.ts` after any import started with an older
version to repair interrupted writes. An unknown blob status without a tombstone stops both
importers for reconciliation. Run imports offline and check the full inventory before setting the
verification flag in the deploy script's `--env-file` under `env`.

Configure the CDN purger before enabling deletes. Missing purge configuration leaves ordinary and
account purge jobs pending. Use a bucket-scoped B2 eraser key with `listFiles` and `deleteFiles`.
The [B2 v4 authorization response](https://www.backblaze.com/apidocs/b2-authorize-account) must list
`BLOSSOM_B2_BUCKET_ID` and `BLOSSOM_B2_BUCKET` together and cover the entire media prefix.
Unrestricted keys without a bucket mapping and mismatched configurations leave erasure pending
without listing or deleting versions.

**Block all account writes and drain in-flight requests and asynchronous derivative writers before
relying on admin vanish.** Direct `PUT /upload` and `PUT /mirror` authenticate, read or fetch the
body, and compute the hash before reserving the row; with `BLOSSOM_UPLOAD_SERVICE_URL` set,
delegated uploads and resumable completions also store bytes upstream before this catalog indexes
ownership; and independent derivative workers (transcode, thumbnail, subtitle/ASR, sound analysis,
and translation workers) can publish derived artifacts into the same B2 `<hash>` prefix after a
source read without going through per-account upload admission. Because the catalog cannot observe
pre-reservation uploads or fence independent derivative writers, an already-admitted upload, mirror,
resumable completion, or in-flight derivative job could otherwise write bytes after
`POST /admin/api/vanish` returns HTTP `200` with `vanished: true`. Keep production physical erasure
blocked until queued and in-flight derivative writers are drained and fenced (or covered by durable
reconciliation before terminal completion) and verified with a paused-worker cutover test.

Once a direct `PUT /upload` or `PUT /mirror` commits its reservation CAS, the hash is reserved and
its owner is indexed before writing media. During the write, admin vanish returns `202`, a competing
upload returns `503`, and a competing mirror or owner delete returns `409`. Status callbacks receive
a retryable `503` until publication. Subtitle jobs cannot start and physical deletion stays queued
while the write is outstanding.

A storage refusal (400, 401, 403 or 413) or a completed write whose publication was withdrawn leaves
a hidden `withdrawn:` record. Cleanup can proceed once any holds are released. Only a pending,
unheld and unrestricted withdrawal can be retried with a new authenticated write of the same hash.
The retry must reserve the current revision and write the bytes again. Deleted or moderated media
remain blocked. A competing moderation request can receive `409` during a B2 writer claim and must
retry after the claim releases.

For a lost reply, expired writer claim or interrupted catalog update, keep erasure pending until the
write is reconciled. To reconcile a single reservation offline:

1. Pause writers. Read the hash, revision and full `upload:` or `mirror:` gate from the primary
   catalog. Verify the exact writer has stopped and no outstanding storage or catalog request can
   still commit. Lease expiry alone is insufficient. If uncertain, leave the reservation intact.
2. From a trusted maintenance session using that primary `SqlCatalog` or `B2Catalog`, import
   `withdrawSettledWrite` from `./app.ts`. Call
   `await withdrawSettledWrite(catalog, hash, { gate }, revision)` with the verified values. On
   false or error, recheck the record and writer before any retry. Never clear a gate by hand
   (outside the verified-erasure detached tombstone procedure above).
3. Confirm the record is still hidden and its owners and holds are unchanged. Retry the original
   erasure or purge through the normal runtime and verify completion before resuming writes.

B2 writer claims last two minutes. Before cutover, check that bucket listings reflect completed
writes and that delayed storage operations settle within the claim window, including clock skew.
Measure subrequests and duration for an admin vanish request that scans held pages, detaches owners
and drains versioned deletions. Confirm the deployed runtime can finish within its limits and retry
any remaining work. Keep writes disabled if these checks fail.

Verify that a synthetic held account stays pending and that a sole-owner test blob completes only
after erasure and CDN purge. Keep admin vanish off if either check fails.

## B2 list pagination

Treat `x-next-cursor` as opaque. An empty page can still have a continuation when visibility filters
hide all its rows. Pass it back as `cursor` until the header is absent. Public B2 cursors are scoped
to the account and catalog. Rotating the metadata key invalidates them, so restart pagination after
an invalid cursor response. Legacy timestamp and hash cursors remain readable. Before rollout, check
that a filtered page resumes on another instance using the same catalog settings and Web Crypto
support for HKDF and AES-GCM.

## B2 admin summaries

The B2 admin user summary samples up to 19 accounts within a 40-subrequest total fetch budget (at
most 20 records per account by default, staying under Bunny's 50-subrequest per-request ceiling). It
counts only visible records whose canonical metadata confirms ownership. Use paginated listings for
inventory. Account erasure checks all pages, including hidden records.

## Durability note

Bunny Database is in public preview and documents possible acknowledged-write loss during primary
failover (up to 10 seconds or 4096 WAL frames). `SqlCatalog` speaks standard libSQL-over-HTTPS
(`https://.../v2/pipeline`, auto-normalizing `libsql://` URLs), so production deployments can point
`BLOSSOM_SQL_URL` at any durable primary libSQL/Turso endpoint or migrate behind a Postgres HTTP
adapter before cutting over canonical `media.divine.video` DNS.

## Remaining parity items before canonical `media.divine.video` cutover

- Admin browser OAuth HTML dashboard (`/admin`, `/admin/auth/google`, `/admin/auth/github*`,
  `/admin/logout`) — Bearer-token admin API is implemented; OAuth HTML UI remains deferred or hosted
  separately.
- Full catalog migration from Fastly KV `blossom_metadata` (`migrate_kv_to_sql.py`) plus dual-write
  or freeze window so Fastly and Bunny metadata do not diverge during cutover.
- Derived-audio reference preservation and erasure enforcement (`audio_map:*`, `audio_refs:*`); both
  KV importers fail closed on derived-audio keys until parity or reconciliation is complete.
- Durable per-blob erasure evidence (`erasure:v1:<digest>`,
  [docs/erasure-evidence.md](../../docs/erasure-evidence.md)) and retryable authenticated vanish
  audit delivery (`/audit/vanish`,
  [docs/api/vanish-contract.md](../../docs/api/vanish-contract.md)), required before enabling
  production `POST /admin/api/vanish` cutover.
- B2 KV catalog storage-enforced uncertain-write fencing (or durable reconciliation), fenced cleanup
  of `owner_generation/<owner>`, expired `owner_writes/<owner>/*` and
  `vanish_cursor_writers/<owner>/*`, `purge_scan/vanish/<owner>/cursor.json`, and
  `purge_scan/purge_cleanup/cursor.json`, plus non-current version cleanup for `blob/<hash>.json`
  and auxiliary KV keys when using `B2Catalog` (or use `SqlCatalog`; verified single-version KV
  storage with reconciled historical metadata avoids non-current version history only and still
  requires the current-key cleanup and uncertain-write fencing).
- End-to-end subrequest, concurrency, and wall-clock budget validation for admin vanish and purge
  drain within Bunny Edge Scripting limits (50 total subrequests / 10 concurrent fetches FIFO across
  catalog, B2 Native per-version deletes, and CDN purges), or a dedicated higher-limit erasure
  worker.
- Legacy Fastly KV (`blossom_metadata`) `list:<pubkey>`, `archive-list:v1:<pubkey>`, `index:users`,
  `refs:*`, `blob:*`, and `archive:v1:<hash>` retirement or retryable cleanup, plus retiring
  `/internal/archive/v1/*` writers or enforcing permanent owner/hash and account-erasure archive
  fences (including a shared archived blob cutover test confirming co-owner survival and delayed
  registration rejection).
- Draining and fencing queued/in-flight asynchronous derivative writers (transcode, thumbnail,
  subtitle/ASR, sound analysis, and translation workers) against late B2 publication (or durable
  reconciliation before terminal completion) across both `SqlCatalog` and `B2Catalog`, verified with
  a paused-worker cutover acceptance test.
- Production durability validation of the selected SQL primary under failover and sustained load.

## Read-only media origin

Bundle `bunny_read.ts` with `deno bundle --platform=deno bunny_read.ts -o /path/to/read.js`. Publish
as a standalone script on a dedicated hostname with the read bindings `BLOSSOM_B2_REGION`,
`BLOSSOM_B2_BUCKET`, `BLOSSOM_B2_KEY_ID`, `BLOSSOM_B2_KEY`, optional `BLOSSOM_B2_PREFIX`, and the
existing GCS fallback bindings where required. Set `BLOSSOM_POLICY_ORIGIN` to the writer's direct
HTTPS origin, without a trailing slash. Never point it at the public CDN. It must answer anonymous
`HEAD /<hash>` with a matching `X-Sha256`, MIME type and `X-Content-Length`. The writer owns policy
throughout.

Route only public binary GET and HEAD requests using a Change Origin URL rule on the media zone.
Keep authenticated requests, manifests, derived audio, metadata and mutations on the writer.
Preserve cache bypass rules, disable stale serving and error caching and verify that the combined
cache lifetime stays under the takedown deadline. Check `X-Blossom-Origin` for `bunny-read`, compare
a complete original to its hash, seek in a rendition, and check a denied hash and the upload
capability endpoint. Remove the rule to roll back. There is no writer migration or catalog replay.

To generate missing video thumbnails bind `BLOSSOM_UPLOAD_SERVICE_URL` (direct HTTPS origin) and
`BLOSSOM_THUMBNAIL_TOKEN`. Without both bindings missing thumbnails return 404. This path requires
stored video derivatives. Missing MP4 renditions can use the verified MP4 original as a fallback. To
enable direct range streaming from verified immutable storage versions, bind a shared
`BLOSSOM_READ_ORIGIN_TOKEN` on `bunny_read.ts` and the matching `read_origin_token` secret on the
writer. When the writer's authenticated bare `HEAD /<hash>` response includes a verified immutable
storage version (`X-Blossom-Verified-B2-Version` and/or `X-Blossom-Verified-Gcs-Generation`), the
read origin streams requested byte ranges directly from that pinned version (verifying the returned
version header, framing, length, and `Content-Range`, and rechecking that the verified version did
not change before releasing bytes). Public viewer `HEAD` requests never receive those internal
version headers. Legacy or unversioned originals fall back to in-memory full-object SHA-256
verification up to 24 MiB; larger unversioned originals return 503. Prefer renditions for large
videos.

A writer-confirmed JPEG resolves to the verified original for both `.jpg` and `.jpeg`. The read
origin omits optional `X-C2PA-Manifest-Id` and `X-Source-Sha256` storage metadata. Keep the existing
provenance endpoint on the writer.

### Public read cache

The read origin sets a 30-day shared lifetime for verified public originals and seven days for
public derivatives. A native JPEG served at its original hash with a JPG suffix is an original. A
video poster at the same suffix is a derivative. Browsers can reuse either for five minutes. Policy
must allow public caching on the initial writer check and, whenever a post-storage recheck runs, on
that recheck too. Query strings, authorization, cookies, private responses, errors and empty
renditions remain outside this shared cache.

Fast GET reads within `BLOSSOM_RECHECK_AFTER_MS` (default `500` ms, bounded to `0..=1000` ms,
strictly under the writer's 2 s spacing between durable Bunny purge rounds) skip the post-storage
recheck. For buffered originals (`key === hash` and unpinned MP4 fallbacks), the window covers full
download and SHA-256 verification before Round 2 sweeps any concurrent revocation. For streamed
derivatives (stored posters, renditions, and HLS assets) and pinned-version originals, the window
covers policy check through storage response headers only; body transfer streams afterward
(preserving the existing post-header streaming window and accepting the narrow pre-header race if a
slow stream outlasts Round 2 and Bunny commits an in-flight fill after purge). Slow GET reads
(`>= BLOSSOM_RECHECK_AFTER_MS`) and all on-demand thumbnail generations still run a second live
policy check before releasing bytes or admitting responses to shared cache. Set
`BLOSSOM_RECHECK_AFTER_MS=0` to force a post-storage recheck on every GET; because `bunny_read.ts`
reads the binding once at module load, warm script instances keep the previous value until they
restart or are republished.

### Edge-cached visibility policy (optional)

To avoid repeated cross-network policy lookups across variants and 5 MiB slices of the same hash,
front the writer's `GET /internal/public-policy/<sha256>` endpoint with a dedicated internal Bunny
Pull Zone (`CacheErrorResponses = false`, `EnableCacheSlice = false`) and bind both
`BLOSSOM_POLICY_CACHE_ORIGIN` (direct HTTPS origin of that Pull Zone) and
`BLOSSOM_POLICY_READ_TOKEN` (matching Fastly secret `bunny_policy_read_token`) on `bunny_read.ts`.
Configure the policy Pull Zone hostname in Fastly's `bunny_policy_cache_zone` config key **before**
enabling `BLOSSOM_POLICY_CACHE_ORIGIN` so every moderation, quarantine, owner-visibility, delete,
and vanish revocation purges the policy Pull Zone strictly before media delivery zones in both
rounds of the durable purge drain. Fastly must also have `metadata_kv_store_id` and
`kv_origin_read_token` configured so `/internal/public-policy/<sha256>` reads authoritative origin
KV rather than stale POP replicas.

When enabled, initial policy lookups query `GET <POLICY_CACHE_ORIGIN>/internal/public-policy/<hash>`
using `X-Divine-Policy-Token`. Denials (`401`/`403`/`404`) fail closed immediately and are never
cached (`CDN-Cache-Control: no-store`); cache outages (`5xx`, timeout, or malformed JSON) fall back
to direct `HEAD <POLICY_ORIGIN>/<hash>`. When `BLOSSOM_READ_ORIGIN_TOKEN` is also configured for
pinned-version original streaming, original reads (including MP4-to-original fallbacks) query direct
`POLICY_ORIGIN` so verified storage versions remain available, while stored derivatives continue to
use the policy cache. Any post-storage recheck (slow fills or on-demand thumbnail generation) always
queries direct `POLICY_ORIGIN` rather than the policy cache. Unset `BLOSSOM_POLICY_CACHE_ORIGIN` and
`BLOSSOM_POLICY_READ_TOKEN` to roll back immediately to direct `POLICY_ORIGIN` checks.

If storage returns 404 for the progressive `/720p.mp4` alias, the verified public MP4 original may
be cached at that alias for seven days (`DERIVATIVE_SECONDS`, five-minute browser TTL), matching
replaceable derivatives. All other fallbacks stay uncached. Keep the parent purge tag and invalidate
the alias on transcode completion, replacement, or removal (`handle_transcode_status` and
moderation/delete paths purge the parent hash). On a script zone that bypasses its own cache and
rewrites downstream headers, the existing derivative rule matching
`CDN-Cache-Control: public,
max-age=604800` already restores
`Cache-Control: public, max-age=300, s-maxage=604800`. Test a missing rendition and its replacement
or deletion using disposable media. Check the fallback marker, range bytes and cache hit before
expiry.

Overlapping public originals can share an in-flight verified storage read within one instance. Each
request still runs its own initial policy check, tracks its own freshness window for any slow-fill
recheck, and receives its own range. Completed reads leave the in-memory map immediately.

Keep stale serving and error caching disabled. Before enabling these lifetimes, upload a disposable
video, warm its original, MP4 alias, poster, thumbnail and quality URLs, then delete it as the
owner. Check for denial immediately and again after propagation, including a fresh range request. Do
not extend lifetimes if a deleted asset can refill from an upstream cache. Purge all variants on
revocation, including the shield and any caching script hostname. The parent hash is also emitted as
a CDN tag for new fills. Retain prefix invalidation for older untagged entries. A failed purge can
leave cached bytes available until expiry. Account for both shield and edge lifetime when selecting
a revocation budget.

Check an anonymous GET, a subsequent range beyond the browser lifetime and a thumbnail. Verify the
cache timestamp remains unchanged on a hit. Confirm a denied object stays unavailable. To roll back,
republish the previous read bundle and invalidate affected hash prefixes as needed. Changing headers
alone does not shorten the lifetime of existing entries.

### Metadata-only media reads

Cache slicing can turn a client HEAD into a ranged GET before it reaches the read origin, even when
the response is marked BYPASS. The optional `bunny_metadata.ts` pull-zone middleware handles
canonical anonymous media HEAD requests before cache lookup. All other traffic keeps the original
request, including uploads, credentials, ACME challenges and ordinary playback. Configure
`BLOSSOM_READ_ORIGIN` with the standalone read script's direct HTTPS origin, never the public media
zone. The pre-cache hook runs on every request and incurs scripting charges.

Deploy `bunny_read.ts` first. Its reserved `/_metadata/` prefix is scoped to the existing binary
routes and never returns file bytes, even on GET. Because HEAD and metadata responses return no file
bytes and are always `private, no-store`, they run only the pre-storage policy check. Original
length must agree between the writer and storage HEAD, derivative metadata uses storage HEAD, and
missing posters return 404 without generating an image. An MP4 fallback is identified as such.
Metadata is private and uncached. The content digest is checked against bytes on original GET, never
inferred from HEAD.

Rehearse on an isolated zone before attaching the middleware with before-cache execution. Verify
bodyless HEAD, correct length, missing and restricted responses, cold origin transfer size, warm
GETs, range integrity, signed upload and removal. Check any existing middleware, bot policy and
certificate handling before rollout. Verify the same checks again after attaching. For rollback
restore the prior middleware and execution phase before reverting the read script.
