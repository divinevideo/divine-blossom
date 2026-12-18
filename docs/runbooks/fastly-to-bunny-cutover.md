# Fastly to Bunny Cutover Runbook

This runbook defines the phased, reversible procedure to make Fastly unnecessary in production for Divine media delivery (`media.divine.video` and legacy media hostnames) without breaking canonical Blossom URLs, viewer access controls, uploads, transcode callbacks, or moderation takedowns.

## Architecture and Cutover Phases

### Phase 0 — Preflight and Dependency Verification

Before shifting any production traffic:

1. Verify every active media and control-plane path:
   - Canonical public playback (`/<sha256>[.<ext>]`, `/<sha256>/{720p,480p,1080p,360p}[.mp4]`, `/<sha256>.hls`, `/<sha256>/hls/*`, `/<sha256>.jpg`, `/<sha256>/thumbnail`, `/<sha256>.vtt`, `/<sha256>.<lang>.vtt`, `/<sha256>/sound`, `/<sha256>.audio.m4a`, `/<sha256>/provenance`).
   - Viewer-authenticated reads (`age_restricted` with NIP-98 or BUD-01 `get`; `restricted` for owners/admins).
   - Direct and resumable uploads (`HEAD /upload`, `PUT /upload`, `POST /upload/init`, `POST /upload/<id>/complete`, `POST /transcribe`, `PUT /mirror`).
   - Transcode and transcript webhooks (`POST /admin/transcode-status`, `POST /admin/transcript-status`) with monotonic generation checks.
   - Moderation, deletion, quarantine, and GDPR vanish (`POST /admin/moderate`, `POST /admin/api/*`, `DELETE /<sha256>`, `DELETE /vanish`, `POST /admin/api/b2-cdn-purge/drain`).
   - Internal offline status and archive routes (`GET /internal/media-status/<sha256>`, `POST /internal/archive/v1/*`).
2. Verify TLS certificates and auto-renewal on every hostname clients still resolve (`media.divine.video`, `media-bunny.divine.video`, `upload.divine.video`, and any retained legacy aliases).
3. Verify Pull Zone settings never apply a blanket cache override (`CacheControlMaxAgeOverride = -1`, `CacheControlPublicMaxAgeOverride = -1`, `CacheErrorResponses = false`, `VerifyOriginSSL = true`, `EnableCacheSlice = true`) and pair every `OverrideCacheTime = 0` bypass rule with `SetResponseHeader Cache-Control: private, no-store` so Bunny never normalizes `no-store` into `public, max-age=0`.

### Phase 1 — Eligible Public Playback Canary (`media-bunny.divine.video`)

Serves verified public video families (originals, 720p/480p progressive MP4, and HLS VOD families) directly from private Backblaze B2 (`bunny-delivery/` prefix) through Bunny Pull Zone `divine-media-bunny-pilot` (`media-bunny.divine.video`), with zero Fastly in the playback path while keeping canonical signed `media.divine.video` URLs unchanged.

1. Confirm `bunny-enrollment` CronJob (`divine-iac-coreconfig`) is unsuspended and healthy after deploying the KV readback retry fix (`divine-blossom#442`), with `ready > 0`, `errors == 0`, and `uncertain == 0`.
2. Verify live canary matrix against `media-bunny.divine.video` on both classic copy-only Vines and newly transcoded uploads:
   - Cold `GET` (`200`) and warm `Range` (`206 Partial Content`, `cdn-cache: HIT`) including mid-file seeking.
   - HLS `master.m3u8`, `stream_720p.m3u8`, `stream_480p.m3u8`, and `.ts` segments with `Access-Control-Allow-Origin: *`.
   - Missing/unenrolled/private hash returns clean `403`/`404` with `Cache-Control: private, no-store` and no provider XML leakage.
   - `Authorization` header, query strings (`?versionId=...`), uppercase/percent-encoded paths, and non-allowlisted suffixes are rejected (`403`, uncached) before cache lookup.
   - End-to-end takedown on an already-cached active copy: apply moderation denial (`AGE_RESTRICTED` or `BAN`), verify B2 `bunny-delivery/` removal + Bunny purge across both `media-bunny.divine.video` and `divine-media-bunny-pilot.b-cdn.net`, confirm immediate denial on follow-up `GET`.
3. Ramp `bunny_playback_rollout_percent` in `blossom_config` incrementally (`0` -> `5` -> `25` -> `50` -> `100`) with operator approval at each step.

**Instant Phase 1 Rollback (< 60 seconds):**
- Set `bunny_playback_rollout_percent = 0` in `blossom_config`. Clients revert to canonical `media.divine.video` on next selector refresh (max 30 s client cache). Keep `b2-cdn-purge-drain` active through rollback so revocations still evict Bunny caches.

### Phase 2 — Native Bunny Blossom Runtime (`experiments/bunny-blossom/`) for Canonical `media.divine.video`

Eliminates Fastly Compute (`fastly-blossom`) and Fastly KV (`blossom_metadata`) from the canonical `media.divine.video` request path by running Blossom natively on Bunny Edge Scripting backed by private B2 + durable SQL catalog.

#### Prerequisites before any canonical DNS cutover

1. **SQL primary**: Provision a Bunny Database (`blossom-prod`) or durable libSQL/Postgres primary and apply `experiments/bunny-blossom/schema.sql`. Note that Bunny Database preview caps individual databases at 1 GB; do not bulk-load the entire 33M+ cold archive catalog into a 1 GB database.
2. **Single-writer catalog cutover (`FastlyKvOverlayCatalog`)**:
   - Isolate the shadow from production mutation traffic, including callbacks, moderation, archive imports, and purge drains. `BLOSSOM_WRITES_ENABLED=false` disables client writes, not all internal and administrative writes.
   - Bind `BLOSSOM_FASTLY_KV_STORE_ID` and a dedicated read-only `BLOSSOM_FASTLY_API_TOKEN` with `BLOSSOM_FASTLY_KV_READ_QUARANTINE=true` during shadow verification. Do not share the token with deployment or write tooling. Enable `BLOSSOM_CACHE_PENDING_PUBLIC` only after verifying Bunny cache eviction for pending media across moderation, quarantine, and erasure paths.
   - Keep production traffic on the current origin until the expected peak request volume fits the actual Fastly API quota with headroom. Fastly [documents a default of 6,000 reads per minute](https://www.fastly.com/documentation/reference/api/#rate-limiting). An uncached legacy media response can fetch blob metadata, tombstone, co-owners, and quarantine twice (before and after opening the media), and list and vanish scans share the quota. Verify the account limit and include retries, lists, and private or uncached media in the budget. Do not cut over if that budget is insufficient.
   - Before enabling Bunny writes, stop and drain Fastly metadata mutations and keep the legacy KV snapshot read-only. Seed active `quarantine:v1:*` holds from that frozen snapshot into a clean SQL quarantine table with `experiments/bunny-blossom/migrate_kv_to_sql.py --quarantine-only --kv-store-id <store-id> --sql-url <url>`. The import adds active holds; a repeat import does not remove holds that were released on Fastly before the freeze. Reconcile any earlier seed before proceeding.
   - After verifying hold parity, switch the Pull Zone origin and writer routes together. Set `BLOSSOM_FASTLY_KV_READ_QUARANTINE=false` so Bunny SQL is the sole hold authority. Read misses still fall through to legacy metadata, but mutations promote rows into SQL rather than updating Fastly KV.
3. **Internal archive traffic**: Coordinate `archive-publisher` (`divine-resurrection-publisher`) cutover or completion before switching canonical `media.divine.video` so `/internal/archive/v1/*` routes have full parity or are already drained.
4. **Streaming uploads**: Verify `PUT /upload` and resumable `/upload/init` + `/upload/<id>/complete` in staging via both `nak blossom upload` and `blossom-client-sdk`. Note that Bunny Pull Zone Origin Middleware exhibited 502s on streamed `PUT` uploads in earlier probes (`divine-blossom#405`); validate Standalone vs direct `upload.divine.video` upload delegation before cutting over canonical `PUT /upload`.
5. **Required secret bindings**:
   - `BLOSSOM_PUBLIC_ORIGIN`, `BLOSSOM_ALLOWED_HOSTS`
   - `BLOSSOM_SQL_URL`, `BLOSSOM_SQL_TOKEN`
   - Optional read-through overlay: `BLOSSOM_FASTLY_KV_STORE_ID`, `BLOSSOM_FASTLY_API_TOKEN`, `BLOSSOM_FASTLY_KV_READ_QUARANTINE`
   - `BLOSSOM_B2_REGION`, `BLOSSOM_B2_BUCKET`, `BLOSSOM_B2_BUCKET_ID`, `BLOSSOM_B2_KEY_ID`, `BLOSSOM_B2_KEY`, `BLOSSOM_B2_ERASER_ID`, `BLOSSOM_B2_ERASER_KEY`
   - Optional `BLOSSOM_GCS_BUCKET`, `BLOSSOM_GCS_ACCESS_KEY`, `BLOSSOM_GCS_SECRET_KEY` (until GCS fallback is retired)
   - `BLOSSOM_BUNNY_API_KEY`, `BLOSSOM_PURGE_HOSTS`
   - For delegated uploads only, `BLOSSOM_UPLOAD_SERVICE_URL` (blocks physical erasure)
   - `BLOSSOM_TRANSCODER_URL`, `BLOSSOM_MODERATION_API_URL`, `BLOSSOM_MODERATION_API_TOKEN`
   - `BLOSSOM_ADMIN_TOKEN`, `BLOSSOM_WEBHOOK_SECRET`, `BLOSSOM_TRANSCODER_WEBHOOK_SECRET`, `BLOSSOM_ARCHIVE_IMPORT_TOKEN`, `BLOSSOM_PURGE_DRAIN_TOKEN`, `BLOSSOM_THUMBNAIL_TOKEN`, `BLOSSOM_MEDIA_STATUS_TOKEN`
   - Optional `BLOSSOM_HETZNER_TRANSCODE_ENABLED`, `BLOSSOM_HETZNER_TRANSCODE_URL`, `BLOSSOM_TRANSCODE_ADMISSION_SECRET`
6. **Staging verification gate**:
   - Run `cd experiments/bunny-blossom && deno task verify` and confirm 100% pass.
   - Deploy to isolated staging script (`deploy_bunny_blossom.py`) and verify `/health`, `/version`, classic Vine `/720p.mp4` fallback (`X-Blossom-Fallback: original`), 206 Range seeking + oversized Range clamping, HLS playback, `X-Divine-Thumbnail-Token` on-demand thumbnail generation, `GET /internal/media-status/<hash>` token isolation, authenticated `age_restricted` and `restricted` reads, upload delegation, transcode webhook updates, and cached-copy moderation takedown + Bunny purge.
   - In delegated or GCS staging, verify a valid admin vanish returns HTTP `503` with `vanished: false` and physical cleanup stays queued. Before enabling Bunny physical erasure or admin vanish, freeze writes, drain in-flight uploads, disable Fastly Object Storage reads and write-back (`fos_read_enabled=false`, `fos_write_back_enabled=false`), and reconcile every non-B2 store: GCS, delegated upload storage (including old versions, derivatives and resumable uploads), and Fastly Object Storage (`divine-media-delivery`, whose historical bulk copies survive when both flags are off and are outside Bunny's B2 eraser). Preserve holds and verify B2 migration, authorized upstream cleanup, and an empty Fastly Object Storage replica inventory (or verified authorized reconciliation of all historical copies). Keep cutover blocked until the fleet is B2-only, with neither `BLOSSOM_GCS_BUCKET` nor `BLOSSOM_UPLOAD_SERVICE_URL` set and zero surviving copies in GCS or Fastly Object Storage. Removing settings or turning flags off alone cannot verify absence. Test successful vanish separately in that configuration.
   - Inventory all B2 media versions across the bucket root and every historical prefix. Block cutover on any version outside the active eraser's exact `<active-prefix><sha256>*` range (`BLOSSOM_B2_PREFIX`, falling back to `SPIKE_B2_PREFIX` or root). This includes live owned duplicates, nested prefixes, non-current versions and derivatives. Stop old writers, preserve holds, verify migration and authorized removal, then repeat the inventory until no out-of-scope copies remain.
   - Before enabling admin vanish on an existing catalog, follow the [catalog upgrade checks](../../experiments/bunny-blossom/README.md#upgrade-existing-catalogs-before-enabling-admin-vanish). Require zero SQL preflight results before and after upgrade or a complete successful B2 owner backfill, as applicable. Reconcile any media-bucket hash prefixes lacking a catalog row (from interrupted legacy mirrors) and any stored file versions or hyphenated derivatives matching a detached tombstone (`status: "deleted"`, `owners: []`, from legacy drains), and require verified CDN invalidation or cache expiry for legacy drain completions (verified empty tombstones pass). Keep cutover blocked until all ownerless gated records, detached `cleanupPending` rows, unindexed media prefixes, and non-empty detached tombstones are reconciled.
   - Verify user vanish callers continue while `remaining` is true, sending `next_cursor` as `?cursor=` on the next request (omit it when null). For admin vanish, verify identical cursorless retries progress to HTTP 200 with `vanished: true`, including accounts whose first legacy page has no actionable entries. Enforce an upstream account write-block and drain in-flight requests covering **all** account writes (direct `PUT /upload`, direct `PUT /mirror`, delegated uploads, and resumable completions) before relying on admin vanish, because pre-reservation writes are not yet visible to the catalog. Do not route vanish to Bunny until these checks pass.
   - **Remaining vanish-contract parity blockers (hard gate before production admin vanish cutover)**:
     - **Derived-audio references (`audio_map:*`, `audio_refs:*`)**: Bunny does not yet preserve or enforce Fastly's source-video-to-derived-audio reference counts during erasure, and both `migrate_kv_to_sql.py` and `migrate_kv_to_b2.py` fail closed if any `audio_map:` or `audio_refs:` keys are present. Keep production admin vanish cutover blocked until derived-audio parity is implemented or all derived-audio relationships are reconciled before import.
     - **Durable erasure evidence and audit delivery**: Bunny does not yet persist durable per-blob erasure evidence (`erasure:v1:<digest>`, see [docs/erasure-evidence.md](../erasure-evidence.md)) or deliver authenticated vanish authorization/completion audit records (`/audit/vanish`, see [docs/api/vanish-contract.md](../api/vanish-contract.md)). Keep production admin vanish cutover blocked until both durable evidence persistence and retryable audit delivery are implemented and verified (including failure-path tests preventing terminal HTTP `200` `vanished: true` when either fails).
     - **B2 KV catalog version history and retained account metadata (`B2Catalog` only)**: On a versioned Backblaze B2 KV bucket, `B2Catalog` explicitly purges all versions and delete markers for `owners/`, `owner_cleanup/`, `vanish/`, `purge/`, `purge_cleanup/`, and `vanish_cursor/` keys, but overwriting canonical `blob/<hash>.json` (and ordinary deletes of `owner_writes/` / `recent/` / `writers/` / `purge_writers/` / `purge_scan/` keys) leaves non-current object versions in B2 bucket version history that can still associate a vanished account with prior hashes. In addition, `owner_generation/<owner>`, expired `owner_writes/<owner>/*` intent keys (when best-effort cleanup fails), and `purge_scan/vanish/<owner>/cursor.json` (when concurrent acknowledgements empty the queue) can remain stored as current account-scoped keys even on single-version storage. Keep production `B2Catalog` vanish cutover blocked until fenced cleanup of `owner_generation/<owner>`, expired `owner_writes/<owner>/*`, and `purge_scan/vanish/<owner>/cursor.json` plus version-aware cleanup of historical and future non-current `blob/` and auxiliary KV versions are implemented and verified (or the deployment uses `SqlCatalog`; verified single-version KV storage with reconciled historical metadata avoids non-current version history only and still requires cleanup of those current account-scoped keys), preserving holds and audit obligations.
     - **Runtime subrequest and concurrency budgets (all catalogs)**: Bunny Edge Scripting enforces a 50-total-subrequest ceiling per inbound request and queues excess above 10 concurrent fetches FIFO. Multi-step catalog operations (`B2Catalog` claims/version listings/markers or `SqlCatalog` queries), B2 Native per-version deletions (listing up to 100 versions and deleting up to 20 versions individually per batch), and CDN purges can exceed 50 subrequests in one inbound request. Keep production admin vanish and purge-drain cutover blocked until end-to-end retryable progress is proven within the deployed runtime's actual subrequest, concurrency, and wall-clock budgets across catalog, B2 Native version deletions, and CDN purges — or until vanish/drain runs on a dedicated higher-limit erasure worker.
     - **Legacy Fastly KV (`blossom_metadata`) account index cleanup / retirement**: `FastlyKvOverlayCatalog` updates only the Bunny primary catalog and keeps legacy Fastly KV read-only, so admin vanish can return HTTP `200` `vanished: true` while `user:<pubkey>`, `owner:*` / `refs:*`, and `blob:*` metadata remain in Fastly KV (`docs/api/vanish-contract.md` makes account-list and user-index removal part of completion). Keep production admin vanish cutover blocked while legacy Fastly KV remains retained unless verified authorized retirement or retryable cleanup/reconciliation of the legacy Fastly KV account lists, owner references, and blob metadata is enforced before certifying terminal completion.

**Phase 2 rollback:**
- Repoint to Fastly only if Bunny has not accepted any writes since the snapshot, or after freezing Bunny writes and verifying that Fastly reflects every intervening change, including moderation, holds, and erasures. The overlay does not sync SQL writes back to Fastly. If parity cannot be demonstrated, keep the old origin out of service and repair the Bunny side instead.

### Phase 3 — Fastly Fallback Removal and Resource Retirement

Only execute after explicit operator approval and a clean observation window confirming zero required Fastly traffic across all services:

1. Confirm zero live traffic on `fastly-blossom` (`pOvEEWykEbpnylqst1KTrR`), outer VCL (`ML7R82HKfmTaqTpHExIDVN`), and all non-media Fastly services (`divine-router`, `divine-web`, `divine-space`, `divine-invite-faucet`, `divine-link-shortener`).
2. Delete the already-emptied Fastly Object Storage (`divine-media-delivery`) store and credentials after confirming zero traffic and keeping `fos_read_enabled=false`, `fos_write_back_enabled=false` (replica inventory must already be verified empty before enabling Bunny erasure in Phase 2).
3. Deactivate unused Fastly TLS subscriptions only after confirming replacement TLS certificates are active on Bunny/Cloudflare/GKE for every remaining client hostname.
4. Deactivate and delete Fastly services and stores, then cancel the Fastly account.

## Go / No-Go Thresholds and Observation Window

- **Observation window**: Minimum 72 hours at each production traffic ramp step (`5%`, `25%`, `100%`) and 7 full days at `100%` before retiring the Fastly fallback.
- **Playback 5xx error rate**: `<= 0.5%` (and no regression > `+0.1%` vs pre-cutover baseline, excluding known upstream 503 thumbnail backpressure).
- **Playback p95 TTFB (US/EU)**: `<= baseline + 15 ms` on cache HITs; no sustained degradation on cold MISSes.
- **Upload success rate (`PUT /upload`, resumable `/upload/init` + `complete`)**: `>= 99.5%` (no regression vs baseline; zero transport-induced 502s).
- **Access-control / revocation invariant (hard gate — zero tolerance)**: `0` unauthorized serves of `restricted`, `age_restricted` (anonymous), `banned`, `deleted`, or quarantined media; cached copy returns denied status within `<= 60 s` of moderation/delete action.
- **Transcode callback success**: `>= 99.5%` 2xx on `/admin/transcode-status` and `/admin/transcript-status`.
- **Fallback retirement gate**: `0` required requests/day on Fastly services over 7 consecutive days after all non-media services also cut over.
