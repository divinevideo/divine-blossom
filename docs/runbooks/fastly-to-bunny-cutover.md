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
   - Keep shadow deployments read-only (`BLOSSOM_WRITES_ENABLED=false`) while Fastly Compute is still serving `media.divine.video`, so Bunny never promotes a KV blob to SQL `revision = 1` before Fastly finishes taking writes (avoiding dual-writer split-brain).
   - Seed all active `quarantine:v1:*` holds into Bunny DB via `experiments/bunny-blossom/migrate_kv_to_sql.py --quarantine-only --kv-store-id <store-id> --sql-url <url>`.
   - Bind `BLOSSOM_FASTLY_KV_STORE_ID` and `BLOSSOM_FASTLY_API_TOKEN` (with `BLOSSOM_FASTLY_KV_READ_QUARANTINE=true` during read-only shadow verification) plus `BLOSSOM_CACHE_PENDING_PUBLIC=true` (matching `src/main.rs` edge caching for unauthenticated `pending` media).
   - At cutover: enable `BLOSSOM_WRITES_ENABLED=true`, switch Pull Zone `7067084` origin from Fastly Compute to the native Bunny Blossom runtime so Bunny is the sole writer, re-run `--quarantine-only` once to capture any hold added during the switch, then set `BLOSSOM_FASTLY_KV_READ_QUARANTINE=false` so Bunny DB is the sole authority for quarantine holds (enabling hold release via `/admin/api/quarantine`). Read misses continue falling through to Fastly KV (`blob:<hash>`, `tombstone:<hash>`, `refs:<hash>`) without writing cold archive rows into SQL, while any mutation atomically promotes the blob into Bunny DB as `revision = 1`.
3. **Internal archive traffic**: Coordinate `archive-publisher` (`divine-resurrection-publisher`) cutover or completion before switching canonical `media.divine.video` so `/internal/archive/v1/*` routes have full parity or are already drained.
4. **Streaming uploads**: Verify `PUT /upload` and resumable `/upload/init` + `/upload/<id>/complete` in staging via both `nak blossom upload` and `blossom-client-sdk`. Note that Bunny Pull Zone Origin Middleware exhibited 502s on streamed `PUT` uploads in earlier probes (`divine-blossom#405`); validate Standalone vs direct `upload.divine.video` upload delegation before cutting over canonical `PUT /upload`.
5. **Required secret bindings**:
   - `BLOSSOM_PUBLIC_ORIGIN`, `BLOSSOM_ALLOWED_HOSTS`
   - `BLOSSOM_SQL_URL`, `BLOSSOM_SQL_TOKEN`
   - Optional read-through overlay: `BLOSSOM_FASTLY_KV_STORE_ID`, `BLOSSOM_FASTLY_API_TOKEN`, `BLOSSOM_FASTLY_KV_READ_QUARANTINE`
   - `BLOSSOM_B2_REGION`, `BLOSSOM_B2_BUCKET`, `BLOSSOM_B2_BUCKET_ID`, `BLOSSOM_B2_KEY_ID`, `BLOSSOM_B2_KEY`, `BLOSSOM_B2_ERASER_ID`, `BLOSSOM_B2_ERASER_KEY`
   - Optional `BLOSSOM_GCS_BUCKET`, `BLOSSOM_GCS_ACCESS_KEY`, `BLOSSOM_GCS_SECRET_KEY` (until GCS fallback is retired)
   - `BLOSSOM_BUNNY_API_KEY`, `BLOSSOM_PURGE_HOSTS`
   - `BLOSSOM_UPLOAD_SERVICE_URL`, `BLOSSOM_TRANSCODER_URL`, `BLOSSOM_MODERATION_API_URL`, `BLOSSOM_MODERATION_API_TOKEN`
   - `BLOSSOM_ADMIN_TOKEN`, `BLOSSOM_WEBHOOK_SECRET`, `BLOSSOM_TRANSCODER_WEBHOOK_SECRET`, `BLOSSOM_ARCHIVE_IMPORT_TOKEN`, `BLOSSOM_PURGE_DRAIN_TOKEN`, `BLOSSOM_THUMBNAIL_TOKEN`, `BLOSSOM_MEDIA_STATUS_TOKEN`
   - Optional `BLOSSOM_HETZNER_TRANSCODE_ENABLED`, `BLOSSOM_HETZNER_TRANSCODE_URL`, `BLOSSOM_TRANSCODE_ADMISSION_SECRET`
6. **Staging verification gate**:
   - Run `cd experiments/bunny-blossom && deno task verify` and confirm 100% pass.
   - Deploy to isolated staging script (`deploy_bunny_blossom.py`) and verify `/health`, `/version`, classic Vine `/720p.mp4` fallback (`X-Blossom-Fallback: original`), 206 Range seeking + oversized Range clamping, HLS playback, `X-Divine-Thumbnail-Token` on-demand thumbnail generation, `GET /internal/media-status/<hash>` token isolation, authenticated `age_restricted` and `restricted` reads, upload delegation, transcode webhook updates, and cached-copy moderation takedown + Bunny purge.

**Instant Phase 2 Rollback (< 5 minutes):**
- Repoint Pull Zone `divine-media-cdn` (`7067084`) origin back to Fastly Blossom (`separately-robust-roughy.edgecompute.app`) or switch DNS back to the Fastly fallback zone; keep Fastly KV synced / readable during the observation window until sign-off.

### Phase 3 — Fastly Fallback Removal and Resource Retirement

Only execute after explicit operator approval and a clean observation window confirming zero required Fastly traffic across all services:

1. Confirm zero live traffic on `fastly-blossom` (`pOvEEWykEbpnylqst1KTrR`), outer VCL (`ML7R82HKfmTaqTpHExIDVN`), and all non-media Fastly services (`divine-router`, `divine-web`, `divine-space`, `divine-invite-faucet`, `divine-link-shortener`).
2. Retire idle Fastly Object Storage (`divine-media-delivery`) once verified unused (`fos_read_enabled=false`, `fos_write_back_enabled=false`).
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
