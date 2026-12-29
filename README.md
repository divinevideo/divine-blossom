# Divine Blossom

Content-addressed media storage for the [Divine](https://divine.video) platform, implementing the [Blossom](https://github.com/hzrd149/blossom) protocol for Nostr on [Fastly Compute](https://www.fastly.com/products/edge-compute). Divine Blossom serves media at `media.divine.video`: blobs are addressed by their SHA-256 hash, uploads are authorized with signed Nostr events, and video is transcoded to adaptive HLS with generated transcripts. The Fastly edge service handles retrieval, auth, and admin; heavier work (large uploads, transcoding, speech-to-text, moderation) runs in companion Cloud Run services on GCP.

## Features

- **Content-addressed storage** — blobs stored and retrieved by SHA-256 hash, backed by Google Cloud Storage
- **Nostr auth** — Blossom auth events (kind 24242, Schnorr signatures) for uploads and deletes; NIP-98 HTTP auth (kind 27235) for viewer/list requests
- **HLS transcoding** — multi-quality adaptive streaming (1080p, 720p, 480p, 360p) generated on GPU-backed Cloud Run
- **WebVTT transcripts** — automatic speech-to-text with a stable transcript URL at `/<sha256>.vtt` and an on-demand subtitle jobs API
- **Sound classification** — audio uploads are tagged as music or sound effects, with genre and instrument tags for music, and flagged when they are silent, at `/<sha256>/sound`
- **Range requests** — native video seeking with `206 Partial Content` on blobs, quality variants, and audio
- **Provenance & audit** — uploads and object deletes retain signed-event provenance; account vanish uses minimal retry-safe authorization and completion records in Cloud Logging
- **Moderation** — SafeSearch (Vision API) screening plus shadow restriction, so restricted content is visible only to its owner or an admin
- **Age restriction** — `age_restricted` blobs serve to any authenticated viewer and return `401` to anonymous requests
- **Owner visibility** — the owner can switch a blob to "Only me" and back without touching its bytes or any moderation decision
- **Admin soft-delete & restore** — DMCA/legal removal with a full audit trail while preserving recoverable storage, plus re-index/restore
- **Tombstones & legal hold** — legally removed content is blocked from re-upload (returns 403)
- **GDPR vanish** — user- and admin-initiated erasure of a pubkey's content
- **Camera-proof log** — optionally records, for each uploaded video, whether its Content Credentials (C2PA) lead back to a Divine camera recording. Log only and off by default; see the [runbook](docs/runbooks/camera-proof-log.md)
- **CDN fallback** — missing blobs are fetched from a fallback chain (`cdn.divine.video`, `blossom.divine.video`, `cdn.satellite.earth`, `image.nostr.build`)

### Supported Blossom endpoints (BUDs)

| BUD | Capability |
|-----|------------|
| BUD-01 | Blob retrieval (`GET`/`HEAD /<sha256>`) |
| BUD-02 | Upload, list, and delete management |
| BUD-04 | Mirroring — pull a blob from another server by URL |
| BUD-06 | Upload pre-validation (`HEAD /upload`) |
| BUD-09 | Reporting — accept NIP-56 report events (kind 1984) |

Maximum upload size is 50 GB. Files above the in-process limit are streamed through the Cloud Run upload service.

## Architecture

Divine Blossom is a Fastly Compute edge service plus a set of GCP Cloud Run companions. The edge service is the front door for all media traffic; it stores small blobs directly and delegates large uploads, transcoding, speech-to-text, and moderation.

```
Client → Fastly Compute (Rust WASM) → GCS (blobs) + Fastly KV (metadata)
           ├── Cloud Run Upload (Rust) → GCS + transcoder trigger
           ├── Cloud Run Transcoder (Rust, NVIDIA GPU) → HLS segments to GCS
           ├── Cloud Run ASR / Parakeet (Python) → speech-to-text for transcripts
           └── Cloud Run Process-Blob (Python) → SafeSearch moderation (C2PA validation off)
```

- **Fastly Compute edge** (`src/`) — Rust WASM service. Handles blob retrieval, uploads, metadata in Fastly KV, HLS proxying, transcripts, admin, provenance, and auth. Pure-logic types and delete/moderation policy live in the `blossom-core` library crate so they can be unit-tested natively (outside the WASM runtime).
- **Cloud Run Upload** (`cloud-run-upload/`) — Rust service on GCP. Receives large uploads over HTTP/2 (bypassing the Fastly body-size limit), sanitizes with `ffmpeg -c copy`, hashes, uploads to GCS, triggers the transcoder, and emits audit logs.
- **Cloud Run Transcoder** (`cloud-run-transcoder/`) — Rust service on GCP with an NVIDIA GPU. Downloads source from GCS, transcodes to HLS via FFmpeg NVENC, and uploads segments back. Also runs the log-only camera-proof check.
- **Cloud Run ASR / Parakeet** (`cloud-run-asr-parakeet/`) — Python service. Runs speech-to-text (Parakeet TDT) as a sidecar to the transcoder for WebVTT transcript generation.
- **Cloud Run Process-Blob** (`cloud-functions/process-blob/`) — Python/Flask service triggered by GCS object finalization via Eventarc, so it sees only objects written to that bucket. Runs SafeSearch moderation (Vision API) and updates Fastly KV metadata through a webhook. It can also validate C2PA Content Credentials (`c2patool`), which CI deploys switched off.

**Platform details**

- GCS bucket: `divine-blossom-media`
- CDN / public host: `media.divine.video` (Fastly)
- Fastly stores: KV store `blossom_metadata`, config store `blossom_config`, secret store `blossom_secrets`

## Getting started

### Prerequisites

- [Fastly CLI](https://developer.fastly.com/learning/tools/cli/)
- [Rust](https://rustup.rs/) — the toolchain is pinned by `rust-toolchain.toml` (stable 1.83.0, target `wasm32-wasip1`)
- A GCP project with a GCS bucket and Cloud Run
- A Fastly account with Compute enabled

### Install the WASM target

```bash
rustup target add wasm32-wasip1
```

### Create the Fastly stores

```bash
# KV store for blob metadata
fastly kv-store create --name blossom_metadata

# Config store for non-secret settings
fastly config-store create --name blossom_config

# Secret store for GCS HMAC credentials and tokens
fastly secret-store create --name blossom_secrets
```

### Local development

```bash
# Copy the example manifest and fill in credentials (gitignored)
cp fastly.toml.example fastly.toml

# Run the local Compute test server
fastly compute serve
```

`fastly.toml` is gitignored so secrets are never committed. The `[local_server]` section (backends, KV, config, and secret stores) is used only for local testing; in production these bindings are managed in the Fastly dashboard.

### Tests

```bash
./scripts/run-edge-tests.sh                                  # edge crate tests under Viceroy
cargo check --tests --locked                                  # edge crate compile check
cargo test -p blossom-core --locked                           # pure-logic core
cargo test --manifest-path cloud-run-upload/Cargo.toml --locked
cargo clippy --locked --all-targets --all-features            # lint gate used in CI
```

## Configuration

Configuration is split across the Fastly config store (non-secret) and secret store (credentials). The `fastly.toml.example` manifest documents the full set of backends and store bindings.

### Config store (`blossom_config`)

| Key | Description |
|-----|-------------|
| `gcs_bucket` | GCS bucket name (`divine-blossom-media`) |
| `gcs_project_id` | GCP project ID |
| `media_read_primary` | `gcs` (default) or `b2`. Selects the origin for immutable original reads, cached audio existence checks, and resumable upload deduplication. Audio existence checks preserve the mapping and return an error when the origin cannot confirm presence or absence. Inline uploads decide from the stored metadata record and do not check storage first, so an inline re-upload of bytes that already have a record does not write them to storage again. Writers and derivative routing use independent settings. |
| `b2_canary_host` | Exact direct-Compute host `media-b2.divine.video`; absent disables it. Requires separate playback/erasure acceptance before enabling devices. |
| `b2_demand_mirror_enabled` | Exact `true` enables uncached GCS fallback and demand hints on the already-enabled canary host only. Absent/off preserves strict B2-only canary behavior. See the B2 playback runbook. |
| `gcs_fallback_enabled` | `true` (default) or `false`. With B2 reads, permit GCS fallback on 404, 5xx, or transport failure. Authentication failures do not fall back. With fallback disabled, a cached-audio miss returns HTTP 503 and retains the source-to-audio mapping until the object is restored. Verify [mapped audio readiness](docs/runbooks/b2-derived-media.md#mapped-audio-cutover-and-recovery) before rolling out B2-only audio reads. |
| `b2_media_bucket` | Private authoritative B2 bucket for migrated Blossom media; separate from the approved-only delivery replica. |
| `b2_media_region` | Verified account region used for B2 S3 signing and its endpoint. The `b2_storage` backend must target that endpoint with matching TLS/SNI. |
| `funnelcake_api_url` | Funnelcake permission API base URL |
| `b2_replica_enabled` | Enables the approved-only B2 replica and makes Native API version erasure plus bunny cache purge mandatory for vanish. Defaults off. |
| `b2_bucket_id` | Bucket ID for the approved-only B2 replica. |
| `bunny_delivery_zones` | One or two comma-separated delivery hostnames that must be purged when B2 replica content is erased. |
| `ENABLE_PHYSICAL_DELETE` | When `"true"`, creator-delete via `/admin/api/moderate` physically removes bytes from GCS and purges edge caches; when `"false"` (default), it flips status only. Admin DMCA via `/admin/api/delete` is always a soft-delete regardless of this flag. |
| `compiler_output_pubkeys` | Comma-separated hex pubkeys (not `npub`) that divine-compiler signs its uploads with. A finished compilation registered through the resumable flow gets no automatic transcript when one of these keys signed for that exact file, and its `/<sha256>.vtt` answers 404 instead of starting one. An explicit subtitle job, an operator transcript backfill, or another person uploading the same bytes still produces a transcript. The moderation scan still runs, without transcript text to check. When the signing key is rotated, keep the old key listed, or its earlier outputs become ordinary again. Absent or unreadable means every upload is treated as ordinary. |
| `REQUIRE_DERIVATIVE_STATUS_GENERATION` | Set to `"false"` only during rollback to a transcoder image that does not send derivative status `generation` values. Defaults to required once a blob has versioned derivative state. |

### Secret store (`blossom_secrets`)

| Key | Description |
|-----|-------------|
| `gcs_access_key` | GCS HMAC access key |
| `gcs_secret_key` | GCS HMAC secret key |
| `b2_media_access_key` | Bucket-scoped, read-only S3 application key ID for the authoritative media bucket. |
| `b2_media_secret_key` | Secret for the read-only B2 media key. Never use the broad development key. |
| `moderation_api_token` | Bearer token for the Divine moderation API |
| `thumbnail_service_token` | Optional. Sent as `X-Divine-Thumbnail-Token` when Blossom asks divine-upload-server to generate a thumbnail, so the upload server can refuse direct callers (divine-upload-server#52). Must match the upload services' `THUMBNAIL_SERVICE_TOKEN` and be visible ASCII. When absent, nothing is sent. See [Thumbnail service token](#thumbnail-service-token). |
| `b2_vanish_application_key_id` | Dedicated B2 application key ID restricted to `b2_bucket_id` with exactly `listFiles` and `deleteFiles`. |
| `b2_vanish_application_key` | Secret for the dedicated B2 vanish application key. |
| `bunny_api_key` | bunny control-plane key used to purge B2-backed delivery zones. |

### Backends

The optional `b2_storage` backend is needed only when `media_read_primary=b2`.
Keep rollout on GCS until the target inventory, checksum-verified copies,
all-version authoritative-bucket erasure, and rollback drills are complete.
The existing `b2_replica_enabled` gate covers the delivery replica; it does not
establish erasure coverage for a separate authoritative bucket. Do not enable
the read switch until that independent coverage is verified. Turning reads back
to GCS never removes the obligation to erase copies already stored in B2.
HLS, thumbnails and transcripts continue reading GCS while their writers remain
there. Moving mutable derivative reads requires replication on every update;
copying them once and preferring B2 would serve stale edits after a purge.

For a read-only account inventory, run `python3 scripts/storage_inventory.py`
through the approved credential wrapper. It reads `B2_APPLICATION_KEY_ID`,
`B2_APPLICATION_KEY`, and `BUNNY_API_KEY` from its environment and emits only
selected resource metadata. Missing provider access is reported explicitly and
exits nonzero. Never redirect full provider API responses into review artifacts.
Optional `--gcs-bucket` arguments inspect metadata using existing gcloud access.

Required backend names are mirrored in `fastly.toml.example`: `gcs_storage` (GCS), `b2_api` (Backblaze account authorization), `bunny_api` (delivery-zone purge API), the CDN fallback chain (`cdn_divine`, `blossom_divine`, `cdn_satellite`, `nostr_build`), `upload_service` (large-upload/resumable control plane), `moderation_api`, and `funnelcake_api`. The service must permit dynamic backends before `b2_replica_enabled` is turned on because Backblaze returns a per-account API host for version listing and deletion.

### Camera-proof check

Records what each uploaded video is, and changes nothing about the upload. It
runs only when both sides are switched on:

| Where | Setting | Description | Default |
|-------|---------|-------------|---------|
| Fastly config store | `camera_proof_check` | `log` asks the transcoder to check each stored upload. Anything else is off. | off |
| Fastly secret store | `camera_proof_secret` | Credential sent with that request | unset |
| `divine-transcoder` | `CAMERA_PROOF_MODE` | `log` opens `POST /camera-proof`. Anything else is off. | `off` |
| `divine-transcoder` | `CAMERA_PROOF_SECRET` | The same credential. Without it the route answers `503`. | unset |
| `divine-transcoder` | `CAMERA_PROOF_TRUST_ANCHORS_URL` | PEM bundle of trusted signers | ProofSign's published bundle |

There is no mode that acts on the outcome. Outcomes, log fields, rollout steps
and gaps are in [`docs/runbooks/camera-proof-log.md`](docs/runbooks/camera-proof-log.md).

### Process-Blob (Cloud Run) environment

C2PA validation in `cloud-functions/process-blob` is separate from the
camera-proof check above. It covers only objects that reach the service's GCS
trigger, and it knows trusted and untrusted signers but not camera recordings.
CI deploys it with `C2PA_MODE=off`.

| Variable | Description | Default |
|----------|-------------|---------|
| `C2PA_MODE` | `off`, `log`, or `enforce` | `off` |
| `C2PA_TRUST_ANCHORS` | Path to trusted CA certificates (PEM) | `/app/trust_anchors.pem` |
| `C2PA_CHECK_IMAGES` | Also validate image uploads | `false` |
| `C2PA_MAX_FILE_SIZE` | Skip C2PA above this size (bytes) | `536870912` |
| `C2PA_WARN_FILE_SIZE` | Warn above this size (bytes) | `268435456` |

In `enforce` mode, unsigned or untrusted content is rejected (status set to `restricted`). C2PA runs before SafeSearch to short-circuit untrusted content and save Vision API cost.

### Thumbnail service token

Blossom checks a video's moderation status, owner and age gate before it asks
an upload service to generate a missing thumbnail. The upload services can't
read that state, so their public `GET /thumbnail/:hash` can require a shared
token that only Blossom holds (divine-upload-server#52). Two services serve
that route from the same media bucket: divine-upload-server on GKE
(`upload.divine.video`, where Blossom sends its calls) and this repo's
`cloud-run-upload` (`blossom-upload-rust`), which the repair and backfill
scripts call. Both take the same settings:

| `THUMBNAIL_SERVICE_TOKEN` | `THUMBNAIL_TOKEN_REQUIRED` | Behavior |
| --- | --- | --- |
| unset | unset or `false` | Unchanged: every request is served; startup warns the route is open. |
| set | unset or `false` | Every request is served; requests without a valid token are recorded. |
| set | `true` | Requests without a valid token get the missing-video `404`, before any storage read. |
| unset | `true` | The service refuses to start. |

The token must be visible ASCII with no spaces. It travels in
`X-Divine-Thumbnail-Token`, is compared in constant time and is never logged.
Whenever it is configured, every `/thumbnail` response is
`Cache-Control: private, no-store` with `Vary: X-Divine-Thumbnail-Token`.

Blossom's calls carry `x-request-id: blossom-thumbnail-<request id>`, with the
triggering Blossom request's id (sanitized to `[A-Za-z0-9_-]`, at most 64
characters on the edge) on both `GET` and `HEAD`; `cloud-run-upload` preserves
the full prefixed id (up to 128 characters) in its logs, and archive import
calls carry bare `blossom-thumbnail`. Because `x-request-id` is caller-supplied,
corroborate unauthenticated `blossom-thumbnail-*` hits against Blossom edge logs.
When `derived_media_read_primary=b2` and a thumbnail misses on B2, Blossom
checks the Compute secret budget first: if reading the GCS fallback credentials
would leave no slot for `thumbnail_service_token`, it skips the GCS fallback
and goes straight to on-demand generation, where the upload service serves any
thumbnail already stored in GCS without re-running ffmpeg.
Any corroborated `blossom-thumbnail-*` `missing` hit blocks flipping
`THUMBNAIL_TOKEN_REQUIRED=true`. (`experiments/bunny-blossom/app.ts` does not
send this token yet and must be updated or retired before enforcement if used
against an upload service.)

`cloud-run-upload` has no metrics listener, so each guarded `/thumbnail/:hash`
request logs one `thumbnail_token` line (before hash validation) with
`result=authenticated|missing|invalid`, `mode`, `refused` and the caller's
sanitized `request_id`; build a log-based metric on it. Flip each receiver to
required only when its own real callers authenticate and `invalid` stays at zero:
on `divine-upload-server` (GKE), match Blossom edge logs against its logs; on
`blossom-upload-rust` (Cloud Run), confirm authenticated log lines from the
repair and backfill tools (aggregate `invalid`/`missing` counts on a public
route are diagnostic).
`cloud-run-transcoder/repair-media-artifacts.sh` and
`cloud-run-upload/backfill-thumbnails.py` send the token when
`THUMBNAIL_SERVICE_TOKEN` is set (the shell script passes it to curl on stdin,
so it never appears in the process list), enforce bare HTTPS origins without
following redirects, and run a non-destructive `GET /thumbnail/auth-check`
preflight before deleting stored thumbnails. `/thumbnail/auth-check` returns
`204` with `X-Divine-Thumbnail-Auth: verified` (when the presented token
matches) or `X-Divine-Thumbnail-Auth: open` (when no token is configured), or
`404` otherwise, without touching storage or emitting `/thumbnail/:hash` rollout
logs; both tools abort on any other status or marker (`400`, `404`, redirects, or
mismatched mode), and must only run against a stable deployment (never during a
flip, rotation, or mixed-replica rollout). Both require explicit opt-in
(`ALLOW_NON_DEFAULT_UPLOAD_URL=true` / `--allow-non-default-upload-url`) to
send the token to a non-default host.

For `cloud-run-upload`, bind the token from GCP Secret Manager in
`rich-compiler-479518-d2` with `gcloud run services update blossom-upload-rust
--update-secrets THUMBNAIL_SERVICE_TOKEN=<secret>:latest` (and, at the flip,
`--update-env-vars THUMBNAIL_TOKEN_REQUIRED=true`). `deploy.sh` uses
`--update-env-vars` and `--update-secrets`, so later CI deploys keep these
bindings. Rolling back is `--update-env-vars THUMBNAIL_TOKEN_REQUIRED=false`.

Rotation: there are three copies of the one token, and every copy must change
before the token is required again: GCP Secret Manager in `dv-platform-prod`
(divine-upload-server on GKE, through External Secrets), GCP Secret Manager in
`rich-compiler-479518-d2` (Cloud Run `blossom-upload-rust`), and Fastly
`blossom_secrets` (`thumbnail_service_token`, which Blossom sends). The token is
read once at startup and a single value is accepted, so rotating via observe
mode temporarily reopens `/thumbnail/:hash` (supporting overlapping credentials
would require a separate follow-up). Rotate receivers before the sender:

1. Set `THUMBNAIL_TOKEN_REQUIRED=false` on both upload services and roll them.
   From here no copy can break a request.
2. Update both GCP secrets, then roll divine-upload-server once External
   Secrets has refreshed and deploy a new `blossom-upload-rust` revision.
   Blossom still sends the old token, which logs as `invalid` (and passes the
   token check) until Fastly updates.
3. Update Fastly `blossom_secrets`. Blossom sends the new token, `authenticated`
   rises and `invalid` stops.
4. Once each receiver's real callers authenticate and `invalid` stays at zero
   (with no corroborated Blossom `missing` hits on GKE, and any B2-miss GCS
   fallback skips verified on Cloud Run), set the flag back to `true`.

## API

### Retrieval (BUD-01)

| Method | Path | Description |
|--------|------|-------------|
| `GET` / `HEAD` | `/<sha256>[.ext]` | Retrieve blob / check existence |
| `GET` / `HEAD` | `/<sha256>.hls` | HLS master manifest |
| `GET` / `HEAD` | `/<sha256>/<quality>` | Quality variant (e.g. `720p`, `480p`) |
| `GET` / `HEAD` | `/<sha256>.vtt`, `/<sha256>/VTT` | WebVTT transcript (on-demand generation) |
| `GET` | `/<sha256>/provenance` | Provenance info (owner, uploaders, auth events) |
| `GET` / `HEAD` | `/<sha256>/sound` | Sound classification for an audio blob (`music` / `sfx` / none, genre and instrument tags, scores, `silent` and loudness); `404` until it has been analyzed |

### Management (BUD-02)

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| `PUT` | `/upload` | Required | Upload blob |
| `HEAD` | `/upload` | None | Upload requirements (BUD-06) |
| `DELETE` | `/<sha256>` | Required | Permanently delete your own blob |
| `PUT` | `/<sha256>/visibility` | Required | Hide your own blob from everyone else (`{"visibility":"owner"}`), or undo that (`"public"`); see the [contract](docs/api/owner-visibility.md) |
| `DELETE` | `/vanish` | Required | GDPR erasure of your content |
| `GET` | `/list/<pubkey>` | Optional | List a user's blobs |
| `PUT` | `/mirror` | Required | Mirror a blob from another server (BUD-04) |
| `PUT` | `/report` | None | Report content via a NIP-56 event (BUD-09) |

The resumable-upload control plane (`POST /upload/init`, `POST /upload/<id>/complete`) proxies large sessions to the upload service.

### Subtitle jobs

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/v1/subtitles/jobs` | Create a subtitle job (`video_sha256`, optional `lang`, `force`) |
| `GET` | `/v1/subtitles/jobs/<job_id>` | Job status (`queued`, `processing`, `ready`, `failed`) |
| `GET` | `/v1/subtitles/by-hash/<sha256>` | Idempotent lookup of an existing job by hash |

### Admin

Admin routes require an admin session (Google or GitHub OAuth; see `OAUTH_SETUP.md`). Highlights:

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/admin/api/delete` | Soft-delete a blob, remove it from public serving/indexes, optionally set legal hold |
| `POST` | `/admin/api/restore` | Restore a soft-deleted blob to `active`, `pending`, or `restricted` |
| `POST` | `/admin/api/moderate` | Creator/moderation action (respects `ENABLE_PHYSICAL_DELETE`) |
| `POST` | `/admin/api/quarantine` | Add or release one independent, reversible media review hold |
| `GET` | `/admin/api/quarantine/<sha256>` | Read base status and active review holds |
| `GET` | `/admin/api/stats`, `/admin/api/recent`, `/admin/api/users` | Dashboard data |

See the [review hold API contract](docs/api/quarantine-holds.md) for versioned
hold/release requests and status readback.

Example soft-delete:

```bash
curl -X POST https://media.divine.video/admin/api/delete \
  -H "Authorization: Bearer <admin_token>" \
  -H "Content-Type: application/json" \
  -d '{"sha256": "abc123...", "reason": "DMCA #1234", "legal_hold": true}'
```

When `legal_hold: true`, a tombstone is set that blocks re-upload of the same hash (returns 403).

### Authentication

Management operations (`PUT /upload`, `DELETE /<sha256>`, vanish) use Blossom auth events (kind 24242):

```json
{
  "kind": 24242,
  "content": "Upload blob",
  "tags": [
    ["t", "upload"],
    ["x", "<sha256>"],
    ["expiration", "<unix_timestamp>"]
  ]
}
```

Send as `Authorization: Nostr <base64_encoded_signed_event>`. `PUT /<sha256>/visibility` takes `["t","visibility"]` and requires both the `x` and the `expiration` tag.

Viewer/list requests also accept NIP-98 HTTP auth (kind 27235) for the exact request URL and method. Protected media GET routes additionally accept Blossom GET auth (kind 24242 with `["t","get"]`). When multiple `Authorization` headers are present, viewer auth succeeds if any valid NIP-98 or Blossom GET header matches. `age_restricted` blobs serve to any authenticated viewer and return `401 {"error":"age_restricted"}` to anonymous requests; `restricted` blobs remain shadow-banned and serve only to the owner or an admin.

### Request correlation

Admin and moderation endpoints accept an `X-Request-Id` header and echo it into related log lines (`[req=<id>]`) so retries and partial failures can be traced. When the outer Fastly VCL service is chained in front of Compute it pins the selected ID in `X-Divine-Edge-Request-Id`, which takes precedence and is overwritten on every chained request, so it is trustworthy only once that outer service is activated; until then a direct caller can set the header itself. Otherwise `X-Request-Id` is used. If neither is present, the leading segment of the Cloudflare `cf-ray` header is used; failing that, a short hex ID is generated. IDs are sanitized and capped at 64 characters, so common caller IDs (UUIDs, trace IDs) are preserved verbatim and longer values keep a 64-character prefix. Upstream services (e.g. the moderation service driving creator-delete) should forward a stable `X-Request-Id` across retries. `[PURGE]` logs carry the blob `sha256` as the surrogate key for cross-referencing cache purges.

## Deployment

The production upload → readiness → publish → relay/REST acceptance workflow is
documented in
[`docs/runbooks/production-media-publishing-acceptance.md`](docs/runbooks/production-media-publishing-acceptance.md).
Run it manually only after confirming the dedicated synthetic publisher is
excluded from discovery; it is not part of pull-request CI.

Deploys go to Fastly Compute with a single atomic command:

```bash
fastly compute publish --comment "description"
```

Always use `fastly compute publish` (build + deploy in one step), never separate `build` and `deploy`. Do not globally purge after a routine deploy. To invalidate one blob and its derivatives, purge its hash surrogate key with `fastly purge --key <hash> --service-id <service-id>`. When a response-semantics change truly requires invalidating the entire catalogue, manually run the CI workflow on `main` with its `purge_cache` input enabled. Package propagation to all POPs can take several minutes after a publish.

CI (`.github/workflows/ci.yml`) runs the edge, core, upload, transcoder, and Python test suites plus clippy on every push and PR. On a push to `main` it then, in parallel: reconciles `cloud-run-upload` (`blossom-upload-rust`) and publishes the edge service to Fastly under one release lock without globally purging the CDN, builds and pushes the container image to GHCR, and deploys `process-blob` to Cloud Run (`us-central1`). The Compute publish fails closed unless the repository variable `FASTLY_OUTER_DIAGNOSTICS_ACTIVE` is `true`; set it only after activating the required outer `vcl/deliver.vcl`. If the original push workflow failed only at that gate, set the variable and rerun the failed jobs on that workflow run while `main` is still on that commit; if `main` has advanced, verify the active outer VCL matches current `main` first before manually dispatching `publish_compute`. See the [Fastly deploy and rollback runbook](docs/runbooks/rollback.md#publish-compute-through-ci). Outer VCL snippets are not part of that publish; see `docs/runbooks/outer-vcl.md`.

## License

MIT

---

Part of [Divine](https://divine.video) — your playground for human creativity · [Brand guidelines](https://github.com/divinevideo/brand-guidelines)
