# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

### Added
- **Owner visibility** - `PUT /<sha256>/visibility` lets an owner switch a blob to "Only me" and back
  - The original and every derivative answer 404 to everyone but the owner and admins, and public replicas and cached copies are evicted
  - Independent of moderation: going back to public never lifts a restriction, and an admin approval never publishes a private blob
  - Refused with 409 while another user has uploaded the same bytes
  - Contract: `docs/api/owner-visibility.md`
- **Provenance & Audit System** (v126)
  - `GET /<sha256>/provenance` endpoint - returns owner, uploaders list, stored auth events, and tombstone status
  - Signed Nostr auth events (kind 24242) stored in KV as cryptographic proof of upload/delete authorization
  - Audit logging via Cloud Run → Google Cloud Logging (structured JSON with `service=divine-blossom, component=audit` labels)
  - Re-upload tracking: first uploader is owner, subsequent uploaders tracked in refs list
  - Tombstone system: legally removed content blocked from re-upload (returns 403)
  - Admin soft-delete endpoint (`POST /admin/api/delete`) with reason, legal hold, and full audit trail
  - Admin restore endpoint (`POST /admin/api/restore`) to recover soft-deleted blobs and re-index them
  - Admin soft-delete now preserves storage, marks the blob `deleted`, and removes it from public serving/indexes

### Fixed
- Broken derivative recovery when the canonical blob is missing but HLS still exists
  - Cloud Run thumbnail generation now falls back to HLS transport streams
  - Cloud Run transcode/transcript jobs now fall back to HLS transport streams
  - Allows thumbnails and VTTs to be regenerated for already-broken uploads without violating content-addressed raw blob semantics

### Fixed
- Fixed HTTP Range request handling for quality variant endpoints (`/{hash}/720p`, `/{hash}/480p`)
  - iOS AVPlayer `CoreMediaErrorDomain -12939` ("byte range length mismatch") caused by returning full file instead of requested byte range
  - Quality variant handler now forwards client `Range` header to GCS and returns proper `206 Partial Content` responses
  - Fixes video playback on iOS for transcoded quality variants

### Added
- MIME type inference from file extension when metadata is missing
  - Supports video (mp4, webm, mov, avi, mkv, ogv), image (jpg, png, gif, webp, svg, avif), and audio (mp3, wav, ogg, flac, m4a) formats

### Fixed
- Added `Content-Length` header to GET responses (was missing)
- Added `Accept-Ranges: bytes` header to all blob responses for proper video streaming support
- Added `X-Content-Length` header as workaround for HTTP/2 stripping Content-Length on HEAD responses
- Fixed range requests (206 Partial Content) - no longer overwrites Content-Length with full file size
- Improved header consistency between GET and HEAD responses

### Added (previous)
- Cloud Run upload service for handling large file uploads (>500KB)
  - Rust-based service with Nostr auth validation
  - Streaming upload to GCS with SHA-256 hashing
  - HTTP/2 support to bypass Fastly 32MB body size limit
- Fastly proxy to Cloud Run for large uploads
  - Files <500KB handled in-process via AWS v4 signed GCS uploads
  - Files >500KB proxied to Cloud Run service
- Migration scripts for blob data migration
  - Bucket-to-bucket copy script using HMAC/S3 API for GCS
- Cloud Functions for content moderation (process-blob)
- BUD-04 mirroring with automatic blob retrieval from fallback CDNs
- BUD-06 pre-upload validation support
- CDN fallback chain (cdn.divine.video, blossom.divine.video, cdn.satellite.earth, image.nostr.build)

### Changed
- Fastly Compute now routes large uploads to Cloud Run instead of streaming in-process
  - Fixes WASM memory OOM issues with large files
- Updated .gitignore to exclude Rust target directories in subdirectories
- Switched from staging to production GCS bucket (divine-blossom-media)

### Fixed
- WASM out-of-memory errors when uploading files >5MB
- Production GCS bucket IAM permissions for public read access and Cloud Run uploads
- Cloud Run upload proxy returning 404 errors due to incorrect Host header
  - Fastly was sending `Host: media-backend.divine.video` but Cloud Run domain mapping wasn't configured
  - Fixed by using actual Cloud Run hostname `blossom-upload-rust-*.us-central1.run.app` in Host header
