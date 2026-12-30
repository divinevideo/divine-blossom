// ABOUTME: Main entry point for Fastly Blossom server
// ABOUTME: Routes requests to appropriate handlers for BUD-01 and BUD-02

mod admin;
mod admin_sweep;
mod auth;
mod b2_cdn;
mod b2_cdn_phase;
mod b2_cdn_purge;
mod blossom;
mod bunny_publish;
mod bunny_ready;
mod camera_proof;
mod canary;
mod compiler_output;
mod playback_cache;
mod delete_policy;
mod hls_cache;
mod hls_manifest;
mod delivery_telemetry;
mod error;
mod media_auth_log;
mod metadata;
mod parent_gate;
mod kv_origin;
mod archive_import;
mod archive_diagnostics;
mod rate_limit;
mod req_id;
mod request_log;
mod request_bindings;
mod storage;
mod upload_log;
mod viewer_auth;

#[cfg(test)]
mod quarantine_tests;

#[cfg(test)]
mod visibility_tests;

use crate::auth::{diagnose_viewer_auth, validate_auth, validate_hash_match, viewer_pubkey};
use crate::blossom::{
    is_audio_path, is_hash_path, is_quality_variant_path, is_sound_analysis_path,
    is_transcribable_mime_type, is_transcript_path, is_video_mime_type, is_vtt_file_path,
    parse_audio_path, parse_hash_from_path, parse_quality_variant_path, parse_sound_analysis_path,
    parse_thumbnail_path, parse_transcript_path, parse_visibility_path, parse_vtt_file_path,
    AudioMapping, AuthAction, BlobAccess, BlobDescriptor, BlobMetadata, BlobStatus,
    ResumableUploadCompleteResponse, ResumableUploadInitRequest, ResumableUploadInitResponse,
    SubtitleJob, SubtitleJobCreateRequest, SubtitleJobStatus, TranscodeStatus, TranscriptStatus,
    UploadRequirements, QUALITY_VARIANTS,
};
use crate::delete_policy::{
    apply_vanish_shared_updates_with_ops, build_creator_delete_response,
    build_status_conflict_response, finalize_erased_vanish_wave_with_ops,
    handle_creator_delete_conditional, map_webhook_moderate_action, parse_expected_statuses,
    plan_user_delete, prepare_vanish_blob_with_ops, soft_delete_blob, validate_sha256_format,
    ConditionalCreatorDeleteOutcome, DefaultVanishSharedKeyOps, DefaultVanishWaveOps, DeletePlan,
    PrefetchedVanishOps, PreparedVanishBlob, PreparedVanishBlobOrOutcome, VanishBlobOutcome,
    VanishSharedUpdates,
};
use crate::error::{BlossomError, Result};
use crate::media_auth_log::format_media_auth_log;
use crate::metadata::{
    add_to_audio_source_refs, add_to_blob_refs, add_to_recent_index, add_to_user_index,
    add_to_user_list, claim_vanish_audit_completion, clear_vanish_in_progress,
    create_vanish_audit_state, delete_audio_mapping, delete_audio_source_refs, delete_auth_events,
    delete_blob_metadata, delete_blob_refs, delete_subtitle_data, delete_subtitle_job,
    finish_vanish_blob_lookup,
    get_audio_mapping, get_audio_source_refs, get_auth_event, get_blob_metadata,
    get_blob_metadata_authoritative, get_blob_metadata_uncached, get_blob_refs,
    get_quarantine_holds, get_subtitle_job, get_subtitle_job_authoritative,
    get_subtitle_job_by_hash_authoritative,
    get_subtitle_job_id_by_hash_authoritative,
    get_subtitle_job_mapping_and_state_authoritative, get_tombstone, get_vanish_blobs,
    get_vanish_audit_state, list_blobs_with_metadata, mark_vanish_audit_authorized_delivered,
    mark_vanish_for_operation, next_dispatch_token, open_store, put_audio_mapping, put_auth_event,
    put_blob_metadata, put_subtitle_job_if_absent, refresh_vanish_audit_state,
    remove_from_audio_source_refs, remove_from_user_index, set_subtitle_job_id_for_hash,
    set_subtitle_job_id_for_hash_if_absent, start_vanish_blob_lookup, update_blob_status,
    update_blob_status_conditional, update_stats_on_add,
    update_subtitle_job_conditionally_origin_preferred,
    update_subtitle_job_conditionally_origin_preferred_status, AuthoritativeSubtitleMapping,
    ConditionalStatusUpdate, PlaybackTranscriptAdmissionMode, StatusUpdateOutcome,
    SubtitleJobCasOutcome, TranscodeMetadataUpdate, TranscriptMetadataUpdate, VanishAuditState,
};
use crate::storage::{
    audio_blob_presence, b2_replica_enabled, check_funnelcake_audio_reuse, current_timestamp,
    delete_blob as storage_delete, delivery_probe_sample, dispatch_vanish_timing_log,
    download_blob_read_through, download_blob_with_fallback, download_thumbnail,
    begin_vanish_phase_state, erase_vanish_batch_with_claimed_gates,
    finish_vanish_phase_for_attempt_by_stage, plan_vanish_physical, BeginVanishPhase,
    probe_erased_delivery,
    trigger_audio_extraction, vanish_complete, vanish_needs_physical,
    trigger_cloud_run_delete_blob, upload_blob, write_audit_log, write_vanish_audit_log,
    AudioBlobPresence, DeliveryProbeCounts, VanishAuditInitiator, VanishAuditPhase,
    VanishStorageTimings,
    B2_VANISH_MAX_HASHES_PER_WAVE, B2_VANISH_MAX_STORAGE_BACKEND_REQUESTS, DELIVERY_PROBE_LIMIT,
};
use crate::viewer_auth::{ViewerAuthDiagnostics, ViewerAuthState};
use blossom_core::cache_policy::{
    blob_cache_policy, cache_headers_for_policy, mutable_derivative_cache_headers,
    status_requires_private_response, BlobCachePolicy, CacheHeaders,
};
use blossom_core::request_diagnostics::{diagnostic_probe_id, route_category};
use blossom_core::storage_origin::StorageProvider;
use blossom_core::subtitle_lang::sanitize_subtitle_lang;
use blossom_core::upload_log::{
    record_failure, record_response, record_send_attempt, OriginSendResult, UploadLogRecord,
    UploadRoute,
};
use blossom_core::visibility::{
    refuse_shared_upload, validate_visibility_token, visibility_target, Visibility,
};
use fastly_blossom::resumable_complete::parse_resumable_complete_request_body;

use fastly::cache::simple as simple_cache;
use fastly::http::{header, Method, StatusCode};
use fastly::kv_store::KVStore;
use fastly::{Error, Request, Response};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::time::Duration;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// TTL for cached HLS manifests (1 hour) — immutable once transcoding completes
const HLS_CACHE_TTL: Duration = Duration::from_secs(3600);
/// TTL for cached transcript content (1 hour) — immutable once transcription completes
const TRANSCRIPT_CACHE_TTL: Duration = Duration::from_secs(3600);

/// Maximum upload size (50 GB) - Cloud Run with HTTP/2 has no size limit
const MAX_UPLOAD_SIZE: u64 = 50 * 1024 * 1024 * 1024;
/// Maximum body size accepted by direct PUT /upload (16 MiB), matching the
/// upload service gateway body cap. Larger files must use resumable sessions.
const DIRECT_UPLOAD_MAX_BYTES: u64 = 16 * 1024 * 1024;
/// Recommended size threshold (1 MiB) above which clients should start directly
/// on resumable sessions to avoid Fastly Compute's 120s direct-upload timeout.
const RESUMABLE_UPLOAD_THRESHOLD_BYTES: u64 = 1024 * 1024;
/// Divine upload extension name for resumable session support.
const DIVINE_UPLOAD_EXTENSION_RESUMABLE: &str = "resumable-sessions";
/// Max automatic subtitle transcription attempts before poison state.
const SUBTITLE_MAX_ATTEMPTS: u32 = 3;
/// Max derivative failures before public endpoints stop re-triggering work.
pub(crate) const DERIVATIVE_MAX_ATTEMPTS: u32 = 3;

mod subtitle_translation;
use subtitle_translation::{finish_subtitle_translation, serve_translated_transcript};

/// Send the client response before waiting for translation or camera-proof I/O.
/// Dropping an outstanding backend request at guest exit can cancel the worker
/// request.
fn main() -> std::result::Result<(), Error> {
    fastly::init();
    handle_main(Request::from_client())?.send_to_client();
    finish_subtitle_translation();
    camera_proof::finish();
    Ok(())
}

fn handle_main(mut req: Request) -> std::result::Result<Response, Error> {
    let _bindings = request_bindings::begin();
    playback_cache::begin_request();
    // Route Rust panics to the persistent diagnostics endpoint so a
    // non-returning guest failure still leaves a record. The message is the
    // panic text, not the compute_request JSON schema. Fails open when the
    // endpoint is not configured, matching request_log::emit.
    let _ = fastly::log::set_panic_endpoint(request_log::ENDPOINT_NAME);
    let started = Instant::now();
    let delivery = delivery_telemetry::RequestContext::start(&req);
    let request_id = req_id::for_request(&req);
    req.set_header(req_id::REQUEST_ID_HEADER, &request_id);
    let method = req.get_method().as_str().to_string();
    let route = route_category(req.get_path());
    let path = req.get_path().to_string();
    let b2_cdn_policy = b2_cdn::FinalPolicy::for_request(&req);
    let is_canary = canary::route(&req) != blossom_core::canary::CanaryRoute::Canonical;
    let claimed_proof = camera_proof::claimed_proof(&req);
    let result = handle_request(req);
    let (mut response, error) = match result {
        Ok(response) => (response, None),
        Err(error) => (error_response(&error), Some(error)),
    };

    // 404s on hash-addressed blobs are cached at the edge for 60s
    // (vcl/fetch.vcl). Tag them with the blob's Surrogate-Key so the targeted
    // purge path the operator docs promote (`fastly purge --key <hash>`) can
    // evict a stale negative entry when moderation status flips.
    if response.get_status() == StatusCode::NOT_FOUND {
        if let Some(hash) = surrogate_key_hash_from_path(&path) {
            response.set_header("Surrogate-Key", hash);
        }
    }

    if is_canary {
        canary::no_store(&mut response);
        if method == "HEAD" {
            response.take_body();
        }
    }
    b2_cdn_policy.apply(&mut response);
    let status = response.get_status().as_u16();
    request_log::emit(
        &mut response,
        &request_id,
        &method,
        route,
        status,
        error.as_ref(),
        started.elapsed(),
    );
    if let Some(delivery) = delivery {
        delivery.finish(&mut response, started.elapsed());
    }
    camera_proof::settle(&response, claimed_proof);
    Ok(response)
}

/// Route and handle the request
fn handle_request(req: Request) -> Result<Response> {
    with_quarantine_response_guard(req, route_request)
}

/// Resolve the source whose policy governs a public media response. Derived
/// audio and thumbnails belong to the source video, not a separate blob ID.
fn quarantine_source_hash(path: &str) -> Option<String> {
    if let Some(thumbnail) = parse_thumbnail_path(path) {
        return Some(thumbnail.trim_end_matches(".jpg").to_string());
    }
    parse_audio_path(path)
        .or_else(|| parse_transcript_path(path))
        .or_else(|| parse_vtt_file_path(path))
        .or_else(|| parse_sound_analysis_path(path))
        .or_else(|| parse_quality_variant_path(path).map(|(hash, _, _)| hash))
        .or_else(|| {
            path.strip_prefix('/')
                .and_then(|path| path.split_once("/hls/"))
                .and_then(|(hash, _)| parse_hash_from_path(hash))
        })
        .or_else(|| {
            path.strip_prefix("/v1/subtitles/by-hash/")
                .and_then(parse_hash_from_path)
        })
        .or_else(|| parse_hash_from_path(path))
}

/// An origin read may finish after a hold mutation and its purge. Recheck the
/// authoritative hold record after routing/origin work, before emitting any
/// outer response headers, so that request cannot refill a public CDN entry.
/// A failed final read drops the prepared response and fails closed as well.
fn with_quarantine_response_guard<F>(req: Request, handler: F) -> Result<Response>
where
    F: FnOnce(Request) -> Result<Response>,
{
    let hash = if matches!(*req.get_method(), Method::GET | Method::HEAD) {
        quarantine_source_hash(req.get_path())
    } else {
        None
    };
    let bearer = if hash.is_some() {
        admin::extract_bearer_token(&req)
    } else {
        None
    };
    let response = handler(req)?;
    if let Some(hash) = hash {
        // Some public HEAD handlers do not consume auth and still produce public
        // cache headers. A token alone must not exempt such a response: only an
        // actual private reviewer response may bypass the final policy read, and
        // deferring secret verification avoids burning Compute's 5-secret budget
        // on public origin-fallback reads that carry a Bearer header.
        let private_headers = response.get_header_str("Cache-Control") == Some("private, no-store")
            && response.get_header_str("Surrogate-Control") == Some("no-store");
        let private_review = private_headers
            && bearer.as_deref().is_some_and(|token| {
                ["admin_token", "webhook_secret"].iter().any(|key| {
                    crate::request_bindings::can_read_secret(key)
                        && admin::validate_bearer_token_against_secret_keys(token, &[key]).is_ok()
                })
            });
        if !private_review && !get_quarantine_holds(&hash)?.active_ids().is_empty() {
            return Err(BlossomError::NotFound("Content not found".into()));
        }
    }
    Ok(response)
}

fn route_request(req: Request) -> Result<Response> {
    match b2_cdn::route(&req) {
        blossom_core::b2_cdn::Route::Delivery => return b2_cdn::handle(req),
        blossom_core::b2_cdn::Route::Denied => {
            return Err(BlossomError::NotFound("Not found".into()))
        }
        blossom_core::b2_cdn::Route::Unrelated => {}
    }
    match canary::route(&req) {
        blossom_core::canary::CanaryRoute::Canary => return canary::handle(req),
        blossom_core::canary::CanaryRoute::Denied => {
            return Err(BlossomError::NotFound("Not found".into()));
        }
        blossom_core::canary::CanaryRoute::Canonical => {}
    }
    let method = req.get_method().clone();
    let path = req.get_path().to_string();
    if let Some(parent) = path.strip_prefix("/api/bunny-playback/") {
        return Ok(bunny_ready::playback(req, parent));
    }
    match (method, path.as_str()) {
        // Landing page
        (Method::GET, "/") => Ok(handle_landing_page()),

        // Version check
        (Method::GET, "/version") => {
            Ok(Response::from_status(StatusCode::OK).with_body("v127-gdpr-vanish-delete-cleanup"))
        }

        // HLS: /{sha256}.hls -> serve master manifest
        (Method::GET, p) if p.ends_with(".hls") => handle_get_hls_master(req, p),
        (Method::HEAD, p) if p.ends_with(".hls") => handle_head_hls_master(p),

        // HLS: /{sha256}/hls/* -> serve HLS segments/playlists
        (Method::GET, p) if p.contains("/hls/") => handle_get_hls_content(req, p),
        (Method::HEAD, p) if p.contains("/hls/") => handle_head_hls_content(p),

        // Transcript file URL: /{sha256}.vtt
        (Method::GET, p) if is_vtt_file_path(p) => handle_get_transcript_file(req, p),
        (Method::HEAD, p) if is_vtt_file_path(p) => handle_head_transcript_file(p),

        // Transcript: /{sha256}/VTT or /{sha256}/vtt
        (Method::GET, p) if is_transcript_path(p) => handle_get_transcript(req, p),
        (Method::HEAD, p) if is_transcript_path(p) => handle_head_transcript(p),

        // Sound classification (music / sfx tags): /{sha256}/sound
        (Method::GET, p) if is_sound_analysis_path(p) => handle_get_sound_analysis(req, p),
        (Method::HEAD, p) if is_sound_analysis_path(p) => handle_head_sound_analysis(p),

        // Subtitle jobs API
        (Method::POST, "/v1/subtitles/jobs") => handle_create_subtitle_job(req),
        (Method::GET, p) if p.starts_with("/v1/subtitles/jobs/") => {
            handle_get_subtitle_job(req, p)
        }
        (Method::GET, p) if p.starts_with("/v1/subtitles/by-hash/") => {
            handle_get_subtitle_by_hash(req, p)
        }

        // Provenance: /{sha256}/provenance - get cryptographic proof of upload
        (Method::GET, p) if p.ends_with("/provenance") => handle_get_provenance(&req, p),

        // Audio extraction: /{sha256}.audio.m4a
        (Method::GET, p) if is_audio_path(p) => handle_get_audio(req, p),
        (Method::HEAD, p) if is_audio_path(p) => handle_head_audio(p),

        // Direct quality variant access: /{sha256}/720p, /{sha256}/480p
        (Method::GET, p) if is_quality_variant_path(p) => handle_get_quality_variant(req, p),
        (Method::HEAD, p) if is_quality_variant_path(p) => handle_head_quality_variant(p),

        // BUD-01: Blob retrieval
        (Method::GET, p) if is_hash_path(p) => handle_get_blob(req, p),
        (Method::HEAD, p) if is_hash_path(p) => handle_head_blob(
            p,
            req.get_header_str(req_id::REQUEST_ID_HEADER),
            req.get_header_str(blossom_core::canary::READ_ORIGIN_TOKEN_HEADER),
        ),

        // BUD-02: Upload
        (Method::PUT, "/upload") => with_upload_log(req, UploadRoute::DirectPut, handle_upload),
        // BUD-06: Upload requirements/pre-validation
        // Some CDNs satisfy HEAD from a GET to the origin.
        (Method::HEAD | Method::GET, "/upload") => handle_upload_requirements(req),
        // Synchronous audio transcription — thin forward to the upload service's
        // authenticated /transcribe proxy (which calls the transcoder).
        (Method::POST, "/transcribe") => handle_transcribe_proxy(req),
        // Divine resumable control plane
        (Method::POST, "/upload/init") => {
            with_upload_log(req, UploadRoute::ResumableInit, handle_upload_init)
        }
        (Method::POST, p) if p.starts_with("/upload/") && p.ends_with("/complete") => {
            with_upload_log(req, UploadRoute::ResumableComplete, |req, record| {
                handle_upload_complete(req, p, record)
            })
        }

        // BUD-02: Delete
        (Method::DELETE, p) if is_hash_path(p) => handle_delete(req, p),

        // Owner visibility: /{sha256}/visibility - "Only me" and back to public
        (Method::PUT, p) if p.ends_with("/visibility") => handle_set_visibility(req, p),

        // GDPR Right to Erasure: user-initiated vanish
        (Method::DELETE, "/vanish") => handle_vanish(req),

        // BUD-02: List
        (Method::GET, p) if p.starts_with("/list/") => handle_list(req, p),

        // BUD-09: Report
        (Method::PUT, "/report") => handle_report(req),

        // BUD-04: Mirror
        (Method::PUT, "/mirror") => handle_mirror(req),

        (Method::GET, p) if p.starts_with("/internal/media-policy/") => {
            let result = handle_media_processing_policy(&req, p);
            let mut response = result.unwrap_or_else(|error| error_response(&error));
            add_no_cache_headers(&mut response);
            response.set_header("Surrogate-Control", "no-store");
            Ok(response)
        }

        (Method::GET, p) if p.starts_with("/internal/media-status/") => {
            let result = handle_media_status(&req, p);
            let mut response = result.unwrap_or_else(|error| error_response(&error));
            add_no_cache_headers(&mut response);
            response.set_header("Surrogate-Control", "no-store");
            Ok(response)
        }

        (Method::GET, p) if p.starts_with("/internal/public-policy/") => {
            Ok(handle_internal_public_policy(&req, p).unwrap_or_else(|error| {
                let mut response = error_response(&error);
                add_no_cache_headers(&mut response);
                response.set_header("CDN-Cache-Control", "no-store");
                response
            }))
        }

        // Admin: Moderation webhook from divine-moderation-service
        (Method::POST, "/admin/moderate") => handle_admin_moderate(req),

        // Admin: Transcode status webhook from divine-transcoder service
        (Method::POST, "/admin/transcode-status") => handle_transcode_status(req),
        (Method::POST, "/admin/transcript-status") => handle_transcript_status(req),

        // Admin: OAuth login
        (Method::POST, "/admin/auth/google") => admin::handle_google_auth(req),
        (Method::GET, "/admin/auth/github") => admin::handle_github_auth_redirect(req),
        (Method::GET, p) if p.starts_with("/admin/auth/github/callback") => {
            admin::handle_github_callback(req)
        }
        (Method::POST, "/admin/logout") => admin::handle_logout(req),

        (_, p) if p.starts_with("/internal/archive/v1/") => {
            let op=p.trim_start_matches("/internal/archive/v1/").to_owned();
            Ok(archive_import::handle(req,&op))
        }

        // Admin Dashboard
        (Method::GET, "/admin") => admin::handle_admin_dashboard(req),
        (_, p) if p.starts_with("/admin/api/b2-parent-gate/") => {
            let operation = p
                .strip_prefix("/admin/api/b2-parent-gate/")
                .unwrap_or("")
                .to_owned();
            Ok(parent_gate::handle(req, &operation))
        }
        (Method::GET, "/admin/api/stats") => admin::handle_admin_stats(req),
        (Method::GET, "/admin/api/recent") => admin::handle_admin_recent(req),
        (Method::GET, "/admin/api/users") => admin::handle_admin_users(req),
        (Method::GET, p) if p.starts_with("/admin/api/user/") => {
            let pubkey = p.strip_prefix("/admin/api/user/").unwrap_or("");
            admin::handle_admin_user_blobs(req, pubkey)
        }
        (Method::GET, p) if p.starts_with("/admin/api/blob/") && p.ends_with("/content") => {
            let hash = p
                .strip_prefix("/admin/api/blob/")
                .unwrap_or("")
                .strip_suffix("/content")
                .unwrap_or("");
            admin::handle_admin_blob_content(req, hash)
        }
        // Admin bypass for transcoded quality variants (720p.mp4, 480p.mp4, etc.)
        (Method::GET, p)
            if p.starts_with("/admin/api/blob/") && is_admin_quality_variant_path(p) =>
        {
            handle_admin_quality_variant(req, p)
        }
        // Admin bypass for HLS content (master.m3u8, segments, etc.)
        (Method::GET, p) if p.starts_with("/admin/api/blob/") && p.contains("/hls/") => {
            handle_admin_hls_content(req, p)
        }
        (Method::GET, p) if p.starts_with("/admin/api/blob/") => {
            let hash = p.strip_prefix("/admin/api/blob/").unwrap_or("");
            admin::handle_admin_blob_detail(req, hash)
        }
        (Method::POST, "/admin/api/moderate") => admin::handle_admin_moderate_action(req),
        (Method::POST, "/admin/api/repair-mp4-type") => admin::handle_repair_mp4_type(req),
        (_, "/admin/api/b2-cdn-purge/drain") => {
            b2_cdn_purge::handle_drain(req, storage::invalidate_b2_cdn)
        }
        (_, "/admin/api/bunny-pilot/publish" | "/admin/api/bunny-pilot/finalize" | blossom_core::bunny_worker::PERMIT_PATH) => {
            Ok(bunny_publish::handle(req))
        }
        (Method::POST, "/admin/api/quarantine") => admin::handle_admin_quarantine_action(req),
        (Method::GET, p) if p.starts_with("/admin/api/quarantine/") => {
            admin::handle_admin_quarantine_status(
                req,
                p.strip_prefix("/admin/api/quarantine/").unwrap_or(""),
            )
        }
        (Method::POST, "/admin/api/bulk-approve") => admin::handle_admin_bulk_approve(req),
        (Method::POST, "/admin/api/scan-flagged") => admin::handle_admin_scan_flagged(req),
        (Method::POST, "/admin/api/delete") => handle_admin_force_delete(req),
        (Method::POST, "/admin/api/restore") => admin::handle_admin_restore_action(req),
        (Method::POST, "/admin/api/vanish") => handle_admin_vanish(req),
        (Method::POST, "/admin/api/backfill") => admin::handle_admin_backfill(req),
        (Method::POST, "/admin/api/backfill-vtt") => handle_admin_backfill_vtt(req),
        (Method::POST, "/admin/api/subtitles/jobs") => handle_admin_create_subtitle_job(req),
        (Method::POST, "/admin/api/reset-stuck-transcodes") => {
            admin::handle_admin_reset_stuck_transcodes(req)
        }

        // CORS preflight
        (Method::OPTIONS, "/upload") => {
            Ok(cors_preflight_response().with_header(header::ALLOW, "GET, HEAD, PUT, OPTIONS"))
        }
        (Method::OPTIONS, _) => Ok(cors_preflight_response()),

        // Not found
        _ => Err(BlossomError::NotFound("Not found".into())),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AudioReuseAvailability {
    Allowed,
    Denied,
    LookupUnavailable,
}

fn media_viewer_context(
    req: &Request,
    route: &str,
) -> Result<(Option<String>, ViewerAuthDiagnostics)> {
    let diagnostics = diagnose_viewer_auth(req)?;

    match diagnostics.auth_state {
        ViewerAuthState::Missing => Ok((None, diagnostics)),
        ViewerAuthState::Valid => Ok((diagnostics.viewer_pubkey.clone(), diagnostics)),
        // Postel: a malformed/invalid viewer auth header degrades to anonymous.
        // `BlobMetadata::access_for(None, ...)` is the single source of truth on
        // whether the blob requires auth — public blobs serve, restricted blobs
        // 401 the same way they would for a request with no header at all.
        _ => {
            eprintln!(
                "{}",
                format_media_auth_log(route, &diagnostics, "auth_invalid_degraded_to_anonymous")
            );
            Ok((None, diagnostics))
        }
    }
}

fn log_media_outcome(route: &str, diagnostics: &ViewerAuthDiagnostics, outcome: &str) {
    eprintln!("{}", format_media_auth_log(route, diagnostics, outcome));
}

/// Run an edge-proxied upload handler and emit exactly one structured log line
/// for it, whatever the outcome.
///
/// The wrapper owns emission rather than the handlers because handlers have
/// many early returns via `?`. Logging inside them would mean one emit site per
/// return, and the failure paths — the entire reason this exists — are the ones
/// most likely to be missed.
fn with_upload_log<F>(req: Request, route: UploadRoute, handler: F) -> Result<Response>
where
    F: FnOnce(Request, &mut UploadLogRecord) -> Result<Response>,
{
    let started = Instant::now();
    let mut record = upload_log::start_record(&req, route, req_id::for_request(&req));

    let result = handler(req, &mut record);

    record.duration_ms = duration_millis(started.elapsed());
    match &result {
        Ok(resp) => record_response(&mut record, resp.get_status().as_u16()),
        Err(e) => record_failure(&mut record, e),
    }

    upload_log::emit(&record);
    result
}

/// Send a prepared request to the upload service, recording the attempt.
///
/// A failed `send` means the edge received no complete origin response. Origin
/// may still have received or processed some or all of the request, so this is
/// deliberately not described as evidence that origin was never reached. The
/// timing is captured before the match so it survives that path too.
fn send_to_upload_service(proxy_req: Request, record: &mut UploadLogRecord) -> Result<Response> {
    let started = Instant::now();
    let sent = proxy_req.send(UPLOAD_SERVICE_BACKEND);
    let elapsed = duration_millis(started.elapsed());

    match sent {
        Ok(resp) => {
            record_send_attempt(
                record,
                OriginSendResult::Replied(resp.get_status().as_u16()),
                elapsed,
            );
            Ok(resp)
        }
        Err(e) => {
            let message = e.to_string();
            record_send_attempt(record, OriginSendResult::Failed(&message), elapsed);
            Err(BlossomError::Internal(format!(
                "Failed to proxy to upload service: {}",
                message
            )))
        }
    }
}

fn duration_millis(duration: Duration) -> u64 {
    duration.as_millis().min(u128::from(u64::MAX)) as u64
}

fn classify_audio_reuse_availability(result: &Result<bool>) -> AudioReuseAvailability {
    match result {
        Ok(true) => AudioReuseAvailability::Allowed,
        Ok(false) => AudioReuseAvailability::Denied,
        Err(_) => AudioReuseAvailability::LookupUnavailable,
    }
}

fn is_alias_only_audio_blob(has_audio_sources: bool, blob_refs: &[String]) -> bool {
    has_audio_sources && blob_refs.is_empty()
}

fn should_delete_derived_audio_blob(
    remaining_audio_sources: &[String],
    blob_refs: &[String],
) -> bool {
    remaining_audio_sources.is_empty() && blob_refs.is_empty()
}

fn should_hide_direct_blob(hash: &str, is_admin: bool) -> Result<bool> {
    if is_admin {
        return Ok(false);
    }

    let audio_sources = get_audio_source_refs(hash)?;
    if audio_sources.is_empty() {
        return Ok(false);
    }

    let blob_refs = get_blob_refs(hash)?;
    Ok(is_alias_only_audio_blob(true, &blob_refs))
}

fn audio_unavailable_response(error: &str) -> Response {
    let mut resp = json_response(
        StatusCode::SERVICE_UNAVAILABLE,
        &serde_json::json!({"error": error}),
    );
    resp.set_header("Retry-After", "30");
    add_no_cache_headers(&mut resp);
    add_cors_headers(&mut resp);
    resp
}

fn audio_reuse_denied_response() -> Response {
    let mut resp = Response::from_status(StatusCode::FORBIDDEN);
    resp.set_header("Content-Type", "application/json");
    resp.set_body(r#"{"error":"audio_reuse_not_allowed"}"#);
    add_no_cache_headers(&mut resp);
    add_cors_headers(&mut resp);
    resp
}

fn add_audio_response_headers(
    resp: &mut Response,
    source_hash: &str,
    cache_policy: BlobCachePolicy,
    mime_type: &str,
    size_bytes: u64,
    duration_seconds: f64,
) {
    let set_full_content_length = should_set_audio_content_length(resp.get_status());
    resp.set_header("Content-Type", mime_type);
    if set_full_content_length {
        resp.set_header("Content-Length", size_bytes.to_string());
    }
    resp.set_header("X-Audio-Duration", format!("{}", duration_seconds));
    resp.set_header("X-Audio-Size", size_bytes.to_string());
    resp.set_header("Accept-Ranges", "bytes");
    apply_cache_headers(resp, &cache_headers_for_policy(cache_policy, source_hash));
    add_cors_headers(resp);
}

fn should_set_audio_content_length(status: StatusCode) -> bool {
    status != StatusCode::PARTIAL_CONTENT
}

fn clear_stale_audio_mapping(source_hash: &str, audio_hash: &str) {
    let _ = delete_audio_mapping(source_hash);
    match remove_from_audio_source_refs(audio_hash, source_hash) {
        Ok(remaining_sources) if remaining_sources.is_empty() => {
            let _ = delete_audio_source_refs(audio_hash);
        }
        Ok(_) => {}
        Err(e) => {
            eprintln!(
                "[AUDIO] Failed to remove stale audio ref {} <- {}: {}",
                audio_hash, source_hash, e
            );
        }
    }
}

pub(crate) fn cleanup_derived_audio_for_source(source_hash: &str) -> Result<()> {
    let mapping = match get_audio_mapping(source_hash) {
        Ok(Some(mapping)) => mapping,
        Ok(None) => return Ok(()),
        Err(error) => return Err(error),
    };

    let remaining_audio_sources: Vec<String> = get_audio_source_refs(&mapping.audio_sha256)?
        .into_iter()
        .filter(|hash| !hash.eq_ignore_ascii_case(source_hash))
        .collect();

    if !remaining_audio_sources.is_empty() {
        remove_from_audio_source_refs(&mapping.audio_sha256, source_hash)?;
        delete_audio_mapping(source_hash)?;
        return Ok(());
    }

    let blob_refs = get_blob_refs(&mapping.audio_sha256)?;

    if should_delete_derived_audio_blob(&remaining_audio_sources, &blob_refs) {
        // Cloud Run rechecks the main object and every derivative, so verified
        // cleanup can resolve a failed direct main-object delete.
        let _ = storage_delete(&mapping.audio_sha256);
        let derivative_result = delete_blob_gcs_artifacts(&mapping.audio_sha256);
        let replica_result = storage::delete_blob_from_fos(&mapping.audio_sha256);
        purge_edge_cache(&mapping.audio_sha256);
        derivative_result?;
        replica_result?;
        delete_blob_kv_artifacts(&mapping.audio_sha256);
        delete_blob_metadata(&mapping.audio_sha256)?;
    }
    delete_audio_source_refs(&mapping.audio_sha256)?;
    delete_audio_mapping(source_hash)?;
    Ok(())
}

#[derive(Debug)]
struct PreparedDerivedAudioCleanup {
    source_hash: String,
    audio_hash: String,
}

fn prepare_derived_audio_cleanup(source_hash: &str) -> Result<Option<PreparedDerivedAudioCleanup>> {
    let Some(mapping) = get_audio_mapping(source_hash)? else {
        return Ok(None);
    };

    let remaining_audio_sources: Vec<String> = get_audio_source_refs(&mapping.audio_sha256)?
        .into_iter()
        .filter(|hash| !hash.eq_ignore_ascii_case(source_hash))
        .collect();
    let blob_refs = get_blob_refs(&mapping.audio_sha256)?;
    if !should_delete_derived_audio_blob(&remaining_audio_sources, &blob_refs) {
        remove_from_audio_source_refs(&mapping.audio_sha256, source_hash)?;
        delete_audio_mapping(source_hash)?;
        return Ok(None);
    }

    Ok(Some(PreparedDerivedAudioCleanup {
        source_hash: source_hash.to_string(),
        audio_hash: mapping.audio_sha256.to_ascii_lowercase(),
    }))
}

fn finalize_derived_audio_cleanup(plan: &PreparedDerivedAudioCleanup) -> Result<()> {
    delete_blob_kv_artifacts(&plan.audio_hash);
    delete_blob_metadata(&plan.audio_hash)?;
    delete_audio_source_refs(&plan.audio_hash)?;
    delete_audio_mapping(&plan.source_hash)?;
    Ok(())
}

fn vanish_storage_hashes(
    blobs: &[PreparedVanishBlob],
    derived_cleanup: &[PreparedDerivedAudioCleanup],
) -> Vec<String> {
    let mut hashes = Vec::with_capacity(blobs.len() + derived_cleanup.len());
    for blob in blobs {
        hashes.push(blob.hash.clone());
        hashes.extend(
            derived_cleanup
                .iter()
                .filter(|plan| plan.source_hash.eq_ignore_ascii_case(&blob.hash))
                .map(|plan| plan.audio_hash.clone()),
        );
    }
    let mut seen = HashSet::new();
    hashes.retain(|hash| seen.insert(hash.to_ascii_lowercase()));
    hashes
}

/// GET /<sha256>[.ext] - Retrieve blob
fn handle_get_blob(req: Request, path: &str) -> Result<Response> {
    // Check if this is a thumbnail request ({hash}.jpg)
    if let Some(thumbnail_key) = parse_thumbnail_path(path) {
        let video_hash = thumbnail_key.trim_end_matches(".jpg");

        // Admin Bearer token bypasses moderation checks (used by moderation service proxy)
        let is_admin = admin::validate_bearer_token(&req).is_ok();

        // Check parent video's moderation status - thumbnails inherit video access rules
        let mut cache_status: Option<BlobStatus> = None;
        match get_blob_metadata(video_hash)? {
            Some(meta) => {
                let (requester_pk, auth_diagnostics) = media_viewer_context(&req, "thumbnail")?;
                match meta.access_for(requester_pk.as_deref(), is_admin) {
                    BlobAccess::Allowed => {
                        log_media_outcome("thumbnail", &auth_diagnostics, "allowed");
                        cache_status = Some(meta.serving_status());
                    }
                    BlobAccess::NotFound => {
                        log_media_outcome("thumbnail", &auth_diagnostics, "not_found");
                        return Err(BlossomError::NotFound("Blob not found".into()));
                    }
                    BlobAccess::AgeGated => {
                        log_media_outcome("thumbnail", &auth_diagnostics, "age_gated");
                        return Err(BlossomError::AuthRequired("age_restricted".into()));
                    }
                }
            }
            None => {
                if !is_admin {
                    eprintln!(
                        "[ACCESS] thumbnail hash={} metadata=None denied (non-admin)",
                        video_hash
                    );
                    return Err(BlossomError::NotFound("Blob not found".into()));
                }
                eprintln!(
                    "[ACCESS] thumbnail hash={} metadata=None allowed (admin bypass)",
                    video_hash
                );
            }
        }

        // Try to download existing thumbnail from GCS
        let set_thumb_cache = |resp: &mut Response| {
            // Admin bypass responses stay private, mirroring handle_get_blob.
            if is_admin {
                add_private_cache_headers(resp, video_hash);
            } else {
                add_blob_response_cache_headers(resp, video_hash, cache_status);
            }
        };
        match download_thumbnail(&thumbnail_key) {
            Ok(mut resp) => {
                resp.set_header("Content-Type", "image/jpeg");
                set_thumb_cache(&mut resp);
                resp.set_header("Accept-Ranges", "bytes");
                add_cors_headers(&mut resp);
                return Ok(resp);
            }
            Err(BlossomError::NotFound(_)) => {
                // Thumbnail doesn't exist, generate on-demand via Cloud Run
                match generate_thumbnail_on_demand(
                    video_hash,
                    req.get_header_str(req_id::REQUEST_ID_HEADER),
                ) {
                    Ok(mut resp) => {
                        resp.set_header("Content-Type", "image/jpeg");
                        set_thumb_cache(&mut resp);
                        resp.set_header("Accept-Ranges", "bytes");
                        add_cors_headers(&mut resp);
                        return Ok(resp);
                    }
                    Err(e) => return Err(e),
                }
            }
            Err(e) => return Err(e),
        }
    }

    let hash = parse_hash_from_path(path)
        .ok_or_else(|| BlossomError::BadRequest("Invalid hash in path".into()))?;
    let authorization_present = req.contains_header(header::AUTHORIZATION);
    let probe_id = req
        .get_header_str(request_log::PROBE_REQUEST_HEADER)
        .and_then(diagnostic_probe_id);

    // Check metadata for access control
    let metadata = get_blob_metadata(&hash)?;

    // Admin Bearer token bypasses moderation checks (used by moderation service proxy)
    let is_admin = admin::validate_bearer_token(&req).is_ok();

    if should_hide_direct_blob(&hash, is_admin)? {
        return Err(BlossomError::NotFound("Blob not found".into()));
    }

    match metadata {
        Some(ref meta) => {
            let (requester_pk, auth_diagnostics) = media_viewer_context(&req, "blob")?;
            match meta.access_for(requester_pk.as_deref(), is_admin) {
                BlobAccess::Allowed => log_media_outcome("blob", &auth_diagnostics, "allowed"),
                BlobAccess::NotFound => {
                    log_media_outcome("blob", &auth_diagnostics, "not_found");
                    return Err(BlossomError::NotFound("Blob not found".into()));
                }
                BlobAccess::AgeGated => {
                    log_media_outcome("blob", &auth_diagnostics, "age_gated");
                    return Err(BlossomError::AuthRequired("age_restricted".into()));
                }
            }
        }
        None => {
            if !is_admin {
                eprintln!(
                    "[ACCESS] hash={} metadata=None denied (no metadata, non-admin)",
                    hash
                );
                return Err(BlossomError::NotFound("Blob not found".into()));
            }
            eprintln!(
                "[ACCESS] hash={} metadata=None allowed (admin bypass)",
                hash
            );
        }
    }

    // Get range header for partial content
    let range = req
        .get_header(header::RANGE)
        .and_then(|h| h.to_str().ok())
        .map(|s| s.to_string());

    // Serve from the FOS mirror when it has the object, otherwise GCS (with
    // CDN fallback) and lazily copy the object into the mirror.
    let expected_size = metadata.as_ref().map(|meta| meta.size);
    let result = if let Some(storage) = metadata.as_ref().and_then(|m| m.archive_storage.as_ref()) {
        crate::storage::download_archive_original(&hash, range.as_deref(), expected_size, storage)?
    } else {
        download_blob_read_through(&hash, range.as_deref(), expected_size)?
    };
    if result.b2_missing {
        canary::queue_canonical_b2_miss(&req, &hash, &result.response);
    }
    let diagnostics = result.diagnostics;
    let mut resp = result.response;
    if let Some(diagnostics) = diagnostics {
        request_log::attach_blob_phases(
            &mut resp,
            diagnostics,
            authorization_present,
            probe_id.as_deref(),
        );
    }

    // Surface provenance metadata if present on the origin object. GCS returns
    // custom metadata as `x-goog-meta-*`; S3-compatible mirrors return the same
    // values as `x-amz-meta-*`, so accept either spelling.
    let c2pa_manifest_id = resp
        .get_header_str("x-goog-meta-c2pa-manifest-id")
        .or_else(|| resp.get_header_str("x-amz-meta-c2pa-manifest-id"))
        .map(|s| s.to_string());
    let source_sha256 = resp
        .get_header_str("x-goog-meta-source-sha256")
        .or_else(|| resp.get_header_str("x-amz-meta-source-sha256"))
        .map(|s| s.to_string());

    // Add CORS headers
    add_cors_headers(&mut resp);

    // Always indicate range request support for video streaming
    resp.set_header("Accept-Ranges", "bytes");

    // Add Blossom headers and ensure correct Content-Type from metadata
    // Preserve the validated length on partial and unsatisfiable ranges.
    let full = resp.get_status() == StatusCode::OK;

    if let Some(ref meta) = metadata {
        // Set Content-Type from stored metadata (more reliable than origin server)
        resp.set_header("Content-Type", &meta.mime_type);
        resp.set_header("X-Sha256", &meta.sha256);
        resp.set_header("X-Content-Length", meta.size.to_string());

        if full {
            resp.set_header("Content-Length", meta.size.to_string());
        }
    } else {
        // No metadata in KV store - get info from GCS response headers
        // This handles videos uploaded directly to Cloud Run (bypassing Fastly)
        if let Some(mime_type) = infer_mime_from_path(path) {
            resp.set_header("Content-Type", mime_type);
        }
        // Try to get Content-Length from GCS response (extract first to avoid borrow issues)
        if full {
            let content_length: Option<String> = resp
                .get_header_str("content-length")
                .map(|s| s.to_string())
                .or_else(|| {
                    resp.get_header_str("x-goog-stored-content-length")
                        .map(|s| s.to_string())
                });
            if let Some(cl) = content_length {
                resp.set_header("Content-Length", &cl);
            }
        }
        resp.set_header("X-Sha256", &hash);
    }

    // Active content is addressed by SHA256 hash, so it's immutable - cache aggressively.
    // Pending blobs are public while moderation runs, but keep browser caches revocable.
    if is_admin {
        // Admin bypass: never cache, expose moderation status
        add_private_cache_headers(&mut resp, &hash);
        if let Some(ref meta) = metadata {
            resp.set_header("X-Moderation-Status", format!("{:?}", meta.status));
        }
    } else if resp.get_status() == StatusCode::RANGE_NOT_SATISFIABLE {
        add_private_cache_headers(&mut resp, &hash);
    } else {
        add_blob_response_cache_headers(
            &mut resp,
            &hash,
            metadata.as_ref().map(BlobMetadata::serving_status),
        );
    }

    if let Some(c2pa) = c2pa_manifest_id {
        resp.set_header("X-C2PA-Manifest-Id", &c2pa);
    }
    if let Some(source_hash) = source_sha256 {
        resp.set_header("X-Source-Sha256", &source_hash);
    }

    Ok(resp)
}

/// HEAD /<sha256>[.ext] - Check blob existence
fn handle_head_blob(
    path: &str,
    request_id: Option<&str>,
    read_origin_token: Option<&str>,
) -> Result<Response> {
    // Check if this is a thumbnail request ({hash}.jpg)
    if let Some(thumbnail_key) = parse_thumbnail_path(path) {
        let thumb_hash = thumbnail_key.trim_end_matches(".jpg");

        // HEAD has no auth context — apply non-owner access rules.
        let meta = match get_blob_metadata(thumb_hash)? {
            Some(meta) => meta,
            None => return Err(BlossomError::NotFound("Blob not found".into())),
        };
        match meta.access_for(None, false) {
            BlobAccess::Allowed => {}
            BlobAccess::NotFound => {
                return Err(BlossomError::NotFound("Blob not found".into()));
            }
            BlobAccess::AgeGated => {
                return Err(BlossomError::AuthRequired("age_restricted".into()));
            }
        }

        let resp = match download_thumbnail(&thumbnail_key) {
            Ok(resp) => resp,
            Err(BlossomError::NotFound(_)) => generate_thumbnail_on_demand(thumb_hash, request_id)?,
            Err(e) => return Err(e),
        };
        let content_length = resp
            .get_header_str("x-goog-stored-content-length")
            .or_else(|| resp.get_header_str("content-length"))
            .unwrap_or("0")
            .to_string();
        let mut head_resp = Response::from_status(StatusCode::OK);
        head_resp.set_header("Content-Type", "image/jpeg");
        head_resp.set_header("Content-Length", &content_length);
        add_blob_response_cache_headers(&mut head_resp, thumb_hash, Some(meta.serving_status()));
        head_resp.set_header("Accept-Ranges", "bytes");
        add_cors_headers(&mut head_resp);
        return Ok(head_resp);
    }

    let hash = parse_hash_from_path(path)
        .ok_or_else(|| BlossomError::BadRequest("Invalid hash in path".into()))?;

    if should_hide_direct_blob(&hash, false)? {
        return Err(BlossomError::NotFound("Blob not found".into()));
    }

    let is_verified_read_origin = path.eq_ignore_ascii_case(&format!("/{hash}"))
        && read_origin_token.is_some_and(|token| {
            admin::validate_bearer_token_against_secret_keys(token, &["read_origin_token"]).is_ok()
        });

    // Check metadata. Authenticated read-origin policy checks always read
    // uncached authoritative metadata so stale POP cache cannot advertise an
    // erased or revoked storage version.
    let metadata = if is_verified_read_origin {
        get_blob_metadata_uncached(&hash)?
    } else {
        get_blob_metadata(&hash)?
    }
    .ok_or_else(|| BlossomError::NotFound("Blob not found".into()))?;

    // HEAD has no auth context, so non-owner gating applies. Banned/Deleted/Restricted
    // collapse to 404; AgeRestricted surfaces as 401 so the client knows to age-gate.
    match metadata.access_for(None, false) {
        BlobAccess::Allowed => {}
        BlobAccess::NotFound => return Err(BlossomError::NotFound("Blob not found".into())),
        BlobAccess::AgeGated => return Err(BlossomError::AuthRequired("age_restricted".into())),
    }

    let verified = if is_verified_read_origin {
        let resolved = crate::storage::verified_storage_versions(&hash, &metadata);
        if resolved.erasing {
            return Err(BlossomError::NotFound("Blob not found".into()));
        }
        Some(resolved)
    } else {
        None
    };

    let mut resp = Response::from_status(StatusCode::OK);
    resp.set_header(header::CONTENT_TYPE, &metadata.mime_type);
    // Note: For HEAD responses, Fastly/HTTP/2 may strip Content-Length when there's no body
    // X-Content-Length provides the size info as a workaround
    resp.set_header(header::CONTENT_LENGTH, metadata.size.to_string());
    resp.set_header("X-Sha256", &metadata.sha256);
    resp.set_header("X-Content-Length", metadata.size.to_string());
    add_blob_response_cache_headers(&mut resp, &hash, Some(metadata.serving_status()));
    if let Some(verified) = verified {
        if let Some(version) = verified.b2_version {
            resp.set_header(blossom_core::canary::VERIFIED_B2_VERSION_HEADER, version);
        }
        if let Some(generation) = verified.gcs_generation {
            resp.set_header(
                blossom_core::canary::VERIFIED_GCS_GENERATION_HEADER,
                generation,
            );
        }
        // Keep Cache-Control reflecting public policy for the read origin while
        // preventing any shared surrogate from caching internal version headers.
        resp.set_header("Surrogate-Control", "no-store");
        resp.set_header("Vary", blossom_core::canary::READ_ORIGIN_TOKEN_HEADER);
    }
    resp.set_header("Accept-Ranges", "bytes");
    add_cors_headers(&mut resp);

    Ok(resp)
}

/// GET /<sha256>.hls - Serve HLS master manifest
fn handle_get_hls_master(req: Request, path: &str) -> Result<Response> {
    // Extract hash from path (remove leading / and .hls suffix)
    let path_trimmed = path.trim_start_matches('/');
    let hash = path_trimmed
        .strip_suffix(".hls")
        .ok_or_else(|| BlossomError::BadRequest("Invalid HLS path".into()))?;

    // Validate hash format
    if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(BlossomError::BadRequest("Invalid hash in path".into()));
    }
    let hash = hash.to_lowercase();

    // Check metadata for access control
    let metadata = get_blob_metadata(&hash)?;

    // Admin Bearer token bypasses moderation checks (used by moderation service proxy)
    let is_admin = admin::validate_bearer_token(&req).is_ok();

    if let Some(ref meta) = metadata {
        let (requester_pk, auth_diagnostics) = media_viewer_context(&req, "hls_master")?;
        match meta.access_for(requester_pk.as_deref(), is_admin) {
            BlobAccess::Allowed => log_media_outcome("hls_master", &auth_diagnostics, "allowed"),
            BlobAccess::NotFound => {
                log_media_outcome("hls_master", &auth_diagnostics, "not_found");
                return Err(BlossomError::NotFound("Content not found".into()));
            }
            BlobAccess::AgeGated => {
                log_media_outcome("hls_master", &auth_diagnostics, "age_gated");
                return Err(BlossomError::AuthRequired("age_restricted".into()));
            }
        }
    } else {
        return Err(BlossomError::NotFound("Content not found".into()));
    }

    let meta = metadata.as_ref().unwrap();
    if should_short_circuit_recent_transcode(&hash, meta) {
        return Ok(transcode_in_progress_response(
            5,
            r#"{"status":"processing","message":"HLS transcoding in progress"}"#,
        ));
    }

    // The configured derived-media origin can have HLS before metadata is updated.
    let gcs_path = format!("{}/hls/master.m3u8", hash);
    match download_hls_content(&gcs_path, None) {
        Ok(mut result) => {
            // Playback can use a readable master while the worker is still
            // verifying its required backup. Readiness is set by the callback.
            let meta = metadata.as_ref().unwrap();
            let c2pa_manifest_id = result
                .get_header_str("x-goog-meta-c2pa-manifest-id")
                .map(|s| s.to_string());
            let source_sha256 = result
                .get_header_str("x-goog-meta-source-sha256")
                .map(|s| s.to_string());

            use std::io::Read;
            let mut body = Vec::new();
            result
                .take_body()
                .take(hls_manifest::MAX_MASTER_BYTES + 1)
                .read_to_end(&mut body)
                .map_err(|_| BlossomError::StorageError("Could not read HLS master".into()))?;
            if body.len() as u64 > hls_manifest::MAX_MASTER_BYTES {
                return Err(BlossomError::StorageError("HLS master exceeds size limit".into()));
            }
            let body = std::str::from_utf8(&body)
                .map_err(|_| BlossomError::StorageError("HLS master is not UTF-8".into()))?;
            let body = hls_manifest::for_alias(body, &hash)
                .map_err(|message| BlossomError::StorageError(message.into()))?;
            // Keep the signed alias URL and avoid forwarding an origin ETag for rewritten bytes.
            let mut resp = Response::from_status(StatusCode::OK);
            resp.set_body(body);
            resp.set_header("Content-Type", "application/vnd.apple.mpegurl");
            if is_admin || status_requires_private_response(meta.serving_status()) {
                add_private_cache_headers(&mut resp, &hash);
            } else {
                add_derivative_cache_headers(&mut resp, &hash);
            }
            resp.set_header("X-Sha256", &hash);
            if let Some(c2pa) = c2pa_manifest_id {
                resp.set_header("X-C2PA-Manifest-Id", &c2pa);
            }
            if let Some(source_hash) = source_sha256 {
                resp.set_header("X-Source-Sha256", &source_hash);
            }
            add_cors_headers(&mut resp);

            Ok(resp)
        }
        Err(BlossomError::NotFound(_)) => {
            // No master was found: check metadata and trigger transcoding if needed
            let meta = metadata.as_ref().unwrap();
            match decide_transcode_fetch_action(
                meta.transcode_status,
                meta.transcode_retry_after,
                meta.transcode_attempt_count,
                meta.transcode_terminal,
                unix_timestamp_secs(),
            ) {
                TranscodeFetchAction::Accepted {
                    state,
                    retry_after_secs,
                } => {
                    let mut resp = Response::from_status(StatusCode::ACCEPTED);
                    resp.set_header("Retry-After", retry_after_secs.to_string());
                    resp.set_header("Content-Type", "application/json");
                    let body = match state {
                        TranscriptPendingState::InProgress => {
                            r#"{"status":"processing","message":"HLS transcoding in progress"}"#
                        }
                        TranscriptPendingState::CoolingDown => {
                            r#"{"status":"cooling_down","message":"HLS transcoding cooling down before retry"}"#
                        }
                    };
                    resp.set_body(body);
                    add_no_cache_headers(&mut resp);
                    add_cors_headers(&mut resp);
                    Ok(resp)
                }
                TranscodeFetchAction::Trigger {
                    retry_after_secs,
                    should_repair,
                } => {
                    trigger_on_demand_transcoding(&hash, &meta.owner)?;

                    let mut resp = Response::from_status(StatusCode::ACCEPTED);
                    resp.set_header("Retry-After", retry_after_secs.to_string());
                    resp.set_header("Content-Type", "application/json");
                    if should_repair {
                        resp.set_body(
                            r#"{"status":"repairing","message":"HLS transcoding repair started, please retry soon"}"#,
                        );
                    } else {
                        resp.set_body(
                            r#"{"status":"processing","message":"HLS transcoding started, please retry soon"}"#,
                        );
                    }
                    add_no_cache_headers(&mut resp);
                    add_cors_headers(&mut resp);
                    Ok(resp)
                }
                TranscodeFetchAction::Terminal => Ok(derivative_failure_response(
                    meta.transcode_error_code.as_deref(),
                    meta.transcode_error_message.as_deref(),
                    "HLS generation failed for this blob",
                )),
            }
        }
        Err(e) => Err(e),
    }
}

/// HEAD /<sha256>.hls - Check HLS master manifest existence
fn handle_head_hls_master(path: &str) -> Result<Response> {
    // Extract hash from path
    let path_trimmed = path.trim_start_matches('/');
    let hash = path_trimmed
        .strip_suffix(".hls")
        .ok_or_else(|| BlossomError::BadRequest("Invalid HLS path".into()))?;

    // Validate hash format
    if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(BlossomError::BadRequest("Invalid hash in path".into()));
    }
    let hash = hash.to_lowercase();

    // Check metadata for transcode status
    let metadata = get_blob_metadata(&hash)?
        .ok_or_else(|| BlossomError::NotFound("Content not found".into()))?;

    // HEAD has no req/admin context. Banned/Restricted collapse to 404; AgeRestricted
    // surfaces as 401 so the client knows to age-gate.
    match metadata.access_for(None, false) {
        BlobAccess::Allowed => {}
        BlobAccess::NotFound => return Err(BlossomError::NotFound("Content not found".into())),
        BlobAccess::AgeGated => return Err(BlossomError::AuthRequired("age_restricted".into())),
    }

    // Serve a readable master independently of the completion callback.
    let gcs_path = format!("{}/hls/master.m3u8", hash);
    match download_hls_content(&gcs_path, None) {
        Ok(_) => {
            let mut resp = Response::from_status(StatusCode::OK);
            resp.set_header("Content-Type", "application/vnd.apple.mpegurl");
            add_derivative_cache_headers(&mut resp, &hash);
            resp.set_header("X-Sha256", &hash);
            add_cors_headers(&mut resp);
            Ok(resp)
        }
        Err(BlossomError::NotFound(_)) => match decide_transcode_fetch_action(
            metadata.transcode_status,
            metadata.transcode_retry_after,
            metadata.transcode_attempt_count,
            metadata.transcode_terminal,
            unix_timestamp_secs(),
        ) {
            TranscodeFetchAction::Accepted {
                retry_after_secs, ..
            }
            | TranscodeFetchAction::Trigger {
                retry_after_secs, ..
            } => {
                let mut resp = Response::from_status(StatusCode::ACCEPTED);
                resp.set_header("Retry-After", retry_after_secs.to_string());
                add_no_cache_headers(&mut resp);
                add_cors_headers(&mut resp);
                Ok(resp)
            }
            TranscodeFetchAction::Terminal => Ok(derivative_failure_head_response(
                &hash,
                metadata.transcode_error_code.as_deref(),
                "application/vnd.apple.mpegurl",
            )),
        },
        Err(e) => Err(e),
    }
}

/// GET /<sha256>/hls/* - Serve HLS segments and variant playlists
fn handle_get_hls_content(req: Request, path: &str) -> Result<Response> {
    // Path format: /{hash}/hls/{filename}
    // Extract hash and validate
    let path_trimmed = path.trim_start_matches('/');
    let parts: Vec<&str> = path_trimmed.splitn(3, '/').collect();

    if parts.len() < 3 || parts[1] != "hls" {
        return Err(BlossomError::BadRequest("Invalid HLS path format".into()));
    }

    let hash = parts[0];
    let filename = parts[2];

    // Validate hash format
    if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(BlossomError::BadRequest("Invalid hash in path".into()));
    }
    let hash = hash.to_lowercase();

    // Check metadata for moderation/access control
    let is_admin = admin::validate_bearer_token(&req).is_ok();
    let mut is_restricted = false;

    // Propagate KV errors instead of swallowing them as "no metadata, allow":
    // a transient KV failure must fail closed so we don't leak HLS variants
    // for moderated/vanished blobs.
    let metadata = get_blob_metadata(&hash)?;
    match metadata {
        Some(ref meta) => {
            let (requester_pk, auth_diagnostics) = media_viewer_context(&req, "hls_content")?;
            match meta.access_for(requester_pk.as_deref(), is_admin) {
                BlobAccess::Allowed => {
                    log_media_outcome("hls_content", &auth_diagnostics, "allowed");
                    if status_requires_private_response(meta.serving_status()) {
                        is_restricted = true;
                    }
                }
                BlobAccess::NotFound => {
                    log_media_outcome("hls_content", &auth_diagnostics, "not_found");
                    return Err(BlossomError::NotFound("Blob not found".into()));
                }
                BlobAccess::AgeGated => {
                    log_media_outcome("hls_content", &auth_diagnostics, "age_gated");
                    return Err(BlossomError::AuthRequired("age_restricted".into()));
                }
            }
        }
        None => {
            // Metadata may be missing because vanish/soft-delete removed it while
            // GCS bytes survive. Mirror handle_get_blob: 404 for non-admin, log
            // and allow admin so the moderation proxy can preview orphaned bytes.
            if !is_admin {
                eprintln!(
                    "[ACCESS] hash={} metadata=None denied (no metadata, non-admin, hls_content)",
                    hash
                );
                return Err(BlossomError::NotFound("Content not found".into()));
            }
            eprintln!(
                "[ACCESS] hash={} metadata=None allowed (admin bypass, hls_content)",
                hash
            );
        }
    }

    if filename == "master.m3u8"
        && metadata
            .as_ref()
            .is_some_and(|meta| should_short_circuit_recent_transcode(&hash, meta))
    {
        return Ok(transcode_in_progress_response(
            5,
            r#"{"status":"processing","message":"HLS transcoding in progress"}"#,
        ));
    }

    // Construct GCS path
    let gcs_path = format!("{}/hls/{}", hash, filename);

    // Try to download from GCS first
    match download_hls_content(&gcs_path, None) {
        Ok(mut resp) => {
            let c2pa_manifest_id = resp
                .get_header_str("x-goog-meta-c2pa-manifest-id")
                .map(|s| s.to_string());
            let source_sha256 = resp
                .get_header_str("x-goog-meta-source-sha256")
                .map(|s| s.to_string());

            // Set content type based on file extension
            let content_type = if filename.ends_with(".m3u8") {
                "application/vnd.apple.mpegurl"
            } else if filename.ends_with(".ts") {
                "video/mp2t"
            } else {
                "application/octet-stream"
            };

            resp.set_header("Content-Type", content_type);
            // Admin bypass responses and unsatisfiable ranges stay private,
            // mirroring handle_get_blob and the HLS master route.
            if is_admin
                || is_restricted
                || resp.get_status() == StatusCode::RANGE_NOT_SATISFIABLE
            {
                add_private_cache_headers(&mut resp, &hash);
            } else {
                add_derivative_cache_headers(&mut resp, &hash);
            }
            resp.set_header("X-Sha256", &hash);
            if let Some(c2pa) = c2pa_manifest_id {
                resp.set_header("X-C2PA-Manifest-Id", &c2pa);
            }
            if let Some(source_hash) = source_sha256 {
                resp.set_header("X-Source-Sha256", &source_hash);
            }
            add_cors_headers(&mut resp);
            Ok(resp)
        }
        Err(BlossomError::NotFound(_)) if filename == "master.m3u8" => {
            // HLS not found - reuse metadata fetched above and trigger on-demand transcoding
            if let Some(ref meta) = metadata {
                // Handle banned/deleted content
                if !is_admin && meta.status.blocks_public_access() {
                    return Err(BlossomError::NotFound("Content not found".into()));
                }

                match decide_transcode_fetch_action(
                    meta.transcode_status,
                    meta.transcode_retry_after,
                    meta.transcode_attempt_count,
                    meta.transcode_terminal,
                    unix_timestamp_secs(),
                ) {
                    TranscodeFetchAction::Accepted {
                        state,
                        retry_after_secs,
                    } => {
                        let mut resp = Response::from_status(StatusCode::ACCEPTED);
                        resp.set_header("Retry-After", retry_after_secs.to_string());
                        resp.set_header("Content-Type", "application/json");
                        let body = match state {
                            TranscriptPendingState::InProgress => {
                                r#"{"status":"processing","message":"HLS transcoding in progress"}"#
                            }
                            TranscriptPendingState::CoolingDown => {
                                r#"{"status":"cooling_down","message":"HLS transcoding cooling down before retry"}"#
                            }
                        };
                        resp.set_body(body);
                        add_no_cache_headers(&mut resp);
                        add_cors_headers(&mut resp);
                        Ok(resp)
                    }
                    TranscodeFetchAction::Trigger {
                        retry_after_secs,
                        should_repair,
                    } => {
                        trigger_on_demand_transcoding(&hash, &meta.owner)?;

                        let mut resp = Response::from_status(StatusCode::ACCEPTED);
                        resp.set_header("Retry-After", retry_after_secs.to_string());
                        resp.set_header("Content-Type", "application/json");
                        if should_repair {
                            resp.set_body(
                                r#"{"status":"repairing","message":"HLS transcoding repair started, please retry soon"}"#,
                            );
                        } else {
                            resp.set_body(
                                r#"{"status":"processing","message":"HLS transcoding started, please retry soon"}"#,
                            );
                        }
                        add_no_cache_headers(&mut resp);
                        add_cors_headers(&mut resp);
                        Ok(resp)
                    }
                    TranscodeFetchAction::Terminal => Ok(derivative_failure_response(
                        meta.transcode_error_code.as_deref(),
                        meta.transcode_error_message.as_deref(),
                        "HLS generation failed for this blob",
                    )),
                }
            } else {
                Err(BlossomError::NotFound("Content not found".into()))
            }
        }
        Err(e) => Err(e),
    }
}

/// HEAD /<sha256>/hls/* - Check HLS content existence
fn handle_head_hls_content(path: &str) -> Result<Response> {
    // Path format: /{hash}/hls/{filename}
    let path_trimmed = path.trim_start_matches('/');
    let parts: Vec<&str> = path_trimmed.splitn(3, '/').collect();

    if parts.len() < 3 || parts[1] != "hls" {
        return Err(BlossomError::BadRequest("Invalid HLS path format".into()));
    }

    let hash = parts[0];
    let filename = parts[2];

    // Validate hash format
    if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(BlossomError::BadRequest("Invalid hash in path".into()));
    }

    let hash_lower = hash.to_lowercase();

    // HEAD has no req/admin context. Banned/Restricted collapse to 404; AgeRestricted
    // surfaces as 401 so the client knows to age-gate.
    let metadata = get_blob_metadata(&hash_lower)?
        .ok_or_else(|| BlossomError::NotFound("Content not found".into()))?;
    match metadata.access_for(None, false) {
        BlobAccess::Allowed => {}
        BlobAccess::NotFound => {
            return Err(BlossomError::NotFound("Content not found".into()));
        }
        BlobAccess::AgeGated => {
            return Err(BlossomError::AuthRequired("age_restricted".into()));
        }
    }

    // Check if file exists in GCS
    let gcs_path = format!("{}/hls/{}", hash_lower, filename);

    let content_type = if filename.ends_with(".m3u8") {
        "application/vnd.apple.mpegurl"
    } else if filename.ends_with(".ts") {
        "video/mp2t"
    } else {
        "application/octet-stream"
    };
    match download_hls_content(&gcs_path, None) {
        Ok(_) => {
            let mut resp = Response::from_status(StatusCode::OK);
            resp.set_header("Content-Type", content_type);
            add_derivative_cache_headers(&mut resp, &hash_lower);
            resp.set_header("X-Sha256", &hash_lower);
            add_cors_headers(&mut resp);
            Ok(resp)
        }
        Err(BlossomError::NotFound(_)) if filename == "master.m3u8" => {
            match decide_transcode_fetch_action(
                metadata.transcode_status,
                metadata.transcode_retry_after,
                metadata.transcode_attempt_count,
                metadata.transcode_terminal,
                unix_timestamp_secs(),
            ) {
                TranscodeFetchAction::Accepted {
                    retry_after_secs, ..
                }
                | TranscodeFetchAction::Trigger {
                    retry_after_secs, ..
                } => {
                    let mut resp = Response::from_status(StatusCode::ACCEPTED);
                    resp.set_header("Retry-After", retry_after_secs.to_string());
                    add_no_cache_headers(&mut resp);
                    add_cors_headers(&mut resp);
                    Ok(resp)
                }
                TranscodeFetchAction::Terminal => Ok(derivative_failure_head_response(
                    &hash_lower,
                    metadata.transcode_error_code.as_deref(),
                    content_type,
                )),
            }
        }
        Err(e) => Err(e),
    }
}

/// Download HLS content from GCS (with POP-local Simple Cache for non-range requests)
/// Range-probe a derivative object for existence. Only 200 or 206 counts as
/// present: an empty object answers `bytes=0-0` with 416, which
/// `download_hls_from_gcs` passes through as `Ok` so 0-byte variants can be
/// detected, and must not be mistaken for a usable legacy `.ts` segment.
fn hls_object_present(gcs_path: &str) -> bool {
    probe_response_indicates_present(download_hls_content(gcs_path, Some("bytes=0-0")))
}

fn probe_response_indicates_present(result: Result<Response>) -> bool {
    match result {
        Ok(resp) => {
            matches!(
                resp.get_status(),
                StatusCode::OK | StatusCode::PARTIAL_CONTENT
            ) && !is_zero_byte_derivative_response(&resp)
        }
        Err(_) => false,
    }
}

fn download_hls_content(gcs_path: &str, range: Option<&str>) -> Result<Response> {
    use crate::storage::download_hls_from_gcs;

    // Only cache full (non-range) requests for m3u8 manifests (small text)
    if range.is_some() || !gcs_path.ends_with(".m3u8") {
        return download_hls_from_gcs(gcs_path, range);
    }

    // Entries hold the provenance headers with the body (see hls_cache).
    let cache_key = hls_cache::key(gcs_path);

    // Try Simple Cache first
    if let Ok(Some(mut cached)) = simple_cache::get(cache_key.clone()) {
        let mut entry = Vec::new();
        let read = std::io::Read::read_to_end(&mut cached, &mut entry);
        if let Some((headers, body)) = read.ok().and_then(|_| hls_cache::decode(&entry)) {
            let mut resp = Response::from_status(StatusCode::OK);
            for (name, value) in headers {
                resp.set_header(name, value);
            }
            // This cache cannot attest which provider served the bytes.
            resp.set_header("X-Divine-Source", "unknown");
            resp.set_body(body);
            return Ok(resp);
        }
        // Unreadable entry: serve from storage below and purge it so the
        // refill can replace it once the purge lands.
        let _ = simple_cache::purge(cache_key.clone());
    }

    // Cache miss: fetch from GCS
    let mut gcs_resp = download_hls_from_gcs(gcs_path, None)?;

    // Extract body, cache it, return a new response
    let body_bytes = gcs_resp.take_body().into_bytes();
    let headers: Vec<(&str, &str)> = hls_cache::PRESERVED_HEADERS
        .into_iter()
        .filter_map(|name| gcs_resp.get_header_str(name).map(|value| (name, value)))
        .collect();

    // Cache the manifest content with its provenance headers
    let entry = hls_cache::encode(&headers, &body_bytes);
    let _ = simple_cache::get_or_set(cache_key, entry, HLS_CACHE_TTL);

    // Reconstruct response with the body and preserve GCS metadata headers
    let mut resp = Response::from_status(gcs_resp.get_status());
    if let Some(source) = gcs_resp.get_header_str("X-Divine-Source") {
        resp.set_header("X-Divine-Source", source);
    }
    // Preserve provenance headers from GCS, matching what a cache hit restores
    for (name, value) in headers {
        resp.set_header(name, value);
    }
    resp.set_body(body_bytes);
    Ok(resp)
}

/// Download transcript content from GCS
/// Download transcript content from GCS (with POP-local Simple Cache)
fn download_transcript_content(gcs_path: &str) -> Result<Response> {
    use crate::storage::download_transcript_from_gcs;

    let cache_key = format!("vtt:{}", gcs_path);

    // Try Simple Cache first
    if let Ok(Some(body)) = simple_cache::get(cache_key.clone()) {
        // Detect corrupted VTT (raw JSON stored as subtitles) and skip cache
        let body_bytes = body.into_bytes();
        let body_str = std::str::from_utf8(&body_bytes).unwrap_or("");
        let is_corrupted =
            body_str.contains("\"total_tokens\"") || body_str.contains("\"usage\":{");
        if !is_corrupted {
            let mut resp = Response::from_status(StatusCode::OK);
            resp.set_body(body_bytes);
            resp.set_header("X-Divine-Source", "unknown");
            return Ok(resp);
        }
        // Corrupted VTT in cache — purge and fetch fresh from GCS
        let _ = simple_cache::purge(cache_key.clone());
    }

    // Cache miss: fetch from GCS
    let mut gcs_resp = download_transcript_from_gcs(gcs_path)?;

    // Extract body, cache it, return a new response
    let body_bytes = gcs_resp.take_body().into_bytes();

    // Cache the transcript content
    let _ = simple_cache::get_or_set(cache_key, body_bytes.as_slice(), TRANSCRIPT_CACHE_TTL);

    let mut resp = Response::from_status(gcs_resp.get_status());
    if let Some(source) = gcs_resp.get_header_str("X-Divine-Source") {
        resp.set_header("X-Divine-Source", source);
    }
    resp.set_body(body_bytes);
    Ok(resp)
}

fn purge_transcript_content_cache(hash: &str) {
    let cache_key = format!("vtt:{}/vtt/main.vtt", hash.to_lowercase());
    let _ = simple_cache::purge(cache_key);
}

fn edge_transcript_metadata_update(status: TranscriptStatus) -> TranscriptMetadataUpdate {
    TranscriptMetadataUpdate {
        generation: crate::metadata::edge_transcript_status_generation(status),
        ..TranscriptMetadataUpdate::default()
    }
}

fn edge_transcript_metadata_update_now(status: TranscriptStatus) -> TranscriptMetadataUpdate {
    TranscriptMetadataUpdate {
        last_attempt_at: Some(current_timestamp()),
        ..edge_transcript_metadata_update(status)
    }
}

fn needs_readable_vtt_worker_verification(metadata: &BlobMetadata, now_epoch_secs: u64) -> bool {
    needs_readable_vtt_worker_verification_with_mode(metadata, now_epoch_secs, false)
}

fn needs_readable_vtt_worker_verification_with_mode(
    metadata: &BlobMetadata,
    now_epoch_secs: u64,
    require_verified_replica: bool,
) -> bool {
    let eligible_status = matches!(
        metadata.transcript_status,
        Some(TranscriptStatus::Processing) | Some(TranscriptStatus::Failed)
    ) || (matches!(
        metadata.transcript_status,
        None | Some(TranscriptStatus::Pending)
    ) && (require_verified_replica || metadata.transcript_generation.is_some()));
    eligible_status
        && matches!(
            decide_transcript_fetch_action(
                metadata.transcript_status,
                metadata.transcript_last_attempt_at.as_deref(),
                metadata.transcript_retry_after,
                metadata.transcript_attempt_count,
                metadata.transcript_terminal,
                now_epoch_secs,
            ),
            TranscriptFetchAction::Trigger { .. }
        )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadableVttReconciliation {
    Noop,
    PassiveBackfillAttempted,
    PassiveBackfillApplied,
    TriggeredWorkerVerification,
    DispatchFailed,
}

/// Only allow long-lived derivative caching (1d browser / 365d Fastly VCL) when
/// the transcript is already verified `Complete` or passive backfill just
/// promoted an idle unversioned blob to `Complete`. While backup verification
/// is pending, cooling down, preflight-blocked, or failed, emit `no-store` so
/// subsequent playback requests continue to reach edge reconciliation.
fn should_cache_readable_vtt_response(
    metadata: &BlobMetadata,
    outcome: ReadableVttReconciliation,
) -> bool {
    metadata.transcript_status == Some(TranscriptStatus::Complete)
        || outcome == ReadableVttReconciliation::PassiveBackfillApplied
}

fn apply_readable_vtt_cache_headers(
    resp: &mut Response,
    hash: &str,
    metadata: &BlobMetadata,
    is_admin: bool,
    reconciliation: ReadableVttReconciliation,
) {
    // Apply private no-store headers FIRST for admin/restricted responses so
    // `with_quarantine_response_guard` recognizes authorized admin reviewers
    // even while backup verification is still pending (`private, no-store` is
    // both uncached and satisfies the quarantine guard).
    if is_admin || status_requires_private_response(metadata.serving_status()) {
        add_private_cache_headers(resp, hash);
    } else if !should_cache_readable_vtt_response(metadata, reconciliation) {
        add_no_cache_headers(resp);
    } else {
        add_derivative_cache_headers(resp, hash);
    }
}

fn eager_dispatch_failed_restore_update(
    now_epoch_secs: u64,
    expected_processing_claim_id: String,
) -> TranscriptMetadataUpdate {
    TranscriptMetadataUpdate {
        now_epoch_secs: Some(now_epoch_secs),
        expected_processing_claim_id: Some(expected_processing_claim_id),
        ..TranscriptMetadataUpdate::default()
    }
}

fn playback_dispatch_failed_restore_update(
    now_epoch_secs: u64,
    expected_processing_claim_id: String,
) -> TranscriptMetadataUpdate {
    TranscriptMetadataUpdate {
        error_code: Some("dispatch_failed".to_string()),
        error_message: Some("Failed to dispatch transcription worker from playback path".to_string()),
        retry_after: Some(now_epoch_secs + 5),
        terminal: Some(false),
        now_epoch_secs: Some(now_epoch_secs),
        expected_processing_claim_id: Some(expected_processing_claim_id),
        ..TranscriptMetadataUpdate::default()
    }
}

#[cfg(test)]
fn reconcile_readable_vtt_playback_with_io<
    PreflightDispatch,
    PassiveBackfill,
    RefreshExpired,
    TriggerWorker,
    RestoreDispatchFailed,
>(
    metadata: &BlobMetadata,
    now_epoch_secs: u64,
    preflight_dispatch: PreflightDispatch,
    passive_backfill: PassiveBackfill,
    refresh_for_verification: RefreshExpired,
    trigger_worker_verification: TriggerWorker,
    restore_dispatch_failed: RestoreDispatchFailed,
) -> ReadableVttReconciliation
where
    PreflightDispatch: FnMut() -> bool,
    PassiveBackfill: FnMut() -> bool,
    RefreshExpired: FnMut() -> Result<(StatusUpdateOutcome, BlobMetadata)>,
    TriggerWorker: FnMut() -> Result<()>,
    RestoreDispatchFailed: FnMut(&str),
{
    reconcile_readable_vtt_playback_with_mode_io(
        metadata,
        now_epoch_secs,
        false,
        preflight_dispatch,
        passive_backfill,
        refresh_for_verification,
        trigger_worker_verification,
        restore_dispatch_failed,
    )
}

#[allow(clippy::too_many_arguments)]
fn reconcile_readable_vtt_playback_with_mode_io<
    PreflightDispatch,
    PassiveBackfill,
    RefreshExpired,
    TriggerWorker,
    RestoreDispatchFailed,
>(
    metadata: &BlobMetadata,
    now_epoch_secs: u64,
    require_verified_replica: bool,
    mut preflight_dispatch: PreflightDispatch,
    mut passive_backfill: PassiveBackfill,
    mut refresh_for_verification: RefreshExpired,
    mut trigger_worker_verification: TriggerWorker,
    mut restore_dispatch_failed: RestoreDispatchFailed,
) -> ReadableVttReconciliation
where
    PreflightDispatch: FnMut() -> bool,
    PassiveBackfill: FnMut() -> bool,
    RefreshExpired: FnMut() -> Result<(StatusUpdateOutcome, BlobMetadata)>,
    TriggerWorker: FnMut() -> Result<()>,
    RestoreDispatchFailed: FnMut(&str),
{
    if needs_readable_vtt_worker_verification_with_mode(
        metadata,
        now_epoch_secs,
        require_verified_replica,
    ) {
        // Preflight secret-budget / credential availability BEFORE committing
        // `Processing` so an exhausted Fastly 5-secret budget never strands the
        // blob in `Processing` for 900s without dispatching a worker.
        if !preflight_dispatch() {
            return ReadableVttReconciliation::Noop;
        }
        // Never promote an expired Processing, retryable Failed, or (in
        // replicated-storage mode) unverified idle None/Pending record directly
        // to Complete on a playback read (the primary VTT may be a GCS-only
        // fallback, cached copy, or lack its required backup). Conditionally
        // revalidate eligibility inside origin-preferred CAS and route only
        // winning refreshes through the worker's locked cache-validation and
        // backup-repair path.
        if let Ok((StatusUpdateOutcome::Applied, observed)) = refresh_for_verification() {
            if observed.transcript_status == Some(TranscriptStatus::Processing) {
                match trigger_worker_verification() {
                    Ok(()) => return ReadableVttReconciliation::TriggeredWorkerVerification,
                    Err(_) => {
                        if let Some(claim_id) = observed.transcript_dispatch_claim_id.as_deref() {
                            restore_dispatch_failed(claim_id);
                        }
                        return ReadableVttReconciliation::DispatchFailed;
                    }
                }
            }
        }
        return ReadableVttReconciliation::Noop;
    }
    if !require_verified_replica && metadata.transcript_status != Some(TranscriptStatus::Complete) {
        return if passive_backfill() {
            ReadableVttReconciliation::PassiveBackfillApplied
        } else {
            ReadableVttReconciliation::PassiveBackfillAttempted
        };
    }
    ReadableVttReconciliation::Noop
}

fn preflight_authenticated_transcription_dispatch() -> bool {
    if crate::storage::is_local_mode() {
        return true;
    }
    if !crate::request_bindings::has_secret_budget(&["kv_origin_read_token", "webhook_secret"]) {
        return false;
    }
    crate::request_bindings::secret("webhook_secret")
        .ok()
        .flatten()
        .is_some_and(|s| !s.trim().is_empty())
}

fn preflight_authenticated_transcription_dispatch_edge_first() -> bool {
    if crate::storage::is_local_mode() {
        return true;
    }
    if !crate::request_bindings::can_read_secret("webhook_secret") {
        return false;
    }
    crate::request_bindings::secret("webhook_secret")
        .ok()
        .flatten()
        .is_some_and(|s| !s.trim().is_empty())
}

fn reconcile_readable_vtt_playback(hash: &str, metadata: &BlobMetadata) -> ReadableVttReconciliation {
    let now = unix_timestamp_secs();
    let require_verified_replica = crate::storage::derived_media_uses_replicated_storage();
    let verify_claim_id = next_dispatch_token(0);
    reconcile_readable_vtt_playback_with_mode_io(
        metadata,
        now,
        require_verified_replica,
        preflight_authenticated_transcription_dispatch_edge_first,
        || {
            use crate::metadata::update_transcript_status_edge_first_with_observed;
            matches!(
                update_transcript_status_edge_first_with_observed(
                    hash,
                    TranscriptStatus::Complete,
                    playback_transcript_observation_update(now),
                ),
                Ok((StatusUpdateOutcome::Applied, _))
            )
        },
        || {
            use crate::metadata::update_transcript_status_edge_first_with_observed;
            let mut blob_update = edge_transcript_metadata_update_now(TranscriptStatus::Processing);
            blob_update.now_epoch_secs = Some(now);
            blob_update.playback_admission =
                Some(PlaybackTranscriptAdmissionMode::ReadableVttVerification);
            blob_update.allow_idle_verification = require_verified_replica;
            blob_update.dispatch_claim_id = Some(verify_claim_id.clone());
            update_transcript_status_edge_first_with_observed(
                hash,
                TranscriptStatus::Processing,
                blob_update,
            )
        },
        || {
            trigger_on_demand_transcription_with_claim(
                hash,
                &metadata.owner,
                None,
                None,
                None,
                Some(verify_claim_id.as_str()),
                true,
            )
        },
        |claim_id| {
            use crate::metadata::compensate_transcript_claim_with_observed;
            let _ = compensate_transcript_claim_with_observed(
                hash,
                TranscriptStatus::Failed,
                playback_dispatch_failed_restore_update(now, claim_id.to_string()),
                Some((metadata.transcript_status, metadata.transcript_generation)),
            );
        },
    )
}

fn playback_transcript_observation_update(now_epoch_secs: u64) -> TranscriptMetadataUpdate {
    TranscriptMetadataUpdate {
        generation: None,
        now_epoch_secs: Some(now_epoch_secs),
        passive_playback_observation: true,
        ..TranscriptMetadataUpdate::default()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedTranscodeStatusWebhook {
    sha256: String,
    status: TranscodeStatus,
    new_size: Option<u64>,
    dim: Option<String>,
    error_code: Option<String>,
    error_message: Option<String>,
    retry_after_epoch_secs: Option<u64>,
    terminal: bool,
    generation: Option<u64>,
    malformed_generation: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedTranscriptStatusWebhook {
    sha256: String,
    status: TranscriptStatus,
    job_id: Option<String>,
    dispatch_token: Option<String>,
    dispatch_claim_id: Option<String>,
    language: Option<String>,
    duration_ms: Option<u64>,
    cue_count: Option<u32>,
    error_code: Option<String>,
    error_message: Option<String>,
    retry_after_epoch_secs: Option<u64>,
    terminal: bool,
    generation: Option<u64>,
    malformed_generation: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TranscriptPendingState {
    InProgress,
    CoolingDown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TranscriptFetchAction {
    Accepted {
        state: TranscriptPendingState,
        retry_after_secs: u64,
    },
    Trigger {
        retry_after_secs: u64,
        should_repair: bool,
    },
    Terminal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TranscodeFetchAction {
    Accepted {
        state: TranscriptPendingState,
        retry_after_secs: u64,
    },
    Trigger {
        retry_after_secs: u64,
        should_repair: bool,
    },
    Terminal,
}

fn parse_optional_retry_after_epoch(
    payload: &serde_json::Value,
    now_epoch_secs: u64,
) -> Option<u64> {
    if let Some(epoch_secs) = payload["retry_after_epoch_secs"].as_u64().or_else(|| {
        payload["retry_after_epoch_secs"]
            .as_str()
            .and_then(|value| value.parse().ok())
    }) {
        return Some(epoch_secs);
    }
    let retry_after_secs = payload["retry_after"].as_u64().or_else(|| {
        payload["retry_after"]
            .as_str()
            .and_then(|value| value.parse().ok())
    })?;
    Some(now_epoch_secs.saturating_add(retry_after_secs))
}

fn parse_optional_bool(payload: &serde_json::Value, field: &str) -> Option<bool> {
    payload[field]
        .as_bool()
        .or_else(|| payload[field].as_str().and_then(|value| value.parse().ok()))
}

fn parse_generation_field(payload: &serde_json::Value) -> (Option<u64>, bool) {
    match payload.get("generation") {
        None | Some(serde_json::Value::Null) => (None, false),
        Some(value) => match value.as_u64() {
            Some(generation) => (Some(generation), false),
            None => (None, true),
        },
    }
}

fn parse_transcode_status_webhook_payload(
    payload: &serde_json::Value,
    now_epoch_secs: u64,
) -> Result<ParsedTranscodeStatusWebhook> {
    let sha256 = payload["sha256"]
        .as_str()
        .ok_or_else(|| BlossomError::BadRequest("Missing 'sha256' field".into()))?
        .to_string();

    let status_str = payload["status"]
        .as_str()
        .ok_or_else(|| BlossomError::BadRequest("Missing 'status' field".into()))?;

    let status = match status_str.to_lowercase().as_str() {
        "pending" => TranscodeStatus::Pending,
        "processing" => TranscodeStatus::Processing,
        "complete" | "completed" => TranscodeStatus::Complete,
        "failed" | "error" => TranscodeStatus::Failed,
        _ => {
            return Err(BlossomError::BadRequest(format!(
                "Unknown status: {}. Expected pending, processing, complete, or failed",
                status_str
            )));
        }
    };

    let display_width = payload["display_width"].as_u64().map(|v| v as u32);
    let display_height = payload["display_height"].as_u64().map(|v| v as u32);
    let dim = match (display_width, display_height) {
        (Some(w), Some(h)) if w > 0 && h > 0 => Some(format!("{}x{}", w, h)),
        _ => None,
    };

    let (generation, malformed_generation) = parse_generation_field(payload);

    Ok(ParsedTranscodeStatusWebhook {
        sha256,
        status,
        new_size: payload["new_size"].as_u64(),
        dim,
        error_code: payload["error_code"].as_str().map(|s| s.to_string()),
        error_message: payload["error_message"].as_str().map(|s| s.to_string()),
        retry_after_epoch_secs: parse_optional_retry_after_epoch(payload, now_epoch_secs),
        terminal: parse_optional_bool(payload, "terminal").unwrap_or(false),
        generation,
        malformed_generation,
    })
}

fn parse_transcript_status_webhook_payload(
    payload: &serde_json::Value,
    now_epoch_secs: u64,
) -> Result<ParsedTranscriptStatusWebhook> {
    let sha256 = payload["sha256"]
        .as_str()
        .ok_or_else(|| BlossomError::BadRequest("Missing 'sha256' field".into()))?
        .to_string();

    let status_str = payload["status"]
        .as_str()
        .ok_or_else(|| BlossomError::BadRequest("Missing 'status' field".into()))?;

    let status = match status_str.to_lowercase().as_str() {
        "pending" => TranscriptStatus::Pending,
        "processing" => TranscriptStatus::Processing,
        "complete" | "completed" | "ready" => TranscriptStatus::Complete,
        "failed" | "error" => TranscriptStatus::Failed,
        _ => {
            return Err(BlossomError::BadRequest(format!(
                "Unknown status: {}. Expected pending, processing, complete, or failed",
                status_str
            )));
        }
    };

    let (generation, malformed_generation) = parse_generation_field(payload);

    Ok(ParsedTranscriptStatusWebhook {
        sha256,
        status,
        job_id: payload["job_id"].as_str().map(|s| s.to_string()),
        dispatch_token: payload["dispatch_token"].as_str().map(|s| s.to_string()),
        dispatch_claim_id: payload["dispatch_claim_id"].as_str().map(|s| s.to_string()),
        language: payload["language"].as_str().map(|s| s.to_string()),
        duration_ms: payload["duration_ms"].as_u64(),
        cue_count: payload["cue_count"].as_u64().map(|value| value as u32),
        error_code: payload["error_code"].as_str().map(|s| s.to_string()),
        error_message: payload["error_message"].as_str().map(|s| s.to_string()),
        retry_after_epoch_secs: parse_optional_retry_after_epoch(payload, now_epoch_secs),
        terminal: parse_optional_bool(payload, "terminal").unwrap_or(false),
        generation,
        malformed_generation,
    })
}

// Metadata writers emit UTC whole-second timestamps. Unknown legacy formats
// are recoverable: the worker's generation-checked GCS lock remains authoritative.
pub(crate) fn transcript_attempt_epoch_secs(value: &str) -> Option<u64> {
    let bytes = value.as_bytes();
    if bytes.len() != 20
        || !value.is_ascii()
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
        || bytes[19] != b'Z'
    {
        return None;
    }
    let number = |start: usize, end: usize| -> Option<u64> {
        let part = &value[start..end];
        part.bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| part.parse().ok())
            .flatten()
    };
    let year = number(0, 4)?;
    let month = number(5, 7)?;
    let day = number(8, 10)?;
    let hour = number(11, 13)?;
    let minute = number(14, 16)?;
    let second = number(17, 19)?;
    if year < 1970 || !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let months = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if day == 0 || day > months[month as usize - 1] {
        return None;
    }
    let leaps_before = |y: u64| y / 4 - y / 100 + y / 400;
    let days = (year - 1970) * 365 + leaps_before(year - 1) - leaps_before(1969)
        + months[..month as usize - 1].iter().sum::<u64>()
        + day
        - 1;
    Some(days * 86400 + hour * 3600 + minute * 60 + second)
}

fn decide_transcript_fetch_action(
    status: Option<TranscriptStatus>,
    last_attempt_at: Option<&str>,
    retry_after_epoch_secs: Option<u64>,
    attempt_count: u32,
    terminal: bool,
    now_epoch_secs: u64,
) -> TranscriptFetchAction {
    if terminal
        || (matches!(status, Some(TranscriptStatus::Failed))
            && attempt_count >= DERIVATIVE_MAX_ATTEMPTS)
    {
        return TranscriptFetchAction::Terminal;
    }

    // Match the worker's 900-second lock lease. An expired/missing timestamp
    // allows another dispatch, never a lock deletion or policy override here.
    let processing_fresh = last_attempt_at
        .and_then(transcript_attempt_epoch_secs)
        .is_some_and(|started| now_epoch_secs.saturating_sub(started) < 900);
    if matches!(status, Some(TranscriptStatus::Processing)) && processing_fresh {
        return TranscriptFetchAction::Accepted {
            state: TranscriptPendingState::InProgress,
            retry_after_secs: 5,
        };
    }

    if matches!(status, Some(TranscriptStatus::Processing))
        && attempt_count >= DERIVATIVE_MAX_ATTEMPTS
    {
        return TranscriptFetchAction::Terminal;
    }

    if let Some(retry_after_epoch_secs) = retry_after_epoch_secs {
        if retry_after_epoch_secs > now_epoch_secs {
            return TranscriptFetchAction::Accepted {
                state: TranscriptPendingState::CoolingDown,
                retry_after_secs: retry_after_epoch_secs.saturating_sub(now_epoch_secs).max(1),
            };
        }
    }

    TranscriptFetchAction::Trigger {
        retry_after_secs: 10,
        should_repair: matches!(status, Some(TranscriptStatus::Complete)),
    }
}

fn decide_transcode_fetch_action(
    status: Option<TranscodeStatus>,
    retry_after_epoch_secs: Option<u64>,
    attempt_count: u32,
    terminal: bool,
    now_epoch_secs: u64,
) -> TranscodeFetchAction {
    if terminal
        || (matches!(status, Some(TranscodeStatus::Failed))
            && attempt_count >= DERIVATIVE_MAX_ATTEMPTS)
    {
        return TranscodeFetchAction::Terminal;
    }

    if matches!(status, Some(TranscodeStatus::Processing)) {
        return TranscodeFetchAction::Accepted {
            state: TranscriptPendingState::InProgress,
            retry_after_secs: 5,
        };
    }

    if let Some(retry_after_epoch_secs) = retry_after_epoch_secs {
        if retry_after_epoch_secs > now_epoch_secs {
            return TranscodeFetchAction::Accepted {
                state: TranscriptPendingState::CoolingDown,
                retry_after_secs: retry_after_epoch_secs.saturating_sub(now_epoch_secs).max(1),
            };
        }
    }

    TranscodeFetchAction::Trigger {
        retry_after_secs: 10,
        should_repair: matches!(status, Some(TranscodeStatus::Complete)),
    }
}

fn derivative_failure_response(
    error_code: Option<&str>,
    error_message: Option<&str>,
    default_message: &str,
) -> Response {
    let body = serde_json::json!({
        "status": "failed",
        "error_code": error_code.unwrap_or("derivative_failed"),
        "message": error_message.unwrap_or(default_message),
        "retryable": false
    });
    let mut resp = json_response(StatusCode::UNPROCESSABLE_ENTITY, &body);
    add_no_cache_headers(&mut resp);
    add_cors_headers(&mut resp);
    resp
}

fn derivative_failure_head_response(
    hash: &str,
    error_code: Option<&str>,
    content_type: &str,
) -> Response {
    let mut resp = Response::from_status(StatusCode::UNPROCESSABLE_ENTITY);
    resp.set_header("Content-Type", content_type);
    resp.set_header("X-Sha256", hash);
    if let Some(error_code) = error_code {
        resp.set_header("X-Error-Code", error_code);
    }
    add_no_cache_headers(&mut resp);
    add_cors_headers(&mut resp);
    resp
}

fn serve_transcript_by_hash(
    req: Option<&Request>,
    route: &str,
    hash: &str,
    can_trigger: bool,
    lang: Option<&str>,
) -> Result<Response> {
    let metadata = get_blob_metadata(hash)?
        .ok_or_else(|| BlossomError::NotFound("Content not found".into()))?;

    let (requester_pk, auth_diagnostics) = match req {
        Some(request) => {
            let (requester_pk, diagnostics) = media_viewer_context(request, route)?;
            (requester_pk, Some(diagnostics))
        }
        None => (None, None),
    };
    // Admin Bearer token bypasses moderation checks, but only load admin secrets
    // when bypass is needed so public requests keep Compute's 5-secret budget.
    let (access, is_admin) = match metadata.access_for(requester_pk.as_deref(), false) {
        BlobAccess::Allowed => (BlobAccess::Allowed, false),
        denied => {
            let is_admin = req
                .map(|r| admin::validate_bearer_token(r).is_ok())
                .unwrap_or(false);
            if is_admin {
                (metadata.access_for(requester_pk.as_deref(), true), true)
            } else {
                (denied, false)
            }
        }
    };
    match access {
        BlobAccess::Allowed => {
            if let Some(ref diagnostics) = auth_diagnostics {
                log_media_outcome(route, diagnostics, "allowed");
            }
        }
        BlobAccess::NotFound => {
            if let Some(ref diagnostics) = auth_diagnostics {
                log_media_outcome(route, diagnostics, "not_found");
            }
            return Err(BlossomError::NotFound("Content not found".into()));
        }
        BlobAccess::AgeGated => {
            if let Some(ref diagnostics) = auth_diagnostics {
                log_media_outcome(route, diagnostics, "age_gated");
            }
            return Err(BlossomError::AuthRequired("age_restricted".into()));
        }
    }

    if !is_transcribable_mime_type(&metadata.mime_type) {
        return Err(BlossomError::NotFound(
            "Transcript not available for this media type".into(),
        ));
    }

    // Check the rollback switch before any source, translation, or job storage read.
    let translation_secret = if lang.is_some() {
        match subtitle_translation::translation_dispatch_secret() {
            Some(secret) => Some(secret),
            None => {
                return Ok(subtitle_translation::translation_unavailable_response(
                    "translation_disabled",
                ))
            }
        }
    } else {
        None
    };

    let gcs_path = format!("{hash}/vtt/main.vtt");
    // A translated request must first establish the current source. Bypass the
    // source content cache here so even an out-of-band repair changes the key.
    let source = if lang.is_some() {
        crate::storage::download_transcript_uncached(&gcs_path)
    } else {
        download_transcript_content(&gcs_path)
    };
    match source {
        Ok(mut resp) => {
            if let (Some(target), Some(secret)) = (lang, translation_secret.as_deref()) {
                let source_bytes = resp.take_body().into_bytes();
                let mut translated =
                    serve_translated_transcript(req, hash, target, &source_bytes, secret)?;
                if translated.get_status() == StatusCode::OK {
                    if is_admin || status_requires_private_response(metadata.serving_status()) {
                        add_private_cache_headers(&mut translated, hash);
                    } else if translated.get_header_str("Surrogate-Control") != Some("no-store") {
                        add_derivative_cache_headers(&mut translated, hash);
                    }
                }
                return Ok(translated);
            }
            let reconciliation = reconcile_readable_vtt_playback(hash, &metadata);
            resp.set_header("Content-Type", "text/vtt; charset=utf-8");
            apply_readable_vtt_cache_headers(&mut resp, hash, &metadata, is_admin, reconciliation);
            add_cors_headers(&mut resp);
            Ok(resp)
        }
        // Moderation reads this URL for every upload it scans, so a miss must
        // not start the job that registration skipped.
        Err(BlossomError::NotFound(_)) if compiler_output::needs_no_transcript(&metadata) => Err(
            BlossomError::NotFound("No transcript is made for this media".into()),
        ),
        Err(BlossomError::NotFound(_)) if can_trigger => {
            // Transcript does not exist yet. Trigger transcription if needed.
            match decide_transcript_fetch_action(
                metadata.transcript_status,
                metadata.transcript_last_attempt_at.as_deref(),
                metadata.transcript_retry_after,
                metadata.transcript_attempt_count,
                metadata.transcript_terminal,
                unix_timestamp_secs(),
            ) {
                TranscriptFetchAction::Accepted {
                    state,
                    retry_after_secs,
                } => {
                    let mut resp = Response::from_status(StatusCode::ACCEPTED);
                    resp.set_header("Retry-After", retry_after_secs.to_string());
                    resp.set_header("Content-Type", "application/json");
                    let body = match state {
                        TranscriptPendingState::InProgress => {
                            r#"{"status":"in_progress","message":"Transcript generation in progress"}"#
                        }
                        TranscriptPendingState::CoolingDown => {
                            r#"{"status":"cooling_down","message":"Transcript generation cooling down before retry"}"#
                        }
                    };
                    resp.set_body(body);
                    add_no_cache_headers(&mut resp);
                    add_cors_headers(&mut resp);
                    Ok(resp)
                }
                TranscriptFetchAction::Trigger {
                    retry_after_secs,
                    should_repair,
                } => {
                    let now = unix_timestamp_secs();
                    let mut blob_update =
                        edge_transcript_metadata_update_now(TranscriptStatus::Processing);
                    let claim_id = next_dispatch_token(0);
                    let claim_id_for_dispatch = claim_id.clone();
                    blob_update.now_epoch_secs = Some(now);
                    blob_update.playback_admission =
                        Some(PlaybackTranscriptAdmissionMode::MissingVtt {
                            observed_status: metadata.transcript_status,
                            observed_generation: metadata.transcript_generation,
                        });
                    blob_update.dispatch_claim_id = Some(claim_id.clone());
                    let dispatched_retry_after = dispatch_playback_transcription_with_io(
                        now,
                        retry_after_secs,
                        || {
                            crate::metadata::update_transcript_status_edge_first_with_observed(
                                hash,
                                TranscriptStatus::Processing,
                                blob_update,
                            )
                            .map(|(outcome, _)| outcome)
                        },
                        || {
                            trigger_on_demand_transcription_with_claim(
                                hash,
                                &metadata.owner,
                                None,
                                None,
                                None,
                                Some(claim_id_for_dispatch.as_str()),
                                false,
                            )
                        },
                        || {
                            let _ = crate::metadata::compensate_transcript_claim_with_observed(
                                hash,
                                TranscriptStatus::Failed,
                                playback_dispatch_failed_restore_update(now, claim_id),
                                Some((metadata.transcript_status, metadata.transcript_generation)),
                            );
                        },
                    );

                    let mut resp = Response::from_status(StatusCode::ACCEPTED);
                    resp.set_header("Content-Type", "application/json");
                    match dispatched_retry_after {
                        PlaybackTranscriptDispatch::Triggered(retry_after) => {
                            resp.set_header("Retry-After", retry_after.to_string());
                            if should_repair {
                                resp.set_body(
                                    r#"{"status":"repairing","message":"Transcript repair started, please retry soon"}"#,
                                );
                            } else {
                                resp.set_body(
                                    r#"{"status":"processing","message":"Transcript generation started, please retry soon"}"#,
                                );
                            }
                        }
                        PlaybackTranscriptDispatch::CoolingDown(retry_after) => {
                            resp.set_header("Retry-After", retry_after.to_string());
                            resp.set_body(
                                r#"{"status":"cooling_down","message":"Transcript generation cooling down before retry"}"#,
                            );
                        }
                    }
                    add_no_cache_headers(&mut resp);
                    add_cors_headers(&mut resp);
                    Ok(resp)
                }
                TranscriptFetchAction::Terminal => Ok(derivative_failure_response(
                    metadata.transcript_error_code.as_deref(),
                    metadata.transcript_error_message.as_deref(),
                    "Transcript generation failed for this blob",
                )),
            }
        }
        Err(e) => Err(e),
    }
}

/// GET /<sha256>/VTT - Serve transcript in WebVTT format
fn handle_get_transcript(req: Request, path: &str) -> Result<Response> {
    let hash = parse_transcript_path(path)
        .ok_or_else(|| BlossomError::BadRequest("Invalid transcript path".into()))?;
    let lang = sanitize_subtitle_lang(query_parameter(&req, "lang"));
    serve_transcript_by_hash(Some(&req), "transcript_file", &hash, true, lang.as_deref())
}

/// HEAD /<sha256>/VTT - Check transcript existence/status
fn handle_head_transcript(path: &str) -> Result<Response> {
    let hash = parse_transcript_path(path)
        .ok_or_else(|| BlossomError::BadRequest("Invalid transcript path".into()))?;
    handle_head_transcript_by_hash(&hash)
}

/// GET /<sha256>/sound - The stored sound classification for an audio blob:
/// music / sfx / neither, genre and instrument tags and their scores. The
/// transcoder writes it after the upload; until then this is a 404.
fn handle_get_sound_analysis(req: Request, path: &str) -> Result<Response> {
    let hash = parse_sound_analysis_path(path)
        .ok_or_else(|| BlossomError::BadRequest("Invalid sound path".into()))?;
    serve_sound_analysis(Some(&req), &hash)
}

/// HEAD /<sha256>/sound - Check whether a sound classification exists
fn handle_head_sound_analysis(path: &str) -> Result<Response> {
    let hash = parse_sound_analysis_path(path)
        .ok_or_else(|| BlossomError::BadRequest("Invalid sound path".into()))?;
    let mut resp = serve_sound_analysis(None, &hash)?;
    resp.set_body(Vec::<u8>::new());
    Ok(resp)
}

fn serve_sound_analysis(req: Option<&Request>, hash: &str) -> Result<Response> {
    use crate::storage::download_sound_analysis_from_gcs;

    let metadata = get_blob_metadata(hash)?
        .ok_or_else(|| BlossomError::NotFound("Content not found".into()))?;

    // Same moderation gate as transcripts: admin Bearer bypasses it, and a
    // banned or restricted blob's classification is as hidden as the blob.
    let is_admin = req
        .map(|r| admin::validate_bearer_token(r).is_ok())
        .unwrap_or(false);
    let requester_pk = match req {
        Some(request) => media_viewer_context(request, "sound")?.0,
        None => None,
    };
    match metadata.access_for(requester_pk.as_deref(), is_admin) {
        BlobAccess::Allowed => {}
        BlobAccess::NotFound => return Err(BlossomError::NotFound("Content not found".into())),
        BlobAccess::AgeGated => return Err(BlossomError::AuthRequired("age_restricted".into())),
    }

    if !metadata
        .mime_type
        .to_ascii_lowercase()
        .starts_with("audio/")
    {
        return Err(BlossomError::NotFound(
            "Sound analysis is only available for audio".into(),
        ));
    }

    let mut stored = download_sound_analysis_from_gcs(&format!("{hash}/audio/analysis.json"))?;
    let mut resp = Response::from_status(StatusCode::OK);
    resp.set_header("Content-Type", "application/json");
    resp.set_body(stored.take_body());
    // An owner or admin may read a restricted blob's verdict; never let a
    // shared cache keep that copy, as for transcripts.
    if is_admin || status_requires_private_response(metadata.serving_status()) {
        add_private_cache_headers(&mut resp, hash);
    } else {
        add_derivative_cache_headers(&mut resp, hash);
    }
    add_cors_headers(&mut resp);
    Ok(resp)
}

/// GET /<sha256>.vtt - Stable transcript file URL
fn handle_get_transcript_file(req: Request, path: &str) -> Result<Response> {
    let hash = parse_vtt_file_path(path)
        .ok_or_else(|| BlossomError::BadRequest("Invalid VTT path".into()))?;
    let lang = sanitize_subtitle_lang(query_parameter(&req, "lang"));
    serve_transcript_by_hash(Some(&req), "transcript", &hash, true, lang.as_deref())
}

/// HEAD /<sha256>.vtt - Check transcript file URL status
fn handle_head_transcript_file(path: &str) -> Result<Response> {
    let hash = parse_vtt_file_path(path)
        .ok_or_else(|| BlossomError::BadRequest("Invalid VTT path".into()))?;
    handle_head_transcript_by_hash(&hash)
}

fn handle_head_transcript_by_hash(hash: &str) -> Result<Response> {
    let metadata = get_blob_metadata(hash)?
        .ok_or_else(|| BlossomError::NotFound("Content not found".into()))?;

    // HEAD has no req/admin context. Banned/Restricted collapse to 404; AgeRestricted
    // surfaces as 401 so the client knows to age-gate.
    match metadata.access_for(None, false) {
        BlobAccess::Allowed => {}
        BlobAccess::NotFound => return Err(BlossomError::NotFound("Content not found".into())),
        BlobAccess::AgeGated => return Err(BlossomError::AuthRequired("age_restricted".into())),
    }

    if !is_transcribable_mime_type(&metadata.mime_type) {
        return Err(BlossomError::NotFound(
            "Transcript not available for this media type".into(),
        ));
    }

    let gcs_path = format!("{}/vtt/main.vtt", hash);
    match download_transcript_content(&gcs_path) {
        Ok(_) => {
            let reconciliation = reconcile_readable_vtt_playback(hash, &metadata);
            let mut resp = Response::from_status(StatusCode::OK);
            resp.set_header("Content-Type", "text/vtt; charset=utf-8");
            apply_readable_vtt_cache_headers(&mut resp, hash, &metadata, false, reconciliation);
            add_cors_headers(&mut resp);
            Ok(resp)
        }
        Err(BlossomError::NotFound(_)) if compiler_output::needs_no_transcript(&metadata) => Err(
            BlossomError::NotFound("No transcript is made for this media".into()),
        ),
        Err(BlossomError::NotFound(_)) => match decide_transcript_fetch_action(
            metadata.transcript_status,
            metadata.transcript_last_attempt_at.as_deref(),
            metadata.transcript_retry_after,
            metadata.transcript_attempt_count,
            metadata.transcript_terminal,
            unix_timestamp_secs(),
        ) {
            TranscriptFetchAction::Accepted {
                retry_after_secs, ..
            }
            | TranscriptFetchAction::Trigger {
                retry_after_secs, ..
            } => {
                let mut resp = Response::from_status(StatusCode::ACCEPTED);
                resp.set_header("Retry-After", retry_after_secs.to_string());
                add_no_cache_headers(&mut resp);
                add_cors_headers(&mut resp);
                Ok(resp)
            }
            TranscriptFetchAction::Terminal => Ok(derivative_failure_head_response(
                hash,
                metadata.transcript_error_code.as_deref(),
                "text/vtt; charset=utf-8",
            )),
        },
        Err(e) => Err(e),
    }
}

fn unix_timestamp_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn generate_subtitle_job_id(hash: &str) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let mut rand_bytes = [0u8; 16];
    let _ = getrandom::getrandom(&mut rand_bytes);
    let seed = format!(
        "{}:{}:{}:{}",
        hash,
        now.as_secs(),
        now.subsec_nanos(),
        hex::encode(rand_bytes)
    );
    let mut hasher = Sha256::new();
    hasher.update(seed.as_bytes());
    let digest = hex::encode(hasher.finalize());
    format!("sub_{}", &digest[..24])
}

fn subtitle_backoff_seconds(attempt_count: u32) -> u64 {
    match attempt_count {
        0 | 1 => 30,
        2 => 120,
        _ => 300,
    }
}

/// Capacity backpressure code returned when the worker's detached `/transcribe`
/// queue is full. Preserves the caller's processing-attempt budget so transient
/// saturation cannot poison-queue a clip or subtitle job before inference runs.
const TRANSCRIPT_BACKPRESSURE_ERROR_CODE: &str = "transcription_queue_full";
/// Match the worker's 900-second transcript lock lease when reconciling tracked
/// subtitle jobs that stayed in `Processing` (e.g., dropped rejection callback
/// or network loss during fire-and-forget dispatch).
const SUBTITLE_JOB_STALE_PROCESSING_SECS: u64 = 900;

fn is_transcript_backpressure_error(error_code: Option<&str>) -> bool {
    error_code == Some(TRANSCRIPT_BACKPRESSURE_ERROR_CODE)
}

/// Reconcile a tracked subtitle job that stayed in `Processing` past the
/// worker's 900-second lock lease (e.g. lost rejection callback or network loss
/// during fire-and-forget dispatch). Because the attempt never reported back,
/// refund its unconfirmed dispatch increment and transition to retryable
/// `Failed` so both polling clients and subsequent creation POSTs can recover
/// even if repeated lost callbacks reached `max_attempts`.
fn reconcile_stale_processing_subtitle_job(job: &mut SubtitleJob, now_epoch_secs: u64) -> bool {
    if job.status != SubtitleJobStatus::Processing {
        return false;
    }
    let fresh = transcript_attempt_epoch_secs(&job.updated_at).is_some_and(|started| {
        now_epoch_secs.saturating_sub(started) < SUBTITLE_JOB_STALE_PROCESSING_SECS
    });
    if fresh {
        return false;
    }
    job.status = SubtitleJobStatus::Failed;
    job.attempt_count = job.attempt_count.saturating_sub(1);
    job.error_code = Some("processing_timeout".to_string());
    job.error_message = Some("Transcription attempt timed out before completion".to_string());
    job.next_retry_at_unix = Some(now_epoch_secs);
    job.updated_at = current_timestamp();
    true
}

fn subtitle_job_should_redispatch(job: &SubtitleJob, now_epoch_secs: u64) -> bool {
    if job.attempt_count >= job.max_attempts {
        return false;
    }
    match job.status {
        SubtitleJobStatus::Failed => job
            .next_retry_at_unix
            .map(|t| now_epoch_secs >= t)
            .unwrap_or(true),
        SubtitleJobStatus::Processing | SubtitleJobStatus::Queued | SubtitleJobStatus::Ready => {
            false
        }
    }
}

/// CAS-aware wrapper around [`apply_transcript_webhook_to_subtitle_job`].
///
/// For non-authoritative failures (`transcription_queue_full`, `lock_failed`,
/// `lock_lease_expired`):
/// - When the persisted job carries a `dispatch_token`, CAS reloads revalidate
///   `(status == Processing, job_id, dispatch_token, last_webhook_generation)`.
///   A concurrent `processing` update for the **same** active dispatch token
///   retries and applies the refund cleanly, while a concurrent `Ready` commit
///   or superseding redispatch (different token) aborts.
/// - For legacy tokenless jobs (`dispatch_token == None`), any CAS conflict
///   aborts to avoid overwriting an untokened concurrent transition.
/// Authoritative `Complete` / `Failed` webhooks retry CAS normally.
fn apply_transcript_webhook_to_subtitle_job_cas(
    job: &mut SubtitleJob,
    sha256: &str,
    parsed: &ParsedTranscriptStatusWebhook,
    seen_tokenless_attempt: &mut bool,
) -> Option<String> {
    let is_non_authoritative = matches!(parsed.status, TranscriptStatus::Failed)
        && crate::metadata::is_non_authoritative_transcript_failure(parsed.error_code.as_deref());
    if is_non_authoritative && job.dispatch_token.is_none() {
        if *seen_tokenless_attempt {
            return None;
        }
        *seen_tokenless_attempt = true;
    }
    apply_transcript_webhook_to_subtitle_job(job, sha256, parsed).then(|| job.job_id.clone())
}

/// Apply a transcript status webhook to a persisted `SubtitleJob`. Returns
/// `true` if `job` was modified and should be saved.
///
/// - Authoritative callbacks compare `parsed.generation` against the persisted
///   `job.last_webhook_generation` inside the subtitle-job CAS so an older
///   `processing` or `failed` callback that passed blob validation earlier can
///   never regress a concurrently committed `Ready` job (or any newer state).
/// - Non-authoritative failures (`transcription_queue_full`, `lock_failed`,
///   `lock_lease_expired`) are scoped strictly to the matching tracked
///   `Processing` job (`parsed.job_id == Some(job.job_id)`) AND matching
///   `dispatch_token` (when persisted on the job), never advance
///   `last_webhook_generation`, and never overwrite a `Ready` job.
fn apply_transcript_webhook_to_subtitle_job(
    job: &mut SubtitleJob,
    sha256: &str,
    parsed: &ParsedTranscriptStatusWebhook,
) -> bool {
    // Reject cross-hash callbacks inside every CAS iteration so a webhook for
    // media hash A can never mutate or backfill an unrelated job for hash B.
    if !job.video_sha256.eq_ignore_ascii_case(sha256)
        || (!job.sha256.is_empty() && !job.sha256.eq_ignore_ascii_case(sha256))
    {
        return false;
    }

    let is_non_authoritative = matches!(parsed.status, TranscriptStatus::Failed)
        && crate::metadata::is_non_authoritative_transcript_failure(parsed.error_code.as_deref());

    // Exact-token non-authoritative contention callbacks (already_processing,
    // cooling_down, transcription_queue_full, etc.) carry a pre-lock generation
    // that can precede a concurrent owner's Processing generation; their exact
    // cryptographic dispatch_token proves they belong to THIS active dispatch.
    let token_matched_active_non_authoritative = is_non_authoritative
        && job.status == SubtitleJobStatus::Processing
        && parsed.job_id.as_deref() == Some(job.job_id.as_str())
        && job.dispatch_token.is_some()
        && parsed.dispatch_token.as_deref() == job.dispatch_token.as_deref();

    if !token_matched_active_non_authoritative {
        if let (Some(incoming), Some(stored)) = (parsed.generation, job.last_webhook_generation) {
            if incoming <= stored {
                return false;
            }
        }
    }

    if is_non_authoritative {
        if job.status != SubtitleJobStatus::Processing
            || parsed.job_id.as_deref() != Some(job.job_id.as_str())
            || (job.dispatch_token.is_some()
                && parsed.dispatch_token.as_deref() != job.dispatch_token.as_deref())
        {
            return false;
        }
    } else if matches!(
        parsed.status,
        TranscriptStatus::Pending | TranscriptStatus::Processing
    ) {
        // Pending/Processing callbacks are informational for an active dispatch:
        // never reopen a Failed (including refunded) or Ready job, and require
        // matching dispatch_token when persisted on an active Processing job.
        if !matches!(
            job.status,
            SubtitleJobStatus::Queued | SubtitleJobStatus::Processing
        ) || (job.dispatch_token.is_some()
            && parsed.dispatch_token.as_deref() != job.dispatch_token.as_deref())
        {
            return false;
        }
    } else if job.status == SubtitleJobStatus::Ready {
        // A single SubtitleJob ID is terminal once Ready (force: true creates a
        // new job_id). Delayed Pending/Processing/Failed callbacks must never
        // regress Ready — including generationless backfilled/legacy Ready jobs.
        if !matches!(parsed.status, TranscriptStatus::Complete)
            || parsed.generation.is_none()
            || job.last_webhook_generation.is_none()
        {
            return false;
        }
    } else if matches!(parsed.status, TranscriptStatus::Failed)
        && job.status == SubtitleJobStatus::Processing
        && job.dispatch_token.is_some()
    {
        // Require an exact dispatch-token match whenever the persisted active
        // Processing job carries one so neither an older tokenized failure nor
        // a delayed tokenless/legacy callback for the same job_id can fail a
        // newer dispatch. Persisted tokenless legacy jobs retain compatibility.
        if parsed.dispatch_token.as_deref() != job.dispatch_token.as_deref() {
            return false;
        }
    }

    job.updated_at = current_timestamp();
    match parsed.status {
        TranscriptStatus::Pending => {
            job.status = SubtitleJobStatus::Queued;
        }
        TranscriptStatus::Processing => {
            job.status = SubtitleJobStatus::Processing;
        }
        TranscriptStatus::Complete => {
            let was_ready = job.status == SubtitleJobStatus::Ready;
            job.status = SubtitleJobStatus::Ready;
            if job.text_track_url.is_none() {
                job.text_track_url = Some(format!("https://media.divine.video/{}.vtt", sha256));
            }
            if !was_ready {
                // Separate requested hints from verified transcript language:
                // when transitioning into Ready, adopt only the language
                // verified by the completion webhook (`None` on cache hits).
                job.language = parsed.language.clone();
            } else if let Some(lang) = parsed.language.clone() {
                let has_concrete_language = job.language.as_deref().is_some_and(|existing| {
                    let trimmed = existing.trim();
                    !trimmed.is_empty()
                        && !trimmed.eq_ignore_ascii_case("auto")
                        && !trimmed.eq_ignore_ascii_case("und")
                });
                if !has_concrete_language {
                    job.language = Some(lang);
                }
            }
            if let Some(ms) = parsed.duration_ms {
                job.duration_ms = Some(ms);
            }
            if let Some(cues) = parsed.cue_count {
                job.cue_count = Some(cues);
            }
            job.next_retry_at_unix = None;
            job.error_code = None;
            job.error_message = None;
            job.dispatch_token = None;
        }
        TranscriptStatus::Failed => {
            apply_subtitle_job_failure(
                job,
                parsed.error_code.clone(),
                parsed.error_message.clone(),
                parsed.retry_after_epoch_secs,
            );
            job.dispatch_token = None;
        }
    }
    if crate::metadata::should_advance_transcript_generation(
        parsed.status,
        parsed.error_code.as_deref(),
    ) {
        if let Some(generation) = parsed.generation {
            job.last_webhook_generation = Some(generation);
        }
    }
    true
}

fn apply_subtitle_job_failure(
    job: &mut SubtitleJob,
    error_code: Option<String>,
    error_message: Option<String>,
    retry_after_epoch_secs: Option<u64>,
) {
    let non_authoritative =
        crate::metadata::is_non_authoritative_transcript_failure(error_code.as_deref());
    job.status = SubtitleJobStatus::Failed;
    job.updated_at = current_timestamp();
    job.error_code = error_code;
    job.error_message = error_message;

    if non_authoritative {
        // Refund the dispatch increment so capacity backpressure and pre-lock /
        // lease-expiry non-owner failures do not burn the job's inference-attempt
        // budget or strand it in the poison queue. Honor any worker-supplied
        // retry_after (e.g. remaining preserved GCS lock lease) so retries do
        // not prematurely claim a doomed Processing job while fenced.
        job.attempt_count = job.attempt_count.saturating_sub(1);
        let min_retry_at = unix_timestamp_secs() + 5;
        job.next_retry_at_unix = Some(
            retry_after_epoch_secs
                .map(|ts| ts.max(min_retry_at))
                .unwrap_or(min_retry_at),
        );
        return;
    }

    if job.attempt_count >= job.max_attempts {
        if job.error_code.is_none() {
            job.error_code = Some("poison_queue".to_string());
        }
        if job.error_message.is_none() {
            job.error_message =
                Some("Maximum retry attempts reached; job moved to poison queue".to_string());
        }
        job.next_retry_at_unix = None;
    } else {
        let delay = subtitle_backoff_seconds(job.attempt_count);
        let default_retry_at = unix_timestamp_secs() + delay;
        job.next_retry_at_unix = Some(
            retry_after_epoch_secs
                .map(|ts| ts.max(default_retry_at))
                .unwrap_or(default_retry_at),
        );
    }
}

fn claim_subtitle_job_for_redispatch_step(
    job: &mut SubtitleJob,
    now_epoch_secs: u64,
    now_iso: &str,
    dispatch_token: &str,
    active_blob_retry_after: Option<u64>,
    last_observed: &mut Option<SubtitleJob>,
) -> Option<SubtitleJob> {
    if active_blob_retry_after.is_some_and(|retry_at| retry_at > now_epoch_secs) {
        *last_observed = Some(job.clone());
        return None;
    }
    let mut candidate = job.clone();
    let _ = reconcile_stale_processing_subtitle_job(&mut candidate, now_epoch_secs);
    if !subtitle_job_should_redispatch(&candidate, now_epoch_secs) {
        *last_observed = Some(job.clone());
        return None;
    }
    *job = candidate;
    job.status = SubtitleJobStatus::Processing;
    job.updated_at = now_iso.to_string();
    job.attempt_count = job.attempt_count.saturating_add(1);
    job.next_retry_at_unix = None;
    job.error_code = None;
    job.error_message = None;
    job.dispatch_token = Some(dispatch_token.to_string());
    Some(job.clone())
}

fn active_blob_transcript_retry_after(metadata: &BlobMetadata, now_epoch_secs: u64) -> Option<u64> {
    (metadata.transcript_status == Some(TranscriptStatus::Failed))
        .then_some(metadata.transcript_retry_after)
        .flatten()
        .filter(|&retry_at| retry_at > now_epoch_secs)
}

fn build_deferred_subtitle_job_from_blob(
    hash: &str,
    text_track_url: String,
    language: Option<String>,
    metadata: &BlobMetadata,
    retry_after_epoch_secs: u64,
    now_iso: String,
) -> SubtitleJob {
    SubtitleJob {
        job_id: generate_subtitle_job_id(hash),
        video_sha256: hash.to_string(),
        status: SubtitleJobStatus::Failed,
        text_track_url: Some(text_track_url),
        language,
        duration_ms: None,
        cue_count: None,
        sha256: hash.to_string(),
        attempt_count: 0,
        max_attempts: SUBTITLE_MAX_ATTEMPTS,
        next_retry_at_unix: Some(retry_after_epoch_secs),
        error_code: metadata
            .transcript_error_code
            .clone()
            .or_else(|| Some("lock_lease_expired".to_string())),
        error_message: metadata
            .transcript_error_message
            .clone()
            .or_else(|| Some("Transcription retry deferred until active lock expires".to_string())),
        dispatch_token: None,
        last_webhook_generation: metadata.transcript_generation,
        created_at: now_iso.clone(),
        updated_at: now_iso,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PlaybackTranscriptDispatch {
    Triggered(u64),
    CoolingDown(u64),
}

fn dispatch_playback_transcription_with_io<UpdateBlob, TriggerWorker, RestoreDispatchFailed>(
    now_epoch_secs: u64,
    default_retry_after_secs: u64,
    update_blob: UpdateBlob,
    trigger_worker: TriggerWorker,
    restore_dispatch_failed: RestoreDispatchFailed,
) -> PlaybackTranscriptDispatch
where
    UpdateBlob: FnOnce() -> Result<StatusUpdateOutcome>,
    TriggerWorker: FnOnce() -> Result<()>,
    RestoreDispatchFailed: FnOnce(),
{
    match update_blob() {
        Ok(StatusUpdateOutcome::DeferredActiveRetryFence { retry_after }) => {
            let remaining = retry_after.saturating_sub(now_epoch_secs).max(1);
            PlaybackTranscriptDispatch::CoolingDown(remaining)
        }
        Ok(StatusUpdateOutcome::Applied) => match trigger_worker() {
            Ok(()) => PlaybackTranscriptDispatch::Triggered(default_retry_after_secs),
            Err(_) => {
                restore_dispatch_failed();
                PlaybackTranscriptDispatch::CoolingDown(5)
            }
        },
        Ok(_) | Err(_) => {
            // Do not contact the worker when blob fence validation did not apply.
            PlaybackTranscriptDispatch::CoolingDown(default_retry_after_secs.max(5))
        }
    }
}

/// Atomically claim the initial hash-to-job mapping for an ordinary (non-force)
/// subtitle job creation. Returns `(job, won_claim)`. If another concurrent
/// creator won the add-only mapping first, reloads the winning job with bounded
/// retries (including across transient lookup errors), deletes the confirmed
/// losing candidate (never deleting a matching winning job ID), and returns
/// `(winner, false)` so the loser never dispatches a duplicate attempt or
/// leaks an orphaned KV record. If the winner cannot be established, deletes
/// the confirmed losing candidate and returns a retryable `503 ServiceUnavailable`.
/// Atomically claim the initial hash-to-job mapping for an ordinary (non-force)
/// subtitle job creation. Returns `(job, won_claim)`.
///
/// Safety properties:
/// - **Ambiguous mapping-write errors (`Err`)**: NEVER delete `candidate`
///   because a timed-out write may still commit at origin after read-back.
///   Check the mapping ID independently of job visibility; if origin confirms
///   our candidate won, return `Ok((candidate, true))`, otherwise preserve the
///   candidate and propagate `Err`.
/// - **Confirmed precondition loss (`Ok(false)`)**: retry authoritative lookup
///   (which checks both origin and edge fallback) so transient KV read-after-write
///   lag never displaces a live winning job. If the winner materializes, delete
///   our confirmed-losing candidate (when `winner.job_id != candidate.job_id`)
///   and return `Ok((winner, false))`. If still unresolved after retries, delete
///   only our confirmed-losing candidate (when `mapped_id != candidate.job_id`)
///   and return retryable `503 ServiceUnavailable` without replacing the mapping.
fn claim_initial_subtitle_job_with_io<PutJob, AddMapping, LoadMappingState, DeleteLoser>(
    candidate: SubtitleJob,
    put_job: PutJob,
    add_hash_mapping: AddMapping,
    load_mapping_state: LoadMappingState,
    delete_loser: DeleteLoser,
) -> Result<(SubtitleJob, bool)>
where
    PutJob: FnMut(&SubtitleJob) -> Result<()>,
    AddMapping: FnMut(&str) -> Result<bool>,
    LoadMappingState: FnMut() -> Result<AuthoritativeSubtitleMapping>,
    DeleteLoser: FnMut(&str) -> Result<()>,
{
    claim_initial_subtitle_job_with_compensation_io(
        candidate,
        put_job,
        add_hash_mapping,
        load_mapping_state,
        delete_loser,
        |_, _, _| Ok(None),
    )
}

fn claim_initial_subtitle_job_with_compensation_io<
    PutJob,
    AddMapping,
    LoadMappingState,
    DeleteLoser,
    CompensateUnsubmitted,
>(
    candidate: SubtitleJob,
    mut put_job: PutJob,
    mut add_hash_mapping: AddMapping,
    mut load_mapping_state: LoadMappingState,
    mut delete_loser: DeleteLoser,
    mut compensate_unsubmitted: CompensateUnsubmitted,
) -> Result<(SubtitleJob, bool)>
where
    PutJob: FnMut(&SubtitleJob) -> Result<()>,
    AddMapping: FnMut(&str) -> Result<bool>,
    LoadMappingState: FnMut() -> Result<AuthoritativeSubtitleMapping>,
    DeleteLoser: FnMut(&str) -> Result<()>,
    CompensateUnsubmitted: FnMut(&str, &str, &str) -> Result<Option<SubtitleJob>>,
{
    put_job(&candidate)?;
    match add_hash_mapping(&candidate.job_id) {
        Ok(true) => return Ok((candidate, true)),
        Ok(false) => {}
        Err(e) => {
            // Ambiguous write outcome: preserve `candidate` so a delayed commit
            // can never become a dangling mapping. Confirm ownership by mapping
            // ID independently of job-record propagation. If ownership is not
            // confirmed, attempt a dispatch-token-conditional transition of the
            // preserved undispatched `Processing` candidate to retryable
            // `Failed` (refunding the unsubmitted attempt) so a delayed mapping
            // commit is immediately eligible for prompt redispatch instead of
            // stalling for 900s.
            match load_mapping_state() {
                Ok(AuthoritativeSubtitleMapping::Present(winner))
                    if winner.job_id == candidate.job_id =>
                {
                    return Ok((candidate, true));
                }
                Ok(AuthoritativeSubtitleMapping::Unresolved { job_id })
                    if job_id == candidate.job_id =>
                {
                    return Ok((candidate, true));
                }
                _ => {
                    if candidate.status == SubtitleJobStatus::Processing {
                        if let Some(expected_token) = candidate.dispatch_token.as_deref() {
                            let err_msg = e.to_string();
                            let _ =
                                compensate_unsubmitted(&candidate.job_id, expected_token, &err_msg);
                        }
                    }
                    return Err(e);
                }
            }
        }
    }

    for _ in 0..3 {
        match load_mapping_state() {
            Ok(AuthoritativeSubtitleMapping::Present(winner)) => {
                if winner.job_id != candidate.job_id {
                    let _ = delete_loser(&candidate.job_id);
                }
                return Ok((winner, false));
            }
            Ok(AuthoritativeSubtitleMapping::Unresolved { job_id })
                if job_id == candidate.job_id =>
            {
                return Ok((candidate, true));
            }
            _ => {}
        }
    }
    let _ = delete_loser(&candidate.job_id);
    Err(BlossomError::ServiceUnavailable {
        message: "Concurrent subtitle job creation in progress; please retry".into(),
        retry_after: Some("1".into()),
    })
}

/// Return an existing authoritative canonical subtitle job if present (avoiding
/// any candidate KV write), otherwise claim a new canonical job with add-only
/// mapping and loser cleanup.
fn resolve_or_claim_deferred_subtitle_job_with_io<
    LoadMappingState,
    BuildDeferred,
    PutJob,
    AddMapping,
    DeleteLoser,
>(
    mut load_mapping_state: LoadMappingState,
    build_deferred: BuildDeferred,
    put_job: PutJob,
    add_hash_mapping: AddMapping,
    delete_loser: DeleteLoser,
) -> Result<SubtitleJob>
where
    LoadMappingState: FnMut() -> Result<AuthoritativeSubtitleMapping>,
    BuildDeferred: FnOnce() -> SubtitleJob,
    PutJob: FnMut(&SubtitleJob) -> Result<()>,
    AddMapping: FnMut(&str) -> Result<bool>,
    DeleteLoser: FnMut(&str) -> Result<()>,
{
    if let AuthoritativeSubtitleMapping::Present(existing) = load_mapping_state()? {
        return Ok(existing);
    }
    let deferred = build_deferred();
    let (canonical, _) = claim_initial_subtitle_job_with_io(
        deferred,
        put_job,
        add_hash_mapping,
        load_mapping_state,
        delete_loser,
    )?;
    Ok(canonical)
}

/// Revalidate origin blob metadata before publishing a `Ready` completed-transcript
/// backfill so a stale POP-cached `Complete` can never publish a terminal `Ready`
/// job after origin transitioned to `Failed` or `Processing`.
fn completed_transcript_backfill_generation(
    authoritative_blob: Option<&BlobMetadata>,
) -> Option<Option<u64>> {
    authoritative_blob
        .filter(|blob| blob.transcript_status == Some(TranscriptStatus::Complete))
        .map(|blob| blob.transcript_generation)
}

fn should_purge_transcript_caches_for_webhook(
    outcome: StatusUpdateOutcome,
    status: TranscriptStatus,
    error_code: Option<&str>,
    duplicate_terminal_reconcile: bool,
) -> bool {
    if matches!(status, TranscriptStatus::Failed)
        && matches!(
            error_code,
            Some("transcription_queue_full")
                | Some("already_processing")
                | Some("lock_failed")
                | Some("cooling_down")
        )
    {
        // Known pre-publication capacity and lock-contention failures never
        // mutate storage objects; skipping content and hash-prefix CDN purges
        // avoids amplifying origin traffic during sustained saturation.
        return false;
    }
    (outcome == StatusUpdateOutcome::Applied
        && matches!(status, TranscriptStatus::Complete | TranscriptStatus::Failed))
        || (duplicate_terminal_reconcile && status == TranscriptStatus::Complete)
}

fn restore_subtitle_job_deferred_by_fence_step(
    job: &mut SubtitleJob,
    expected_dispatch_token: &str,
    retry_after_epoch_secs: u64,
) -> Option<SubtitleJob> {
    if job.status != SubtitleJobStatus::Processing
        || job.dispatch_token.as_deref() != Some(expected_dispatch_token)
    {
        return None;
    }
    job.status = SubtitleJobStatus::Failed;
    job.updated_at = current_timestamp();
    job.attempt_count = job.attempt_count.saturating_sub(1);
    job.next_retry_at_unix = Some(retry_after_epoch_secs);
    job.error_code = Some("lock_lease_expired".to_string());
    job.error_message = Some("Transcription retry deferred until active lock expires".to_string());
    job.dispatch_token = None;
    Some(job.clone())
}

/// Authorize idempotent subtitle-job reconciliation on a `DuplicateGeneration`
/// redelivery for BOTH `Complete` and authoritative `Failed` webhooks when the
/// committed origin blob matches the incoming status and generation.
fn should_reconcile_duplicate_terminal_subtitle_job(
    outcome: StatusUpdateOutcome,
    parsed: &ParsedTranscriptStatusWebhook,
    committed_blob: Option<&BlobMetadata>,
) -> bool {
    if !matches!(outcome, StatusUpdateOutcome::DuplicateGeneration { .. })
        || parsed.generation.is_none()
    {
        return false;
    }
    let authoritative_terminal = parsed.status == TranscriptStatus::Complete
        || (parsed.status == TranscriptStatus::Failed
            && !crate::metadata::is_non_authoritative_transcript_failure(
                parsed.error_code.as_deref(),
            ));
    authoritative_terminal
        && committed_blob.is_some_and(|blob| {
            blob.transcript_status == Some(parsed.status)
                && blob.transcript_generation == parsed.generation
        })
}

/// Authorize narrowly scoped completion reconciliation for an explicitly
/// addressed tracked subtitle job (`job_id` + `dispatch_token` present) when
/// a `Complete` redelivery hits `StaleGeneration` on `blob:<hash>` because a
/// newer completion or owner lease-expiry watermark already advanced the blob's
/// generation while keeping `blob.transcript_status == Some(Complete)`.
///
/// Only the explicitly addressed job (never the canonical mapping or unrelated
/// jobs) is reconciled, strictly when its `video_sha256`, `status == Processing`,
/// `dispatch_token`, and job-level `last_webhook_generation` permit the
/// transition; the newer blob generation and canonical mapping stay untouched.
fn should_reconcile_addressed_stale_complete_subtitle_job(
    outcome: StatusUpdateOutcome,
    parsed: &ParsedTranscriptStatusWebhook,
    committed_blob: Option<&BlobMetadata>,
) -> bool {
    matches!(outcome, StatusUpdateOutcome::StaleGeneration { .. })
        && parsed.status == TranscriptStatus::Complete
        && parsed.generation.is_some()
        && parsed.job_id.is_some()
        && parsed.dispatch_token.is_some()
        && committed_blob
            .is_some_and(|blob| blob.transcript_status == Some(TranscriptStatus::Complete))
}

/// Authorize narrowly scoped authoritative-failure reconciliation for an
/// explicitly addressed tracked subtitle job (`job_id` + `dispatch_token`
/// present) when an authoritative `Failed` redelivery hits `StaleGeneration` or
/// `DuplicateGeneration` on `blob:<hash>` (e.g. a jobless playback retry
/// reclaimed the blob to `Processing` at the same generation, or a newer worker
/// advanced the blob's generation, while the tracked job's earlier KV update
/// had failed transiently).
///
/// Only the explicitly addressed still-active `Processing` job with matching
/// `job_id`, `video_sha256`, `dispatch_token`, and strictly newer job-level
/// generation is reconciled; the newer blob state/generation and canonical
/// mapping stay untouched, and `Ready` or superseding dispatches can never be
/// regressed.
fn should_reconcile_addressed_stale_authoritative_failure_subtitle_job(
    outcome: StatusUpdateOutcome,
    parsed: &ParsedTranscriptStatusWebhook,
) -> bool {
    matches!(
        outcome,
        StatusUpdateOutcome::StaleGeneration { .. }
            | StatusUpdateOutcome::DuplicateGeneration { .. }
    ) && parsed.status == TranscriptStatus::Failed
        && !crate::metadata::is_non_authoritative_transcript_failure(parsed.error_code.as_deref())
        && parsed.generation.is_some()
        && parsed.job_id.is_some()
        && parsed.dispatch_token.is_some()
}

fn apply_addressed_stale_terminal_to_subtitle_job_cas(
    job: &mut SubtitleJob,
    sha256: &str,
    parsed: &ParsedTranscriptStatusWebhook,
    seen_tokenless_attempt: &mut bool,
) -> Option<String> {
    if job.status != SubtitleJobStatus::Processing {
        return None;
    }
    let incoming_job_id = parsed.job_id.as_deref()?;
    if job.job_id != incoming_job_id {
        return None;
    }
    let incoming_token = parsed.dispatch_token.as_deref()?;
    if job.dispatch_token.as_deref() != Some(incoming_token) {
        return None;
    }
    apply_transcript_webhook_to_subtitle_job_cas(job, sha256, parsed, seen_tokenless_attempt)
}

#[cfg(test)]
fn apply_addressed_stale_complete_to_subtitle_job_cas(
    job: &mut SubtitleJob,
    sha256: &str,
    parsed: &ParsedTranscriptStatusWebhook,
    seen_tokenless_attempt: &mut bool,
) -> Option<String> {
    apply_addressed_stale_terminal_to_subtitle_job_cas(job, sha256, parsed, seen_tokenless_attempt)
}

/// Authorize token-scoped subtitle-job refund when a tracked non-authoritative
/// failure webhook (`transcription_queue_full`, `already_processing`,
/// `cooling_down`, `lock_failed`, `lock_lease_expired`) arrives after the blob
/// preserved its existing state (`IgnoredNonAuthoritative`, `StaleGeneration`,
/// or `DuplicateGeneration` — e.g. `Complete`, active `Processing` with a newer
/// owner generation, or terminal `Failed`), without modifying the blob or
/// touching any `Ready` job or mismatched dispatch token.
fn should_reconcile_tracked_non_authoritative_on_preserved_blob(
    outcome: StatusUpdateOutcome,
    parsed: &ParsedTranscriptStatusWebhook,
) -> bool {
    matches!(
        outcome,
        StatusUpdateOutcome::IgnoredNonAuthoritative { .. }
            | StatusUpdateOutcome::StaleGeneration { .. }
            | StatusUpdateOutcome::DuplicateGeneration { .. }
    ) && parsed.status == TranscriptStatus::Failed
        && crate::metadata::is_non_authoritative_transcript_failure(parsed.error_code.as_deref())
        && parsed.job_id.is_some()
}

fn record_subtitle_job_dispatch_failure_step(
    job: &mut SubtitleJob,
    expected_dispatch_token: &str,
    error_message: &str,
) -> Option<SubtitleJob> {
    if job.status != SubtitleJobStatus::Processing
        || job.dispatch_token.as_deref() != Some(expected_dispatch_token)
    {
        return None;
    }
    apply_subtitle_job_failure(
        job,
        Some("dispatch_failed".to_string()),
        Some(error_message.to_string()),
        None,
    );
    job.dispatch_token = None;
    Some(job.clone())
}

fn restore_subtitle_job_unsubmitted_mapping_failed_step(
    job: &mut SubtitleJob,
    expected_dispatch_token: &str,
    error_message: &str,
) -> Option<SubtitleJob> {
    if job.status != SubtitleJobStatus::Processing
        || job.dispatch_token.as_deref() != Some(expected_dispatch_token)
    {
        return None;
    }
    job.status = SubtitleJobStatus::Failed;
    job.updated_at = current_timestamp();
    job.attempt_count = job.attempt_count.saturating_sub(1);
    job.next_retry_at_unix = None;
    job.error_code = Some("mapping_publish_failed".to_string());
    job.error_message = Some(error_message.to_string());
    job.dispatch_token = None;
    Some(job.clone())
}

fn restore_subtitle_job_validation_failed_step(
    job: &mut SubtitleJob,
    expected_dispatch_token: &str,
    retry_after_epoch_secs: u64,
) -> Option<SubtitleJob> {
    if job.status != SubtitleJobStatus::Processing
        || job.dispatch_token.as_deref() != Some(expected_dispatch_token)
    {
        return None;
    }
    job.status = SubtitleJobStatus::Failed;
    job.updated_at = current_timestamp();
    job.attempt_count = job.attempt_count.saturating_sub(1);
    job.next_retry_at_unix = Some(retry_after_epoch_secs);
    job.error_code = Some("dispatch_validation_failed".to_string());
    job.error_message =
        Some("Unable to validate transcription dispatch; please retry".to_string());
    job.dispatch_token = None;
    Some(job.clone())
}

/// Orchestrate blob fence validation, worker dispatch, and conditional recovery
/// for a subtitle job already persisted in `Processing` with `dispatch_token`.
///
/// Ordinary dispatch requires a successful `StatusUpdateOutcome::Applied` blob
/// mutation before contacting the worker. Both `DeferredActiveRetryFence` and
/// blob validation errors abort worker dispatch, conditionally restore/refund
/// the matching claim, and reload canonical job state if a concurrent
/// transition (e.g. `Ready`) won.
#[cfg(test)]
fn execute_claimed_subtitle_job_dispatch_with_io<
    UpdateBlob,
    RestoreDeferred,
    RestoreValidationFailed,
    LoadCanonical,
    TriggerWorker,
    RecordDispatchError,
>(
    job: &mut SubtitleJob,
    now_epoch_secs: u64,
    update_blob: UpdateBlob,
    restore_deferred: RestoreDeferred,
    restore_validation_failed: RestoreValidationFailed,
    load_canonical: LoadCanonical,
    trigger_worker: TriggerWorker,
    record_dispatch_error: RecordDispatchError,
) -> Result<bool>
where
    UpdateBlob: FnMut() -> Result<StatusUpdateOutcome>,
    RestoreDeferred: FnMut(u64) -> Result<Option<SubtitleJob>>,
    RestoreValidationFailed: FnMut(u64) -> Result<Option<SubtitleJob>>,
    LoadCanonical: FnMut() -> Result<Option<SubtitleJob>>,
    TriggerWorker: FnMut() -> Result<()>,
    RecordDispatchError: FnMut(&str) -> Result<Option<SubtitleJob>>,
{
    execute_claimed_subtitle_job_dispatch_with_blob_compensation_io(
        job,
        now_epoch_secs,
        || true,
        update_blob,
        restore_deferred,
        restore_validation_failed,
        load_canonical,
        trigger_worker,
        record_dispatch_error,
        || {},
    )
}

#[allow(clippy::too_many_arguments)]
fn execute_claimed_subtitle_job_dispatch_with_blob_compensation_io<
    PreflightDispatch,
    UpdateBlob,
    RestoreDeferred,
    RestoreValidationFailed,
    LoadCanonical,
    TriggerWorker,
    RecordDispatchError,
    RestoreBlobDispatchFailed,
>(
    job: &mut SubtitleJob,
    now_epoch_secs: u64,
    mut preflight_dispatch: PreflightDispatch,
    mut update_blob: UpdateBlob,
    mut restore_deferred: RestoreDeferred,
    mut restore_validation_failed: RestoreValidationFailed,
    mut load_canonical: LoadCanonical,
    mut trigger_worker: TriggerWorker,
    mut record_dispatch_error: RecordDispatchError,
    mut restore_blob_dispatch_failed: RestoreBlobDispatchFailed,
) -> Result<bool>
where
    PreflightDispatch: FnMut() -> bool,
    UpdateBlob: FnMut() -> Result<StatusUpdateOutcome>,
    RestoreDeferred: FnMut(u64) -> Result<Option<SubtitleJob>>,
    RestoreValidationFailed: FnMut(u64) -> Result<Option<SubtitleJob>>,
    LoadCanonical: FnMut() -> Result<Option<SubtitleJob>>,
    TriggerWorker: FnMut() -> Result<()>,
    RecordDispatchError: FnMut(&str) -> Result<Option<SubtitleJob>>,
    RestoreBlobDispatchFailed: FnMut(),
{
    if !preflight_dispatch() {
        let _ = restore_validation_failed(now_epoch_secs + 5);
        return Err(BlossomError::ServiceUnavailable {
            message: "Transcription dispatch credentials unavailable; please retry".into(),
            retry_after: Some("5".into()),
        });
    }

    match update_blob() {
        Ok(StatusUpdateOutcome::Applied) => {}
        Ok(StatusUpdateOutcome::DeferredActiveRetryFence { retry_after }) => {
            let expected_token = job.dispatch_token.clone();
            match restore_deferred(retry_after) {
                Ok(Some(restored)) => {
                    *job = restored;
                    return Ok(false);
                }
                Ok(None) => {
                    if let Ok(Some(canonical)) = load_canonical() {
                        // Only treat reload as resolved when a genuinely
                        // superseding transition won (e.g. Ready, Failed, or a
                        // newer dispatch_token). Never return Ok(false) with
                        // our own undispatched Processing claim still live;
                        // retry compensation once in case an edge-only read
                        // lagged behind the claim write, then fail closed.
                        let still_our_undispatched_claim =
                            canonical.status == SubtitleJobStatus::Processing
                                && expected_token.is_some()
                                && canonical.dispatch_token == expected_token;
                        if !still_our_undispatched_claim {
                            *job = canonical;
                            return Ok(false);
                        }
                        if let Ok(Some(restored)) = restore_deferred(retry_after) {
                            *job = restored;
                            return Ok(false);
                        }
                    }
                    return Err(BlossomError::ServiceUnavailable {
                        message: "Transcription retry deferred; please retry".into(),
                        retry_after: Some(
                            retry_after.saturating_sub(now_epoch_secs).max(1).to_string(),
                        ),
                    });
                }
                Err(_) => {
                    return Err(BlossomError::ServiceUnavailable {
                        message: "Unable to persist deferred subtitle state; please retry".into(),
                        retry_after: Some("5".into()),
                    });
                }
            }
        }
        Ok(_) | Err(_) => {
            match restore_validation_failed(now_epoch_secs + 5) {
                Ok(Some(restored)) => {
                    *job = restored;
                }
                Ok(None) => {
                    if let Ok(Some(canonical)) = load_canonical() {
                        if canonical.status == SubtitleJobStatus::Ready {
                            *job = canonical;
                            return Ok(false);
                        }
                    }
                }
                Err(_) => {}
            }
            return Err(BlossomError::ServiceUnavailable {
                message: "Unable to validate transcription dispatch; please retry".into(),
                retry_after: Some("5".into()),
            });
        }
    }

    match trigger_worker() {
        Ok(()) => Ok(true),
        Err(e) => {
            restore_blob_dispatch_failed();
            let err_msg = e.to_string();
            if let Ok(Some(updated)) = record_dispatch_error(&err_msg) {
                *job = updated;
            }
            Err(e)
        }
    }
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn execute_forced_subtitle_job_dispatch_with_io<
    UpdateBlob,
    ResolveDeferred,
    PutJob,
    SetMapping,
    TriggerWorker,
    RecordDispatchError,
    RestoreUnsubmittedJob,
>(
    job: SubtitleJob,
    update_blob: UpdateBlob,
    resolve_deferred: ResolveDeferred,
    put_job: PutJob,
    set_hash_mapping: SetMapping,
    trigger_worker: TriggerWorker,
    record_dispatch_error: RecordDispatchError,
    restore_unsubmitted_job: RestoreUnsubmittedJob,
) -> std::result::Result<(SubtitleJob, bool), (Option<SubtitleJob>, BlossomError)>
where
    UpdateBlob: FnMut() -> Result<StatusUpdateOutcome>,
    ResolveDeferred: FnMut(u64) -> Result<SubtitleJob>,
    PutJob: FnMut(&SubtitleJob) -> Result<()>,
    SetMapping: FnMut(&str) -> Result<()>,
    TriggerWorker: FnMut(&SubtitleJob) -> Result<()>,
    RecordDispatchError: FnMut(&str, &str, &str) -> Result<Option<SubtitleJob>>,
    RestoreUnsubmittedJob: FnMut(&str, &str, &str) -> Result<Option<SubtitleJob>>,
{
    execute_forced_subtitle_job_dispatch_with_blob_compensation_io(
        job,
        || true,
        update_blob,
        resolve_deferred,
        put_job,
        set_hash_mapping,
        trigger_worker,
        record_dispatch_error,
        restore_unsubmitted_job,
        || {},
    )
}

#[allow(clippy::too_many_arguments)]
fn execute_forced_subtitle_job_dispatch_with_blob_compensation_io<
    PreflightDispatch,
    UpdateBlob,
    ResolveDeferred,
    PutJob,
    SetMapping,
    TriggerWorker,
    RecordDispatchError,
    RestoreUnsubmittedJob,
    RestoreBlobDispatchFailed,
>(
    mut job: SubtitleJob,
    mut preflight_dispatch: PreflightDispatch,
    mut update_blob: UpdateBlob,
    mut resolve_deferred: ResolveDeferred,
    mut put_job: PutJob,
    mut set_hash_mapping: SetMapping,
    mut trigger_worker: TriggerWorker,
    mut record_dispatch_error: RecordDispatchError,
    mut restore_unsubmitted_job: RestoreUnsubmittedJob,
    mut restore_blob_dispatch_failed: RestoreBlobDispatchFailed,
) -> std::result::Result<(SubtitleJob, bool), (Option<SubtitleJob>, BlossomError)>
where
    PreflightDispatch: FnMut() -> bool,
    UpdateBlob: FnMut() -> Result<StatusUpdateOutcome>,
    ResolveDeferred: FnMut(u64) -> Result<SubtitleJob>,
    PutJob: FnMut(&SubtitleJob) -> Result<()>,
    SetMapping: FnMut(&str) -> Result<()>,
    TriggerWorker: FnMut(&SubtitleJob) -> Result<()>,
    RecordDispatchError: FnMut(&str, &str, &str) -> Result<Option<SubtitleJob>>,
    RestoreUnsubmittedJob: FnMut(&str, &str, &str) -> Result<Option<SubtitleJob>>,
    RestoreBlobDispatchFailed: FnMut(),
{
    if !preflight_dispatch() {
        return Err((
            None,
            BlossomError::ServiceUnavailable {
                message: "Transcription dispatch credentials unavailable; please retry".into(),
                retry_after: Some("5".into()),
            },
        ));
    }

    match update_blob() {
        Ok(StatusUpdateOutcome::Applied) => {}
        Ok(StatusUpdateOutcome::DeferredActiveRetryFence { retry_after }) => {
            return match resolve_deferred(retry_after) {
                Ok(canonical) => Ok((canonical, false)),
                Err(e) => Err((None, e)),
            };
        }
        Ok(_) | Err(_) => {
            return Err((
                None,
                BlossomError::ServiceUnavailable {
                    message: "Unable to validate transcription dispatch; please retry".into(),
                    retry_after: Some("5".into()),
                },
            ));
        }
    }

    if let Err(e) = put_job(&job) {
        restore_blob_dispatch_failed();
        return Err((None, e));
    }
    if let Err(e) = set_hash_mapping(&job.job_id) {
        // Ambiguous mapping write outcome (e.g. timeout): NEVER delete `job`
        // because the delayed mapping commit may still land at origin, while
        // conditionally restoring both our undispatched blob Processing claim
        // and our preserved undispatched Processing job (refunding the
        // unsubmitted attempt so a delayed mapping commit becomes immediately
        // eligible for prompt redispatch instead of stalling for 900s).
        restore_blob_dispatch_failed();
        let err_msg = e.to_string();
        if let Some(expected_token) = job.dispatch_token.as_deref() {
            let _ = restore_unsubmitted_job(&job.job_id, expected_token, &err_msg);
        }
        return Err((None, e));
    }

    match trigger_worker(&job) {
        Ok(()) => Ok((job, true)),
        Err(e) => {
            restore_blob_dispatch_failed();
            let err_msg = e.to_string();
            let expected_token = job.dispatch_token.clone().unwrap_or_default();
            if let Ok(Some(updated)) = record_dispatch_error(&job.job_id, &expected_token, &err_msg)
            {
                job = updated;
            }
            Err((Some(job), e))
        }
    }
}

fn trigger_claimed_subtitle_job_dispatch(
    job: &mut SubtitleJob,
    owner: &str,
    requested_lang: Option<&str>,
) -> Result<bool> {
    let now = unix_timestamp_secs();
    let expected_token = job.dispatch_token.clone().unwrap_or_default();
    let video_sha256 = job.video_sha256.clone();
    let job_id = job.job_id.clone();
    let lang_for_provider = requested_lang
        .or(job.language.as_deref())
        .filter(|lang| !lang.eq_ignore_ascii_case("auto") && !lang.eq_ignore_ascii_case("und"))
        .map(str::to_string);
    let claimed_blob_id = std::cell::RefCell::new(None::<String>);

    execute_claimed_subtitle_job_dispatch_with_blob_compensation_io(
        job,
        now,
        preflight_authenticated_transcription_dispatch,
        || {
            let mut blob_update = edge_transcript_metadata_update_now(TranscriptStatus::Processing);
            let claim_id = next_dispatch_token(0);
            blob_update.now_epoch_secs = Some(now);
            blob_update.preserve_completed_status = true;
            blob_update.preserve_active_processing = true;
            blob_update.preserve_terminal_failed = true;
            blob_update.dispatch_claim_id = Some(claim_id.clone());
            let (outcome, observed) = crate::metadata::update_transcript_status_with_observed(
                &video_sha256,
                TranscriptStatus::Processing,
                blob_update,
            )?;
            // Record blob-compensation ownership ONLY when our claim actually
            // transitioned the blob (not when an active worker's Processing or
            // Complete state was preserved).
            if outcome == StatusUpdateOutcome::Applied
                && observed.transcript_status == Some(TranscriptStatus::Processing)
                && observed.transcript_dispatch_claim_id.as_deref() == Some(claim_id.as_str())
            {
                *claimed_blob_id.borrow_mut() = Some(claim_id);
            }
            Ok(outcome)
        },
        |retry_after| {
            update_subtitle_job_conditionally_origin_preferred(&job_id, |current| {
                restore_subtitle_job_deferred_by_fence_step(current, &expected_token, retry_after)
            })
        },
        |retry_after| {
            update_subtitle_job_conditionally_origin_preferred(&job_id, |current| {
                restore_subtitle_job_validation_failed_step(current, &expected_token, retry_after)
            })
        },
        || get_subtitle_job_by_hash_authoritative(&video_sha256),
        || {
            let claim_id = claimed_blob_id.borrow().clone();
            trigger_on_demand_transcription_with_claim(
                &video_sha256,
                owner,
                Some(&job_id),
                lang_for_provider.as_deref(),
                Some(expected_token.as_str()),
                claim_id.as_deref(),
                false,
            )
        },
        |err_msg| {
            update_subtitle_job_conditionally_origin_preferred(&job_id, |current| {
                record_subtitle_job_dispatch_failure_step(current, &expected_token, err_msg)
            })
        },
        || {
            if let Some(claim_id) = claimed_blob_id.borrow_mut().take() {
                let _ = crate::metadata::update_transcript_status_with_observed(
                    &video_sha256,
                    TranscriptStatus::Failed,
                    playback_dispatch_failed_restore_update(now, claim_id),
                );
            }
        },
    )
}

/// Resolve and (if eligible) claim an existing canonical subtitle job during an
/// ordinary `POST /v1/subtitles/jobs` without ever mutating or redispatching a
/// superseded job from a stale edge mapping.
///
/// Returns:
/// - `Ok(None)` when no canonical mapping exists (`Absent`).
/// - `Ok(Some((job, true)))` when the authoritative canonical job was claimed
///   for redispatch AND revalidated as still canonical.
/// - `Ok(Some((job, false)))` when an existing canonical job should be returned
///   as-is without redispatching.
/// - `Err(503)` when a mapping exists but its job record is still propagating.
fn resolve_existing_canonical_subtitle_job_for_ordinary_create_with_io<
    LoadMappingState,
    ClaimRedispatch,
    LoadCanonicalId,
    RefundSuperseded,
>(
    mut load_mapping_state: LoadMappingState,
    mut claim_redispatch: ClaimRedispatch,
    mut load_canonical_id: LoadCanonicalId,
    mut refund_superseded: RefundSuperseded,
) -> Result<Option<(SubtitleJob, bool)>>
where
    LoadMappingState: FnMut() -> Result<AuthoritativeSubtitleMapping>,
    ClaimRedispatch: FnMut(&str) -> Result<(Option<SubtitleJob>, Option<SubtitleJob>)>,
    LoadCanonicalId: FnMut() -> Result<Option<String>>,
    RefundSuperseded: FnMut(&str, &str) -> Result<bool>,
{
    let existing_job = match load_mapping_state()? {
        AuthoritativeSubtitleMapping::Absent => return Ok(None),
        AuthoritativeSubtitleMapping::Unresolved { .. } => {
            return Err(BlossomError::ServiceUnavailable {
                message: "Subtitle job temporarily unavailable; please retry".into(),
                retry_after: Some("1".into()),
            });
        }
        AuthoritativeSubtitleMapping::Present(job) => job,
    };

    let (claimed, last_observed) = claim_redispatch(&existing_job.job_id)?;
    if let Some(claimed_job) = claimed {
        let mut try_confirm_refund = |job_id: &str, token: Option<&str>| -> bool {
            let Some(token) = token else {
                return true;
            };
            for _ in 0..2 {
                match refund_superseded(job_id, token) {
                    Ok(true) => return true,
                    Ok(false) | Err(_) => continue,
                }
            }
            eprintln!(
                "[SUBTITLE][COMPENSATION_FAILED] job_id={} could not confirm redispatch claim refund",
                job_id
            );
            false
        };

        // Revalidate canonical ownership before dispatching so a concurrent
        // `force: true` replacement between initial lookup and claim never
        // dispatches superseded job A against canonical job B, and a transient
        // canonical-lookup error refunds the newly claimed token instead of
        // stranding an undispatched Processing job. If compensation itself
        // fails, surface an explicit retryable error rather than silently
        // hiding an unrefunded Processing claim.
        match load_canonical_id() {
            Ok(canonical_id) if canonical_id.as_deref() == Some(claimed_job.job_id.as_str()) => {
                return Ok(Some((claimed_job, true)));
            }
            Ok(_) => {
                if !try_confirm_refund(&claimed_job.job_id, claimed_job.dispatch_token.as_deref()) {
                    return Err(BlossomError::ServiceUnavailable {
                        message: "Subtitle job superseded concurrently and claim refund could not be confirmed; please retry".into(),
                        retry_after: Some("5".into()),
                    });
                }
                return match load_mapping_state()? {
                    AuthoritativeSubtitleMapping::Present(canonical) => {
                        Ok(Some((canonical, false)))
                    }
                    _ => Err(BlossomError::ServiceUnavailable {
                        message: "Subtitle job superseded concurrently; please retry".into(),
                        retry_after: Some("1".into()),
                    }),
                };
            }
            Err(_) => {
                let refunded =
                    try_confirm_refund(&claimed_job.job_id, claimed_job.dispatch_token.as_deref());
                return Err(BlossomError::ServiceUnavailable {
                    message: if refunded {
                        "Could not verify canonical subtitle job ownership; please retry".into()
                    } else {
                        "Could not verify canonical subtitle job ownership or confirm claim refund; please retry".into()
                    },
                    retry_after: Some(if refunded { "1" } else { "5" }.into()),
                });
            }
        }
    }
    if let Some(observed_job) = last_observed {
        return Ok(Some((observed_job, false)));
    }
    Ok(Some((existing_job, false)))
}

fn subtitle_job_json_response(status: StatusCode, job: &SubtitleJob) -> Response {
    json_response(status, &job.to_public_response())
}

fn authorize_subtitle_media_access(
    metadata: &BlobMetadata,
    requester_pk: Option<&str>,
    is_admin: bool,
) -> Result<()> {
    match metadata.access_for(requester_pk, is_admin) {
        BlobAccess::Allowed => Ok(()),
        BlobAccess::NotFound => Err(BlossomError::NotFound("Video hash not found".into())),
        BlobAccess::AgeGated => Err(BlossomError::AuthRequired("age_restricted".into())),
    }
}

fn authorize_subtitle_force_create(
    metadata: &BlobMetadata,
    auth_header: Option<&str>,
    is_admin: bool,
    now_epoch_secs: u64,
) -> Result<()> {
    if is_admin {
        return Ok(());
    }
    crate::viewer_auth::validate_subtitle_force_auth_header(
        auth_header,
        &metadata.sha256,
        &metadata.owner,
        now_epoch_secs,
    )
}

fn authorize_create_subtitle_job_request(
    metadata: &BlobMetadata,
    viewer_pk: Option<&str>,
    raw_auth_header: Option<&str>,
    is_admin: bool,
    force: bool,
    now_epoch_secs: u64,
) -> Result<()> {
    // When `force: true` is requested by the media owner with a hash-bound
    // mutation credential (`t=media`, `x=<hash>`, valid `expiration`), use
    // that verified signer identity for `BlobAccess` too so owners can force-
    // regenerate Restricted / AgeRestricted media without needing a separate
    // read-only `t=list` token, while Banned / Deleted / quarantine gates
    // remain strictly enforced.
    let verified_force_pk = if force && !is_admin {
        crate::viewer_auth::verified_subtitle_force_signer(
            raw_auth_header,
            &metadata.sha256,
            now_epoch_secs,
        )
    } else {
        None
    };
    let effective_requester = viewer_pk.or(verified_force_pk.as_deref());
    authorize_subtitle_media_access(metadata, effective_requester, is_admin)?;
    if force {
        authorize_subtitle_force_create(metadata, raw_auth_header, is_admin, now_epoch_secs)?;
    }
    Ok(())
}

/// POST /admin/api/subtitles/jobs — session- or bearer-authenticated admin
/// regeneration endpoint (used by the admin dashboard so OAuth cookies scoped
/// to `/admin` authorize forced regeneration without widening cookie scope).
fn handle_admin_create_subtitle_job(req: Request) -> Result<Response> {
    admin::validate_admin_auth_prefer_webhook(&req)?;
    handle_create_subtitle_job_with_authority(req, true)
}

/// POST /v1/subtitles/jobs
fn handle_create_subtitle_job(req: Request) -> Result<Response> {
    let is_admin = admin::validate_bearer_token(&req).is_ok();
    handle_create_subtitle_job_with_authority(req, is_admin)
}

fn handle_create_subtitle_job_with_authority(mut req: Request, is_admin: bool) -> Result<Response> {
    let raw_auth_header = req
        .get_header(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .map(str::to_string);
    let (requester_pk, auth_diagnostics) = media_viewer_context(&req, "subtitle_create")?;
    let base_url = get_base_url(&req);
    let body = req.take_body().into_string();
    let create_req: SubtitleJobCreateRequest = serde_json::from_str(&body)
        .map_err(|e| BlossomError::BadRequest(format!("Invalid JSON: {}", e)))?;

    let hash = create_req.video_sha256.to_lowercase();
    if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(BlossomError::BadRequest(
            "Invalid video_sha256 format".into(),
        ));
    }

    let mut metadata = get_blob_metadata(&hash)?
        .ok_or_else(|| BlossomError::NotFound("Video hash not found".into()))?;

    let now = unix_timestamp_secs();
    match authorize_create_subtitle_job_request(
        &metadata,
        requester_pk.as_deref(),
        raw_auth_header.as_deref(),
        is_admin,
        create_req.force,
        now,
    ) {
        Ok(()) => log_media_outcome("subtitle_create", &auth_diagnostics, "allowed"),
        Err(e @ BlossomError::NotFound(_)) => {
            log_media_outcome("subtitle_create", &auth_diagnostics, "not_found");
            return Err(e);
        }
        Err(e @ BlossomError::AuthRequired(_)) => {
            log_media_outcome("subtitle_create", &auth_diagnostics, "age_gated");
            return Err(e);
        }
        Err(e) => return Err(e),
    }

    if !is_transcribable_mime_type(&metadata.mime_type) {
        return Err(BlossomError::BadRequest(
            "Media type is not transcribable".into(),
        ));
    }

    let requested_lang = create_req
        .lang
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty());

    let mut active_blob_retry = active_blob_transcript_retry_after(&metadata, now);

    if !create_req.force {
        let now_iso = current_timestamp();
        let dispatch_token = next_dispatch_token(0);
        if let Some((mut existing_job, should_dispatch)) =
            resolve_existing_canonical_subtitle_job_for_ordinary_create_with_io(
                || get_subtitle_job_mapping_and_state_authoritative(&hash),
                |existing_job_id| {
                    let mut last_observed: Option<SubtitleJob> = None;
                    let claimed =
                        update_subtitle_job_conditionally_origin_preferred(existing_job_id, |cur| {
                            claim_subtitle_job_for_redispatch_step(
                                cur,
                                now,
                                &now_iso,
                                &dispatch_token,
                                active_blob_retry,
                                &mut last_observed,
                            )
                        })?;
                    Ok((claimed, last_observed))
                },
                || get_subtitle_job_id_by_hash_authoritative(&hash),
                |superseded_id, token| {
                    let applied = update_subtitle_job_conditionally_origin_preferred(
                        superseded_id,
                        |cur| restore_subtitle_job_validation_failed_step(cur, token, now + 5),
                    )?;
                    if applied.is_some() {
                        return Ok(true);
                    }
                    // If CAS returned None, confirm authoritatively that our
                    // undispatched Processing token is no longer live (e.g. a
                    // concurrent transition superseded it).
                    let current = get_subtitle_job_authoritative(superseded_id)?;
                    Ok(current.is_none_or(|job| {
                        job.status != SubtitleJobStatus::Processing
                            || job.dispatch_token.as_deref() != Some(token)
                    }))
                },
            )?
        {
            if should_dispatch {
                match trigger_claimed_subtitle_job_dispatch(
                    &mut existing_job,
                    &metadata.owner,
                    requested_lang.as_deref(),
                ) {
                    Ok(_) => {
                        let mut resp = subtitle_job_json_response(StatusCode::OK, &existing_job);
                        add_cors_headers(&mut resp);
                        return Ok(resp);
                    }
                    Err(e @ BlossomError::ServiceUnavailable { .. }) => return Err(e),
                    Err(e) => {
                        let mut resp =
                            subtitle_job_json_response(StatusCode::BAD_GATEWAY, &existing_job);
                        add_cors_headers(&mut resp);
                        resp.set_header("X-Error", format!("Dispatch failed: {}", e));
                        return Ok(resp);
                    }
                }
            }
            let mut resp = subtitle_job_json_response(StatusCode::OK, &existing_job);
            add_cors_headers(&mut resp);
            return Ok(resp);
        }
    }

    let text_track_url = format!("{}/{}.vtt", base_url, hash);

    if !create_req.force && metadata.transcript_status == Some(TranscriptStatus::Complete) {
        if let Some(existing) = get_subtitle_job_by_hash_authoritative(&hash)? {
            let mut resp = subtitle_job_json_response(StatusCode::OK, &existing);
            add_cors_headers(&mut resp);
            return Ok(resp);
        }
        // Revalidate blob status and generation against KV origin before
        // publishing a terminal Ready backfill so stale POP-cached Complete
        // never overrides an origin transition to Failed or Processing.
        let auth_blob = get_blob_metadata_authoritative(&hash)?;
        if let Some(auth_generation) = completed_transcript_backfill_generation(auth_blob.as_ref())
        {
            // Never copy an unverified caller `lang` hint onto an already-
            // completed transcript backfill.
            let ready_job = SubtitleJob {
                job_id: generate_subtitle_job_id(&hash),
                video_sha256: hash.clone(),
                status: SubtitleJobStatus::Ready,
                text_track_url: Some(text_track_url),
                language: None,
                duration_ms: None,
                cue_count: None,
                sha256: hash.clone(),
                attempt_count: 1,
                max_attempts: SUBTITLE_MAX_ATTEMPTS,
                next_retry_at_unix: None,
                error_code: None,
                error_message: None,
                dispatch_token: None,
                last_webhook_generation: auth_generation,
                created_at: current_timestamp(),
                updated_at: current_timestamp(),
            };
            let (canonical_job, _) = claim_initial_subtitle_job_with_io(
                ready_job,
                put_subtitle_job_if_absent,
                |job_id| set_subtitle_job_id_for_hash_if_absent(&hash, job_id),
                || get_subtitle_job_mapping_and_state_authoritative(&hash),
                delete_subtitle_job,
            )?;

            let mut resp = subtitle_job_json_response(StatusCode::OK, &canonical_job);
            add_cors_headers(&mut resp);
            return Ok(resp);
        }
        match auth_blob {
            Some(fresh) => {
                metadata = fresh;
                active_blob_retry = active_blob_transcript_retry_after(&metadata, now);
            }
            None => return Err(BlossomError::NotFound("Video hash not found".into())),
        }
    }

    // Public `POST /v1/subtitles/jobs` (even with `force: true`) does not carry
    // worker repair authorization, so an active preserved-lock retry fence
    // always defers new job dispatch until the fence expires without clobbering
    // any existing canonical job mapping or creating orphaned KV records.
    if let Some(retry_at) = active_blob_retry {
        let canonical_job = resolve_or_claim_deferred_subtitle_job_with_io(
            || get_subtitle_job_mapping_and_state_authoritative(&hash),
            || {
                build_deferred_subtitle_job_from_blob(
                    &hash,
                    text_track_url,
                    None,
                    &metadata,
                    retry_at,
                    current_timestamp(),
                )
            },
            put_subtitle_job_if_absent,
            |job_id| set_subtitle_job_id_for_hash_if_absent(&hash, job_id),
            delete_subtitle_job,
        )?;
        let mut resp = subtitle_job_json_response(StatusCode::OK, &canonical_job);
        add_cors_headers(&mut resp);
        return Ok(resp);
    }

    // Persist the initial job ALREADY in recoverable, tokenized `Processing`
    // before publishing the hash mapping so there is no second unconditional
    // job write that could fail (stranding `Queued`) or overwrite a concurrent
    // jobless completion that committed `Ready` right after mapping publication.
    // Leave `language` as `None` until the worker confirms the transcript
    // language on completion (passing `requested_lang` only as the provider hint).
    let now_iso = current_timestamp();
    let initial_token = next_dispatch_token(1);
    let mut job = SubtitleJob {
        job_id: generate_subtitle_job_id(&hash),
        video_sha256: hash.clone(),
        status: SubtitleJobStatus::Processing,
        text_track_url: Some(text_track_url.clone()),
        language: None,
        duration_ms: None,
        cue_count: None,
        sha256: hash.clone(),
        attempt_count: 1,
        max_attempts: SUBTITLE_MAX_ATTEMPTS,
        next_retry_at_unix: None,
        error_code: None,
        error_message: None,
        dispatch_token: Some(initial_token),
        last_webhook_generation: None,
        created_at: now_iso.clone(),
        updated_at: now_iso,
    };

    if create_req.force {
        let lang_for_provider = requested_lang
            .as_deref()
            .filter(|lang| !lang.eq_ignore_ascii_case("auto") && !lang.eq_ignore_ascii_case("und"))
            .map(str::to_string);
        let claimed_blob_id = std::cell::RefCell::new(None::<String>);
        match execute_forced_subtitle_job_dispatch_with_blob_compensation_io(
            job,
            preflight_authenticated_transcription_dispatch,
            || {
                let mut blob_update =
                    edge_transcript_metadata_update_now(TranscriptStatus::Processing);
                let claim_id = next_dispatch_token(0);
                blob_update.now_epoch_secs = Some(now);
                blob_update.preserve_completed_status = true;
                blob_update.preserve_active_processing = true;
                blob_update.preserve_terminal_failed = true;
                blob_update.dispatch_claim_id = Some(claim_id.clone());
                let (outcome, observed) = crate::metadata::update_transcript_status_with_observed(
                    &hash,
                    TranscriptStatus::Processing,
                    blob_update,
                )?;
                if outcome == StatusUpdateOutcome::Applied
                    && observed.transcript_status == Some(TranscriptStatus::Processing)
                    && observed.transcript_dispatch_claim_id.as_deref() == Some(claim_id.as_str())
                {
                    *claimed_blob_id.borrow_mut() = Some(claim_id);
                }
                Ok(outcome)
            },
            |retry_after| {
                resolve_or_claim_deferred_subtitle_job_with_io(
                    || get_subtitle_job_mapping_and_state_authoritative(&hash),
                    || {
                        build_deferred_subtitle_job_from_blob(
                            &hash,
                            text_track_url.clone(),
                            None,
                            &metadata,
                            retry_after,
                            current_timestamp(),
                        )
                    },
                    put_subtitle_job_if_absent,
                    |job_id| set_subtitle_job_id_for_hash_if_absent(&hash, job_id),
                    delete_subtitle_job,
                )
            },
            put_subtitle_job_if_absent,
            |job_id| set_subtitle_job_id_for_hash(&hash, job_id),
            |persisted_job| {
                let claim_id = claimed_blob_id.borrow().clone();
                trigger_on_demand_transcription_with_claim(
                    &hash,
                    &metadata.owner,
                    Some(&persisted_job.job_id),
                    lang_for_provider.as_deref(),
                    persisted_job.dispatch_token.as_deref(),
                    claim_id.as_deref(),
                    false,
                )
            },
            |job_id, expected_token, err_msg| {
                update_subtitle_job_conditionally_origin_preferred(job_id, |current| {
                    record_subtitle_job_dispatch_failure_step(current, expected_token, err_msg)
                })
            },
            |job_id, expected_token, err_msg| {
                update_subtitle_job_conditionally_origin_preferred(job_id, |current| {
                    restore_subtitle_job_unsubmitted_mapping_failed_step(
                        current,
                        expected_token,
                        err_msg,
                    )
                })
            },
            || {
                if let Some(claim_id) = claimed_blob_id.borrow_mut().take() {
                    let _ = crate::metadata::update_transcript_status_with_observed(
                        &hash,
                        TranscriptStatus::Failed,
                        playback_dispatch_failed_restore_update(now, claim_id),
                    );
                }
            },
        ) {
            Ok((dispatched_job, true)) => {
                let mut resp = subtitle_job_json_response(StatusCode::ACCEPTED, &dispatched_job);
                add_no_cache_headers(&mut resp);
                add_cors_headers(&mut resp);
                return Ok(resp);
            }
            Ok((deferred_job, false)) => {
                let mut resp = subtitle_job_json_response(StatusCode::OK, &deferred_job);
                add_cors_headers(&mut resp);
                return Ok(resp);
            }
            Err((Some(failed_job), e)) => {
                let mut resp = subtitle_job_json_response(StatusCode::BAD_GATEWAY, &failed_job);
                add_cors_headers(&mut resp);
                resp.set_header("X-Error", format!("Dispatch failed: {}", e));
                return Ok(resp);
            }
            Err((None, e)) => return Err(e),
        }
    }

    let (canonical_job, won_claim) = claim_initial_subtitle_job_with_compensation_io(
        job,
        put_subtitle_job_if_absent,
        |job_id| set_subtitle_job_id_for_hash_if_absent(&hash, job_id),
        || get_subtitle_job_mapping_and_state_authoritative(&hash),
        delete_subtitle_job,
        |job_id, expected_token, err_msg| {
            update_subtitle_job_conditionally_origin_preferred(job_id, |current| {
                restore_subtitle_job_unsubmitted_mapping_failed_step(
                    current,
                    expected_token,
                    err_msg,
                )
            })
        },
    )?;
    if !won_claim {
        let mut resp = subtitle_job_json_response(StatusCode::OK, &canonical_job);
        add_cors_headers(&mut resp);
        return Ok(resp);
    }
    job = canonical_job;

    let dispatch_result =
        trigger_claimed_subtitle_job_dispatch(&mut job, &metadata.owner, requested_lang.as_deref());
    match dispatch_result {
        Ok(true) => {
            let mut resp = subtitle_job_json_response(StatusCode::ACCEPTED, &job);
            add_no_cache_headers(&mut resp);
            add_cors_headers(&mut resp);
            Ok(resp)
        }
        Ok(false) => {
            let mut resp = subtitle_job_json_response(StatusCode::OK, &job);
            add_cors_headers(&mut resp);
            Ok(resp)
        }
        Err(e @ BlossomError::ServiceUnavailable { .. }) => Err(e),
        Err(e) => {
            let mut resp = subtitle_job_json_response(StatusCode::BAD_GATEWAY, &job);
            add_cors_headers(&mut resp);
            resp.set_header("X-Error", format!("Dispatch failed: {}", e));
            Ok(resp)
        }
    }
}

/// Resolve a `GET /v1/subtitles/jobs/{job_id}` read safely against lagging edge
/// KV replicas: fast-path non-expired edge reads, but revalidate against KV
/// origin whenever edge returns `None` (potential false 404 for a new job) OR
/// an apparently expired `Processing` job (potential false timeout for a job
/// already `Ready` or refreshed at origin).
fn resolve_subtitle_job_poll_with_io<ReadEdge, ReadOrigin>(
    mut read_edge: ReadEdge,
    mut read_origin: ReadOrigin,
    now_epoch_secs: u64,
) -> Result<Option<SubtitleJob>>
where
    ReadEdge: FnMut() -> Result<Option<SubtitleJob>>,
    ReadOrigin: FnMut() -> Result<Option<SubtitleJob>>,
{
    let edge_job = read_edge()?;
    let needs_origin_revalidation = match edge_job.as_ref() {
        None => true,
        Some(job) => {
            let mut probe = job.clone();
            reconcile_stale_processing_subtitle_job(&mut probe, now_epoch_secs)
        }
    };
    let Some(mut job) = (if needs_origin_revalidation {
        read_origin()?
    } else {
        edge_job
    }) else {
        return Ok(None);
    };
    // Surface stale Processing as retryable Failed in memory without writing to
    // KV, so read-only polls can never overwrite a concurrent completion or retry.
    let _ = reconcile_stale_processing_subtitle_job(&mut job, now_epoch_secs);
    Ok(Some(job))
}

/// If a canonical subtitle job is in a non-authoritative lock-contention failure
/// (e.g., force-created job B hit `already_processing` while job A finished and
/// published `main.vtt`), reconcile it in memory against authoritative
/// `Complete` blob metadata so by-hash polling does not report failure after
/// transcript completion.
fn reconcile_contention_failed_job_with_completed_blob(
    job: &mut SubtitleJob,
    blob: Option<&BlobMetadata>,
    base_url: &str,
    hash: &str,
) -> bool {
    if job.status != SubtitleJobStatus::Failed
        || !crate::metadata::is_non_authoritative_transcript_failure(job.error_code.as_deref())
    {
        return false;
    }
    let Some(auth_generation) = completed_transcript_backfill_generation(blob) else {
        return false;
    };
    if let (Some(blob_gen), Some(job_gen)) = (auth_generation, job.last_webhook_generation) {
        if blob_gen < job_gen {
            return false;
        }
    }
    job.status = SubtitleJobStatus::Ready;
    // Blob metadata carries no verified transcript language; clear any
    // unverified legacy/requested hint when promoting via blob metadata.
    job.language = None;
    if job.text_track_url.is_none() {
        job.text_track_url = Some(format!("{}/{}.vtt", base_url, hash));
    }
    job.next_retry_at_unix = None;
    job.error_code = None;
    job.error_message = None;
    job.dispatch_token = None;
    if let Some(gen) = auth_generation {
        job.last_webhook_generation = Some(gen);
    }
    true
}

/// GET /v1/subtitles/jobs/{job_id}
fn handle_get_subtitle_job(req: Request, path: &str) -> Result<Response> {
    let job_id = path
        .strip_prefix("/v1/subtitles/jobs/")
        .ok_or_else(|| BlossomError::BadRequest("Invalid subtitle job path".into()))?;

    if job_id.is_empty() {
        return Err(BlossomError::BadRequest("Missing job_id".into()));
    }

    let mut job = resolve_subtitle_job_poll_with_io(
        || get_subtitle_job(job_id),
        || get_subtitle_job_authoritative(job_id),
        unix_timestamp_secs(),
    )?
    .ok_or_else(|| BlossomError::NotFound("Subtitle job not found".into()))?;

    // Enforce the same media access policy as `/v1/subtitles/by-hash/{sha256}`
    // so moderated or age-restricted media cannot be probed via direct job ID.
    let is_admin = admin::validate_bearer_token(&req).is_ok();
    match get_blob_metadata(&job.video_sha256)? {
        Some(meta) => {
            let (requester_pk, auth_diagnostics) = media_viewer_context(&req, "subtitle_job")?;
            match authorize_subtitle_media_access(&meta, requester_pk.as_deref(), is_admin) {
                Ok(()) => log_media_outcome("subtitle_job", &auth_diagnostics, "allowed"),
                Err(e @ BlossomError::NotFound(_)) => {
                    log_media_outcome("subtitle_job", &auth_diagnostics, "not_found");
                    return Err(e);
                }
                Err(e @ BlossomError::AuthRequired(_)) => {
                    log_media_outcome("subtitle_job", &auth_diagnostics, "age_gated");
                    return Err(e);
                }
                Err(e) => return Err(e),
            }
        }
        None => {
            if !is_admin {
                return Err(BlossomError::NotFound("Subtitle job not found".into()));
            }
        }
    }

    if job.status == SubtitleJobStatus::Failed
        && crate::metadata::is_non_authoritative_transcript_failure(job.error_code.as_deref())
    {
        let job_hash = job.video_sha256.clone();
        if let Ok(auth_blob) = get_blob_metadata_authoritative(&job_hash) {
            let _ = reconcile_contention_failed_job_with_completed_blob(
                &mut job,
                auth_blob.as_ref(),
                &get_base_url(&req),
                &job_hash,
            );
        }
    }

    let mut resp = subtitle_job_json_response(StatusCode::OK, &job);
    add_cors_headers(&mut resp);
    Ok(resp)
}

/// Interpret the authoritative mapping state for `GET /v1/subtitles/by-hash`:
/// returns `Ok(Some(job))` when live (reconciling stale processing in memory),
/// `Err(503)` when a mapping exists but the job record is still propagating,
/// and `Ok(None)` only for a genuinely absent mapping.
fn resolve_by_hash_subtitle_poll_state(
    mapping: AuthoritativeSubtitleMapping,
    now_epoch_secs: u64,
) -> Result<Option<SubtitleJob>> {
    match mapping {
        AuthoritativeSubtitleMapping::Present(mut job) => {
            let _ = reconcile_stale_processing_subtitle_job(&mut job, now_epoch_secs);
            Ok(Some(job))
        }
        AuthoritativeSubtitleMapping::Unresolved { .. } => Err(BlossomError::ServiceUnavailable {
            message: "Subtitle job temporarily unavailable; please retry".into(),
            retry_after: Some("1".into()),
        }),
        AuthoritativeSubtitleMapping::Absent => Ok(None),
    }
}

/// Interpret the CAS outcome for a resolved subtitle job ID during webhook
/// delivery (whether the ID came from `parsed.job_id` OR from an authoritative
/// hash mapping). `NotFound` returns retryable 503 so bounded webhook retry +
/// duplicate-terminal reconciliation finish updating the job once visible.
fn resolve_webhook_subtitle_job_cas_outcome(
    cas_outcome: SubtitleJobCasOutcome<String>,
) -> Result<Option<String>> {
    match cas_outcome {
        SubtitleJobCasOutcome::Updated(updated_job_id) => Ok(Some(updated_job_id)),
        SubtitleJobCasOutcome::Unchanged => Ok(None),
        SubtitleJobCasOutcome::NotFound => Err(BlossomError::ServiceUnavailable {
            message: "Tracked subtitle job temporarily unavailable; retry webhook".into(),
            retry_after: Some("2".into()),
        }),
    }
}

/// GET /v1/subtitles/by-hash/{sha256}
fn handle_get_subtitle_by_hash(req: Request, path: &str) -> Result<Response> {
    let hash = path
        .strip_prefix("/v1/subtitles/by-hash/")
        .ok_or_else(|| BlossomError::BadRequest("Invalid subtitle hash path".into()))?
        .to_lowercase();

    if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(BlossomError::BadRequest("Invalid sha256 format".into()));
    }

    // Don't leak subtitle info for moderated content. Use the blob's access_for so
    // age-restricted videos surface as 401 (age gate) instead of 404.
    let is_admin = admin::validate_bearer_token(&req).is_ok();
    match get_blob_metadata(&hash)? {
        Some(meta) => {
            let (requester_pk, auth_diagnostics) = media_viewer_context(&req, "subtitle_by_hash")?;
            match meta.access_for(requester_pk.as_deref(), is_admin) {
                BlobAccess::Allowed => {
                    log_media_outcome("subtitle_by_hash", &auth_diagnostics, "allowed")
                }
                BlobAccess::NotFound => {
                    log_media_outcome("subtitle_by_hash", &auth_diagnostics, "not_found");
                    return Err(BlossomError::NotFound("Video hash not found".into()));
                }
                BlobAccess::AgeGated => {
                    log_media_outcome("subtitle_by_hash", &auth_diagnostics, "age_gated");
                    return Err(BlossomError::AuthRequired("age_restricted".into()));
                }
            }
        }
        None => {
            if !is_admin {
                eprintln!(
                    "[ACCESS] subtitle hash={} metadata=None denied (non-admin)",
                    hash
                );
                return Err(BlossomError::NotFound("Video hash not found".into()));
            }
            eprintln!(
                "[ACCESS] subtitle hash={} metadata=None allowed (admin bypass)",
                hash
            );
        }
    }

    if let Some(mut job) = resolve_by_hash_subtitle_poll_state(
        get_subtitle_job_mapping_and_state_authoritative(&hash)?,
        unix_timestamp_secs(),
    )? {
        if job.status == SubtitleJobStatus::Failed
            && crate::metadata::is_non_authoritative_transcript_failure(job.error_code.as_deref())
        {
            if let Ok(auth_blob) = get_blob_metadata_authoritative(&hash) {
                let _ = reconcile_contention_failed_job_with_completed_blob(
                    &mut job,
                    auth_blob.as_ref(),
                    &get_base_url(&req),
                    &hash,
                );
            }
        }
        let mut resp = subtitle_job_json_response(StatusCode::OK, &job);
        add_cors_headers(&mut resp);
        return Ok(resp);
    }

    let metadata = get_blob_metadata(&hash)?
        .ok_or_else(|| BlossomError::NotFound("Video hash not found".into()))?;

    if metadata.transcript_status == Some(TranscriptStatus::Complete) {
        let auth_blob = get_blob_metadata_authoritative(&hash)?;
        if let Some(auth_generation) = completed_transcript_backfill_generation(auth_blob.as_ref())
        {
            let mut job = resolve_or_claim_deferred_subtitle_job_with_io(
                || get_subtitle_job_mapping_and_state_authoritative(&hash),
                || SubtitleJob {
                    job_id: generate_subtitle_job_id(&hash),
                    video_sha256: hash.clone(),
                    status: SubtitleJobStatus::Ready,
                    text_track_url: Some(format!("{}/{}.vtt", get_base_url(&req), hash)),
                    language: None,
                    duration_ms: None,
                    cue_count: None,
                    sha256: hash.clone(),
                    attempt_count: 1,
                    max_attempts: SUBTITLE_MAX_ATTEMPTS,
                    next_retry_at_unix: None,
                    error_code: None,
                    error_message: None,
                    dispatch_token: None,
                    last_webhook_generation: auth_generation,
                    created_at: current_timestamp(),
                    updated_at: current_timestamp(),
                },
                put_subtitle_job_if_absent,
                |job_id| set_subtitle_job_id_for_hash_if_absent(&hash, job_id),
                delete_subtitle_job,
            )?;
            let _ = reconcile_stale_processing_subtitle_job(&mut job, unix_timestamp_secs());

            let mut resp = subtitle_job_json_response(StatusCode::OK, &job);
            add_cors_headers(&mut resp);
            return Ok(resp);
        }
    }

    Err(BlossomError::NotFound(
        "Subtitle job not found for hash".into(),
    ))
}

/// GET /{sha256}.audio.m4a - Extract and serve audio from a video blob.
///
/// Permission is hash-level: if ANY public current video event for this sha256
/// opts into audio reuse via Funnelcake, extraction is allowed. This collapses
/// event-level permission to hash-level because Blossom is content-addressed.
fn handle_get_audio(req: Request, path: &str) -> Result<Response> {
    let hash = parse_audio_path(path)
        .ok_or_else(|| BlossomError::BadRequest("Invalid hash in audio path".into()))?;

    // 1. Look up source blob metadata
    let metadata =
        get_blob_metadata(&hash)?.ok_or_else(|| BlossomError::NotFound("Blob not found".into()))?;

    // 2. Access control. Audio extraction requires the source video to be accessible to
    //    the caller — banned/deleted/shadow-restricted source -> 404; anonymous
    //    age-restricted source -> 401 (age gate). Any authenticated viewer may access
    //    age-restricted content, while shadow-restricted content stays owner/admin only.
    let (requester_pk, auth_diagnostics) = media_viewer_context(&req, "audio")?;
    let is_admin = admin::validate_bearer_token(&req).is_ok();
    match metadata.access_for(requester_pk.as_deref(), is_admin) {
        BlobAccess::Allowed => log_media_outcome("audio", &auth_diagnostics, "allowed"),
        BlobAccess::NotFound => {
            log_media_outcome("audio", &auth_diagnostics, "not_found");
            return Err(BlossomError::NotFound("Blob not found".into()));
        }
        BlobAccess::AgeGated => {
            log_media_outcome("audio", &auth_diagnostics, "age_gated");
            return Err(BlossomError::AuthRequired("age_restricted".into()));
        }
    }

    // 3. Check Funnelcake permission
    let permission = match check_funnelcake_audio_reuse(&hash) {
        ok @ Ok(_) => classify_audio_reuse_availability(&ok),
        Err(e) => {
            eprintln!("[AUDIO] Funnelcake unavailable for {}: {}", hash, e);
            AudioReuseAvailability::LookupUnavailable
        }
    };

    match permission {
        AudioReuseAvailability::Allowed => {}
        AudioReuseAvailability::Denied => return Ok(audio_reuse_denied_response()),
        AudioReuseAvailability::LookupUnavailable => {
            return Ok(audio_unavailable_response("permission_lookup_unavailable"));
        }
    }

    // Admin responses stay private; otherwise the source video's moderation
    // status drives the policy (Pending source => revocable public caching).
    let audio_cache_policy = if is_admin {
        BlobCachePolicy::PrivateNoStore
    } else {
        blob_cache_policy(metadata.serving_status())
    };

    // 4. Must be a video source
    if !is_video_mime_type(&metadata.mime_type) {
        let mut resp = Response::from_status(StatusCode::UNPROCESSABLE_ENTITY);
        resp.set_header("Content-Type", "application/json");
        resp.set_body(r#"{"error":"not_a_video"}"#);
        add_cors_headers(&mut resp);
        return Ok(resp);
    }

    let range = req
        .get_header(header::RANGE)
        .and_then(|h| h.to_str().ok())
        .map(|s| s.to_string());

    // 5. Check cache: source->audio mapping
    if let Some(mapping) = get_audio_mapping(&hash)? {
        match audio_blob_presence(&mapping.audio_sha256)? {
            AudioBlobPresence::ServingOriginMiss => {
                return Ok(audio_unavailable_response("audio_storage_unavailable"));
            }
            AudioBlobPresence::Missing => clear_stale_audio_mapping(&hash, &mapping.audio_sha256),
            AudioBlobPresence::Present => {
                add_to_audio_source_refs(&mapping.audio_sha256, &hash).map_err(|e| {
                    BlossomError::Internal(format!("Failed to persist audio source refs: {}", e))
                })?;
                // Serve cached audio via redirect or proxy
                let result = download_blob_with_fallback(
                    &mapping.audio_sha256,
                    range.as_deref(),
                    Some(mapping.size_bytes),
                )?;
                let mut resp = result.response;
                add_audio_response_headers(
                    &mut resp,
                    &hash,
                    audio_cache_policy,
                    &mapping.mime_type,
                    mapping.size_bytes,
                    mapping.duration_seconds,
                );
                return Ok(resp);
            }
        }
    }

    // 6. Trigger Cloud Run audio extraction (synchronous)
    let extraction = trigger_audio_extraction(&hash, &metadata.owner)?;

    // Handle extraction-level errors
    if let Some(ref error) = extraction.error {
        if error == "not_a_video" || error == "no_audio_track" {
            let mut resp = Response::from_status(StatusCode::UNPROCESSABLE_ENTITY);
            resp.set_header("Content-Type", "application/json");
            resp.set_body(format!(r#"{{"error":"{}"}}"#, error));
            add_cors_headers(&mut resp);
            return Ok(resp);
        }
        return Err(BlossomError::Internal(format!(
            "Audio extraction failed: {}",
            error
        )));
    }

    let audio_sha256 = extraction
        .audio_sha256
        .ok_or_else(|| BlossomError::Internal("Audio extraction returned no hash".into()))?;
    let duration = extraction.duration.unwrap_or(0.0);
    let size = extraction.size.unwrap_or(0);
    let mime_type = extraction
        .mime_type
        .unwrap_or_else(|| "audio/mp4".to_string());

    // 7. Store audio blob metadata (so /{audio_sha256} works as normal Blossom blob)
    // Do NOT add to user lists or recent indexes for derived blobs.
    let audio_metadata = BlobMetadata {
        archive_storage: None,
        verified_gcs_generation: None,
        video_encoding_allowed: false,
        sha256: audio_sha256.clone(),
        size,
        mime_type: mime_type.clone(),
        uploaded: current_timestamp(),
        owner: metadata.owner.clone(),
        status: BlobStatus::Active,
        owner_private: false,
        quarantine_hold_ids: Vec::new(),
        thumbnail: None,
        moderation: None,
        transcode_status: None,
        transcode_error_code: None,
        transcode_error_message: None,
        transcode_last_attempt_at: None,
        transcode_retry_after: None,
        transcode_attempt_count: 0,
        transcode_terminal: false,
        transcode_generation: None,
        dim: None,
        transcript_status: None,
        transcript_error_code: None,
        transcript_error_message: None,
        transcript_last_attempt_at: None,
        transcript_retry_after: None,
        transcript_attempt_count: 0,
        transcript_terminal: false,
        transcript_generation: None,
        transcript_dispatch_claim_id: None,
        transcript_compensated_claim_id: None,
        transcript_last_non_authoritative_generation: None,
    };
    let _ = put_blob_metadata(&audio_metadata);

    // 8. Store source->audio mapping and reverse refs.
    let mapping = AudioMapping {
        source_sha256: hash.clone(),
        audio_sha256: audio_sha256.clone(),
        duration_seconds: duration,
        size_bytes: size,
        mime_type: mime_type.clone(),
    };
    put_audio_mapping(&mapping)?;
    add_to_audio_source_refs(&audio_sha256, &hash).map_err(|e| {
        BlossomError::Internal(format!("Failed to persist audio source refs: {}", e))
    })?;

    // 8. Download and serve the audio
    let result = download_blob_with_fallback(&audio_sha256, range.as_deref(), Some(size))?;
    let mut resp = result.response;
    add_audio_response_headers(
        &mut resp,
        &hash,
        audio_cache_policy,
        &mime_type,
        size,
        duration,
    );
    Ok(resp)
}

/// HEAD /{sha256}.audio.m4a - Check audio extraction status
fn handle_head_audio(path: &str) -> Result<Response> {
    let hash = parse_audio_path(path)
        .ok_or_else(|| BlossomError::BadRequest("Invalid hash in audio path".into()))?;

    let metadata =
        get_blob_metadata(&hash)?.ok_or_else(|| BlossomError::NotFound("Blob not found".into()))?;

    // HEAD has no req/admin context. Banned/Restricted collapse to 404; AgeRestricted
    // surfaces as 401 so the client knows to age-gate.
    match metadata.access_for(None, false) {
        BlobAccess::Allowed => {}
        BlobAccess::NotFound => return Err(BlossomError::NotFound("Blob not found".into())),
        BlobAccess::AgeGated => return Err(BlossomError::AuthRequired("age_restricted".into())),
    }

    let permission = classify_audio_reuse_availability(&check_funnelcake_audio_reuse(&hash));
    match permission {
        AudioReuseAvailability::Allowed => {}
        AudioReuseAvailability::Denied => return Ok(audio_reuse_denied_response()),
        AudioReuseAvailability::LookupUnavailable => {
            return Ok(audio_unavailable_response("permission_lookup_unavailable"));
        }
    }

    if !is_video_mime_type(&metadata.mime_type) {
        let mut resp = Response::from_status(StatusCode::UNPROCESSABLE_ENTITY);
        resp.set_header("Content-Type", "application/json");
        resp.set_body(r#"{"error":"not_a_video"}"#);
        add_no_cache_headers(&mut resp);
        add_cors_headers(&mut resp);
        return Ok(resp);
    }

    // Check if audio mapping exists
    if let Some(mapping) = get_audio_mapping(&hash)? {
        match audio_blob_presence(&mapping.audio_sha256)? {
            AudioBlobPresence::ServingOriginMiss => {
                return Ok(audio_unavailable_response("audio_storage_unavailable"));
            }
            AudioBlobPresence::Missing => clear_stale_audio_mapping(&hash, &mapping.audio_sha256),
            AudioBlobPresence::Present => {
                add_to_audio_source_refs(&mapping.audio_sha256, &hash).map_err(|e| {
                    BlossomError::Internal(format!("Failed to persist audio source refs: {}", e))
                })?;
                let mut resp = Response::from_status(StatusCode::OK);
                add_audio_response_headers(
                    &mut resp,
                    &hash,
                    blob_cache_policy(metadata.serving_status()),
                    &mapping.mime_type,
                    mapping.size_bytes,
                    mapping.duration_seconds,
                );
                return Ok(resp);
            }
        }
    }

    // No audio extracted yet
    Err(BlossomError::NotFound("Audio not yet extracted".into()))
}

/// Whether a missing progressive MP4 quality variant (`/720p.mp4`, `/480p.mp4`, etc.)
/// can be fulfilled directly from the original blob without re-encoding.
fn can_fallback_quality_variant_to_original(content_type: &str, meta: &BlobMetadata) -> bool {
    content_type == "video/mp4" && meta.mime_type.eq_ignore_ascii_case("video/mp4")
}

/// Serve the original MP4 blob directly for a missing progressive quality variant.
///
/// Used for copy-only media (such as Classic Vines that intentionally have no
/// upscaled 720p derivative) and blobs whose transcode permanently failed, so
/// clients requesting `/{hash}/720p.mp4` get playable video in one round trip
/// instead of a 422 error. Caller must already have enforced access control.
fn serve_original_as_quality_variant(
    req: &Request,
    hash: &str,
    meta: &BlobMetadata,
    range: Option<&str>,
    is_admin: bool,
) -> Result<Response> {
    if should_hide_direct_blob(hash, is_admin)? {
        return Err(BlossomError::NotFound("Content not found".into()));
    }

    let result = if let Some(storage) = meta.archive_storage.as_ref() {
        crate::storage::download_archive_original(hash, range, Some(meta.size), storage)?
    } else {
        download_blob_read_through(hash, range, Some(meta.size))?
    };
    if result.b2_missing {
        canary::queue_canonical_b2_miss(req, hash, &result.response);
    }

    let mut resp = result.response;
    let c2pa_manifest_id = resp
        .get_header_str("x-goog-meta-c2pa-manifest-id")
        .or_else(|| resp.get_header_str("x-amz-meta-c2pa-manifest-id"))
        .map(|s| s.to_string());
    let source_sha256 = resp
        .get_header_str("x-goog-meta-source-sha256")
        .or_else(|| resp.get_header_str("x-amz-meta-source-sha256"))
        .map(|s| s.to_string());

    resp.set_header("Content-Type", &meta.mime_type);
    resp.set_header("X-Sha256", &meta.sha256);
    resp.set_header("X-Content-Length", meta.size.to_string());
    resp.set_header("X-Blossom-Fallback", "original");
    if resp.get_status() == StatusCode::OK && meta.size > 0 {
        resp.set_header("Content-Length", meta.size.to_string());
    }
    resp.set_header("Accept-Ranges", "bytes");
    if is_admin {
        resp.set_header("X-Moderation-Status", format!("{:?}", meta.status));
        add_private_cache_headers(&mut resp, hash);
    } else if resp.get_status() == StatusCode::RANGE_NOT_SATISFIABLE
        || status_requires_private_response(meta.serving_status())
    {
        add_private_cache_headers(&mut resp, hash);
    } else {
        add_derivative_cache_headers(&mut resp, hash);
    }
    add_cors_headers(&mut resp);
    if let Some(c2pa) = c2pa_manifest_id {
        resp.set_header("X-C2PA-Manifest-Id", &c2pa);
    }
    if let Some(source_hash) = source_sha256 {
        resp.set_header("X-Source-Sha256", &source_hash);
    }
    Ok(resp)
}

/// Try the original-MP4 fallback, keeping the caller's previous
/// variant-unavailable response when the original cannot be read.
///
/// `None` means the read failed for any reason. Storage absence, a transient
/// origin error that read-through reports as `NotFound`, and an archive original
/// needing B2 credentials after auth and the derivative miss have spent the
/// request's Compute secret lookups all keep the previous uncacheable 422 or
/// terminal-failure response, so a failed fallback is no worse than before it
/// existed and never becomes an edge-cached 404 or a 500.
fn try_serve_original_as_quality_variant(
    req: &Request,
    hash: &str,
    meta: &BlobMetadata,
    range: Option<&str>,
    is_admin: bool,
) -> Option<Response> {
    match serve_original_as_quality_variant(req, hash, meta, range, is_admin) {
        Ok(resp) => Some(resp),
        Err(error) => {
            eprintln!(
                "[VARIANT_FALLBACK] hash={} original read failed, keeping variant response: {}",
                hash, error
            );
            None
        }
    }
}

/// Build a HEAD response backed by the original MP4 blob for a missing
/// progressive quality variant. Caller must already have enforced access control.
fn head_original_as_quality_variant(hash: &str, meta: &BlobMetadata) -> Result<Response> {
    if should_hide_direct_blob(hash, false)? {
        return Err(BlossomError::NotFound("Content not found".into()));
    }

    let mut resp = Response::from_status(StatusCode::OK);
    resp.set_header("Content-Type", &meta.mime_type);
    resp.set_header("Content-Length", meta.size.to_string());
    resp.set_header("X-Sha256", &meta.sha256);
    resp.set_header("X-Content-Length", meta.size.to_string());
    resp.set_header("X-Blossom-Fallback", "original");
    resp.set_header("Accept-Ranges", "bytes");
    add_derivative_cache_headers(&mut resp, hash);
    add_cors_headers(&mut resp);
    Ok(resp)
}

/// Return true when a derived-media origin response indicates an empty (0-byte)
/// derivative object. Caching a 0-byte 200 OK derivative at Fastly VCL causes
/// every subsequent browser `Range: bytes=0-` request to fail with HTTP 416 for
/// the entire edge TTL.
fn is_zero_byte_derivative_response(resp: &Response) -> bool {
    match resp.get_status() {
        StatusCode::OK => resp
            .get_header_str("content-length")
            .or_else(|| resp.get_header_str("x-goog-stored-content-length"))
            .is_some_and(|v| v.trim() == "0"),
        StatusCode::RANGE_NOT_SATISFIABLE => {
            resp.get_header_str("content-range")
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("bytes */0"))
                || resp
                    .get_header_str("x-goog-stored-content-length")
                    .is_some_and(|v| v.trim() == "0")
        }
        _ => false,
    }
}

fn transcode_admitted_cache_key(hash: &str) -> String {
    format!("hls-admitted:v1:{hash}")
}

/// Return true when this POP already admitted transcoding for `hash` within
/// the 10s admission marker window and metadata does not yet report completion
/// or a terminal failure, allowing an immediate 202 without redundant origin
/// miss round-trips.
fn should_short_circuit_recent_transcode(hash: &str, meta: &BlobMetadata) -> bool {
    if crate::storage::is_local_mode()
        || meta.transcode_status == Some(TranscodeStatus::Complete)
        || meta.transcode_terminal
    {
        return false;
    }
    matches!(simple_cache::get(transcode_admitted_cache_key(hash)), Ok(Some(_)))
}

/// Skip the extra legacy `.ts` probe when transcoding is already queued or in
/// progress; those blobs are actively being encoded into fMP4 rather than
/// waiting on a legacy `.ts` remux. Terminal/failed blobs still probe `.ts` so
/// a surviving legacy TS rendition can trigger fMP4 remux instead of falling
/// back early.
fn should_probe_ts_for_fmp4_backfill(meta: &BlobMetadata) -> bool {
    !matches!(
        meta.transcode_status,
        Some(TranscodeStatus::Pending | TranscodeStatus::Processing)
    )
}

fn transcode_in_progress_response(retry_after_secs: u64, body: &'static str) -> Response {
    let mut resp = Response::from_status(StatusCode::ACCEPTED);
    resp.set_header("Retry-After", retry_after_secs.to_string());
    resp.set_header("Content-Type", "application/json");
    resp.set_body(body);
    add_no_cache_headers(&mut resp);
    add_cors_headers(&mut resp);
    resp
}

/// GET /<sha256>/720p or /<sha256>/480p - Direct access to transcoded quality variant
fn handle_get_quality_variant(req: Request, path: &str) -> Result<Response> {
    let (hash, ts_filename, content_type) = parse_quality_variant_path(path)
        .ok_or_else(|| BlossomError::BadRequest("Invalid quality variant path".into()))?;

    // Check metadata for access control
    let is_admin = admin::validate_bearer_token(&req).is_ok();
    let metadata = get_blob_metadata(&hash)?;
    if let Some(ref meta) = metadata {
        let (requester_pk, auth_diagnostics) = media_viewer_context(&req, "quality_variant")?;
        match meta.access_for(requester_pk.as_deref(), is_admin) {
            BlobAccess::Allowed => {
                log_media_outcome("quality_variant", &auth_diagnostics, "allowed")
            }
            BlobAccess::NotFound => {
                log_media_outcome("quality_variant", &auth_diagnostics, "not_found");
                return Err(BlossomError::NotFound("Content not found".into()));
            }
            BlobAccess::AgeGated => {
                log_media_outcome("quality_variant", &auth_diagnostics, "age_gated");
                return Err(BlossomError::AuthRequired("age_restricted".into()));
            }
        }
    } else {
        return Err(BlossomError::NotFound("Content not found".into()));
    }

    let meta = metadata.as_ref().unwrap();
    if content_type == "video/mp4"
        && meta.allows_video_encoding()
        && should_short_circuit_recent_transcode(&hash, meta)
    {
        return Ok(transcode_in_progress_response(
            5,
            r#"{"status":"processing","message":"Video is being transcoded, please retry"}"#,
        ));
    }

    let gcs_path = format!("{}/hls/{}", hash, ts_filename);

    // Extract Range header from client request to forward to GCS
    let range = req
        .get_header(header::RANGE)
        .and_then(|h| h.to_str().ok())
        .map(|s| s.to_string());

    match download_hls_content(&gcs_path, range.as_deref()) {
        Ok(mut resp) => {
            if is_zero_byte_derivative_response(&resp) {
                eprintln!(
                    "[VARIANT_ZERO_BYTE] hash={} path={} status={}",
                    hash,
                    gcs_path,
                    resp.get_status().as_u16()
                );
                if can_fallback_quality_variant_to_original(content_type, meta) {
                    if let Some(fallback) = try_serve_original_as_quality_variant(
                        &req,
                        &hash,
                        meta,
                        range.as_deref(),
                        is_admin,
                    ) {
                        return Ok(fallback);
                    }
                }
                return Ok(derivative_failure_response(
                    Some("empty_derivative"),
                    Some("Transcoded video variant is empty"),
                    "Video variant unavailable",
                ));
            }
            resp.set_header("Content-Type", content_type);
            if is_admin
                || status_requires_private_response(meta.serving_status())
                || resp.get_status() == StatusCode::RANGE_NOT_SATISFIABLE
            {
                add_private_cache_headers(&mut resp, &hash);
            } else {
                add_derivative_cache_headers(&mut resp, &hash);
            }
            resp.set_header("Accept-Ranges", "bytes");
            add_cors_headers(&mut resp);
            Ok(resp)
        }
        Err(BlossomError::NotFound(_)) => {
            if content_type == "video/mp4" && !meta.allows_video_encoding() {
                if can_fallback_quality_variant_to_original(content_type, meta) {
                    if let Some(resp) = try_serve_original_as_quality_variant(
                        &req,
                        &hash,
                        meta,
                        range.as_deref(),
                        is_admin,
                    ) {
                        return Ok(resp);
                    }
                }
                return Ok(derivative_failure_response(
                    Some("copy_only_variant_unavailable"),
                    Some("Use the original video; this media does not permit re-encoding"),
                    "Use the original video",
                ));
            }
            // For .mp4 requests, check if a completed legacy .ts counterpart
            // exists for lazy remux. Skip the extra origin miss when metadata
            // already indicates transcoding is pending, processing, or failed.
            if content_type == "video/mp4" && should_probe_ts_for_fmp4_backfill(meta) {
                let ts_name = ts_filename.replace(".mp4", ".ts");
                let ts_gcs_path = format!("{}/hls/{}", hash, ts_name);
                if hls_object_present(&ts_gcs_path) {
                    let _ = trigger_fmp4_backfill(&hash);

                    let mut resp = Response::from_status(StatusCode::ACCEPTED);
                    resp.set_header("Retry-After", "3");
                    resp.set_header("Content-Type", "application/json");
                    resp.set_body(
                        r#"{"status":"processing","message":"Remuxing to fMP4, please retry"}"#,
                    );
                    add_no_cache_headers(&mut resp);
                    add_cors_headers(&mut resp);
                    return Ok(resp);
                }
            }

            // HLS not ready — use the bounding classifier to decide whether to
            // trigger, return "in progress", or declare terminal failure.
            match decide_transcode_fetch_action(
                meta.transcode_status,
                meta.transcode_retry_after,
                meta.transcode_attempt_count,
                meta.transcode_terminal,
                unix_timestamp_secs(),
            ) {
                TranscodeFetchAction::Terminal => {
                    if can_fallback_quality_variant_to_original(content_type, meta) {
                        if let Some(resp) = try_serve_original_as_quality_variant(
                            &req,
                            &hash,
                            meta,
                            range.as_deref(),
                            is_admin,
                        ) {
                            return Ok(resp);
                        }
                    }
                    Ok(derivative_failure_response(
                        meta.transcode_error_code.as_deref(),
                        meta.transcode_error_message.as_deref(),
                        "Video transcoding permanently failed",
                    ))
                }
                TranscodeFetchAction::Accepted {
                    retry_after_secs, ..
                } => {
                    let mut resp = Response::from_status(StatusCode::ACCEPTED);
                    resp.set_header("Retry-After", retry_after_secs.to_string());
                    resp.set_header("Content-Type", "application/json");
                    resp.set_body(r#"{"status":"processing","message":"Video is being transcoded, please retry"}"#);
                    add_no_cache_headers(&mut resp);
                    add_cors_headers(&mut resp);
                    Ok(resp)
                }
                TranscodeFetchAction::Trigger {
                    retry_after_secs, ..
                } => {
                    trigger_on_demand_transcoding(&hash, &meta.owner)?;

                    let mut resp = Response::from_status(StatusCode::ACCEPTED);
                    resp.set_header("Retry-After", retry_after_secs.to_string());
                    resp.set_header("Content-Type", "application/json");
                    resp.set_body(
                        r#"{"status":"processing","message":"Transcoding started, please retry"}"#,
                    );
                    add_no_cache_headers(&mut resp);
                    add_cors_headers(&mut resp);
                    Ok(resp)
                }
            }
        }
        Err(e) => Err(e),
    }
}

/// HEAD /<sha256>/720p or /<sha256>/480p
fn handle_head_quality_variant(path: &str) -> Result<Response> {
    let (hash, ts_filename, content_type) = parse_quality_variant_path(path)
        .ok_or_else(|| BlossomError::BadRequest("Invalid quality variant path".into()))?;

    let metadata = get_blob_metadata(&hash)?
        .ok_or_else(|| BlossomError::NotFound("Content not found".into()))?;

    // HEAD has no req/admin context. Banned/Restricted collapse to 404; AgeRestricted
    // surfaces as 401 so the client knows to age-gate.
    match metadata.access_for(None, false) {
        BlobAccess::Allowed => {}
        BlobAccess::NotFound => return Err(BlossomError::NotFound("Content not found".into())),
        BlobAccess::AgeGated => return Err(BlossomError::AuthRequired("age_restricted".into())),
    }

    let gcs_path = format!("{}/hls/{}", hash, ts_filename);
    match download_hls_content(&gcs_path, None) {
        Ok(resp) if is_zero_byte_derivative_response(&resp) => {
            eprintln!(
                "[VARIANT_ZERO_BYTE] hash={} path={} method=HEAD status={}",
                hash,
                gcs_path,
                resp.get_status().as_u16()
            );
            if can_fallback_quality_variant_to_original(content_type, &metadata) {
                return head_original_as_quality_variant(&hash, &metadata);
            }
            return Ok(derivative_failure_response(
                Some("empty_derivative"),
                Some("Transcoded video variant is empty"),
                "Video variant unavailable",
            ));
        }
        Err(BlossomError::NotFound(_)) if content_type == "video/mp4" && !metadata.allows_video_encoding() => {
            if can_fallback_quality_variant_to_original(content_type, &metadata) {
                return head_original_as_quality_variant(&hash, &metadata);
            }
            return Ok(derivative_failure_response(
                Some("copy_only_variant_unavailable"),
                Some("Use the original video; this media does not permit re-encoding"),
                "Use the original video",
            ));
        }
        // GET asks for an fMP4 remux while the TS rendition survives, so only
        // advertise the original once that TS counterpart is gone too.
        Err(BlossomError::NotFound(_))
            if can_fallback_quality_variant_to_original(content_type, &metadata)
                && matches!(
                    decide_transcode_fetch_action(
                        metadata.transcode_status,
                        metadata.transcode_retry_after,
                        metadata.transcode_attempt_count,
                        metadata.transcode_terminal,
                        unix_timestamp_secs(),
                    ),
                    TranscodeFetchAction::Terminal
                )
                && !hls_object_present(&format!(
                    "{}/hls/{}",
                    hash,
                    ts_filename.replace(".mp4", ".ts")
                )) =>
        {
            return head_original_as_quality_variant(&hash, &metadata);
        }
        result => { result?; }
    }

    let mut resp = Response::from_status(StatusCode::OK);
    resp.set_header("Content-Type", content_type);
    resp.set_header("Accept-Ranges", "bytes");
    // Non-owner gating above means a 200 here is always public content, so the
    // same derivative policy as GET applies: repairable renditions must not be
    // pinned immutable in browser caches.
    add_derivative_cache_headers(&mut resp, &hash);
    add_cors_headers(&mut resp);
    Ok(resp)
}

/// Check if an admin API path contains a quality variant suffix
/// e.g. /admin/api/blob/{hash}/720p.mp4
fn is_admin_quality_variant_path(path: &str) -> bool {
    let rest = path.strip_prefix("/admin/api/blob/").unwrap_or("");
    for (suffix, _, _) in QUALITY_VARIANTS {
        let suffix = suffix.trim_start_matches('/');
        if rest.ends_with(suffix) && rest.len() > suffix.len() + 1 {
            let hash_part = &rest[..rest.len() - suffix.len() - 1];
            if hash_part.len() == 64 && hash_part.chars().all(|c| c.is_ascii_hexdigit()) {
                return true;
            }
        }
    }
    false
}

/// Parse admin quality variant path into (hash, gcs_filename, content_type)
fn parse_admin_quality_variant_path(path: &str) -> Option<(String, &'static str, &'static str)> {
    let rest = path.strip_prefix("/admin/api/blob/").unwrap_or("");
    for (suffix, filename, content_type) in QUALITY_VARIANTS {
        let suffix = suffix.trim_start_matches('/');
        if rest.ends_with(suffix) && rest.len() > suffix.len() + 1 {
            let hash_part = &rest[..rest.len() - suffix.len() - 1];
            if hash_part.len() == 64 && hash_part.chars().all(|c| c.is_ascii_hexdigit()) {
                return Some((hash_part.to_lowercase(), filename, content_type));
            }
        }
    }
    None
}

/// GET /admin/api/blob/{hash}/720p.mp4 (etc.) - Serve transcoded variant regardless of moderation status
/// Used by divine-moderation-service admin proxy for moderator review of flagged content
fn handle_admin_quality_variant(req: Request, path: &str) -> Result<Response> {
    admin::validate_admin_auth(&req)?;

    let (hash, ts_filename, content_type) = parse_admin_quality_variant_path(path)
        .ok_or_else(|| BlossomError::BadRequest("Invalid admin quality variant path".into()))?;

    // Verify blob exists (but don't check moderation status)
    let meta =
        get_blob_metadata(&hash)?.ok_or_else(|| BlossomError::NotFound("Blob not found".into()))?;

    let gcs_path = format!("{}/hls/{}", hash, ts_filename);

    let range = req
        .get_header(header::RANGE)
        .and_then(|h| h.to_str().ok())
        .map(|s| s.to_string());

    match download_hls_content(&gcs_path, range.as_deref()) {
        Ok(mut resp) => {
            resp.set_header("Content-Type", content_type);
            resp.set_header("X-Sha256", &hash);
            resp.set_header("X-Moderation-Status", &format!("{:?}", meta.status));
            resp.set_header("Accept-Ranges", "bytes");
            add_private_cache_headers(&mut resp, &hash);
            add_cors_headers(&mut resp);
            Ok(resp)
        }
        Err(BlossomError::NotFound(_)) => {
            if content_type == "video/mp4" && !meta.allows_video_encoding() {
                if can_fallback_quality_variant_to_original(content_type, &meta) {
                    if let Some(resp) = try_serve_original_as_quality_variant(
                        &req,
                        &hash,
                        &meta,
                        range.as_deref(),
                        true,
                    ) {
                        return Ok(resp);
                    }
                }
                return Ok(derivative_failure_response(
                    Some("copy_only_variant_unavailable"),
                    Some("Use the original video; this media does not permit re-encoding"),
                    "Use the original video",
                ));
            }
            // For .mp4 requests, check if .ts counterpart exists for lazy remux
            if content_type == "video/mp4" {
                let ts_name = ts_filename.replace(".mp4", ".ts");
                let ts_gcs_path = format!("{}/hls/{}", hash, ts_name);
                if hls_object_present(&ts_gcs_path) {
                    let _ = trigger_fmp4_backfill(&hash);

                    let mut resp = Response::from_status(StatusCode::ACCEPTED);
                    resp.set_header("Retry-After", "3");
                    resp.set_header("Content-Type", "application/json");
                    resp.set_body(
                        r#"{"status":"processing","message":"Remuxing to fMP4, please retry"}"#,
                    );
                    add_no_cache_headers(&mut resp);
                    add_cors_headers(&mut resp);
                    return Ok(resp);
                }
            }

            // Not transcoded yet — trigger on-demand transcoding
            match decide_transcode_fetch_action(
                meta.transcode_status,
                meta.transcode_retry_after,
                meta.transcode_attempt_count,
                meta.transcode_terminal,
                unix_timestamp_secs(),
            ) {
                TranscodeFetchAction::Terminal => {
                    if can_fallback_quality_variant_to_original(content_type, &meta) {
                        if let Some(resp) = try_serve_original_as_quality_variant(
                            &req,
                            &hash,
                            &meta,
                            range.as_deref(),
                            true,
                        ) {
                            return Ok(resp);
                        }
                    }
                    Ok(derivative_failure_response(
                        meta.transcode_error_code.as_deref(),
                        meta.transcode_error_message.as_deref(),
                        "Video transcoding permanently failed",
                    ))
                }
                TranscodeFetchAction::Accepted {
                    retry_after_secs, ..
                } => {
                    let mut resp = Response::from_status(StatusCode::ACCEPTED);
                    resp.set_header("Retry-After", retry_after_secs.to_string());
                    resp.set_header("Content-Type", "application/json");
                    resp.set_body(r#"{"status":"processing","message":"Video is being transcoded, please retry"}"#);
                    add_no_cache_headers(&mut resp);
                    add_cors_headers(&mut resp);
                    Ok(resp)
                }
                TranscodeFetchAction::Trigger {
                    retry_after_secs, ..
                } => {
                    trigger_on_demand_transcoding(&hash, &meta.owner)?;

                    let mut resp = Response::from_status(StatusCode::ACCEPTED);
                    resp.set_header("Retry-After", retry_after_secs.to_string());
                    resp.set_header("Content-Type", "application/json");
                    resp.set_body(
                        r#"{"status":"processing","message":"Transcoding started, please retry"}"#,
                    );
                    add_no_cache_headers(&mut resp);
                    add_cors_headers(&mut resp);
                    Ok(resp)
                }
            }
        }
        Err(e) => Err(e),
    }
}

/// GET /admin/api/blob/{hash}/hls/{filename} - Serve HLS content regardless of moderation status
/// Used by divine-moderation-service admin proxy for moderator review of flagged content
fn handle_admin_hls_content(req: Request, path: &str) -> Result<Response> {
    admin::validate_admin_auth(&req)?;

    // Parse: /admin/api/blob/{hash}/hls/{filename}
    let rest = path
        .strip_prefix("/admin/api/blob/")
        .ok_or_else(|| BlossomError::BadRequest("Invalid admin HLS path".into()))?;
    let parts: Vec<&str> = rest.splitn(3, '/').collect();
    if parts.len() < 3 || parts[1] != "hls" {
        return Err(BlossomError::BadRequest(
            "Invalid admin HLS path format".into(),
        ));
    }

    let hash = parts[0];
    let filename = parts[2];

    if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(BlossomError::BadRequest("Invalid hash in path".into()));
    }
    let hash = hash.to_lowercase();

    // Verify blob exists (but don't check moderation status)
    let meta =
        get_blob_metadata(&hash)?.ok_or_else(|| BlossomError::NotFound("Blob not found".into()))?;

    let gcs_path = format!("{}/hls/{}", hash, filename);

    match download_hls_content(&gcs_path, None) {
        Ok(mut resp) => {
            let content_type = if filename.ends_with(".m3u8") {
                "application/vnd.apple.mpegurl"
            } else if filename.ends_with(".ts") {
                "video/mp2t"
            } else {
                "application/octet-stream"
            };

            resp.set_header("Content-Type", content_type);
            resp.set_header("X-Sha256", &hash);
            resp.set_header("X-Moderation-Status", &format!("{:?}", meta.status));
            add_private_cache_headers(&mut resp, &hash);
            add_cors_headers(&mut resp);
            Ok(resp)
        }
        Err(BlossomError::NotFound(_)) if filename == "master.m3u8" => {
            // HLS not ready — trigger on-demand transcoding
            match decide_transcode_fetch_action(
                meta.transcode_status,
                meta.transcode_retry_after,
                meta.transcode_attempt_count,
                meta.transcode_terminal,
                unix_timestamp_secs(),
            ) {
                TranscodeFetchAction::Terminal => Ok(derivative_failure_response(
                    meta.transcode_error_code.as_deref(),
                    meta.transcode_error_message.as_deref(),
                    "HLS generation failed for this blob",
                )),
                TranscodeFetchAction::Accepted {
                    retry_after_secs, ..
                } => {
                    let mut resp = Response::from_status(StatusCode::ACCEPTED);
                    resp.set_header("Retry-After", retry_after_secs.to_string());
                    resp.set_header("Content-Type", "application/json");
                    resp.set_body(
                        r#"{"status":"processing","message":"HLS transcoding in progress"}"#,
                    );
                    add_no_cache_headers(&mut resp);
                    add_cors_headers(&mut resp);
                    Ok(resp)
                }
                TranscodeFetchAction::Trigger {
                    retry_after_secs, ..
                } => {
                    trigger_on_demand_transcoding(&hash, &meta.owner)?;

                    let mut resp = Response::from_status(StatusCode::ACCEPTED);
                    resp.set_header("Retry-After", retry_after_secs.to_string());
                    resp.set_header("Content-Type", "application/json");
                    resp.set_body(r#"{"status":"processing","message":"HLS transcoding started, please retry soon"}"#);
                    add_no_cache_headers(&mut resp);
                    add_cors_headers(&mut resp);
                    Ok(resp)
                }
            }
        }
        Err(e) => Err(e),
    }
}

/// Route new canonical direct uploads through the existing provider-aware
/// upload service. Missing configuration retains the original size/MIME policy;
/// an unavailable store or invalid value never silently selects inline GCS.
fn should_proxy_direct_upload(size: u64, mime: &str) -> Result<bool> {
    let store = fastly::config_store::ConfigStore::try_open("blossom_config")
        .map_err(|_| BlossomError::Internal("Upload routing configuration unavailable".into()))?;
    let flag = store
        .try_get("upload_service_all_uploads")
        .map_err(|_| BlossomError::Internal("Upload routing configuration unavailable".into()))?;
    blossom_core::upload_routing::should_proxy(flag.as_deref(), size, mime)
        .map_err(|message| BlossomError::Internal(message.into()))
}

/// Preserve the old inline path's body identity and pre-storage tombstone
/// check for newly proxied small nonvideo requests. Reads are strictly bounded.
fn preflight_small_proxied_upload(
    req: &mut Request,
    size: u64,
    auth: &crate::blossom::BlossomAuthEvent,
) -> Result<String> {
    use std::io::Read;
    let limit = blossom_core::upload_routing::INLINE_UPLOAD_MAX_BYTES;
    if size > limit {
        return Err(BlossomError::BadRequest(
            "Small upload preflight exceeds limit".into(),
        ));
    }
    let mut bytes = Vec::with_capacity(size as usize);
    req.take_body()
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| BlossomError::BadRequest("Upload body could not be read".into()))?;
    if bytes.len() as u64 != size {
        return Err(BlossomError::BadRequest(
            "Content-Length doesn't match body size".into(),
        ));
    }
    let hash = hex::encode(Sha256::digest(&bytes));
    if auth
        .get_hash()
        .is_some_and(|expected| !expected.eq_ignore_ascii_case(&hash))
    {
        return Err(BlossomError::AuthInvalid(
            "Upload hash does not match authorization".into(),
        ));
    }
    let _ = require_upload_eligible(&hash, &auth.pubkey)?;
    req.set_body(bytes);
    Ok(hash)
}

/// Upload service backend name (must match a backend configured in the
/// Fastly dashboard whose address is `upload.divine.video`).
const UPLOAD_SERVICE_BACKEND: &str = "upload_service";
/// Public hostname for the upload service.
const UPLOAD_SERVICE_HOST: &str = "upload.divine.video";

/// Upload service host for on-demand thumbnail generation
const UPLOAD_SERVICE_THUMBNAIL_HOST: &str = UPLOAD_SERVICE_HOST;

/// Cloud Run host for on-demand transcoding
const CLOUD_RUN_TRANSCODER_HOST: &str = "divine-transcoder-149672065768.us-central1.run.app";

/// Backend name for the Cloud Run transcoder. MUST be configured in the
/// Fastly dashboard as a separate backend pointing at CLOUD_RUN_TRANSCODER_HOST
/// (address: divine-transcoder-149672065768.us-central1.run.app, port 443,
/// SSL on, SNI = host, override_host = host). Without this, calls to
/// /transcode, /backfill-fmp4, /transcribe silently misroute to the upload
/// service and 404, leaving videos stuck in `Processing` forever.
const TRANSCODER_BACKEND: &str = "cloud_run_transcoder";
const HETZNER_TRANSCODE_ADMISSION_HOST: &str = "transcoder-worker.divine.video";
const HETZNER_TRANSCODE_ADMISSION_BACKEND: &str = "hetzner_transcode_admission";

/// Resolve the active transcoder origin (host, Fastly backend name) from a
/// `blossom_config["hetzner_transcoder_origin"]` value.
fn resolve_transcoder_origin(flag: Option<&str>) -> (&'static str, &'static str) {
    match flag.map(str::trim) {
        Some("true") => (
            HETZNER_TRANSCODE_ADMISSION_HOST,
            HETZNER_TRANSCODE_ADMISSION_BACKEND,
        ),
        _ => (CLOUD_RUN_TRANSCODER_HOST, TRANSCODER_BACKEND),
    }
}

/// Return the `(host, backend)` pair for non-admission transcoder routes
/// (`/transcribe`, `/translate`, `/backfill-fmp4`, `/camera-proof`, `/audio/extract`).
/// Defaults to Cloud Run when `blossom_config["hetzner_transcoder_origin"]` is
/// unset or unavailable so edge deploys can ship safely ahead of Hetzner cutover.
pub(crate) fn transcoder_origin() -> (&'static str, &'static str) {
    let flag = crate::request_bindings::config("hetzner_transcoder_origin")
        .ok()
        .flatten();
    resolve_transcoder_origin(flag.as_deref())
}

/// Secret-store key for the token divine-upload-server can require on
/// `/thumbnail/<hash>` (divine-upload-server#52). Blossom has already decided
/// who may see the thumbnail when it makes this call; the token tells the
/// upload server the call came from Blossom rather than from someone who only
/// knows a video's hash.
pub(crate) const THUMBNAIL_SERVICE_TOKEN_SECRET: &str = "thumbnail_service_token";
/// Header the upload server reads the token from.
const THUMBNAIL_SERVICE_TOKEN_HEADER: &str = "X-Divine-Thumbnail-Token";
/// Prefix of the request id on Blossom's thumbnail calls, logged by the
/// upload services.
const THUMBNAIL_REQUEST_ID: &str = "blossom-thumbnail";

/// The thumbnail service token, or `None` when it isn't configured yet (the
/// upload server then serves the call as it always has, until Platform turns
/// on `THUMBNAIL_TOKEN_REQUIRED`) or when storage reads on this request have
/// already spent the Compute secret budget.
fn thumbnail_service_token() -> Option<String> {
    if !crate::request_bindings::can_read_secret(THUMBNAIL_SERVICE_TOKEN_SECRET) {
        eprintln!("[THUMB] Secret budget exhausted; calling the upload service without its token");
        return None;
    }
    match crate::request_bindings::secret(THUMBNAIL_SERVICE_TOKEN_SECRET) {
        Ok(token) => token
            .map(|token| token.trim().to_string())
            .filter(|token| !token.is_empty()),
        Err(_) => {
            eprintln!(
                "[THUMB] Secret store unavailable; calling the upload service without its token"
            );
            None
        }
    }
}

/// Request to the upload service for one video's thumbnail. Built fresh
/// rather than forwarded, so no viewer header reaches the upload service.
/// `request_id` is the triggering Blossom request's id, when there is one.
fn upload_thumbnail_request(
    hash: &str,
    service_token: Option<&str>,
    request_id: Option<&str>,
) -> Request {
    let url = format!(
        "https://{}/thumbnail/{}",
        UPLOAD_SERVICE_THUMBNAIL_HOST, hash
    );
    let mut req = Request::new(Method::GET, &url);
    req.set_header("Host", UPLOAD_SERVICE_THUMBNAIL_HOST);
    // Ties the call to the Blossom request that triggered it, like Blossom's
    // other proxied calls, and lets the upload service attribute calls that
    // arrive without a valid token (for example when the secret budget was
    // spent) to Blossom.
    req.set_header("x-request-id", thumbnail_request_id(request_id));
    // The upload service accepts only visible ASCII tokens; anything else could
    // never match, so it is not sent.
    if let Some(token) = service_token
        .map(str::trim)
        .filter(|token| !token.is_empty() && token.bytes().all(|b| b.is_ascii_graphic()))
    {
        req.set_header(THUMBNAIL_SERVICE_TOKEN_HEADER, token);
    }
    req
}

/// `blossom-thumbnail-<id>`, keeping only `[A-Za-z0-9_-]` of the id and at
/// most 64 of those, so the value is safe for the upload services' log fields.
fn thumbnail_request_id(request_id: Option<&str>) -> String {
    let id: String = request_id
        .unwrap_or("")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(64)
        .collect();
    if id.is_empty() {
        THUMBNAIL_REQUEST_ID.to_string()
    } else {
        format!("{THUMBNAIL_REQUEST_ID}-{id}")
    }
}

/// The upload service marks token-guarded thumbnails `private, no-store` and
/// varies them on the token header for caches in front of its own host. Those
/// describe that hop only: Blossom applies its own cache policy after its
/// access check, and must not pass a Vary on a header viewers never send.
fn strip_upload_cache_headers(resp: &mut Response) {
    resp.remove_header("Cache-Control");
    resp.remove_header("Vary");
}

/// Generate thumbnail on-demand by proxying to Cloud Run
fn generate_thumbnail_on_demand(hash: &str, request_id: Option<&str>) -> Result<Response> {
    if crate::storage::is_local_mode() {
        eprintln!(
            "[THUMB][LOCAL] Returning placeholder thumbnail for {}",
            hash
        );
        // Minimal valid JPEG (smallest possible)
        let jpeg: Vec<u8> = vec![
            0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46, 0x00, 0x01, 0x01, 0x00,
            0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0xFF, 0xDB, 0x00, 0x43, 0x00, 0x08, 0x06, 0x06,
            0x07, 0x06, 0x05, 0x08, 0x07, 0x07, 0x07, 0x09, 0x09, 0x08, 0x0A, 0x0C, 0x14, 0x0D,
            0x0C, 0x0B, 0x0B, 0x0C, 0x19, 0x12, 0x13, 0x0F, 0x14, 0x1D, 0x1A, 0x1F, 0x1E, 0x1D,
            0x1A, 0x1C, 0x1C, 0x20, 0x24, 0x2E, 0x27, 0x20, 0x22, 0x2C, 0x23, 0x1C, 0x1C, 0x28,
            0x37, 0x29, 0x2C, 0x30, 0x31, 0x34, 0x34, 0x34, 0x1F, 0x27, 0x39, 0x3D, 0x38, 0x32,
            0x3C, 0x2E, 0x33, 0x34, 0x32, 0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x01, 0x00, 0x01,
            0x01, 0x01, 0x11, 0x00, 0xFF, 0xC4, 0x00, 0x1F, 0x00, 0x00, 0x01, 0x05, 0x01, 0x01,
            0x01, 0x01, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02,
            0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0xFF, 0xDA, 0x00, 0x08, 0x01,
            0x01, 0x00, 0x00, 0x3F, 0x00, 0x7B, 0x94, 0x11, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xD9,
        ];
        let thumb_key = format!("{}.jpg", hash);
        if let Err(e) = crate::storage::upload_blob(
            &thumb_key,
            fastly::Body::from(jpeg.as_slice()),
            "image/jpeg",
            jpeg.len() as u64,
            "",
        ) {
            eprintln!("[THUMB][LOCAL] Failed to store placeholder: {}", e);
        }
        let mut resp = Response::from_status(StatusCode::OK);
        resp.set_header("Content-Type", "image/jpeg");
        resp.set_body(fastly::Body::from(jpeg));
        return Ok(resp);
    }

    let proxy_req =
        upload_thumbnail_request(hash, thumbnail_service_token().as_deref(), request_id);

    let mut resp = proxy_req.send(UPLOAD_SERVICE_BACKEND).map_err(|e| {
        BlossomError::StorageError(format!("Cloud Run thumbnail request failed: {}", e))
    })?;

    match resp.get_status() {
        StatusCode::OK => {
            strip_upload_cache_headers(&mut resp);
            Ok(resp)
        }
        StatusCode::NOT_FOUND => Err(BlossomError::NotFound(
            "Video not found for thumbnail generation".into(),
        )),
        status if status == StatusCode::from_u16(422).unwrap() => {
            Err(BlossomError::UnprocessableEntity(
                "Thumbnail cannot be generated for this video".into(),
            ))
        }
        StatusCode::SERVICE_UNAVAILABLE => {
            let retry_after = resp
                .get_header(header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok())
                .map(str::trim)
                .filter(|value| valid_upload_retry_after(value))
                .map(str::to_owned)
                .or_else(|| Some("5".into()));
            Err(BlossomError::ServiceUnavailable {
                message: "Thumbnail generation is busy".into(),
                retry_after,
            })
        }
        status => Err(BlossomError::StorageError(format!(
            "Thumbnail generation failed with status: {}",
            status
        ))),
    }
}

/// Admit on-demand HLS work before returning an accepted playback response.
fn trigger_on_demand_transcoding(hash: &str, owner: &str) -> Result<()> {
    if crate::storage::is_local_mode() {
        eprintln!("[HLS][LOCAL] Stubbing transcode for {}", hash);

        // Master playlist — matches production transcoder output (two variants)
        let manifest = format!(
            "#EXTM3U\n\
             #EXT-X-VERSION:3\n\
             #EXT-X-STREAM-INF:BANDWIDTH=2500000,RESOLUTION=1280x720\n\
             /{}/hls/stream_720p.m3u8\n\
             #EXT-X-STREAM-INF:BANDWIDTH=1000000,RESOLUTION=854x480\n\
             /{}/hls/stream_480p.m3u8\n",
            hash, hash
        );
        let manifest_key = format!("{}/hls/master.m3u8", hash);
        crate::storage::upload_blob(
            &manifest_key,
            fastly::Body::from(manifest.as_bytes()),
            "application/vnd.apple.mpegurl",
            manifest.len() as u64,
            owner,
        )?;

        // Variant playlists — each points to the raw blob as a single segment
        let variant_playlist = format!(
            "#EXTM3U\n\
             #EXT-X-VERSION:3\n\
             #EXT-X-TARGETDURATION:3600\n\
             #EXT-X-MEDIA-SEQUENCE:0\n\
             #EXT-X-PLAYLIST-TYPE:VOD\n\
             #EXTINF:3600.0,\n\
             /{}\n\
             #EXT-X-ENDLIST\n",
            hash
        );
        for variant_name in &["stream_720p", "stream_480p"] {
            let key = format!("{}/hls/{}.m3u8", hash, variant_name);
            crate::storage::upload_blob(
                &key,
                fastly::Body::from(variant_playlist.as_bytes()),
                "application/vnd.apple.mpegurl",
                variant_playlist.len() as u64,
                owner,
            )?;
        }

        // Stub .ts and .mp4 files — write raw blob reference so /{hash}/720p, /{hash}/480p,
        // /{hash}/720p.mp4, and /{hash}/480p.mp4 routes work.
        // Downloads the original blob from storage and writes it as both variant types.
        match crate::storage::download_blob(hash, None) {
            Ok(blob_resp) => {
                let blob_bytes: Vec<u8> = blob_resp.into_body().into_bytes();
                let blob_len = blob_bytes.len() as u64;
                for variant_name in &["stream_720p", "stream_480p"] {
                    let key = format!("{}/hls/{}.ts", hash, variant_name);
                    crate::storage::upload_blob(
                        &key,
                        fastly::Body::from(blob_bytes.as_slice()),
                        "video/mp2t",
                        blob_len,
                        owner,
                    )?;
                    // New .mp4 stub (same bytes, different content-type)
                    let mp4_key = format!("{}/hls/{}.mp4", hash, variant_name);
                    crate::storage::upload_blob(
                        &mp4_key,
                        fastly::Body::from(blob_bytes.as_slice()),
                        "video/mp4",
                        blob_len,
                        owner,
                    )?;
                }
            }
            Err(e) => {
                eprintln!("[HLS][LOCAL] Could not copy blob as .ts/.mp4 stubs: {}", e);
            }
        }

        use crate::metadata::update_transcode_status;
        update_transcode_status(hash, crate::blossom::TranscodeStatus::Complete)?;
        return Ok(());
    }

    // A short POP-local marker avoids queue churn while a durable task awaits
    // dispatch. The transcoder's distributed claim owns write exclusion.
    let key = transcode_admitted_cache_key(hash);
    if matches!(simple_cache::get(key.clone()), Ok(Some(_))) {
        return Ok(());
    }

    // Re-read shared status rather than relying on this POP's cached Pending.
    // Durable admission owns the queued job even before a worker can dispatch.
    let before = crate::metadata::get_blob_metadata_uncached(hash)?
        .ok_or_else(|| BlossomError::NotFound("Blob not found".into()))?;
    if before.transcode_status == Some(TranscodeStatus::Processing) {
        return Ok(());
    }
    let durably_admitted = queue_transcode(hash, owner)?;
    if !durably_admitted {
        // Support edge-first rollout and rollback when the admission route is absent.
        transcode_dispatch_request(CLOUD_RUN_TRANSCODER_HOST, "/transcode", hash, owner)
            .send_async(TRANSCODER_BACKEND)
            .map_err(|_| transcode_admission_unavailable())?;
    }
    complete_transcode_admission_metadata(
        key,
        durably_admitted,
        crate::metadata::mark_transcode_admitted(&before),
    )
}

fn complete_transcode_admission_metadata(
    cache_key: String,
    durably_admitted: bool,
    mark_result: Result<()>,
) -> Result<()> {
    if let Err(error) = mark_result {
        // Only a queue-acknowledged admission makes CAS retry exhaustion or spent
        // origin-read secret budget advisory. `mark_transcode_admitted` already
        // emits `divine.blossom.transcode_cas_failure.v1` when conditional writes fail.
        if !durably_admitted || !crate::metadata::is_transcode_admission_advisory_skip(&error) {
            return Err(error);
        }
    }
    let _ = simple_cache::get_or_set(cache_key, "submitted", Duration::from_secs(10));
    Ok(())
}

pub(crate) fn transcode_dispatch_request(host: &str, path: &str, hash: &str, owner: &str) -> Request {
    let mut request = Request::new(Method::POST, format!("https://{host}{path}"));
    request.set_header("Host", host);
    request.set_header("Content-Type", "application/json");
    request.set_body(serde_json::json!({"hash":hash,"owner":owner}).to_string());
    request
}

fn transcode_admission_unavailable() -> BlossomError {
    BlossomError::ServiceUnavailable {
        message: "Could not queue transcode, please retry".into(),
        retry_after: Some("5".into()),
    }
}

/// `Ok(true)` requires durable admission. `Ok(false)` identifies a legacy
/// transcoder that does not implement the queue-only route.
pub(crate) fn queue_transcode(hash: &str, owner: &str) -> Result<bool> {
    const ADMISSION_SECRET: &str = "transcode_admission_secret";
    let hetzner_enabled = match crate::request_bindings::config("hetzner_transcode_admission")
        .map_err(|_| transcode_admission_unavailable())?
        .as_deref()
    {
        Some("true") => true,
        Some("false") | None => false,
        _ => return Err(transcode_admission_unavailable()),
    };
    // Storage fallbacks and admin auth can spend all Fastly secret reads.
    // Select Cloud Run before dispatch on those requests.
    let use_hetzner = hetzner_enabled && crate::request_bindings::can_read_secret(ADMISSION_SECRET);
    let (host, backend) = if use_hetzner {
        (
            HETZNER_TRANSCODE_ADMISSION_HOST,
            HETZNER_TRANSCODE_ADMISSION_BACKEND,
        )
    } else {
        (CLOUD_RUN_TRANSCODER_HOST, TRANSCODER_BACKEND)
    };
    let mut request = transcode_dispatch_request(host, "/transcode/queue", hash, owner);
    if use_hetzner {
        let credential = crate::storage::get_secret(ADMISSION_SECRET)
            .ok()
            .filter(|secret| !secret.trim().is_empty())
            .and_then(|secret| secret.trim().parse::<fastly::http::HeaderValue>().ok())
            .ok_or_else(transcode_admission_unavailable)?;
        request.set_header("x-divine-transcode-admission", credential);
    }
    let response = request
        .send(backend)
        .map_err(|_| transcode_admission_unavailable())?;
    match response.get_status() {
        StatusCode::ACCEPTED => Ok(true),
        StatusCode::NOT_FOUND if !use_hetzner => Ok(false),
        _ => Err(transcode_admission_unavailable()),
    }
}

/// Trigger fMP4 backfill via Cloud Run transcoder — remuxes existing .ts to .mp4
fn trigger_fmp4_backfill(hash: &str) -> Result<()> {
    if crate::storage::is_local_mode() {
        eprintln!("[HLS][LOCAL] Stubbing fMP4 backfill for {}", hash);
        return Ok(());
    }

    let (host, backend) = transcoder_origin();
    let url = format!("https://{}/backfill-fmp4", host);
    let body = format!(r#"{{"hash":"{}"}}"#, hash);

    let mut proxy_req = Request::new(Method::POST, &url);
    proxy_req.set_header("Host", host);
    proxy_req.set_header("Content-Type", "application/json");
    proxy_req.set_body(body);

    match proxy_req.send_async(backend) {
        Ok(_) => {
            eprintln!("[HLS] Triggered fMP4 backfill for {}", hash);
            Ok(())
        }
        Err(e) => {
            eprintln!("[HLS] Failed to trigger fMP4 backfill for {}: {}", hash, e);
            Err(BlossomError::Internal(format!(
                "Failed to trigger fMP4 backfill: {}",
                e
            )))
        }
    }
}

/// Retry-After advertised while a subtitle translation is being generated.
const SUBTITLE_TRANSLATION_RETRY_AFTER: u64 = 15;

/// Read a raw (undecoded) query parameter value from the request URL.
fn query_parameter(req: &Request, name: &str) -> Option<String> {
    let query = req.get_query_str()?;
    for pair in query.split('&') {
        let mut parts = pair.splitn(2, '=');
        if parts.next() == Some(name) {
            return parts.next().map(str::to_string);
        }
    }
    None
}

fn build_on_demand_transcription_request_payload(
    hash: &str,
    owner: &str,
    job_id: Option<&str>,
    lang: Option<&str>,
    dispatch_token: Option<&str>,
    dispatch_claim_id: Option<&str>,
    verify_existing_vtt: bool,
    webhook_secret: Option<&str>,
) -> Result<(serde_json::Value, Option<String>)> {
    let needs_trusted_auth =
        job_id.is_some() || dispatch_token.is_some() || lang.is_some() || verify_existing_vtt;
    let auth_header = if needs_trusted_auth {
        let secret = webhook_secret
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                BlossomError::Internal(
                    "webhook_secret not configured for authenticated transcription dispatch".into(),
                )
            })?;
        Some(format!("Bearer {}", secret))
    } else {
        None
    };

    let mut payload = serde_json::json!({
        "hash": hash,
        "owner": owner
    });
    if let Some(id) = job_id {
        payload["job_id"] = serde_json::json!(id);
    }
    if let Some(language) = lang {
        payload["lang"] = serde_json::json!(language);
    }
    if let Some(token) = dispatch_token {
        payload["dispatch_token"] = serde_json::json!(token);
    }
    if let Some(claim_id) = dispatch_claim_id {
        payload["dispatch_claim_id"] = serde_json::json!(claim_id);
    }
    if verify_existing_vtt {
        payload["verify_existing_vtt"] = serde_json::json!(true);
    }
    Ok((payload, auth_header))
}

/// Trigger on-demand transcript generation via the configured transcoder origin.
#[allow(dead_code)]
fn trigger_on_demand_transcription(
    hash: &str,
    owner: &str,
    job_id: Option<&str>,
    lang: Option<&str>,
    dispatch_token: Option<&str>,
) -> Result<()> {
    trigger_on_demand_transcription_with_claim(
        hash,
        owner,
        job_id,
        lang,
        dispatch_token,
        None,
        false,
    )
}

#[allow(dead_code)]
fn trigger_on_demand_transcription_with_options(
    hash: &str,
    owner: &str,
    job_id: Option<&str>,
    lang: Option<&str>,
    dispatch_token: Option<&str>,
    verify_existing_vtt: bool,
) -> Result<()> {
    trigger_on_demand_transcription_with_claim(
        hash,
        owner,
        job_id,
        lang,
        dispatch_token,
        None,
        verify_existing_vtt,
    )
}

fn trigger_on_demand_transcription_with_claim(
    hash: &str,
    owner: &str,
    job_id: Option<&str>,
    lang: Option<&str>,
    dispatch_token: Option<&str>,
    dispatch_claim_id: Option<&str>,
    verify_existing_vtt: bool,
) -> Result<()> {
    if crate::storage::is_local_mode() {
        eprintln!("[VTT][LOCAL] Stubbing transcription for {}", hash);
        let vtt = "WEBVTT\n\n00:00:00.000 --> 00:00:01.000\n[local mode stub transcript]\n";
        let vtt_key = format!("{}/vtt/main.vtt", hash);
        crate::storage::upload_blob(
            &vtt_key,
            fastly::Body::from(vtt.as_bytes()),
            "text/vtt",
            vtt.len() as u64,
            owner,
        )?;
        use crate::metadata::update_transcript_status;
        update_transcript_status(
            hash,
            crate::blossom::TranscriptStatus::Complete,
            edge_transcript_metadata_update(crate::blossom::TranscriptStatus::Complete),
        )?;
        if let Some(id) = job_id {
            if let Ok(Some(mut job)) = crate::metadata::get_subtitle_job(id) {
                job.status = crate::blossom::SubtitleJobStatus::Ready;
                job.text_track_url = Some(format!("/{}.vtt", hash));
                job.dispatch_token = None;
                let _ = crate::metadata::put_subtitle_job(&job);
            }
        }
        return Ok(());
    }

    let (host, backend) = transcoder_origin();
    let url = format!("https://{}/transcribe", host);

    let needs_trusted_auth =
        job_id.is_some() || dispatch_token.is_some() || lang.is_some() || verify_existing_vtt;
    let webhook_secret = if needs_trusted_auth {
        crate::request_bindings::secret("webhook_secret")
            .ok()
            .flatten()
    } else {
        None
    };
    let (payload, auth_header) = build_on_demand_transcription_request_payload(
        hash,
        owner,
        job_id,
        lang,
        dispatch_token,
        dispatch_claim_id,
        verify_existing_vtt,
        webhook_secret.as_deref(),
    )?;
    let body = payload.to_string();

    let mut proxy_req = Request::new(Method::POST, &url);
    proxy_req.set_header("Host", host);
    proxy_req.set_header("Content-Type", "application/json");
    if let Some(auth) = auth_header {
        proxy_req.set_header(header::AUTHORIZATION, auth);
    }
    proxy_req.set_body(body);

    match proxy_req.send_async(backend) {
        Ok(_) => {
            eprintln!("[VTT] Triggered on-demand transcription for {}", hash);
            Ok(())
        }
        Err(e) => {
            eprintln!("[VTT] Failed to trigger transcription for {}: {}", hash, e);
            Err(BlossomError::Internal(format!(
                "Failed to trigger transcription: {}",
                e
            )))
        }
    }
}

fn should_eagerly_trigger_transcription(
    mime_type: &str,
    transcript_status: Option<TranscriptStatus>,
) -> bool {
    is_transcribable_mime_type(mime_type)
        && matches!(transcript_status, None | Some(TranscriptStatus::Pending))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum AdminBackfillDispatchOutcome {
    Triggered,
    SkippedComplete,
    SkippedProcessing,
    SkippedCooldown,
    SkippedOther,
    Error,
    /// Synchronous dispatch failed and immediate compensation did not confirm
    /// that `claim_id` was relinquished (for example, CAS conflicts exhausted
    /// the remaining 32-backend-request origin cap). The batch must stop at
    /// this candidate's cursor and emit `(hash, claim_id)` so the next
    /// invocation runs exact-claim-ID recovery with a fresh request budget.
    ErrorNeedsCompensationRecovery { claim_id: String },
}

#[derive(Debug, Clone)]
enum AdminBackfillRecoveryOutcome {
    Recovered(BlobMetadata),
    Erased,
    StillPending,
}

fn admin_backfill_recover_pending_claim_with_io<Recover>(
    recover: Recover,
) -> AdminBackfillRecoveryOutcome
where
    Recover: FnOnce() -> Result<crate::metadata::TranscriptClaimRecoveryResult>,
{
    match recover() {
        Ok(
            crate::metadata::TranscriptClaimRecoveryResult::Relinquished(observed)
            | crate::metadata::TranscriptClaimRecoveryResult::AlreadySuperseded(observed),
        ) => AdminBackfillRecoveryOutcome::Recovered(observed),
        Ok(crate::metadata::TranscriptClaimRecoveryResult::Erased) => {
            AdminBackfillRecoveryOutcome::Erased
        }
        Ok(crate::metadata::TranscriptClaimRecoveryResult::Inconclusive) | Err(_) => {
            AdminBackfillRecoveryOutcome::StillPending
        }
    }
}

/// Format an opaque backfill recovery continuation token. When an uncertain
/// initial claim targeted a specific KV generation `g`, embed `.g{g}` so
/// cross-batch startup recovery can safely retry the generation-conditional
/// pre-claim fence without adding new caller parameters.
fn format_admin_backfill_recovery_token(
    claim_id: &str,
    fence_uncommitted_kv_generation: Option<u64>,
) -> String {
    match fence_uncommitted_kv_generation {
        Some(gen) => format!("{claim_id}.g{gen}"),
        None => claim_id.to_string(),
    }
}

/// Parse an opaque backfill recovery continuation token back into
/// `(claim_id, fence_uncommitted_kv_generation)`.
fn parse_admin_backfill_recovery_token(token: &str) -> Option<(&str, Option<u64>)> {
    if token.is_empty() || token.len() > 128 {
        return None;
    }
    if let Some((base, gen_str)) = token.split_once(".g") {
        if base.is_empty() || base.contains('.') {
            return None;
        }
        let gen = gen_str.parse::<u64>().ok()?;
        Some((base, Some(gen)))
    } else if token.contains('.') {
        None
    } else {
        Some((token, None))
    }
}

fn admin_backfill_claim_and_dispatch_with_io<Preflight, Claim, Dispatch, Compensate>(
    claim_id: &str,
    preflight: Preflight,
    claim: Claim,
    dispatch: Dispatch,
    compensate: Compensate,
) -> AdminBackfillDispatchOutcome
where
    Preflight: FnOnce() -> bool,
    Claim: FnOnce(&std::cell::Cell<Option<u64>>) -> Result<(StatusUpdateOutcome, BlobMetadata)>,
    Dispatch: FnOnce() -> Result<()>,
    Compensate: FnOnce(&str, Option<u64>) -> Result<crate::metadata::TranscriptClaimRecoveryResult>,
{
    if !preflight() {
        return AdminBackfillDispatchOutcome::Error;
    }
    let attempted_kv_gen = std::cell::Cell::new(None::<u64>);
    match claim(&attempted_kv_gen) {
        Ok((StatusUpdateOutcome::Applied, observed))
            if observed.transcript_status == Some(TranscriptStatus::Processing)
                && observed.transcript_dispatch_claim_id.as_deref() == Some(claim_id) =>
        {
            match dispatch() {
                Ok(()) => AdminBackfillDispatchOutcome::Triggered,
                Err(_) => {
                    let fence_kv_gen = attempted_kv_gen.get();
                    match admin_backfill_recover_pending_claim_with_io(|| {
                        compensate(claim_id, fence_kv_gen)
                    }) {
                        AdminBackfillRecoveryOutcome::Recovered(_)
                        | AdminBackfillRecoveryOutcome::Erased => {
                            AdminBackfillDispatchOutcome::Error
                        }
                        AdminBackfillRecoveryOutcome::StillPending => {
                            AdminBackfillDispatchOutcome::ErrorNeedsCompensationRecovery {
                                claim_id: format_admin_backfill_recovery_token(
                                    claim_id,
                                    fence_kv_gen,
                                ),
                            }
                        }
                    }
                }
            }
        }
        Ok((StatusUpdateOutcome::DeferredActiveRetryFence { .. }, _)) => {
            AdminBackfillDispatchOutcome::SkippedCooldown
        }
        Ok((_, observed)) => match observed.transcript_status {
            Some(TranscriptStatus::Complete) => AdminBackfillDispatchOutcome::SkippedComplete,
            Some(TranscriptStatus::Processing) => AdminBackfillDispatchOutcome::SkippedProcessing,
            _ => AdminBackfillDispatchOutcome::SkippedOther,
        },
        Err(ref err) if crate::metadata::is_uncertain_kv_write_error(err) => {
            // An uncertain claim write may have committed before its
            // acknowledgement was lost. Never dispatch without confirmed
            // ownership; run exact-claim-ID recovery with the exact attempted
            // KV generation so an uncommitted claim can be fenced atomically
            // both immediately and across batches if recovery must retry.
            let fence_kv_gen = attempted_kv_gen.get();
            match admin_backfill_recover_pending_claim_with_io(|| {
                compensate(claim_id, fence_kv_gen)
            }) {
                AdminBackfillRecoveryOutcome::Recovered(_)
                | AdminBackfillRecoveryOutcome::Erased => AdminBackfillDispatchOutcome::Error,
                AdminBackfillRecoveryOutcome::StillPending => {
                    AdminBackfillDispatchOutcome::ErrorNeedsCompensationRecovery {
                        claim_id: format_admin_backfill_recovery_token(claim_id, fence_kv_gen),
                    }
                }
            }
        }
        Err(_) => AdminBackfillDispatchOutcome::Error,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EagerTranscriptionOutcome {
    Skipped,
    SkippedPreflight,
    Dispatched,
    SkippedAlreadyClaimedOrTerminal,
    DispatchFailedCompensated,
    ClaimFailed,
}

#[allow(clippy::too_many_arguments)]
fn eagerly_trigger_transcription_with_io<Preflight, Claim, Dispatch, Compensate, RecordWanted>(
    mime_type: &str,
    transcript_status: Option<TranscriptStatus>,
    is_local_mode: bool,
    mut preflight: Preflight,
    mut claim_idle: Claim,
    mut dispatch: Dispatch,
    mut compensate: Compensate,
    mut record_wanted: RecordWanted,
) -> EagerTranscriptionOutcome
where
    Preflight: FnMut() -> bool,
    Claim: FnMut() -> Result<(StatusUpdateOutcome, Option<String>)>,
    Dispatch: FnMut() -> Result<()>,
    Compensate: FnMut(&str),
    RecordWanted: FnMut(),
{
    if !should_eagerly_trigger_transcription(mime_type, transcript_status) {
        return EagerTranscriptionOutcome::Skipped;
    }

    if is_local_mode {
        return match dispatch() {
            Ok(()) => EagerTranscriptionOutcome::Dispatched,
            Err(_) => {
                if transcript_status.is_none() {
                    record_wanted();
                }
                EagerTranscriptionOutcome::DispatchFailedCompensated
            }
        };
    }

    // Preflight authenticated `verify_existing_vtt` dispatch BEFORE claiming
    // `Processing` so we never commit an edge claim that cannot receive
    // queue-rejection recovery when a primary VTT already exists.
    if !preflight() {
        if transcript_status.is_none() {
            record_wanted();
        }
        return EagerTranscriptionOutcome::SkippedPreflight;
    }

    // Conditionally claim idle (None | Pending) BEFORE dispatching with a
    // unique `dispatch_claim_id` so:
    // 1. A fast worker webhook (Complete / Processing / Failed) can never be
    //    overwritten by a late post-dispatch Processing write.
    // 2. Concurrent worker / terminal states are preserved untouched.
    // 3. `transcription_queue_full` and `lock_failed` recognize this edge
    //    claim (non-None `dispatch_claim_id`) and clear it cleanly instead of
    //    stranding the upload in Processing for 900s (including when a primary
    //    VTT already exists, via authenticated `verify_existing_vtt = true`).
    // 4. Synchronous dispatch failure compensates strictly against this exact
    //    claim ID.
    let claimed_id = match claim_idle() {
        Ok((StatusUpdateOutcome::Applied, Some(claim_id))) => claim_id,
        Ok(_) => return EagerTranscriptionOutcome::SkippedAlreadyClaimedOrTerminal,
        Err(_) => {
            if transcript_status.is_none() {
                record_wanted();
            }
            return EagerTranscriptionOutcome::ClaimFailed;
        }
    };

    match dispatch() {
        Ok(()) => EagerTranscriptionOutcome::Dispatched,
        Err(_) => {
            compensate(&claimed_id);
            if transcript_status.is_none() {
                record_wanted();
            }
            EagerTranscriptionOutcome::DispatchFailedCompensated
        }
    }
}

fn eagerly_trigger_transcription_if_needed(
    hash: &str,
    owner: &str,
    mime_type: &str,
    transcript_status: Option<TranscriptStatus>,
) {
    let now = unix_timestamp_secs();
    let claim_id = next_dispatch_token(0);
    let _ = eagerly_trigger_transcription_with_io(
        mime_type,
        transcript_status,
        crate::storage::is_local_mode(),
        preflight_authenticated_transcription_dispatch,
        || {
            let mut blob_update = edge_transcript_metadata_update_now(TranscriptStatus::Processing);
            blob_update.now_epoch_secs = Some(now);
            blob_update.playback_admission = Some(PlaybackTranscriptAdmissionMode::EagerUpload);
            blob_update.dispatch_claim_id = Some(claim_id.clone());
            crate::metadata::update_transcript_status_with_observed(
                hash,
                TranscriptStatus::Processing,
                blob_update,
            )
            .map(|(outcome, observed)| {
                let confirmed = (outcome == StatusUpdateOutcome::Applied
                    && observed.transcript_dispatch_claim_id.as_deref()
                        == Some(claim_id.as_str()))
                .then(|| claim_id.clone());
                (outcome, confirmed)
            })
        },
        || {
            let res = trigger_on_demand_transcription_with_claim(
                hash,
                owner,
                None,
                None,
                None,
                Some(claim_id.as_str()),
                true,
            );
            if let Err(ref error) = res {
                eprintln!(
                    "[VTT] Failed to eagerly trigger transcription for {}: {}",
                    hash, error
                );
            }
            res
        },
        |claimed| {
            let _ = crate::metadata::update_transcript_status_with_observed(
                hash,
                TranscriptStatus::Pending,
                eager_dispatch_failed_restore_update(now, claimed.to_string()),
            );
        },
        || compiler_output::record_transcript_wanted(hash),
    );
}

fn upload_clean_transcript_reset_permission(
    observed_status: Option<TranscriptStatus>,
    did_reset_to_pending: bool,
) -> bool {
    did_reset_to_pending && observed_status == Some(TranscriptStatus::Failed)
}

/// Moderation API backend name (must match fastly.toml)
const MODERATION_API_BACKEND: &str = "moderation_api";

/// Trigger content moderation scan via divine-moderation-api worker.
/// Fire-and-forget — upload should never fail because moderation is down.
fn trigger_moderation_scan(sha256: &str, pubkey: &str) {
    if crate::storage::is_local_mode() {
        eprintln!(
            "[MODERATION][LOCAL] Auto-approving {} for {}",
            sha256, pubkey
        );
        let _ = crate::metadata::update_blob_status(sha256, crate::blossom::BlobStatus::Active);
        return;
    }

    let token = match fastly::secret_store::SecretStore::open("blossom_secrets")
        .ok()
        .and_then(|store| store.get("moderation_api_token"))
        .map(|secret| String::from_utf8(secret.plaintext().to_vec()).unwrap_or_default())
    {
        Some(t) if !t.is_empty() => t,
        _ => {
            eprintln!("[MODERATION] moderation_api_token not configured, skipping scan");
            return;
        }
    };

    let body = format!(
        r#"{{"sha256":"{}","source":"blossom","pubkey":"{}"}}"#,
        sha256, pubkey
    );

    let mut req = Request::new(
        Method::POST,
        "https://moderation-api.divine.video/api/v1/scan",
    );
    req.set_header("Host", "moderation-api.divine.video");
    req.set_header("Content-Type", "application/json");
    req.set_header("Authorization", &format!("Bearer {}", token.trim()));
    req.set_body(body);

    match req.send_async(MODERATION_API_BACKEND) {
        Ok(_) => {
            eprintln!("[MODERATION] Queued scan for {}", sha256);
        }
        Err(e) => {
            eprintln!("[MODERATION] Failed to queue scan for {}: {}", sha256, e);
            // Don't fail the upload — moderation is best-effort
        }
    }
}

/// Attach an inline upload to the stored record for its bytes. The record's
/// owner, status and moderation state stay as they are.
fn reuse_inline_upload_record(
    mut metadata: BlobMetadata,
    hash: &str,
    uploader: &str,
    encoding_requested: bool,
    base_url: &str,
) -> Result<Response> {
    if !encoding_requested && metadata.video_encoding_allowed {
        // The restriction reads the record again. A refusal seen there stops
        // the re-upload before anything is written or attached.
        let (outcome, restricted) =
            crate::metadata::restrict_video_encoding_for_upload(hash, uploader)?;
        upload_eligibility_result(hash, uploader, outcome)?;
        metadata = restricted;
    }

    // Add re-uploader to their list and refs (best effort)
    let _ = add_to_user_list(uploader, hash);
    let _ = add_to_blob_refs(hash, uploader);

    // An unset transcript status already permits dispatch. Let the shared
    // trigger record progress after dispatch instead of writing a snapshot.
    eagerly_trigger_transcription_if_needed(
        hash,
        uploader,
        &metadata.mime_type,
        metadata.transcript_status,
    );
    let descriptor = metadata.to_descriptor(base_url);
    let mut resp = json_response(StatusCode::OK, &descriptor);
    add_cors_headers(&mut resp);
    Ok(resp)
}

fn validate_direct_upload_size(content_length: u64) -> Result<()> {
    if content_length > MAX_UPLOAD_SIZE {
        return Err(BlossomError::PayloadTooLarge(format!(
            "File too large. Maximum size is {MAX_UPLOAD_SIZE} bytes"
        )));
    }

    if content_length > DIRECT_UPLOAD_MAX_BYTES {
        return Err(BlossomError::PayloadTooLarge(format!(
            "Direct upload exceeds {DIRECT_UPLOAD_MAX_BYTES} bytes; use resumable upload via POST /upload/init"
        )));
    }

    Ok(())
}

/// PUT /upload - Upload blob
fn handle_upload(mut req: Request, record: &mut UploadLogRecord) -> Result<Response> {
    // Validate auth
    let auth = validate_auth(&req, AuthAction::Upload)?;
    refuse_write_during_vanish(&auth.pubkey, "upload")?;
    let encoding_requested = upload_encoding_requested(&req)?;

    // Serialize auth event for provenance (before consuming request)
    let auth_event_json = serde_json::to_string(&auth).unwrap_or_default();

    // Get content type
    let content_type = req
        .get_header(header::CONTENT_TYPE)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("application/octet-stream")
        .to_string();

    // Get content length
    let content_length: u64 = req
        .get_header(header::CONTENT_LENGTH)
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| BlossomError::BadRequest("Content-Length required".into()))?;

    validate_direct_upload_size(content_length)?;

    let base_url = get_base_url(&req);

    // Reuse the provider-aware upload service for large/video uploads and,
    // when explicitly configured, small images and other canonical uploads.
    // Explicit synthetic local mode keeps its inline test behavior.
    if !crate::storage::is_local_mode()
        && should_proxy_direct_upload(content_length, &content_type)?
    {
        let expected_hash =
            if !blossom_core::upload_routing::should_proxy(None, content_length, &content_type)
                .map_err(|message| BlossomError::Internal(message.into()))?
            {
                Some(preflight_small_proxied_upload(
                    &mut req,
                    content_length,
                    &auth,
                )?)
            } else {
                None
            };
        return handle_upload_service_proxy(
            req,
            auth,
            content_type,
            content_length,
            base_url,
            record,
            expected_hash.as_deref(),
        );
    }

    // For small files (or all files in local mode), buffer in memory
    let body_bytes = req.take_body().into_bytes();
    let actual_size = body_bytes.len() as u64;

    if actual_size != content_length {
        return Err(BlossomError::BadRequest(
            "Content-Length doesn't match body size".into(),
        ));
    }

    // Compute SHA-256
    let mut hasher = Sha256::new();
    hasher.update(&body_bytes);
    let hash = hex::encode(hasher.finalize());

    let existing_metadata = require_upload_eligible(&hash, &auth.pubkey)?;
    camera_proof::note(&hash, &content_type, camera_proof::Route::DirectPut);

    // Reuse the record checked by upload eligibility to preserve ownership
    // and moderation state even when GCS cannot confirm the object exists.
    if let Some(metadata) = existing_metadata {
        return reuse_inline_upload_record(
            metadata,
            &hash,
            &auth.pubkey,
            encoding_requested,
            &base_url,
        );
    }

    // Upload to GCS (with owner metadata for durability)
    let verified_gcs_generation = upload_blob(
        &hash,
        fastly::Body::from(body_bytes),
        &content_type,
        actual_size,
        &auth.pubkey,
    )?;

    // Store metadata
    let metadata = BlobMetadata {
        archive_storage: None,
        verified_gcs_generation,
        video_encoding_allowed: encoding_requested && is_video_mime_type(&content_type),
        sha256: hash.clone(),
        size: actual_size,
        mime_type: content_type.clone(),
        uploaded: current_timestamp(),
        owner: auth.pubkey.clone(),
        status: BlobStatus::Pending, // Start as pending for moderation
        owner_private: false,
        quarantine_hold_ids: Vec::new(),
        thumbnail: None,
        moderation: None,
        transcode_status: if is_video_mime_type(&content_type) {
            Some(TranscodeStatus::Pending)
        } else {
            None
        },
        transcode_error_code: None,
        transcode_error_message: None,
        transcode_last_attempt_at: None,
        transcode_retry_after: None,
        transcode_attempt_count: 0,
        transcode_terminal: false,
        transcode_generation: None,
        dim: None, // Set by transcoder webhook when transcoding completes
        transcript_status: if is_transcribable_mime_type(&content_type) {
            Some(TranscriptStatus::Pending)
        } else {
            None
        },
        transcript_error_code: None,
        transcript_error_message: None,
        transcript_last_attempt_at: None,
        transcript_retry_after: None,
        transcript_attempt_count: 0,
        transcript_terminal: false,
        transcript_generation: None,
        transcript_dispatch_claim_id: None,
        transcript_compensated_claim_id: None,
        transcript_last_non_authoritative_generation: None,
    };

    // A record can appear after the eligibility check, for example from a
    // concurrent first upload of the same bytes. Keep it rather than replace
    // its owner and status, and treat this upload as a re-upload of it.
    if let Some(published) = crate::metadata::create_blob_metadata(&metadata)? {
        let published = require_published_record_eligible(&hash, &auth.pubkey, published)?;
        return reuse_inline_upload_record(
            published,
            &hash,
            &auth.pubkey,
            encoding_requested,
            &base_url,
        );
    }

    // Add to user's list and refs
    add_to_user_list(&auth.pubkey, &hash)?;
    let _ = add_to_blob_refs(&hash, &auth.pubkey);

    // Store provenance: signed auth event as cryptographic proof of upload
    let _ = put_auth_event(&hash, "upload", &auth_event_json);

    // Write audit log to GCS (best effort)
    let meta_json = serde_json::to_string(&metadata).ok();
    write_audit_log(
        &hash,
        "upload",
        &auth.pubkey,
        Some(&auth_event_json),
        meta_json.as_deref(),
        None,
    );

    // Update admin indices (best effort - don't fail upload if these fail)
    let _ = update_stats_on_add(&metadata);
    let _ = add_to_recent_index(&hash);
    // Add user to index if new, increment unique_uploaders count
    if let Ok(is_new) = add_to_user_index(&auth.pubkey) {
        if is_new {
            let _ = crate::metadata::increment_unique_uploaders();
        }
    }

    // Trigger content moderation for video uploads (fire-and-forget)
    if is_video_mime_type(&content_type) {
        trigger_moderation_scan(&hash, &auth.pubkey);
    }
    eagerly_trigger_transcription_if_needed(
        &hash,
        &auth.pubkey,
        &content_type,
        metadata.transcript_status,
    );

    // Return blob descriptor
    let descriptor = metadata.to_descriptor(&base_url);
    let mut resp = json_response(StatusCode::CREATED, &descriptor);
    add_cors_headers(&mut resp);

    Ok(resp)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DerivativeObservation {
    Unavailable,
    Evaluated,
}

#[derive(Debug, Clone)]
struct UploadServicePublishedUpload {
    sha256: String,
    size: u64,
    content_type: String,
    thumbnail_url: Option<String>,
    dim: Option<String>,
    storage_generation: Option<String>,
    transcode_observation: DerivativeObservation,
    transcode_error_code: Option<String>,
    transcode_error_message: Option<String>,
    transcode_terminal: bool,
    transcript_observation: DerivativeObservation,
    transcript_error_code: Option<String>,
    transcript_error_message: Option<String>,
    transcript_terminal: bool,
}

fn trusted_upload_service_terminal_derivative_error(
    error_code: Option<&str>,
    upload_service_terminal: bool,
) -> bool {
    upload_service_terminal
        && matches!(
            error_code,
            // Do not include invalid_media here. The upload service currently
            // uses that broad code for sanitize/probe failures that can be
            // recoverable by the transcoder's full re-encode path.
            Some("unsupported_media_type")
        )
}

fn parse_upload_service_response(
    resp: &serde_json::Value,
    content_type: &str,
    fallback_size: u64,
) -> Result<UploadServicePublishedUpload> {
    let video_derivatives_evaluated = is_video_mime_type(content_type);
    let transcode_error_code = resp["transcode_error_code"].as_str().map(|v| v.to_string());
    let transcript_error_code = resp["transcript_error_code"]
        .as_str()
        .map(|v| v.to_string());
    let transcode_terminal = trusted_upload_service_terminal_derivative_error(
        transcode_error_code.as_deref(),
        resp["transcode_terminal"].as_bool().unwrap_or(false),
    );
    let transcript_terminal = trusted_upload_service_terminal_derivative_error(
        transcript_error_code.as_deref(),
        resp["transcript_terminal"].as_bool().unwrap_or(false),
    );

    Ok(UploadServicePublishedUpload {
        sha256: resp["sha256"]
            .as_str()
            .ok_or_else(|| BlossomError::Internal("Missing sha256 in Cloud Run response".into()))?
            .to_string(),
        size: resp["size"].as_u64().unwrap_or(fallback_size),
        content_type: content_type.to_string(),
        thumbnail_url: resp["thumbnail_url"].as_str().map(|v| v.to_string()),
        dim: resp["dim"].as_str().map(|v| v.to_string()),
        storage_generation: resp["storage_generation"]
            .as_str()
            .filter(|value| blossom_core::canary::is_valid_gcs_generation(value))
            .map(str::to_owned),
        transcode_observation: if video_derivatives_evaluated {
            DerivativeObservation::Evaluated
        } else {
            DerivativeObservation::Unavailable
        },
        transcode_error_code,
        transcode_error_message: resp["transcode_error_message"]
            .as_str()
            .map(|v| v.to_string()),
        transcode_terminal,
        transcript_observation: if video_derivatives_evaluated {
            DerivativeObservation::Evaluated
        } else {
            DerivativeObservation::Unavailable
        },
        transcript_error_code,
        transcript_error_message: resp["transcript_error_message"]
            .as_str()
            .map(|v| v.to_string()),
        transcript_terminal,
    })
}

fn extract_authorization_header(req: &Request) -> Result<String> {
    req.get_header(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.to_string())
        .ok_or_else(|| BlossomError::AuthRequired("Missing authorization header".into()))
}

fn extract_upload_service_error_message(body: &str) -> String {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|value| value["error"].as_str().map(|error| error.to_string()))
        .filter(|message| !message.is_empty())
        .unwrap_or_else(|| body.trim().to_string())
}

fn map_upload_service_error(status: StatusCode, body: &str) -> BlossomError {
    let message = extract_upload_service_error_message(body);
    match status {
        StatusCode::BAD_REQUEST => BlossomError::BadRequest(message),
        StatusCode::UNAUTHORIZED => BlossomError::AuthInvalid(message),
        StatusCode::FORBIDDEN => BlossomError::Forbidden(message),
        StatusCode::NOT_FOUND => BlossomError::NotFound(message),
        StatusCode::CONFLICT => BlossomError::Conflict(message),
        StatusCode::GONE => BlossomError::Gone(message),
        StatusCode::PAYLOAD_TOO_LARGE => {
            let clean = if message.is_empty() || message.starts_with('<') {
                format!(
                    "Direct upload exceeds {DIRECT_UPLOAD_MAX_BYTES} bytes; use resumable upload via POST /upload/init"
                )
            } else {
                message
            };
            BlossomError::PayloadTooLarge(clean)
        }
        s if s == StatusCode::from_u16(416).unwrap() => BlossomError::RangeNotSatisfiable(message),
        s if s == StatusCode::from_u16(422).unwrap() => BlossomError::UnprocessableEntity(message),
        StatusCode::INTERNAL_SERVER_ERROR | StatusCode::BAD_GATEWAY => {
            BlossomError::Internal(message)
        }
        _ => BlossomError::StorageError(format!(
            "Cloud Run request failed ({}): {}",
            status, message
        )),
    }
}

fn valid_upload_retry_after(value: &str) -> bool {
    if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) {
        return true;
    }
    // httpdate 1.0.3 does not check the space between the date and time
    // in the obsolete RFC 850 form, which starts with a full weekday name.
    if let Some((weekday, date)) = value.split_once(", ") {
        if weekday.len() > 3 && date.as_bytes().get(9) != Some(&b' ') {
            return false;
        }
    }
    httpdate::parse_http_date(value).is_ok()
}

fn map_upload_service_error_with_retry_after(mut response: Response) -> BlossomError {
    let status = response.get_status();
    if status != StatusCode::SERVICE_UNAVAILABLE {
        return map_upload_service_error(status, &response.take_body().into_string());
    }

    let retry_after = response
        .get_header(header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| valid_upload_retry_after(value))
        .map(str::to_owned);
    let message = std::io::read_to_string(response.take_body())
        .ok()
        .map(|body| extract_upload_service_error_message(&body))
        .filter(|message| !message.is_empty())
        .unwrap_or_else(|| "Upload service unavailable".into());
    BlossomError::ServiceUnavailable {
        message,
        retry_after,
    }
}

fn should_record_upload_service_transcode_failure(
    current_status: Option<TranscodeStatus>,
    incoming_error_code: Option<&str>,
) -> bool {
    // Never stomp a derivative that is already Complete, and never interrupt one
    // that is currently Processing — the in-flight run's webhook is authoritative.
    incoming_error_code.is_some()
        && !matches!(
            current_status,
            Some(TranscodeStatus::Complete) | Some(TranscodeStatus::Processing)
        )
}

fn should_reset_transcode_failure_on_clean_upload(
    mime_type: &str,
    current_status: Option<TranscodeStatus>,
    observation: DerivativeObservation,
    incoming_error_code: Option<&str>,
) -> bool {
    observation == DerivativeObservation::Evaluated
        && incoming_error_code.is_none()
        && is_video_mime_type(mime_type)
        && matches!(current_status, None | Some(TranscodeStatus::Failed))
}

fn should_record_upload_service_transcript_failure(
    current_status: Option<TranscriptStatus>,
    incoming_error_code: Option<&str>,
) -> bool {
    // Never stomp a derivative that is already Complete, and never interrupt one
    // that is currently Processing — the in-flight run's webhook is authoritative.
    incoming_error_code.is_some()
        && !matches!(
            current_status,
            Some(TranscriptStatus::Complete) | Some(TranscriptStatus::Processing)
        )
}

fn should_reset_transcript_failure_on_clean_upload(
    mime_type: &str,
    current_status: Option<TranscriptStatus>,
    observation: DerivativeObservation,
    incoming_error_code: Option<&str>,
) -> bool {
    observation == DerivativeObservation::Evaluated
        && incoming_error_code.is_none()
        && is_transcribable_mime_type(mime_type)
        && matches!(current_status, None | Some(TranscriptStatus::Failed))
}

fn publish_upload_service_upload(
    auth: crate::blossom::BlossomAuthEvent,
    base_url: String,
    upload: UploadServicePublishedUpload,
    encoding_requested: bool,
) -> Result<Response> {
    camera_proof::note(
        &upload.sha256,
        &upload.content_type,
        camera_proof::Route::ResumableComplete,
    );
    publish_upload_service_upload_with_policy(
        auth,
        base_url,
        upload,
        UploadServiceRoute::ResumableComplete,
        encoding_requested,
    )
}

#[derive(Clone, Copy)]
enum UploadServiceRoute {
    ResumableComplete,
    DirectPut { preserve_inline_dedupe: bool },
}

fn publish_upload_service_upload_with_policy(
    auth: crate::blossom::BlossomAuthEvent,
    base_url: String,
    upload: UploadServicePublishedUpload,
    route: UploadServiceRoute,
    encoding_requested: bool,
) -> Result<Response> {
    let hash = upload.sha256;
    let size = upload.size;
    let content_type = upload.content_type;
    let thumbnail_url = upload.thumbnail_url;
    let dim = upload.dim;
    let storage_generation = upload.storage_generation;

    // Last check before refs and derivative work. A completion that carried no
    // hash reaches here without the pre-proxy check if no session hash was recorded.
    let existing_metadata = require_upload_eligible(&hash, &auth.pubkey)?;
    // Direct video PUTs also use the upload service. Only the compiler's
    // resumable completion flow can opt out of automatic transcription.
    let from_compiler = matches!(route, UploadServiceRoute::ResumableComplete)
        && compiler_output::is_signed_for(&auth, &hash);

    let auth_event_json = serde_json::to_string(&auth).unwrap_or_default();

    let transcode_error_code = upload.transcode_error_code.clone();
    let transcode_error_message = upload.transcode_error_message.clone();
    let transcode_terminal = upload.transcode_terminal;
    let transcript_error_code = upload.transcript_error_code.clone();
    let transcript_error_message = upload.transcript_error_message.clone();
    let transcript_terminal = upload.transcript_terminal;
    let has_transcode_error = transcode_error_code.is_some();
    let has_transcript_error = transcript_error_code.is_some();
    let derivative_failure_recorded_at: Option<String> =
        if has_transcode_error || has_transcript_error {
            Some(current_timestamp())
        } else {
            None
        };

    // Reuse the authoritative metadata read from the eligibility check.
    if let Some(mut metadata) = existing_metadata {
        let _origin_cap = crate::kv_origin::scope_request_cap(
            crate::kv_origin::DUPLICATE_UPLOAD_MAX_ORIGIN_REQUESTS,
        );
        if !encoding_requested && metadata.video_encoding_allowed {
            metadata = crate::metadata::restrict_video_encoding(&hash)?;
        }

        let _ = add_to_user_list(&auth.pubkey, &hash);
        let _ = add_to_blob_refs(&hash, &auth.pubkey);

        // Newly proxied small requests retain inline dedupe semantics. Do not
        // insert a stale full metadata snapshot over a concurrent deletion.
        if let UploadServiceRoute::DirectPut {
            preserve_inline_dedupe: true,
        } = route
        {
            eagerly_trigger_transcription_if_needed(
                &hash,
                &auth.pubkey,
                &metadata.mime_type,
                metadata.transcript_status,
            );
            let mut response = json_response(StatusCode::OK, &metadata.to_descriptor(&base_url));
            add_cors_headers(&mut response);
            return Ok(response);
        }
        if thumbnail_url.is_some() && metadata.thumbnail.is_none() {
            metadata.thumbnail = thumbnail_url.clone();
        }
        // Even for dedupe, update dim if we got it and it wasn't set before
        if dim.is_some() && metadata.dim.is_none() {
            metadata.dim = dim.clone();
        }
        if storage_generation.is_some() && metadata.verified_gcs_generation.is_none() {
            metadata.verified_gcs_generation = storage_generation.clone();
        }
        let observed_transcode_status = metadata.transcode_status;
        let observed_transcode_generation = metadata.transcode_generation;
        let mut transcode_overlay_sync: Option<crate::metadata::UploadTranscodeSync> = None;
        if should_record_upload_service_transcode_failure(
            metadata.transcode_status,
            transcode_error_code.as_deref(),
        ) {
            let error_code = transcode_error_code.as_ref().unwrap();
            metadata.transcode_status = Some(TranscodeStatus::Failed);
            metadata.transcode_error_code = Some(error_code.clone());
            metadata.transcode_error_message = transcode_error_message.clone();
            metadata.transcode_last_attempt_at = derivative_failure_recorded_at.clone();
            metadata.transcode_retry_after = None;
            metadata.transcode_attempt_count = metadata.transcode_attempt_count.max(1);
            // A previously recorded terminal verdict (e.g. from the transcoder
            // webhook) stays terminal — a reupload of the same bytes is not
            // evidence that the media became transcodable.
            metadata.transcode_terminal = metadata.transcode_terminal || transcode_terminal;
            transcode_overlay_sync = Some(crate::metadata::UploadTranscodeSync::RecordFailure {
                error_code: error_code.clone(),
                error_message: transcode_error_message.clone(),
                last_attempt_at: derivative_failure_recorded_at.clone(),
                terminal: transcode_terminal,
            });
        } else if metadata.allows_video_encoding() && should_reset_transcode_failure_on_clean_upload(
            &metadata.mime_type,
            metadata.transcode_status,
            upload.transcode_observation,
            transcode_error_code.as_deref(),
        ) {
            metadata.transcode_status = Some(TranscodeStatus::Pending);
            metadata.transcode_error_code = None;
            metadata.transcode_error_message = None;
            metadata.transcode_last_attempt_at = None;
            metadata.transcode_retry_after = None;
            metadata.transcode_attempt_count = 0;
            metadata.transcode_terminal = false;
            transcode_overlay_sync = Some(crate::metadata::UploadTranscodeSync::ResetPending);
        }
        let observed_transcript_status = metadata.transcript_status;
        let mut transcript_intent = crate::metadata::WholeRecordTranscriptIntent::PreserveLive;
        if should_record_upload_service_transcript_failure(
            metadata.transcript_status,
            transcript_error_code.as_deref(),
        ) {
            let error_code = transcript_error_code.as_ref().unwrap();
            metadata.transcript_status = Some(TranscriptStatus::Failed);
            metadata.transcript_error_code = Some(error_code.clone());
            metadata.transcript_error_message = transcript_error_message.clone();
            metadata.transcript_last_attempt_at = derivative_failure_recorded_at.clone();
            metadata.transcript_retry_after = None;
            metadata.transcript_attempt_count = metadata.transcript_attempt_count.max(1);
            // See transcode note above: an existing terminal verdict is sticky.
            metadata.transcript_terminal = metadata.transcript_terminal || transcript_terminal;
            transcript_intent = crate::metadata::WholeRecordTranscriptIntent::RecordUploadFailure;
        } else if should_reset_transcript_failure_on_clean_upload(
            &metadata.mime_type,
            metadata.transcript_status,
            upload.transcript_observation,
            transcript_error_code.as_deref(),
        ) {
            metadata.transcript_status = Some(TranscriptStatus::Pending);
            metadata.transcript_error_code = None;
            metadata.transcript_error_message = None;
            metadata.transcript_last_attempt_at = None;
            metadata.transcript_retry_after = None;
            metadata.transcript_attempt_count = 0;
            metadata.transcript_terminal = false;
            if upload_clean_transcript_reset_permission(observed_transcript_status, true) {
                transcript_intent =
                    crate::metadata::WholeRecordTranscriptIntent::ResetFailedToPending;
            }
        }
        if !from_compiler && compiler_output::needs_no_transcript(&metadata) {
            // Someone else has this compilation too, so it now gets a transcript.
            metadata.transcript_status = Some(TranscriptStatus::Pending);
        }
        if let Some(sync) = transcode_overlay_sync {
            crate::metadata::sync_upload_transcode_state(
                &hash,
                observed_transcode_status,
                observed_transcode_generation,
                sync,
                transcript_intent,
                &mut metadata,
            )?;
        } else {
            metadata = crate::metadata::put_blob_metadata_for_upload_returning(
                &metadata,
                transcript_intent,
            )?;
        }
        if !from_compiler {
            eagerly_trigger_transcription_if_needed(
                &hash,
                &auth.pubkey,
                &metadata.mime_type,
                metadata.transcript_status,
            );
        }
        let descriptor = metadata.to_descriptor(&base_url);
        let mut resp = json_response(StatusCode::OK, &descriptor);
        add_cors_headers(&mut resp);
        return Ok(resp);
    }

    let metadata = BlobMetadata {
        archive_storage: None,
        verified_gcs_generation: storage_generation,
        video_encoding_allowed: encoding_requested && is_video_mime_type(&content_type),
        sha256: hash.clone(),
        size,
        mime_type: content_type.clone(),
        uploaded: current_timestamp(),
        owner: auth.pubkey.clone(),
        status: BlobStatus::Pending,
        owner_private: false,
        quarantine_hold_ids: Vec::new(),
        thumbnail: thumbnail_url,
        moderation: None,
        transcode_status: if is_video_mime_type(&content_type) {
            if transcode_error_code.is_some() {
                Some(TranscodeStatus::Failed)
            } else {
                Some(TranscodeStatus::Pending)
            }
        } else {
            None
        },
        transcode_error_code,
        transcode_error_message,
        transcode_last_attempt_at: derivative_failure_recorded_at.clone(),
        transcode_retry_after: None,
        transcode_attempt_count: if is_video_mime_type(&content_type) && has_transcode_error {
            1
        } else {
            0
        },
        transcode_terminal,
        transcode_generation: None,
        dim: dim.clone(),
        transcript_status: if is_transcribable_mime_type(&content_type) && !from_compiler {
            if transcript_error_code.is_some() {
                Some(TranscriptStatus::Failed)
            } else {
                Some(TranscriptStatus::Pending)
            }
        } else {
            None
        },
        transcript_error_code,
        transcript_error_message,
        transcript_last_attempt_at: derivative_failure_recorded_at,
        transcript_retry_after: None,
        transcript_attempt_count: if is_transcribable_mime_type(&content_type)
            && has_transcript_error
        {
            1
        } else {
            0
        },
        transcript_terminal,
        transcript_generation: None,
        transcript_dispatch_claim_id: None,
        transcript_compensated_claim_id: None,
        transcript_last_non_authoritative_generation: None,
    };

    put_blob_metadata(&metadata)?;
    add_to_user_list(&auth.pubkey, &hash)?;
    let _ = add_to_blob_refs(&hash, &auth.pubkey);
    let _ = put_auth_event(&hash, "upload", &auth_event_json);

    let meta_json = serde_json::to_string(&metadata).ok();
    write_audit_log(
        &hash,
        "upload",
        &auth.pubkey,
        Some(&auth_event_json),
        meta_json.as_deref(),
        None,
    );

    let _ = update_stats_on_add(&metadata);
    let _ = add_to_recent_index(&hash);
    if let Ok(is_new) = add_to_user_index(&auth.pubkey) {
        if is_new {
            let _ = crate::metadata::increment_unique_uploaders();
        }
    }

    if is_video_mime_type(&content_type) {
        trigger_moderation_scan(&hash, &auth.pubkey);
    }
    if !from_compiler {
        eagerly_trigger_transcription_if_needed(
            &hash,
            &auth.pubkey,
            &content_type,
            metadata.transcript_status,
        );
    }

    let descriptor = metadata.to_descriptor(&base_url);
    let new_blob_status = match route {
        UploadServiceRoute::ResumableComplete => StatusCode::OK,
        UploadServiceRoute::DirectPut { .. } => StatusCode::CREATED,
    };
    let mut resp = json_response(new_blob_status, &descriptor);
    add_cors_headers(&mut resp);

    Ok(resp)
}

fn is_valid_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// An account under erasure takes no new uploads, mirrors, or deletes, so the vanish stays
/// the only writer to its blob list and refs (issue #427). Checked after auth and before
/// any write. An upload admitted before the marker still lists its blob when it finishes,
/// and the vanish erases it.
fn refuse_write_during_vanish(account: &str, action: &str) -> Result<()> {
    if crate::metadata::is_vanish_in_progress(account)? {
        eprintln!(
            "[VANISH-REFUSED] action={} reason=vanish_in_progress at={}",
            action,
            current_timestamp()
        );
        return Err(BlossomError::Forbidden(
            "Account deletion is in progress".into(),
        ));
    }
    Ok(())
}

/// A session opened before the uploader's erasure started may still complete, so its blob
/// is listed and erased. Once the drain has elapsed, any session must be newer than the
/// erasure (for example one opened directly at the upload service), so the completion is
/// refused before it reaches the upload service and the vanish stays the only list writer.
fn refuse_completion_after_vanish_drain(uploader: &str) -> Result<()> {
    let marker = crate::metadata::vanish_marker(uploader)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or_default();
    if crate::metadata::vanish_upload_drain_elapsed(marker, now) {
        eprintln!(
            "[UPLOAD-REFUSED] reason=vanish_upload_drain_elapsed at={}",
            current_timestamp()
        );
        return Err(BlossomError::Forbidden(
            "Account deletion is in progress".into(),
        ));
    }
    Ok(())
}

/// Refuse an upload whose bytes match media we hide, before any session, ref,
/// user-list entry, or derivative work exists. Banned, held, legal-hold, and
/// non-owner restricted media share one refusal so the reason never leaks.
/// Every refusal is logged so repeat re-uploads of hidden media are visible.
fn require_upload_eligible(hash: &str, uploader: &str) -> Result<Option<BlobMetadata>> {
    use blossom_core::upload_eligibility::existing_blob_upload_eligibility;
    let hash = hash.to_ascii_lowercase();
    let tombstoned = get_tombstone(&hash)?.is_some();
    let (metadata, quarantined) =
        crate::metadata::get_blob_metadata_uncached_with_hold_state(&hash)?;
    let outcome =
        existing_blob_upload_eligibility(metadata.as_ref(), tombstoned, quarantined, uploader);
    upload_eligibility_result(&hash, uploader, outcome)?;
    Ok(metadata)
}

/// Judge a record that appeared after `require_upload_eligible` by the same
/// rules before an upload reuses it.
fn require_published_record_eligible(
    hash: &str,
    uploader: &str,
    published: BlobMetadata,
) -> Result<BlobMetadata> {
    use blossom_core::upload_eligibility::{existing_blob_upload_eligibility, UploadEligibility};
    let hash = hash.to_ascii_lowercase();
    // Tombstones, quarantine holds, and this edge's copy of the record.
    let current = require_upload_eligible(&hash, uploader)?;
    // Publication may have read the record at the KV origin, newer than this
    // edge's copy, so the published record must allow the upload as well.
    let outcome = existing_blob_upload_eligibility(Some(&published), false, false, uploader);
    upload_eligibility_result(&hash, uploader, outcome)?;
    if let Some(metadata) = current {
        return Ok(metadata);
    }
    // This edge has no record although publication just found one: it has not
    // arrived yet, or it changed or was erased since. Every state read now at
    // the KV origin and this edge must allow the upload too; a fence refuses.
    let mut freshest = None;
    for observed in crate::metadata::observed_blob_metadata(&hash)? {
        let outcome = match &observed {
            Some(record) => existing_blob_upload_eligibility(Some(record), false, false, uploader),
            None => UploadEligibility::Deleted,
        };
        upload_eligibility_result(&hash, uploader, outcome)?;
        if freshest.is_none() {
            freshest = observed;
        }
    }
    Ok(freshest.unwrap_or(published))
}

fn upload_eligibility_result(
    hash: &str,
    uploader: &str,
    outcome: blossom_core::upload_eligibility::UploadEligibility,
) -> Result<()> {
    use blossom_core::upload_eligibility::{UploadEligibility, DELETED_MESSAGE, REFUSED_MESSAGE};
    let message = match outcome {
        UploadEligibility::Allowed => return Ok(()),
        UploadEligibility::Refused => REFUSED_MESSAGE,
        UploadEligibility::Deleted => DELETED_MESSAGE,
    };
    eprintln!(
        "[UPLOAD-REFUSED] hash={} uploader={} outcome={:?} at={}",
        hash,
        uploader,
        outcome,
        current_timestamp()
    );
    Err(BlossomError::Forbidden(message.into()))
}

fn b2_resumable_duplicate_metadata(hash: &str) -> Result<Option<BlobMetadata>> {
    let Some(metadata) = get_blob_metadata_uncached(hash)? else {
        return Ok(None);
    };
    if metadata.sha256 != hash
        || metadata.access_for(None, false) != BlobAccess::Allowed
        || should_hide_direct_blob(hash, false)?
        || get_tombstone(hash)?.is_some()
        || !crate::metadata::blob_uploaders_allow_dedup(&metadata)?
    {
        return Ok(None);
    }
    Ok(Some(metadata))
}

fn resumable_duplicate(
    hash: &str,
    base_url: &str,
    uploader: &str,
) -> Result<Option<serde_json::Value>> {
    let hash = hash.to_ascii_lowercase();
    let policy = storage::media_read_policy()?;
    let metadata = if policy.primary == StorageProvider::B2 {
        match b2_resumable_duplicate_metadata(&hash) {
            Ok(Some(_)) => {}
            Ok(None) => return Ok(None),
            Err(error) => {
                eprintln!("[UPLOAD-INIT] b2 duplicate metadata check failed for {hash}: {error}");
                return Ok(None);
            }
        }
        let probe = storage::blob_exists_for_upload(&hash, policy);
        let _ = require_upload_eligible(&hash, uploader)?;
        if matches!(probe, Ok(false)) {
            return Ok(None);
        }
        // The probe can outlive a hold or erasure mutation. Re-read policy
        // before returning its result.
        let metadata = match b2_resumable_duplicate_metadata(&hash) {
            Ok(Some(metadata)) => metadata,
            Ok(None) => return Ok(None),
            Err(error) => {
                eprintln!(
                    "[UPLOAD-INIT] b2 duplicate metadata re-read failed for {hash}: {error}"
                );
                probe?;
                return Ok(None);
            }
        };
        probe?;
        Some(metadata)
    } else {
        if !storage::blob_exists_for_upload(&hash, policy)? {
            return Ok(None);
        }
        require_upload_eligible(&hash, uploader)?;
        get_blob_metadata(&hash)?
    };
    let payload = if let Some(metadata) = metadata {
        // This upload stops here, so nothing later would start the transcript
        // its uploader expects if the compiler registered the bytes without one.
        if !compiler_output::is_compiler(uploader)
            && compiler_output::needs_no_transcript(&metadata)
        {
            eagerly_trigger_transcription_if_needed(
                &hash,
                uploader,
                &metadata.mime_type,
                metadata.transcript_status,
            );
        }
        serde_json::json!({"error": "Blob already exists", "descriptor": metadata.to_descriptor(base_url)})
    } else {
        serde_json::json!({"error": "Blob already exists", "sha256": hash})
    };
    Ok(Some(payload))
}

fn handle_upload_init(mut req: Request, record: &mut UploadLogRecord) -> Result<Response> {
    let auth = validate_auth(&req, AuthAction::Upload)?;
    refuse_write_during_vanish(&auth.pubkey, "upload_init")?;
    if !upload_encoding_requested(&req)? {
        return Err(BlossomError::BadRequest(
            "Copy-only uploads must use PUT /upload or PUT /mirror".into(),
        ));
    }
    let auth_header = extract_authorization_header(&req)?;
    let base_url = get_base_url(&req);
    let control_host = get_public_host(&req).unwrap_or_else(|| "media.divine.video".into());
    let body = req.take_body().into_string();
    if body.is_empty() {
        return Err(BlossomError::BadRequest("Request body required".into()));
    }

    let init_request: ResumableUploadInitRequest = serde_json::from_str(&body)
        .map_err(|e| BlossomError::BadRequest(format!("Invalid JSON: {}", e)))?;

    // Overwrite the header-derived values: on this route the request body is a
    // small JSON control message, so its own Content-Length says nothing useful.
    // The declared upload size is what makes init lines comparable to direct_put.
    record.content_length = Some(init_request.size);
    record.content_type = Some(init_request.content_type.clone());

    if init_request.size == 0 {
        return Err(BlossomError::BadRequest(
            "Upload size must be greater than zero".into(),
        ));
    }
    if init_request.size > MAX_UPLOAD_SIZE {
        return Err(BlossomError::BadRequest(format!(
            "File too large. Maximum size is {} bytes",
            MAX_UPLOAD_SIZE
        )));
    }
    if init_request.sha256.len() != 64
        || !init_request
            .sha256
            .chars()
            .all(|character| character.is_ascii_hexdigit())
    {
        return Err(BlossomError::BadRequest(
            "sha256 must be a 64-character hexadecimal string".into(),
        ));
    }
    if init_request.content_type.trim().is_empty() {
        return Err(BlossomError::BadRequest("Content type is required".into()));
    }

    if let Some(expected_hash) = auth.get_hash() {
        if expected_hash.to_lowercase() != init_request.sha256.to_lowercase() {
            return Err(BlossomError::AuthInvalid(
                "Hash in auth event doesn't match init request".into(),
            ));
        }
    }

    let _ = require_upload_eligible(&init_request.sha256, &auth.pubkey)?;

    if let Some(payload) = resumable_duplicate(&init_request.sha256, &base_url, &auth.pubkey)? {
        let mut resp = json_response(StatusCode::CONFLICT, &payload);
        add_upload_capability_headers(&mut resp, &control_host);
        add_cors_headers(&mut resp);
        return Ok(resp);
    }

    let mut proxy_req = Request::new(
        fastly::http::Method::POST,
        format!("https://{}/upload/init", UPLOAD_SERVICE_HOST),
    );
    proxy_req.set_header("Host", UPLOAD_SERVICE_HOST);
    proxy_req.set_header(header::AUTHORIZATION, &auth_header);
    proxy_req.set_header(header::CONTENT_TYPE, "application/json");
    proxy_req.set_header(header::CONTENT_LENGTH, body.len().to_string());
    proxy_req.set_header(upload_log::CORRELATION_HEADER, &record.req_id);
    proxy_req.set_body(body);

    let mut proxy_resp = send_to_upload_service(proxy_req, record)?;
    if !proxy_resp.get_status().is_success() {
        let status = proxy_resp.get_status();
        let body = proxy_resp.take_body().into_string();
        return Err(map_upload_service_error(status, &body));
    }

    let response_body = proxy_resp.take_body().into_string();
    let init_response: ResumableUploadInitResponse =
        serde_json::from_str(&response_body).map_err(|e| {
            BlossomError::Internal(format!("Invalid upload service init response: {}", e))
        })?;

    crate::metadata::put_resumable_session_hash(&init_response.upload_id, &init_request.sha256)?;

    let mut resp = json_response(StatusCode::OK, &init_response);
    add_upload_capability_headers(&mut resp, &control_host);
    add_cors_headers(&mut resp);
    Ok(resp)
}

fn upload_from_resumable_completion(
    response: ResumableUploadCompleteResponse,
) -> UploadServicePublishedUpload {
    UploadServicePublishedUpload {
        sha256: response.sha256,
        size: response.size,
        content_type: response.content_type,
        thumbnail_url: response.thumbnail_url,
        dim: response.dim,
        storage_generation: response
            .storage_generation
            .filter(|value| blossom_core::canary::is_valid_gcs_generation(value)),
        // TODO(#151): resumable completion does not probe/classify invalid media
        // yet, so derivative observations and failure fields are unavailable.
        transcode_observation: DerivativeObservation::Unavailable,
        transcode_error_code: None,
        transcode_error_message: None,
        transcode_terminal: false,
        transcript_observation: DerivativeObservation::Unavailable,
        transcript_error_code: None,
        transcript_error_message: None,
        transcript_terminal: false,
    }
}

fn handle_upload_complete(
    mut req: Request,
    path: &str,
    record: &mut UploadLogRecord,
) -> Result<Response> {
    let auth = validate_auth(&req, AuthAction::Upload)?;
    refuse_completion_after_vanish_drain(&auth.pubkey)?;
    let encoding_requested = upload_encoding_requested(&req)?;
    let auth_header = extract_authorization_header(&req)?;
    let base_url = get_base_url(&req);
    let upload_id = path
        .strip_prefix("/upload/")
        .and_then(|suffix| suffix.strip_suffix("/complete"))
        .ok_or_else(|| BlossomError::BadRequest("Invalid upload complete path".into()))?;
    if !crate::metadata::is_valid_resumable_session_id(upload_id) {
        return Err(BlossomError::BadRequest("Invalid upload ID".into()));
    }
    let request_body = req.take_body().into_string();
    let expected_request_hash =
        parse_resumable_complete_request_body(&request_body).map_err(BlossomError::BadRequest)?;

    if let Some(ref request_hash) = expected_request_hash {
        if !is_valid_sha256_hex(request_hash) {
            return Err(BlossomError::BadRequest(
                "Invalid sha256 in completion request".into(),
            ));
        }
    }

    if let Some(expected_hash) = auth.get_hash() {
        if !is_valid_sha256_hex(expected_hash) {
            return Err(BlossomError::AuthInvalid(
                "Invalid hash tag in auth event".into(),
            ));
        }
        if let Some(ref request_hash) = expected_request_hash {
            if expected_hash.to_lowercase() != request_hash.to_lowercase() {
                return Err(BlossomError::AuthInvalid(
                    "Hash in auth event doesn't match completion request".into(),
                ));
            }
        }
    }

    // The upload service finalizes the object and starts derivative work on
    // completion, so refuse before proxying whenever the hash is known (from
    // the request, the auth tag, or the hash recorded at init). Media can be
    // hidden after init, so this repeats the init decision.
    let session_hash = crate::metadata::get_resumable_session_hash(upload_id)?;
    if let (Some(ref recorded), Some(supplied)) = (
        &session_hash,
        expected_request_hash.as_deref().or_else(|| auth.get_hash()),
    ) {
        if !recorded.eq_ignore_ascii_case(supplied) {
            return Err(BlossomError::Conflict(
                "Completion request hash did not match upload session".into(),
            ));
        }
    }
    if let Some(known_hash) = expected_request_hash
        .as_deref()
        .or_else(|| auth.get_hash())
        .or(session_hash.as_deref())
    {
        let _ = require_upload_eligible(known_hash, &auth.pubkey)?;
    }

    let mut proxy_req = Request::new(
        fastly::http::Method::POST,
        format!(
            "https://{}/upload/{}/complete",
            UPLOAD_SERVICE_HOST, upload_id
        ),
    );
    proxy_req.set_header("Host", UPLOAD_SERVICE_HOST);
    proxy_req.set_header(header::AUTHORIZATION, &auth_header);
    if !encoding_requested {
        proxy_req.set_header("X-Divine-Video-Processing", "copy-only");
    }

    proxy_req.set_header(upload_log::CORRELATION_HEADER, &record.req_id);
    if expected_request_hash.is_some() {
        proxy_req.set_header(header::CONTENT_TYPE, "application/json");
        proxy_req.set_header(header::CONTENT_LENGTH, request_body.len().to_string());
        proxy_req.set_body(request_body);
    }

    let mut proxy_resp = send_to_upload_service(proxy_req, record)?;
    if !proxy_resp.get_status().is_success() {
        return Err(map_upload_service_error_with_retry_after(proxy_resp));
    }

    let response_body = proxy_resp.take_body().into_string();
    let complete_response: ResumableUploadCompleteResponse = serde_json::from_str(&response_body)
        .map_err(|e| {
        BlossomError::Internal(format!("Invalid upload service completion response: {}", e))
    })?;

    if let Some(ref request_hash) = expected_request_hash {
        if request_hash.to_lowercase() != complete_response.sha256.to_lowercase() {
            return Err(BlossomError::Conflict(
                "Completion response hash did not match requested hash".into(),
            ));
        }
    }

    // The request body is a small control message; log the completed upload's
    // declared media size and type so completion rows match init rows.
    record.content_length = Some(complete_response.size);
    record.content_type = Some(complete_response.content_type.clone());

    publish_upload_service_upload(
        auth,
        base_url,
        upload_from_resumable_completion(complete_response),
        encoding_requested,
    )
}

/// Per-pubkey and per-IP fixed-window throttle for the transcription proxy.
///
/// Returns `Some(429)` when either limit is exceeded, `None` to let the request
/// through. Best-effort: if the KV store is unavailable the request is allowed
/// — the transcoder's in-flight semaphore is the hard backstop. The per-pubkey
/// charge is applied only after the event validates against the transcription
/// authorization contract (`validate_transcribe_event`), so a forged or
/// replayed token can't burn a victim's budget; the upload service still does
/// full validation downstream.
fn enforce_transcribe_rate_limit(req: &Request, auth_header: &str) -> Option<Response> {
    let store = KVStore::open("blossom_metadata").ok().flatten()?;
    let counter = rate_limit::KvCounterStore(&store);
    let now = unix_timestamp_secs();

    // IP first: always trustworthy (it's the connection source) and cheap, so a
    // flood is throttled before we spend a signature verification on the
    // forgeable pubkey below.
    if let Some(ip) = req.get_client_ip_addr().map(|ip| ip.to_string()) {
        let cfg = rate_limit::RateLimit::new(rate_limit::IP_LIMIT, rate_limit::IP_WINDOW_SECS);
        if let Some(retry_after) = rate_limit::enforce(&counter, "ip", &ip, cfg, now) {
            return Some(too_many_requests(retry_after));
        }
    }

    // Pubkey only after the event satisfies the transcription authorization
    // contract (kind 24242, exact `t=media`, required unexpired expiration,
    // Divine-scoped `server` tag, valid signature) — the same contract the
    // upload service enforces. Charging an event it would reject burns a
    // signer's budget on a doomed request, and a signature-only check would
    // even let a replayed `t=get` token charge a victim. `parse_auth_header`
    // decodes attacker-controlled JSON, so the pubkey is untrusted until then.
    if let Some(pubkey) = crate::viewer_auth::transcribe_charge_pubkey(auth_header, now) {
        let cfg =
            rate_limit::RateLimit::new(rate_limit::PUBKEY_LIMIT, rate_limit::PUBKEY_WINDOW_SECS);
        if let Some(retry_after) = rate_limit::enforce(&counter, "pk", &pubkey, cfg, now) {
            return Some(too_many_requests(retry_after));
        }
    }

    None
}

fn too_many_requests(retry_after_secs: u64) -> Response {
    let mut resp = Response::from_status(StatusCode::TOO_MANY_REQUESTS)
        .with_header(header::RETRY_AFTER, retry_after_secs.to_string())
        .with_header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .with_body("Rate limit exceeded for transcription. Try again shortly.\n");
    add_cors_headers(&mut resp);
    resp
}

/// POST /transcribe — thin forward to the upload service's authenticated
/// transcription proxy (`upload.divine.video/transcribe`), which validates the
/// Blossom auth and calls the transcoder. The mobile editor only addresses this
/// edge host, so transcription has to enter here.
///
/// The body (audio) is streamed straight through — Fastly Compute has a ~5 MB
/// WASM memory limit, so we never buffer it. Auth is passed through unchanged;
/// the upload service is the authority that validates it (`t=media`). A
/// per-pubkey and per-IP fixed-window rate limit is applied here first, since
/// the edge sees the request before the expensive transcoder work begins.
fn handle_transcribe_proxy(mut req: Request) -> Result<Response> {
    let auth_header = extract_authorization_header(&req)?;

    if let Some(limited) = enforce_transcribe_rate_limit(&req, &auth_header) {
        return Ok(limited);
    }

    let content_type = req
        .get_header(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("audio/wav")
        .to_string();
    let query = req.get_query_str().map(str::to_string);
    let body = req.take_body();

    let mut url = format!("https://{}/transcribe", UPLOAD_SERVICE_HOST);
    if let Some(query) = query.filter(|q| !q.is_empty()) {
        url.push('?');
        url.push_str(&query);
    }

    let mut proxy_req = Request::new(Method::POST, &url);
    proxy_req.set_header("Host", UPLOAD_SERVICE_HOST);
    proxy_req.set_header(header::AUTHORIZATION, &auth_header);
    proxy_req.set_header(header::CONTENT_TYPE, &content_type);
    proxy_req.set_body(body);

    let mut proxy_resp = proxy_req
        .send(UPLOAD_SERVICE_BACKEND)
        .map_err(|e| BlossomError::Internal(format!("Failed to proxy transcription: {}", e)))?;

    // Return the upstream response as-is — its status and every header
    // (Content-Type, and a future 429's `Retry-After`) — then add CORS.
    // Reconstructing the response would silently drop those headers.
    add_cors_headers(&mut proxy_resp);
    Ok(proxy_resp)
}

/// Handle large uploads by proxying to the upload service
/// Fastly Compute has WASM memory limits (~5MB), so large files must be proxied
fn handle_upload_service_proxy(
    mut req: Request,
    auth: crate::blossom::BlossomAuthEvent,
    content_type: String,
    content_length: u64,
    base_url: String,
    record: &mut UploadLogRecord,
    expected_hash: Option<&str>,
) -> Result<Response> {
    let encoding_requested = upload_encoding_requested(&req)?;
    let auth_header = extract_authorization_header(&req)?;

    if expected_hash.is_none() {
        if let Some(auth_hash) = auth.get_hash() {
            if !is_valid_sha256_hex(auth_hash) {
                return Err(BlossomError::AuthInvalid(
                    "Invalid hash tag in auth event".into(),
                ));
            }
            let _ = require_upload_eligible(auth_hash, &auth.pubkey)?;
        }
    }

    // Get the body to forward
    let body = req.take_body();

    // Build request to the upload service.
    let mut proxy_req = Request::new(
        fastly::http::Method::PUT,
        format!("https://{}/upload", UPLOAD_SERVICE_HOST),
    );
    proxy_req.set_header("Host", UPLOAD_SERVICE_HOST);
    proxy_req.set_header(header::AUTHORIZATION, &auth_header);
    if !encoding_requested {
        proxy_req.set_header("X-Divine-Video-Processing", "copy-only");
    }

    proxy_req.set_header(header::CONTENT_TYPE, &content_type);
    proxy_req.set_header(header::CONTENT_LENGTH, content_length.to_string());
    proxy_req.set_header(upload_log::CORRELATION_HEADER, &record.req_id);
    proxy_req.set_body(body);
    record.proxied_body = true;

    let mut proxy_resp = send_to_upload_service(proxy_req, record)?;

    if !proxy_resp.get_status().is_success() {
        return Err(map_upload_service_error_with_retry_after(proxy_resp));
    }

    // Parse Cloud Run response to get the hash
    let resp_body = proxy_resp.take_body().into_string();
    let cloud_run_resp: serde_json::Value = serde_json::from_str(&resp_body)
        .map_err(|e| BlossomError::Internal(format!("Invalid Cloud Run response: {}", e)))?;
    let upload = parse_upload_service_response(&cloud_run_resp, &content_type, content_length)?;

    if expected_hash.is_some_and(|expected| expected != upload.sha256) {
        return Err(BlossomError::StorageError(
            "Upload service returned a different content hash".into(),
        ));
    }
    camera_proof::note(
        &upload.sha256,
        &content_type,
        camera_proof::Route::DirectPut,
    );
    publish_upload_service_upload_with_policy(
        auth,
        base_url,
        upload,
        UploadServiceRoute::DirectPut {
            preserve_inline_dedupe: expected_hash.is_some(),
        },
        encoding_requested,
    )
}

/// HEAD /upload - BUD-06 upload pre-validation
/// Clients can send X-SHA-256, X-Content-Length, X-Content-Type headers
/// to check if an upload would be accepted before sending the full file
fn handle_upload_requirements(req: Request) -> Result<Response> {
    let control_host = upload_control_host(get_public_host(&req).as_deref());
    // Check for BUD-06 pre-validation headers
    let sha256 = req
        .get_header("X-SHA-256")
        .and_then(|h| h.to_str().ok())
        .map(|s| s.to_string());
    let content_length: Option<u64> = req
        .get_header("X-Content-Length")
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.parse().ok());
    let content_type = req
        .get_header("X-Content-Type")
        .and_then(|h| h.to_str().ok())
        .map(|s| s.to_string());

    // If pre-validation headers provided, validate them
    if sha256.is_some() || content_length.is_some() || content_type.is_some() {
        // Validate SHA-256 format (must be 64 hex chars)
        if let Some(ref hash) = sha256 {
            if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
                let mut resp = Response::from_status(StatusCode::BAD_REQUEST);
                resp.set_header(
                    "X-Reason",
                    "Invalid X-SHA-256 format (must be 64 hex characters)",
                );
                add_upload_capability_headers(&mut resp, &control_host);
                add_cors_headers(&mut resp);
                return Ok(resp);
            }
        }

        // Preflight validates the request only. Clients check whether the blob
        // exists with HEAD /<sha256>, which enforces visibility and holds.

        // Validate content length
        if let Some(size) = content_length {
            if size > MAX_UPLOAD_SIZE {
                let mut resp = Response::from_status(StatusCode::from_u16(413).unwrap());
                resp.set_header(
                    "X-Reason",
                    &format!("File too large. Maximum size is {} bytes", MAX_UPLOAD_SIZE),
                );
                add_upload_capability_headers(&mut resp, &control_host);
                add_cors_headers(&mut resp);
                return Ok(resp);
            }
            if size == 0 {
                let mut resp = Response::from_status(StatusCode::BAD_REQUEST);
                resp.set_header("X-Reason", "File cannot be empty");
                add_upload_capability_headers(&mut resp, &control_host);
                add_cors_headers(&mut resp);
                return Ok(resp);
            }
        }

        // Content type validation - we accept all types, so this always passes
        // If we wanted to restrict, we'd check content_type here

        // All validations passed
        let mut resp = Response::from_status(StatusCode::OK);
        resp.set_header("X-Reason", "Upload would be accepted");
        add_upload_capability_headers(&mut resp, &control_host);
        add_cors_headers(&mut resp);
        return Ok(resp);
    }

    // No pre-validation headers - return general requirements
    let requirements = UploadRequirements {
        max_size: Some(MAX_UPLOAD_SIZE),
        allowed_types: None, // Accept all types
        extensions: Some(vec![DIVINE_UPLOAD_EXTENSION_RESUMABLE.to_string()]),
        resumable_threshold_bytes: Some(RESUMABLE_UPLOAD_THRESHOLD_BYTES),
        direct_upload_max_bytes: Some(DIRECT_UPLOAD_MAX_BYTES),
    };

    let mut resp = json_response(StatusCode::OK, &requirements);
    add_upload_capability_headers(&mut resp, &control_host);
    add_cors_headers(&mut resp);

    Ok(resp)
}

/// Delete and verify the main GCS object plus every thumbnail, HLS, VTT, and prefix artifact.
fn local_derivative_cleanup_result(
    local_mode: bool,
    deterministic_failures: &[String],
) -> Option<Result<()>> {
    if !local_mode {
        return None;
    }
    Some(if deterministic_failures.is_empty() {
        Ok(())
    } else {
        Err(BlossomError::StorageError(format!(
            "{} required local derivative cleanup operation(s) failed: {}",
            deterministic_failures.len(),
            deterministic_failures.join("; ")
        )))
    })
}

pub(crate) fn delete_blob_gcs_artifacts(hash: &str) -> Result<()> {
    let paths = [
        format!("{}.jpg", hash),
        format!("{}/hls/master.m3u8", hash),
        format!("{}/hls/stream_720p.m3u8", hash),
        format!("{}/hls/stream_720p.ts", hash),
        format!("{}/hls/stream_480p.m3u8", hash),
        format!("{}/hls/stream_480p.ts", hash),
        format!("{}/hls/stream_720p.mp4", hash),
        format!("{}/hls/stream_480p.mp4", hash),
        format!("{}/vtt/main.vtt", hash),
    ];
    let mut deterministic_failures = Vec::new();
    for path in &paths {
        if let Err(error) = storage_delete(path) {
            deterministic_failures.push(format!("{}: {}", path, error));
        }
    }

    if let Some(result) =
        local_derivative_cleanup_result(crate::storage::is_local_mode(), &deterministic_failures)
    {
        return result;
    }

    match trigger_cloud_run_delete_blob(hash) {
        Ok(()) => Ok(()),
        Err(cloud_error) => {
            deterministic_failures.push(format!("prefix cleanup: {}", cloud_error));
            Err(BlossomError::StorageError(format!(
                "{} required derivative cleanup operation(s) failed: {}",
                deterministic_failures.len(),
                deterministic_failures.join("; ")
            )))
        }
    }
}

/// Delete all KV artifacts for a blob (refs, auth events, subtitle data).
/// Best-effort: logs errors but never fails.
fn delete_blob_kv_artifacts(hash: &str) {
    let _ = delete_blob_refs(hash);
    let _ = delete_auth_events(hash);
    let _ = delete_subtitle_data(hash);
}

/// DELETE /<sha256> - Preserve-first delete with ref unlinking for non-owners
fn handle_delete(req: Request, path: &str) -> Result<Response> {
    let hash = parse_hash_from_path(path)
        .ok_or_else(|| BlossomError::BadRequest("Invalid hash in path".into()))?;

    // Validate auth with hash check
    let auth = validate_auth(&req, AuthAction::Delete)?;
    validate_hash_match(&auth, &hash)?;
    // An erasing account's own delete or unlink would race the vanish's list overwrite
    // and leave an active blob it no longer references back in its list.
    refuse_write_during_vanish(&auth.pubkey, "delete")?;

    // Serialize auth event for provenance
    let auth_event_json = serde_json::to_string(&auth).unwrap_or_default();

    // Get metadata and refs
    let metadata =
        get_blob_metadata(&hash)?.ok_or_else(|| BlossomError::NotFound("Blob not found".into()))?;
    let meta_json = serde_json::to_string(&metadata).ok();
    let is_owner = metadata.owner.eq_ignore_ascii_case(&auth.pubkey);
    if !is_owner {
        let is_ref = get_blob_refs(&hash)?
            .iter()
            .any(|r| r.eq_ignore_ascii_case(&auth.pubkey));
        if !is_ref && !crate::metadata::can_retry_unlink(&hash, &auth.pubkey)? {
            return Err(BlossomError::Forbidden("You don't own this blob".into()));
        }
    }

    // Store provenance: signed delete auth event
    let _ = put_auth_event(&hash, "delete", &auth_event_json);

    // Write audit log before deletion
    write_audit_log(
        &hash,
        "delete",
        &auth.pubkey,
        Some(&auth_event_json),
        meta_json.as_deref(),
        None,
    );

    match plan_user_delete(is_owner) {
        DeletePlan::SoftDelete => {
            soft_delete_blob(&hash, &metadata, "Owner delete", false)?;
            eprintln!("[DELETE] Soft-deleted {} by owner {}", hash, auth.pubkey);
        }
        DeletePlan::UnlinkOnly => {
            crate::metadata::unlink_user_blob(&hash, &auth.pubkey)?;
            eprintln!("[DELETE] Unlinked ref {} from blob {}", auth.pubkey, hash);
        }
    }

    let mut resp = Response::from_status(StatusCode::OK);
    add_cors_headers(&mut resp);

    Ok(resp)
}

/// PUT /<sha256>/visibility - Hide a blob from everyone but its owner, or undo
/// that. Bytes and derivatives stay, and moderation decisions are never changed.
fn handle_set_visibility(mut req: Request, path: &str) -> Result<Response> {
    let hash = parse_visibility_path(path)
        .ok_or_else(|| BlossomError::BadRequest("Invalid hash in visibility path".into()))?;

    let auth = validate_auth(&req, AuthAction::Visibility)?;
    validate_visibility_token(&auth, &hash, unix_timestamp_secs())?;
    refuse_write_during_vanish(&auth.pubkey, "visibility")?;
    let requested = Visibility::from_request_body(&req.take_body().into_bytes())?;

    let tombstoned = get_tombstone(&hash)?.is_some();
    let (metadata, quarantined) =
        crate::metadata::get_blob_metadata_uncached_with_hold_state(&hash)?;
    let metadata = visibility_target(metadata.as_ref(), tombstoned, quarantined, &auth.pubkey)?;
    if requested.is_owner_private() {
        let uploaders = crate::metadata::get_blob_refs_authoritative(&hash)?;
        refuse_shared_upload(&metadata.owner, &uploaders)?;
    }

    write_audit_log(
        &hash,
        requested.audit_action(),
        &auth.pubkey,
        Some(&auth_event_without_signature(&auth)),
        serde_json::to_string(metadata).ok().as_deref(),
        None,
    );

    crate::metadata::set_owner_visibility(&hash, &auth.pubkey, requested)??;
    storage::purge_owner_visibility_cache(&hash).map_err(|error| {
        eprintln!(
            "[VISIBILITY] hash={hash} visibility={requested:?} cache eviction incomplete: {error}"
        );
        // The choice is stored, and repeating the request evicts again.
        BlossomError::ServiceUnavailable {
            message: "Visibility saved, but cached copies are not cleared yet; please retry".into(),
            retry_after: Some("5".into()),
        }
    })?;

    let mut resp = json_response(
        StatusCode::OK,
        &serde_json::json!({ "sha256": hash, "visibility": requested }),
    );
    add_cors_headers(&mut resp);
    Ok(resp)
}

/// A signed visibility event is a credential until it expires, so the audit
/// trail keeps what was authorized but not the signature that could replay it.
fn auth_event_without_signature(auth: &crate::blossom::BlossomAuthEvent) -> String {
    let mut event = serde_json::to_value(auth).unwrap_or_default();
    if let Some(fields) = event.as_object_mut() {
        fields.remove("sig");
    }
    event.to_string()
}

/// GET /{sha256}/provenance - Get cryptographic proof of upload authorization
fn handle_get_provenance(req: &Request, path: &str) -> Result<Response> {
    let hash = path
        .trim_start_matches('/')
        .strip_suffix("/provenance")
        .and_then(|h| {
            if h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit()) {
                Some(h.to_lowercase())
            } else {
                None
            }
        })
        .ok_or_else(|| BlossomError::BadRequest("Invalid hash in provenance path".into()))?;

    // Get current metadata if it exists
    let metadata = get_blob_metadata(&hash)?;
    // The proof names who posted the file, which its owner has now hidden.
    let owner_private = metadata.as_ref().filter(|m| m.owner_private);
    if let Some(metadata) = owner_private {
        let is_admin = admin::validate_bearer_token(req).is_ok();
        let (requester_pk, _) = media_viewer_context(req, "provenance")?;
        if metadata.access_for(requester_pk.as_deref(), is_admin) != BlobAccess::Allowed {
            return Err(BlossomError::NotFound("Blob not found".into()));
        }
    }

    let upload_auth = get_auth_event(&hash, "upload")?;
    let delete_auth = get_auth_event(&hash, "delete")?;

    // Get blob refs (all uploaders)
    let refs = get_blob_refs(&hash).unwrap_or_default();
    let owner = metadata.as_ref().map(|m| m.owner.as_str());

    let mut provenance = serde_json::json!({
        "sha256": hash,
        "owner": owner,
        "uploaders": refs,
    });

    if let Some(auth) = upload_auth {
        if let Ok(event) = serde_json::from_str::<serde_json::Value>(&auth) {
            provenance["upload_auth_event"] = event;
        }
    }
    if let Some(auth) = delete_auth {
        if let Ok(event) = serde_json::from_str::<serde_json::Value>(&auth) {
            provenance["delete_auth_event"] = event;
        }
    }

    // Check tombstone
    if let Ok(Some(tombstone)) = get_tombstone(&hash) {
        if let Ok(t) = serde_json::from_str::<serde_json::Value>(&tombstone) {
            provenance["tombstone"] = t;
        }
    }

    let mut resp = json_response(StatusCode::OK, &provenance);
    if owner_private.is_some() {
        add_private_cache_headers(&mut resp, &hash);
    } else {
        // The outer CDN stores this response, so a policy purge must reach it.
        resp.set_header("Surrogate-Key", &hash);
    }
    add_cors_headers(&mut resp);
    Ok(resp)
}

/// POST /admin/api/delete - Admin soft-delete with optional legal hold
fn handle_admin_force_delete(req: Request) -> Result<Response> {
    // Validate admin auth
    admin::validate_admin_auth(&req)?;

    // Parse request body
    let body = req.into_body_str();
    let request: serde_json::Value = serde_json::from_str(&body)
        .map_err(|e| BlossomError::BadRequest(format!("Invalid JSON: {}", e)))?;

    let hash = request["sha256"]
        .as_str()
        .ok_or_else(|| BlossomError::BadRequest("Missing 'sha256' field".into()))?
        .to_lowercase();

    let reason = request["reason"].as_str().unwrap_or("Admin force-delete");

    let legal_hold = request["legal_hold"].as_bool().unwrap_or(false);

    // Validate hash format
    if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(BlossomError::BadRequest("Invalid SHA-256 hash".into()));
    }

    // Get metadata before deletion for audit
    let metadata =
        get_blob_metadata(&hash)?.ok_or_else(|| BlossomError::NotFound("Blob not found".into()))?;
    let meta_json = serde_json::to_string(&metadata).ok();

    // Write audit log BEFORE deletion
    write_audit_log(
        &hash,
        "admin_delete",
        "admin",
        None,
        meta_json.as_deref(),
        Some(reason),
    );

    soft_delete_blob(&hash, &metadata, reason, legal_hold)?;

    eprintln!(
        "[ADMIN DELETE] hash={} reason={} legal_hold={}",
        hash, reason, legal_hold
    );

    let result = serde_json::json!({
        "deleted": true,
        "preserved": true,
        "sha256": hash,
        "legal_hold": legal_hold,
    });

    let mut resp = json_response(StatusCode::OK, &result);
    add_cors_headers(&mut resp);
    Ok(resp)
}

// Fastly Compute instances hard-stop at 120s. Stop starting another wave once
// elapsed plus the last observed wave would meet this budget. The first wave
// always runs. A later wave can still overshoot if it is slower than the last
// one, and shared KV plus the HTTP response sit outside the last-wave estimate.
const VANISH_TIME_BUDGET: Duration = Duration::from_millis(10_000);
// Fastly does not document a KV pending-handle ceiling. A ten-blob wave holds
// at most 40 pending KV operations during artifact cleanup (three deletes and
// one subtitle lookup per blob), then at most 20 subtitle deletes. B2-enabled
// storage uses one source blob per wave because derived audio can add a second
// hash and Compute permits only 32 backend requests per execution.
const VANISH_KV_FANOUT: usize = 10;
// A wave holds at most VANISH_KV_FANOUT sources with at most one derived-audio
// hash each, so its storage batch must stay inside one Cloud Run cleanup chunk.
// A second serial chunk would double the caller's worst-case Cloud Run wait.
const _: () = assert!(VANISH_KV_FANOUT * 2 <= crate::storage::CLOUD_RUN_DELETE_BATCH_LIMIT);
const B2_VANISH_KV_FANOUT: usize = 1;
// The post-purge delivery probe is observability, not erasure. Skip it when the
// call is already this close to its internal budget, so a slow account never
// waits on the probe.
const DELIVERY_PROBE_BUDGET_RESERVE: Duration = Duration::from_millis(2_000);
// Fastly Compute permits 32 backend requests per execution. A B2-enabled wave
// spends nearly all of that budget, so the wave loop starts only as many B2
// waves as the remaining execution budget covers and leaves the rest of the
// list pending for the caller's next attempt. The reserve covers the
// execution's authorization audit, the completion audits for both initiators,
// the timing log, and the optional delivery probe.
const COMPUTE_BACKEND_REQUEST_LIMIT: usize = 32;
const VANISH_NON_STORAGE_BACKEND_REQUESTS: usize = 6;
const VANISH_B2_WAVES_PER_EXECUTION: usize = (COMPUTE_BACKEND_REQUEST_LIMIT
    - VANISH_NON_STORAGE_BACKEND_REQUESTS)
    / B2_VANISH_MAX_STORAGE_BACKEND_REQUESTS;
const _: () = assert!(VANISH_B2_WAVES_PER_EXECUTION >= 1);
// In phased mode (1 source blob per wave), a KV-only wave (for example,
// finalizing an already-acked `complete_ready` blob or skipping one still
// waiting on the purge drain) makes zero storage backend requests. Cap KV-only
// waves per execution alongside `VANISH_TIME_BUDGET` so one call stays well
// inside Fastly Compute's KV and CPU limits while draining multi-blob accounts
// in a few calls instead of one blob per call.
pub(crate) const VANISH_PHASED_KV_ONLY_WAVES_PER_EXECUTION: usize = 20;
// Cap KV-origin HTTP lookups accrued across phased KV-only waves so the
// execution stays below COMPUTE_BACKEND_REQUEST_LIMIT even after reserving
// VANISH_NON_STORAGE_BACKEND_REQUESTS and any non-B2 physical wave.
const VANISH_PHASED_MAX_KV_ORIGIN_REQUESTS: usize = 10;
const _: () = assert!(VANISH_PHASED_KV_ONLY_WAVES_PER_EXECUTION >= 2);
const _: () = assert!(
    VANISH_PHASED_MAX_KV_ORIGIN_REQUESTS + VANISH_NON_STORAGE_BACKEND_REQUESTS
        <= COMPUTE_BACKEND_REQUEST_LIMIT
);
// The storage budget's hashes per wave are B2_VANISH_KV_FANOUT source blobs
// plus at most one derived-audio hash per source (prepare_derived_audio_cleanup
// returns at most one plan per blob). Keep both halves linked at compile time.
const _: () = assert!(B2_VANISH_KV_FANOUT * 2 <= B2_VANISH_MAX_HASHES_PER_WAVE);
// Early and final invalidation are separate durable drain executions, never
// inline in the physical wave. The wave itself must not spend backend requests
// on a checked purge: a wave already covers GCS/FOS deletes, B2 authorization,
// version list/delete/confirm, Cloud Run cleanup, and the VCL/Compute purges.
// The phase intents recorded here are bounded KV writes only.
const _: () = assert!(B2_VANISH_MAX_STORAGE_BACKEND_REQUESTS <= COMPUTE_BACKEND_REQUEST_LIMIT);

#[derive(Debug, Default)]
struct VanishExecution {
    fully_deleted: u32,
    unlinked: u32,
    errors: u32,
    malformed_hash_exceptions: u32,
    pending: u32,
    /// Hashes left on the list because this request's credentials leave too
    /// few Compute secret slots for the physical wave. Not an error and not
    /// pending: retrying with the same credentials cannot make progress.
    budget_refused: u32,
    error_stages: VanishErrorStages,
    /// Failed list updates after a physical wave that had nothing to remove,
    /// only retries to move behind untouched entries. Not an error: the work
    /// is still `pending`.
    list_reorder_deferred: u32,
    finalized: bool,
}

impl VanishExecution {
    fn vanished(&self) -> bool {
        self.finalized && self.errors == 0 && self.pending == 0 && self.budget_refused == 0
    }

    fn add_error(&mut self, stage: VanishErrorStage) {
        self.errors = self.errors.saturating_add(1);
        self.error_stages.record(stage, 1);
    }
}

/// Where in a vanish call each counted error came from. Compute stderr is not
/// retained, so the timing record is the only place a caller can tell a
/// storage failure from a KV bookkeeping failure.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct VanishErrorStages {
    phase_begin: u32,
    storage_failed: u32,
    phase_record: u32,
    final_intent: u32,
    list_update: u32,
    other: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VanishErrorStage {
    PhaseBegin,
    StorageFailed,
    PhaseRecord,
    FinalIntent,
    ListUpdate,
    Other,
}

fn vanish_finish_error_stage(stage: crate::storage::VanishFinishStage) -> VanishErrorStage {
    match stage {
        crate::storage::VanishFinishStage::PhaseRecord => VanishErrorStage::PhaseRecord,
        crate::storage::VanishFinishStage::FinalIntent => VanishErrorStage::FinalIntent,
    }
}

impl VanishErrorStages {
    fn record(&mut self, stage: VanishErrorStage, count: u32) {
        let slot = match stage {
            VanishErrorStage::PhaseBegin => &mut self.phase_begin,
            VanishErrorStage::StorageFailed => &mut self.storage_failed,
            VanishErrorStage::PhaseRecord => &mut self.phase_record,
            VanishErrorStage::FinalIntent => &mut self.final_intent,
            VanishErrorStage::ListUpdate => &mut self.list_update,
            VanishErrorStage::Other => &mut self.other,
        };
        *slot = slot.saturating_add(count);
    }
}

fn classify_vanish_hashes(hashes: &[String]) -> (Vec<String>, Vec<String>) {
    let (valid, malformed) = hashes
        .iter()
        .partition::<Vec<_>, _>(|hash| validate_sha256_format(hash).is_ok());
    let valid = valid.into_iter().map(|hash| hash.to_lowercase()).collect();
    let malformed = malformed.into_iter().cloned().collect();
    (valid, malformed)
}

fn should_start_vanish_wave(
    already_started: bool,
    elapsed: Duration,
    last_wave: Duration,
    budget: Duration,
) -> bool {
    if !already_started {
        return true;
    }
    elapsed.saturating_add(last_wave) < budget
}

/// Whether phased `execute_vanish` should stop after completing a wave.
///
/// Physical storage waves consume nearly all of Fastly Compute's
/// 32-backend-request budget, so reaching `VANISH_B2_WAVES_PER_EXECUTION`
/// always stops the loop. KV-only waves (such as finalizing `complete_ready`
/// blobs or skipping hashes waiting on final purge ack) spend no storage
/// backend requests and may continue until the per-call KV-only wave cap, the
/// KV-origin subrequest cap, or `VANISH_TIME_BUDGET` is reached.
fn should_stop_phased_vanish(
    b2_waves_started: usize,
    kv_only_waves_started: usize,
    kv_origin_requests: usize,
) -> bool {
    b2_waves_started >= VANISH_B2_WAVES_PER_EXECUTION
        || kv_only_waves_started >= VANISH_PHASED_KV_ONLY_WAVES_PER_EXECUTION
        || kv_origin_requests >= VANISH_PHASED_MAX_KV_ORIGIN_REQUESTS
}

/// Whether a phased B2 wave should stop before starting a 5-secret physical
/// erase because earlier waves in this call already produced completions that
/// still need to be committed by `update_user_list_for_vanish`. Running the B2
/// physical wave first would fill all 5 secret slots and remove
/// `kv_origin_read_token` stale-read recovery for that list write.
fn should_defer_physical_for_uncommitted_completions(
    phased: bool,
    b2_enabled: bool,
    has_physical_work: bool,
    has_held: bool,
    has_uncommitted_completions: bool,
) -> bool {
    phased && b2_enabled && has_physical_work && !has_held && has_uncommitted_completions
}

/// Whether a wave deferred for `kv_origin_read_token` should stop the loop
/// without rotating this blob behind earlier retries, so the next call starts
/// here with a clean secret budget instead of letting a recurring origin-read
/// failure earlier in the list starve it.
fn should_stop_without_rotating_on_kv_origin_defer(
    phased: bool,
    offset: usize,
    has_held: bool,
) -> bool {
    phased && offset > 0 && !has_held
}

/// The post-purge delivery probe is observability, not erasure: run it only
/// while the call still has the reserve left inside its time budget.
fn should_probe_delivery(elapsed: Duration, reserve: Duration, budget: Duration) -> bool {
    elapsed.saturating_add(reserve) <= budget
}

fn next_vanish_wave_range(
    total: usize,
    offset: usize,
    fanout: usize,
    elapsed: Duration,
    last_wave: Duration,
    budget: Duration,
) -> Option<Range<usize>> {
    if offset >= total || !should_start_vanish_wave(offset > 0, elapsed, last_wave, budget) {
        return None;
    }
    Some(offset..offset.saturating_add(fanout).min(total))
}

fn add_vanish_storage_timings(total: &mut VanishStorageTimings, wave: &VanishStorageTimings) {
    total.cloud_run_cleanup_ms = total
        .cloud_run_cleanup_ms
        .saturating_add(wave.cloud_run_cleanup_ms);
    total.fos_main_ms = total.fos_main_ms.saturating_add(wave.fos_main_ms);
    total.b2_replica_ms = total.b2_replica_ms.saturating_add(wave.b2_replica_ms);
    total.purge_vcl_ms = total.purge_vcl_ms.saturating_add(wave.purge_vcl_ms);
    total.purge_compute_ms = total.purge_compute_ms.saturating_add(wave.purge_compute_ms);
    total.purge_bunny_ms = total.purge_bunny_ms.saturating_add(wave.purge_bunny_ms);
}

fn prefetch_vanish_blob_lookups(hashes: &[String]) -> HashMap<String, Option<BlobMetadata>> {
    let mut metadata = HashMap::new();
    let Ok(store) = open_store() else {
        return metadata;
    };
    let mut pending = Vec::new();
    for hash in hashes {
        match start_vanish_blob_lookup(&store, hash) {
            Ok(handle) => pending.push((hash.clone(), handle)),
            Err(error) => {
                eprintln!(
                    "[VANISH] hash={} failed to start parallel blob lookups: {}",
                    hash, error
                );
            }
        }
    }
    for (hash, metadata_handle) in pending {
        match finish_vanish_blob_lookup(&store, metadata_handle) {
            Ok(blob_metadata) => {
                metadata.insert(hash.to_lowercase(), blob_metadata);
            }
            Err(error) => {
                eprintln!(
                    "[VANISH] hash={} failed to finish parallel blob lookups: {}",
                    hash, error
                );
            }
        }
    }
    metadata
}

struct VanishWavePrepare {
    erase: Vec<PreparedVanishBlob>,
    completed: Vec<(String, VanishBlobOutcome)>,
    retry_hashes: Vec<String>,
    errors: u32,
}

fn prepare_vanish_wave(pubkey: &str, hashes: &[String]) -> VanishWavePrepare {
    let metadata = prefetch_vanish_blob_lookups(hashes);
    let ops = PrefetchedVanishOps::new(&metadata);
    let mut prepared = VanishWavePrepare {
        erase: Vec::new(),
        completed: Vec::new(),
        retry_hashes: Vec::new(),
        errors: 0,
    };
    for hash in hashes {
        match prepare_vanish_blob_with_ops(hash, pubkey, &ops) {
            Ok(PreparedVanishBlobOrOutcome::Erase(blob)) => prepared.erase.push(*blob),
            Ok(PreparedVanishBlobOrOutcome::Completed(outcome)) => {
                prepared.completed.push((hash.clone(), outcome));
            }
            Err(error) => {
                eprintln!(
                    "[VANISH] pubkey={} hash={} failed to prepare blob: {}",
                    pubkey, hash, error
                );
                prepared.errors += 1;
                prepared.retry_hashes.push(hash.clone());
            }
        }
    }
    prepared
}

fn finalize_erased_vanish_wave(
    pubkey: &str,
    blobs: Vec<PreparedVanishBlob>,
    shared_updates: &mut VanishSharedUpdates,
    completed_outcomes: &mut Vec<VanishBlobOutcome>,
    retry_hashes: &mut Vec<String>,
    errors: &mut u32,
) {
    let ops = match DefaultVanishWaveOps::new() {
        Ok(ops) => ops,
        Err(error) => {
            for blob in blobs {
                eprintln!(
                    "[VANISH] pubkey={} hash={} failed to finalize erased blob: {}",
                    pubkey, blob.hash, error
                );
                *errors = errors.saturating_add(1);
                retry_hashes.push(blob.hash);
            }
            return;
        }
    };
    let result = finalize_erased_vanish_wave_with_ops(blobs, &ops);
    for (hash, key, error) in result.diagnostics {
        eprintln!(
            "[VANISH] pubkey={} hash={} key={} failed vanish finalization: {}",
            pubkey, hash, key, error
        );
    }
    for blob in result.completed {
        shared_updates.record_erased(&blob);
        completed_outcomes.push(VanishBlobOutcome::FullyDeleted);
    }
    *errors = errors.saturating_add(result.errors);
    retry_hashes.extend(result.retry_hashes);
}

fn record_malformed_vanish_hash(hash: &str, pubkey: &str) {
    let fingerprint = hex::encode(Sha256::digest(hash.as_bytes()));
    eprintln!(
        "[VANISH] pubkey={} skipped malformed blob-list entry fingerprint={}",
        pubkey, fingerprint
    );
}

fn increment_vanish_outcome(execution: &mut VanishExecution, outcome: VanishBlobOutcome) {
    match outcome {
        VanishBlobOutcome::FullyDeleted => execution.fully_deleted += 1,
        VanishBlobOutcome::Unlinked => execution.unlinked += 1,
    }
}

fn vanish_shared_update_error_count(completed_outcomes: usize, completed_malformed: u32) -> u32 {
    u32::try_from(completed_outcomes)
        .unwrap_or(u32::MAX)
        .saturating_add(completed_malformed)
        .max(1)
}

#[derive(Debug, PartialEq, Eq)]
enum VanishBlobDisposition {
    Finalize,
    Failed,
    Deferred,
}

/// Decide what happens to one prepared blob after its storage attempt. A blob
/// is finalized only when neither it nor its derived audio still has B2
/// versions beyond the attempt's bounded page; deferred work must never reach
/// finalization while replica bytes survive.
fn vanish_blob_disposition(
    hash: &str,
    failed_hashes: &HashSet<String>,
    remaining_hashes: &HashSet<String>,
    failed_derived_sources: &HashSet<String>,
    deferred_derived_sources: &HashSet<String>,
    source_or_audio_held: bool,
) -> VanishBlobDisposition {
    if failed_hashes.contains(hash) || failed_derived_sources.contains(hash) {
        VanishBlobDisposition::Failed
    } else if source_or_audio_held
        || remaining_hashes.contains(hash)
        || deferred_derived_sources.contains(hash)
    {
        VanishBlobDisposition::Deferred
    } else {
        VanishBlobDisposition::Finalize
    }
}

/// Entries this call deferred: list entries it never attempted plus hashes
/// whose B2 version set exceeded one bounded page and continues on the next
/// attempt. Deferred work keeps `vanished` false without reporting an error.
fn vanish_pending_count(total: usize, offset: usize, deferred: u32) -> u32 {
    u32::try_from(total.saturating_sub(offset))
        .unwrap_or(u32::MAX)
        .saturating_add(deferred)
}

fn reconcile_vanish_list_completion(
    execution: &mut VanishExecution,
    expected_account_complete: bool,
    shared_updates_complete: bool,
) -> bool {
    if expected_account_complete && !shared_updates_complete {
        // A concurrent addition is pending work even though it was absent from this batch.
        execution.pending = execution.pending.max(1);
    }
    shared_updates_complete
}

/// Apply the account-list result to the call's counters. Returns whether the
/// account list is finalized.
fn settle_vanish_list_update(
    execution: &mut VanishExecution,
    list_update: Result<bool>,
    completed_outcomes: Vec<VanishBlobOutcome>,
    completed_malformed: u32,
    physical_wave_ran: bool,
    expected_account_complete: bool,
) -> bool {
    match list_update {
        Ok(shared_updates_complete) => {
            for outcome in completed_outcomes {
                increment_vanish_outcome(execution, outcome);
            }
            execution.malformed_hash_exceptions += completed_malformed;
            reconcile_vanish_list_completion(
                execution,
                expected_account_complete,
                shared_updates_complete,
            )
        }
        // After a physical wave that completed nothing, the update only moves
        // retries behind untouched entries. The wave can use every secret slot
        // the request has, which leaves none for the KV origin read that
        // recovers this write from a stale edge read. The erasure itself is
        // recorded elsewhere and the entries stay listed, so report pending
        // work. A call that ran no wave can make that read, so its failure
        // stays an error.
        Err(_)
            if physical_wave_ran
                && completed_outcomes.is_empty()
                && completed_malformed == 0
                && execution.pending > 0 =>
        {
            execution.list_reorder_deferred = execution.list_reorder_deferred.saturating_add(1);
            false
        }
        Err(_) => {
            let count =
                vanish_shared_update_error_count(completed_outcomes.len(), completed_malformed);
            execution.errors += count;
            execution
                .error_stages
                .record(VanishErrorStage::ListUpdate, count);
            false
        }
    }
}

#[derive(Debug, Default)]
struct VanishTimingCounters {
    selected: usize,
    erase_candidates: usize,
    storage_attempts: u32,
    fully_deleted: u32,
    unlinked: u32,
    errors: u32,
    malformed_hash_exceptions: u32,
    pending: u32,
    budget_refused: u32,
    error_stages: VanishErrorStages,
    list_reorder_deferred: u32,
    phase_propagating: u32,
    final_intents_queued: u32,
    prepare_ms: u128,
    kv_finalize_ms: u128,
    total_ms: u128,
}

fn vanish_timing_record(
    counters: &VanishTimingCounters,
    storage_timings: &VanishStorageTimings,
    delivery_probe: DeliveryProbeCounts,
    delivery_probe_skipped: u32,
) -> serde_json::Value {
    serde_json::json!({
        "selected": counters.selected,
        "erase_candidates": counters.erase_candidates,
        "storage_attempts": counters.storage_attempts,
        "fully_deleted": counters.fully_deleted,
        "unlinked": counters.unlinked,
        "errors": counters.errors,
        "malformed_hash_exceptions": counters.malformed_hash_exceptions,
        "pending": counters.pending,
        "budget_refused": counters.budget_refused,
        "phase_begin_errors": counters.error_stages.phase_begin,
        "storage_failed_errors": counters.error_stages.storage_failed,
        "phase_record_errors": counters.error_stages.phase_record,
        "final_intent_errors": counters.error_stages.final_intent,
        "list_update_errors": counters.error_stages.list_update,
        "list_reorder_deferred": counters.list_reorder_deferred,
        "phase_propagating": counters.phase_propagating,
        "final_intents_queued": counters.final_intents_queued,
        "other_errors": counters.error_stages.other,
        "prepare_ms": counters.prepare_ms.min(u128::from(u64::MAX)) as u64,
        "cloud_run_cleanup_ms": storage_timings.cloud_run_cleanup_ms,
        "fos_main_ms": storage_timings.fos_main_ms,
        "b2_replica_ms": storage_timings.b2_replica_ms,
        "purge_vcl_ms": storage_timings.purge_vcl_ms,
        "purge_compute_ms": storage_timings.purge_compute_ms,
        "purge_bunny_ms": storage_timings.purge_bunny_ms,
        "delivery_probe_ms": delivery_probe.ms,
        "delivery_probe_checked": delivery_probe.checked,
        "delivery_probe_present": delivery_probe.present,
        "delivery_probe_inconclusive": delivery_probe.inconclusive,
        "delivery_probe_errors": delivery_probe.errors,
        "delivery_probe_skipped": delivery_probe_skipped,
        "kv_finalize_ms": counters.kv_finalize_ms.min(u128::from(u64::MAX)) as u64,
        "total_ms": counters.total_ms.min(u128::from(u64::MAX)) as u64,
    })
}

/// Execute one bounded account-erasure batch.
fn execute_vanish(pubkey: &str) -> VanishExecution {
    let started = Instant::now();
    let mut execution = VanishExecution::default();
    let hashes = match get_vanish_blobs(pubkey) {
        Ok(hashes) => hashes,
        Err(error) => {
            eprintln!(
                "[VANISH] pubkey={} failed to get user blobs: {}",
                pubkey, error
            );
            execution.add_error(VanishErrorStage::Other);
            // Still emit the timing record: it is the only retained trace of
            // a counted failure.
            let timing = vanish_timing_record(
                &VanishTimingCounters {
                    errors: execution.errors,
                    error_stages: execution.error_stages,
                    total_ms: started.elapsed().as_millis(),
                    ..VanishTimingCounters::default()
                },
                &VanishStorageTimings::default(),
                DeliveryProbeCounts::default(),
                0,
            );
            if let Err(error) = dispatch_vanish_timing_log(&timing) {
                eprintln!(
                    "[VANISH] pubkey={} failed to dispatch timing: {}",
                    pubkey, error
                );
            }
            return execution;
        }
    };
    let mut retry_hashes = Vec::new();
    let mut shared_updates = VanishSharedUpdates::default();
    let mut completed_outcomes = Vec::new();
    let mut completed_malformed = 0u32;
    let mut selected = 0usize;
    let mut erase_candidates = 0usize;
    let mut storage_attempts = 0u32;
    let mut storage_timings = VanishStorageTimings::default();
    let mut erase_main_candidates: HashSet<String> = HashSet::new();
    let mut purged_main_hashes: HashSet<String> = HashSet::new();
    let mut purge_deferred_to_final = false;
    let mut prepare_ms = 0u128;
    let mut kv_finalize_ms = 0u128;
    let mut last_wave = Duration::ZERO;
    let mut offset = 0usize;
    let mut deferred_pending = 0u32;
    let mut b2_waves_started = 0usize;
    let mut kv_only_waves_started = 0usize;
    let mut physical_wave_ran = false;
    let mut phase_propagating = 0u32;
    let mut final_intents_queued = 0u32;
    // Hashes whose final purge is not yet acknowledged. They must remain
    // pending even when their bytes are already absent, because a warm outer
    // CDN entry can still serve them until the bounded drain purges.
    let mut phase_blocked: HashSet<String> = HashSet::new();
    // The bounded wave applies whenever the B2 replica participates OR the
    // retained CDN invalidation configuration is active. Turning the replica
    // flag off during rollback must not silently restore the unbounded 10-source
    // wave while warm outer bytes remain and phases still run.
    let b2_enabled = b2_replica_enabled();
    let phased = b2_enabled || crate::storage::cdn_invalidation_configured();
    let wave_fanout = if phased {
        B2_VANISH_KV_FANOUT
    } else {
        VANISH_KV_FANOUT
    };
    while let Some(wave_range) = next_vanish_wave_range(
        hashes.len(),
        offset,
        wave_fanout,
        started.elapsed(),
        last_wave,
        VANISH_TIME_BUDGET,
    ) {
        let wave_started = Instant::now();
        let wave_end = wave_range.end;
        let (valid, malformed) = classify_vanish_hashes(&hashes[wave_range]);
        selected = selected.saturating_add(valid.len());
        for hash in &malformed {
            record_malformed_vanish_hash(hash, pubkey);
            shared_updates.record_unlinked(hash);
            completed_malformed = completed_malformed.saturating_add(1);
        }

        let prepare_started = Instant::now();
        let prepared = prepare_vanish_wave(pubkey, &valid);
        prepare_ms = prepare_ms.saturating_add(prepare_started.elapsed().as_millis());
        execution.errors = execution.errors.saturating_add(prepared.errors);
        execution
            .error_stages
            .record(VanishErrorStage::Other, prepared.errors);
        retry_hashes.extend(prepared.retry_hashes);
        for (hash, outcome) in prepared.completed {
            shared_updates.record_unlinked(&hash);
            completed_outcomes.push(outcome);
        }

        let mut cleanup_ready = Vec::with_capacity(prepared.erase.len());
        let mut derived_cleanup = Vec::new();
        for blob in prepared.erase {
            match prepare_derived_audio_cleanup(&blob.hash) {
                Ok(plan) => {
                    if let Some(plan) = plan {
                        derived_cleanup.push(plan);
                    }
                    cleanup_ready.push(blob);
                }
                Err(error) => {
                    eprintln!(
                        "[VANISH] pubkey={} hash={} failed to clean up derived audio: {}",
                        pubkey, blob.hash, error
                    );
                    execution.add_error(VanishErrorStage::Other);
                    retry_hashes.push(blob.hash);
                }
            }
        }
        let erase = cleanup_ready;
        erase_candidates = erase_candidates.saturating_add(erase.len());
        erase_main_candidates.extend(erase.iter().map(|blob| blob.hash.clone()));
        let erase_hashes = vanish_storage_hashes(&erase, &derived_cleanup);
        // Open a phased attempt for each hash before the physical wave. The
        // epoch binds this wave's outcome and its final acknowledgement.
        let mut wave_epochs: HashMap<String, String> = HashMap::new();
        let mut wave_created_at = HashMap::new();
        for hash in &erase_hashes {
            match begin_vanish_phase_state(hash) {
                Ok(BeginVanishPhase::Opened {
                    epoch,
                    created_at,
                }) => {
                    let lower = hash.to_lowercase();
                    wave_epochs.insert(lower.clone(), epoch);
                    if let Some(stamp) = created_at {
                        wave_created_at.insert(lower.clone(), stamp);
                    }
                    phase_blocked.insert(lower);
                }
                Ok(BeginVanishPhase::Propagating) => {
                    // Record exists at KV origin but has not propagated to edge
                    // KV yet. Leave out of `wave_epochs` so `plan_vanish_physical`
                    // holds it as pending without erasing or failing the sweep.
                    phase_propagating = phase_propagating.saturating_add(1);
                    phase_blocked.insert(hash.to_lowercase());
                }
                Ok(BeginVanishPhase::Inactive) => {}
                Err(error) => {
                    eprintln!(
                        "[VANISH] pubkey={} hash={} failed to open purge phase: {}",
                        pubkey, hash, error
                    );
                    execution.add_error(VanishErrorStage::PhaseBegin);
                    retry_hashes.push(hash.clone());
                    phase_blocked.insert(hash.to_lowercase());
                }
            }
        }
        // Only run the bounded physical wave for hashes that still need it and
        // have durable phase progress. A completed hash must never replay its
        // erase, one already proven absent has nothing to delete, and a hash
        // whose phase could not be opened or read must be held rather than
        // erased without a record.
        let physical_plan = plan_vanish_physical(
            &erase_hashes,
            &wave_epochs,
            !wave_epochs.is_empty() || crate::storage::cdn_invalidation_configured(),
            |hash| vanish_needs_physical(hash),
        );
        // Held: no durable epoch or unreadable phase. Never erase without a
        // record, so this stays pending (counted once per source blob below).
        for hash in &physical_plan.held {
            eprintln!(
                "[VANISH] pubkey={} hash={} held: no durable purge phase",
                pubkey, hash
            );
            phase_blocked.insert(hash.to_lowercase());
        }
        // Skipped: the phase says the wave already finished (Absent/Complete).
        // Normal completion, never pending work; the final ack gate below still
        // decides whether erasure may be reported complete.
        for hash in &physical_plan.skipped {
            phase_blocked.insert(hash.to_lowercase());
        }
        // Hashes this request's credentials cannot afford to erase. They stay on
        // the list for a caller with a cheaper credential, and are neither an
        // error nor pending work for this caller.
        let mut budget_refused_hashes: HashSet<String> = HashSet::new();
        let held_hashes: HashSet<String> = physical_plan
            .held
            .iter()
            .map(|hash| hash.to_lowercase())
            .collect();
        let has_uncommitted_completions =
            !completed_outcomes.is_empty() || completed_malformed > 0;
        if should_defer_physical_for_uncommitted_completions(
            phased,
            b2_enabled,
            !physical_plan.run.is_empty(),
            !physical_plan.held.is_empty(),
            has_uncommitted_completions,
        ) {
            break;
        }
        let (physical_hashes, storage_result) = if physical_plan.run.is_empty() {
            (Vec::new(), crate::storage::VanishStorageResult::default())
        } else {
            match crate::storage::vanish_physical_secret_budget() {
                crate::storage::VanishPhysicalSecretBudget::Ready => {
                    let claimed_gates: HashSet<String> = wave_epochs.keys().cloned().collect();
                    let result =
                        erase_vanish_batch_with_claimed_gates(&physical_plan.run, &claimed_gates);
                    (physical_plan.run, result)
                }
                crate::storage::VanishPhysicalSecretBudget::DeferForKvOriginRetry => {
                    if should_stop_without_rotating_on_kv_origin_defer(
                        phased,
                        offset,
                        !physical_plan.held.is_empty(),
                    ) {
                        break;
                    }
                    for hash in &physical_plan.run {
                        phase_blocked.insert(hash.to_lowercase());
                    }
                    (Vec::new(), crate::storage::VanishStorageResult::default())
                }
                crate::storage::VanishPhysicalSecretBudget::Exhausted => {
                    for hash in &physical_plan.run {
                        eprintln!(
                            "[VANISH] pubkey={} hash={} physical erasure cannot fit in 5-secret budget under current auth",
                            pubkey, hash
                        );
                        budget_refused_hashes.insert(hash.to_lowercase());
                        phase_blocked.insert(hash.to_lowercase());
                    }
                    (Vec::new(), crate::storage::VanishStorageResult::default())
                }
            }
        };
        let wave_ran_physical = !physical_hashes.is_empty();
        physical_wave_ran |= wave_ran_physical;
        storage_attempts = storage_attempts.saturating_add(u32::from(!erase_hashes.is_empty()));
        add_vanish_storage_timings(&mut storage_timings, &storage_result.timings);
        purge_deferred_to_final |= storage_result.purge_deferred;
        purged_main_hashes.extend(
            storage_result
                .purged_hashes
                .iter()
                .filter(|hash| erase_main_candidates.contains(*hash))
                .cloned(),
        );

        // Record the wave's outcome for every hash that ran, bound to its
        // attempt epoch, and queue the blocking final purge for a definite
        // outcome. A failed wave is purged too; it just cannot complete. An
        // unknown outcome stays pending for reconcile.
        let mut final_intent_ensured: HashSet<String> = HashSet::new();
        for hash in &physical_hashes {
            let lower = hash.to_lowercase();
            let Some(epoch) = wave_epochs.get(&lower) else {
                continue;
            };
            let created_at = wave_created_at.get(&lower).copied();
            match finish_vanish_phase_for_attempt_by_stage(
                hash,
                epoch,
                created_at,
                &storage_result.failed_hashes,
                &storage_result.remaining_hashes,
            ) {
                Ok(true) => {
                    final_intents_queued = final_intents_queued.saturating_add(1);
                    final_intent_ensured.insert(lower);
                }
                Ok(false) => {}
                Err((stage, error)) => {
                    let stage = vanish_finish_error_stage(stage);
                    eprintln!(
                        "[VANISH] pubkey={} hash={} failed to record purge phase stage={:?}: {}",
                        pubkey, hash, stage, error
                    );
                    execution.add_error(stage);
                }
            }
        }
        // Repair a crash between recording the outcome and queueing the intent,
        // and cover hashes whose wave already finished on an earlier request so
        // they never stay pending with no final intent. Idempotent; skipped for
        // hashes whose physical finish already queued and marked `final_queued`
        // in this request.
        for hash in &erase_hashes {
            let lower = hash.to_lowercase();
            if final_intent_ensured.contains(&lower) {
                continue;
            }
            if wave_epochs.contains_key(&lower) || phase_blocked.contains(&lower) {
                if let Err((stage, error)) = crate::b2_cdn_phase::ensure_final_intent_by_stage(hash) {
                    let stage = vanish_finish_error_stage(stage);
                    eprintln!(
                        "[VANISH] pubkey={} hash={} failed to ensure final purge intent stage={:?}: {}",
                        pubkey, hash, stage, error
                    );
                    execution.add_error(stage);
                }
            }
        }

        let finalize_started = Instant::now();
        let mut failed_derived_sources = HashSet::new();
        let mut deferred_derived_sources = HashSet::new();
        let mut derived_finalize_failed = HashSet::new();
        let mut budget_refused_sources = HashSet::new();
        for plan in &derived_cleanup {
            if budget_refused_hashes.contains(&plan.audio_hash) {
                budget_refused_sources.insert(plan.source_hash.clone());
                continue;
            }
            if storage_result.failed_hashes.contains(&plan.audio_hash) {
                failed_derived_sources.insert(plan.source_hash.clone());
                continue;
            }
            if storage_result.remaining_hashes.contains(&plan.audio_hash) {
                deferred_derived_sources.insert(plan.source_hash.clone());
                continue;
            }
            // The audio object has its own warm CDN entry. Removing the mapping
            // before its final purge is acknowledged would lose discovery while
            // the cached audio still serves. Keep the source pending until the
            // audio phase completes.
            if crate::storage::phase_or_cdn_invalidation_active(&plan.audio_hash)
                && !crate::storage::vanish_complete(&plan.audio_hash)
            {
                deferred_derived_sources.insert(plan.source_hash.clone());
                continue;
            }
            if let Err(error) = finalize_derived_audio_cleanup(plan) {
                eprintln!(
                    "[VANISH] pubkey={} hash={} failed to finalize derived audio: {}",
                    pubkey, plan.source_hash, error
                );
                failed_derived_sources.insert(plan.source_hash.clone());
                derived_finalize_failed.insert(plan.source_hash.clone());
                continue;
            }
            if crate::storage::phase_or_cdn_invalidation_active(&plan.audio_hash) {
                let _ = crate::b2_cdn_phase::mark_complete(&plan.audio_hash);
            }
        }
        let mut finalize_blobs = Vec::new();
        for blob in erase {
            let source_held = held_hashes.contains(&blob.hash.to_lowercase())
                || derived_cleanup.iter().any(|plan| {
                    plan.source_hash.eq_ignore_ascii_case(&blob.hash)
                        && held_hashes.contains(&plan.audio_hash.to_lowercase())
                });
            let refused = budget_refused_hashes.contains(&blob.hash.to_lowercase())
                || budget_refused_sources.contains(&blob.hash);
            match vanish_refusal_outcome(refused, source_held) {
                VanishRefusalOutcome::Proceed => {}
                VanishRefusalOutcome::Refused => {
                    execution.budget_refused = execution.budget_refused.saturating_add(1);
                    retry_hashes.push(blob.hash);
                    continue;
                }
                VanishRefusalOutcome::AlreadyPending => {
                    retry_hashes.push(blob.hash);
                    deferred_pending = deferred_pending.saturating_add(1);
                    continue;
                }
            }
            match vanish_blob_disposition(
                &blob.hash,
                &storage_result.failed_hashes,
                &storage_result.remaining_hashes,
                &failed_derived_sources,
                &deferred_derived_sources,
                source_held,
            ) {
                VanishBlobDisposition::Failed => {
                    eprintln!(
                        "[VANISH] pubkey={} hash={} required storage erasure failed",
                        pubkey, blob.hash
                    );
                    execution.add_error(if derived_finalize_failed.contains(&blob.hash) {
                        VanishErrorStage::Other
                    } else {
                        VanishErrorStage::StorageFailed
                    });
                    retry_hashes.push(blob.hash);
                }
                VanishBlobDisposition::Deferred => {
                    // The hash or its derived audio still has B2 versions
                    // beyond this call's bounded page. That is progress, not
                    // failure, so it counts as pending work rather than an
                    // error.
                    retry_hashes.push(blob.hash);
                    deferred_pending = deferred_pending.saturating_add(1);
                }
                VanishBlobDisposition::Finalize => {
                    // Byte absence is not completion while the final purge is
                    // unacknowledged: a warm outer entry can still serve it.
                    // Leave the hash pending and only finalize once the drain
                    // has purged the final phase and bytes are proven absent.
                    if phase_blocked.contains(&blob.hash.to_lowercase())
                        && !vanish_complete(&blob.hash)
                    {
                        retry_hashes.push(blob.hash);
                        deferred_pending = deferred_pending.saturating_add(1);
                    } else {
                        if phase_blocked.contains(&blob.hash.to_lowercase()) {
                            let _ = crate::b2_cdn_phase::mark_complete(&blob.hash);
                        }
                        finalize_blobs.push(blob);
                    }
                }
            }
        }
        let errors_before_finalize = execution.errors;
        finalize_erased_vanish_wave(
            pubkey,
            finalize_blobs,
            &mut shared_updates,
            &mut completed_outcomes,
            &mut retry_hashes,
            &mut execution.errors,
        );
        execution.error_stages.record(
            VanishErrorStage::Other,
            execution.errors.saturating_sub(errors_before_finalize),
        );
        kv_finalize_ms = kv_finalize_ms.saturating_add(finalize_started.elapsed().as_millis());
        last_wave = wave_started.elapsed();
        offset = wave_end;
        if phased {
            if wave_ran_physical {
                b2_waves_started += 1;
            } else {
                kv_only_waves_started += 1;
            }
            if should_stop_phased_vanish(
                b2_waves_started,
                kv_only_waves_started,
                crate::kv_origin::request_count(),
            ) {
                // Either the started physical storage wave covers the
                // execution's backend-request budget, or KV-only waves reached
                // their per-call cap. Entries that did not run stay pending
                // for the caller's next attempt.
                break;
            }
        }
    }
    execution.pending = vanish_pending_count(hashes.len(), offset, deferred_pending);
    let expected_account_complete =
        execution.pending == 0 && execution.errors == 0 && execution.budget_refused == 0;
    let shared_started = Instant::now();
    // One write per hot key per call, once after the last wave. Unique-key work
    // already ran per wave. A crash here leaves completed hashes on the account
    // list so the next vanish rediscovers them as metadata-less erasure.
    // stats:global decrements for those blobs are lost: metadata is already
    // gone, so retry cannot subtract them. index:recent still keys on hash.
    let list_update = apply_vanish_shared_updates_with_ops(
        &shared_updates,
        pubkey,
        &retry_hashes,
        expected_account_complete,
        &DefaultVanishSharedKeyOps::new(pubkey),
    );
    if let Err(error) = &list_update {
        eprintln!(
            "[VANISH] pubkey={} failed shared KV update: {}",
            pubkey, error
        );
    }
    let shared_updates_complete = settle_vanish_list_update(
        &mut execution,
        list_update,
        completed_outcomes,
        completed_malformed,
        physical_wave_ran,
        expected_account_complete,
    );
    kv_finalize_ms = kv_finalize_ms.saturating_add(shared_started.elapsed().as_millis());

    if shared_updates_complete {
        if let Err(error) = remove_from_user_index(pubkey) {
            eprintln!(
                "[VANISH] pubkey={} failed to remove account from user index: {}",
                pubkey, error
            );
            execution.add_error(VanishErrorStage::Other);
        } else {
            execution.finalized = true;
        }
    }

    // Post-purge probe (#279): check a bounded sample of just-purged main blobs
    // through the public media host. Aggregate counters only; a 2xx records a
    // `present` failure signal without gating erasure completion, because a
    // residual edge copy cannot be repaired by retrying the vanish.
    let (delivery_probe, delivery_probe_skipped) = if purge_deferred_to_final
        && purged_main_hashes.is_empty()
    {
        eprintln!("[VANISH] delivery_probe stage=deferred_to_final_purge skipped");
        (DeliveryProbeCounts::default(), 1u32)
    } else if should_probe_delivery(
        started.elapsed(),
        DELIVERY_PROBE_BUDGET_RESERVE,
        VANISH_TIME_BUDGET,
    ) {
        let sample = delivery_probe_sample(
            &purged_main_hashes,
            &erase_main_candidates,
            DELIVERY_PROBE_LIMIT,
        );
        (
            probe_erased_delivery(&sample, started + VANISH_TIME_BUDGET),
            0u32,
        )
    } else {
        eprintln!(
            "[VANISH] delivery_probe stage=budget skipped elapsed_ms={}",
            started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64
        );
        (DeliveryProbeCounts::default(), 1u32)
    };

    let timing = vanish_timing_record(
        &VanishTimingCounters {
            selected,
            erase_candidates,
            storage_attempts,
            fully_deleted: execution.fully_deleted,
            unlinked: execution.unlinked,
            errors: execution.errors,
            malformed_hash_exceptions: execution.malformed_hash_exceptions,
            pending: execution.pending,
            budget_refused: execution.budget_refused,
            error_stages: execution.error_stages,
            list_reorder_deferred: execution.list_reorder_deferred,
            phase_propagating,
            final_intents_queued,
            prepare_ms,
            kv_finalize_ms,
            total_ms: started.elapsed().as_millis(),
        },
        &storage_timings,
        delivery_probe,
        delivery_probe_skipped,
    );
    if let Err(error) = dispatch_vanish_timing_log(&timing) {
        eprintln!(
            "[VANISH] pubkey={} failed to dispatch timing: {}",
            pubkey, error
        );
    }

    eprintln!(
        "[VANISH] pubkey={} fully_deleted={} unlinked={} errors={} malformed_hash_exceptions={} pending={} budget_refused={} error_stages={:?} vanished={}",
        pubkey,
        execution.fully_deleted,
        execution.unlinked,
        execution.errors,
        execution.malformed_hash_exceptions,
        execution.pending,
        execution.budget_refused,
        execution.error_stages,
        execution.vanished()
    );
    execution
}

/// What a listed source's budget refusal means for this pass.
#[derive(Debug, PartialEq, Eq)]
enum VanishRefusalOutcome {
    /// No storage hash of the source was refused: use the normal disposition.
    Proceed,
    /// Refused and not otherwise pending: count it once as `budget_refused`.
    Refused,
    /// Refused, but a held storage hash already counted the source as
    /// pending. Count nothing more.
    AlreadyPending,
}

/// A refused source never reaches finalization in this pass, held or not: a
/// required hash (the source or its derived audio) was not erased.
fn vanish_refusal_outcome(refused: bool, source_held: bool) -> VanishRefusalOutcome {
    match (refused, source_held) {
        (false, _) => VanishRefusalOutcome::Proceed,
        (true, false) => VanishRefusalOutcome::Refused,
        (true, true) => VanishRefusalOutcome::AlreadyPending,
    }
}

/// Status for a vanish response. Remaining work wins, then a real failure.
/// A budget refusal alone is 409: the request was understood, but these
/// credentials cannot afford the erasure, so the same retry cannot progress.
fn vanish_response_status(errors: u32, pending: u32, budget_refused: u32) -> StatusCode {
    if pending > 0 {
        StatusCode::ACCEPTED
    } else if errors > 0 {
        StatusCode::INTERNAL_SERVER_ERROR
    } else if budget_refused > 0 {
        StatusCode::CONFLICT
    } else {
        StatusCode::OK
    }
}

fn ensure_vanish_authorization_audit(
    pubkey: &str,
    initiator: VanishAuditInitiator,
) -> Result<VanishAuditState> {
    const MAX_ATTEMPTS: usize = 3;

    for _ in 0..MAX_ATTEMPTS {
        let mut state = match get_vanish_audit_state(pubkey, initiator.as_str())? {
            Some(state) => state,
            None => {
                let authorized_at = current_timestamp();
                let operation_id = hex::encode(Sha256::digest(
                    format!(
                        "vanish-audit-operation:v1:{pubkey}:{}:{authorized_at}",
                        initiator.as_str()
                    )
                    .as_bytes(),
                ));
                let state = VanishAuditState::new(operation_id, authorized_at);
                if create_vanish_audit_state(pubkey, initiator.as_str(), &state)? {
                    state
                } else {
                    continue;
                }
            }
        };

        if state.needs_authorization_delivery() {
            deliver_vanish_authorization_audit(pubkey, initiator, &mut state)?;
            return Ok(state);
        }
        if let Some(state) =
            refresh_vanish_audit_state(pubkey, initiator.as_str(), &state.operation_id)?
        {
            return Ok(state);
        }
    }

    Err(BlossomError::MetadataError(
        "Vanish audit authorization state changed too many times".into(),
    ))
}

fn deliver_vanish_authorization_audit(
    pubkey: &str,
    initiator: VanishAuditInitiator,
    state: &mut VanishAuditState,
) -> Result<()> {
    if state.needs_authorization_delivery() {
        write_vanish_audit_log(
            pubkey,
            &state.operation_id,
            &state.authorized_at,
            initiator,
            VanishAuditPhase::Authorized,
        )?;
        *state = mark_vanish_audit_authorized_delivered(
            pubkey,
            initiator.as_str(),
            &state.operation_id,
        )?
        .ok_or_else(|| {
            BlossomError::MetadataError(
                "Vanish audit authorization identity changed during delivery".into(),
            )
        })?;
    }
    Ok(())
}

fn complete_vanish_audit(
    pubkey: &str,
    initiator: VanishAuditInitiator,
    state: &mut VanishAuditState,
) -> Result<()> {
    let Some(claimed) =
        claim_vanish_audit_completion(pubkey, initiator.as_str(), current_timestamp())?
    else {
        return Ok(());
    };
    *state = claimed;
    let completed_at = state
        .completed_at
        .as_deref()
        .ok_or_else(|| BlossomError::Internal("Missing vanish completion timestamp".into()))?;
    write_vanish_audit_log(
        pubkey,
        &state.operation_id,
        completed_at,
        initiator,
        VanishAuditPhase::Completed,
    )?;
    // The completed state keeps retries on the same insert IDs for one bounded day.
    Ok(())
}

fn complete_open_vanish_audits(
    pubkey: &str,
    initiator: VanishAuditInitiator,
    state: &mut VanishAuditState,
) -> Result<()> {
    let other = initiator.other();
    if let Some(mut other_state) = get_vanish_audit_state(pubkey, other.as_str())? {
        deliver_vanish_authorization_audit(pubkey, other, &mut other_state)?;
        complete_vanish_audit(pubkey, other, &mut other_state)?;
    }
    complete_vanish_audit(pubkey, initiator, state)
}

trait VanishRequestOps {
    fn mark_in_progress(&self, pubkey: &str, operation_id: &str) -> Result<()>;
    fn execute(&self, pubkey: &str) -> VanishExecution;
    fn complete_audits(
        &self,
        pubkey: &str,
        initiator: VanishAuditInitiator,
        state: &mut VanishAuditState,
    ) -> Result<()>;
    fn clear_in_progress(&self, pubkey: &str) -> Result<()>;
    fn acquire_lock(&self, pubkey: &str) -> Result<bool>;
    fn release_lock(&self, pubkey: &str) -> Result<()>;
    fn prepare_audit(
        &self,
        pubkey: &str,
        initiator: VanishAuditInitiator,
    ) -> Result<VanishAuditState>;
}

struct DefaultVanishRequestOps;

impl VanishRequestOps for DefaultVanishRequestOps {
    fn mark_in_progress(&self, pubkey: &str, operation_id: &str) -> Result<()> {
        mark_vanish_for_operation(pubkey, Some(operation_id))
    }

    fn execute(&self, pubkey: &str) -> VanishExecution {
        execute_vanish(pubkey)
    }

    fn complete_audits(
        &self,
        pubkey: &str,
        initiator: VanishAuditInitiator,
        state: &mut VanishAuditState,
    ) -> Result<()> {
        complete_open_vanish_audits(pubkey, initiator, state)
    }

    fn clear_in_progress(&self, pubkey: &str) -> Result<()> {
        clear_vanish_in_progress(pubkey)
    }

    fn acquire_lock(&self, pubkey: &str) -> Result<bool> {
        crate::metadata::acquire_vanish_lock(pubkey)
    }

    fn release_lock(&self, pubkey: &str) -> Result<()> {
        crate::metadata::release_vanish_lock(pubkey)
    }

    fn prepare_audit(
        &self,
        pubkey: &str,
        initiator: VanishAuditInitiator,
    ) -> Result<VanishAuditState> {
        ensure_vanish_authorization_audit(pubkey, initiator)
    }
}

/// Run one vanish request under the account's vanish lock. Overlapping requests for one
/// account could otherwise clear the marker while another still erases, or let the vanish
/// list's stale-generation fallback put back an older list after a terminal response
/// (issue #427). A request that finds the lock held changes nothing, not even the
/// authorization audit, and reports pending, so the caller retries.
fn run_vanish_request_with_ops(
    pubkey: &str,
    initiator: VanishAuditInitiator,
    ops: &impl VanishRequestOps,
) -> Result<VanishExecution> {
    if !ops.acquire_lock(pubkey)? {
        eprintln!("[VANISH] pubkey={pubkey} another request holds the vanish lock");
        return Ok(VanishExecution {
            fully_deleted: 0,
            unlinked: 0,
            errors: 0,
            malformed_hash_exceptions: 0,
            pending: 1,
            budget_refused: 0,
            error_stages: VanishErrorStages::default(),
            list_reorder_deferred: 0,
            finalized: false,
        });
    }
    let result = ops
        .prepare_audit(pubkey, initiator)
        .and_then(|mut audit_state| {
            run_locked_vanish_request(pubkey, initiator, &mut audit_state, ops)
        });
    if let Err(error) = ops.release_lock(pubkey) {
        // The lock expires on its own after VANISH_LOCK_TTL.
        eprintln!("[VANISH] pubkey={pubkey} failed to release the vanish lock: {error}");
    }
    result
}

fn run_locked_vanish_request(
    pubkey: &str,
    initiator: VanishAuditInitiator,
    audit_state: &mut VanishAuditState,
    ops: &impl VanishRequestOps,
) -> Result<VanishExecution> {
    ops.mark_in_progress(pubkey, &audit_state.operation_id)?;
    let mut execution = ops.execute(pubkey);
    if execution.vanished() {
        if let Err(error) = ops.complete_audits(pubkey, initiator, audit_state) {
            eprintln!(
                "[VANISH] pubkey={} failed to deliver completion audit: {}",
                pubkey, error
            );
            execution.add_error(VanishErrorStage::Other);
        }
    }
    if execution.vanished() {
        if let Err(error) = ops.clear_in_progress(pubkey) {
            eprintln!(
                "[VANISH] pubkey={} failed to clear in-progress state: {}",
                pubkey, error
            );
            execution.add_error(VanishErrorStage::Other);
        }
    }
    Ok(execution)
}

/// DELETE /vanish - User-initiated GDPR right to erasure
fn handle_vanish(req: Request) -> Result<Response> {
    // Validate Blossom delete auth.
    let auth = validate_auth(&req, AuthAction::Delete)?;
    let initiator = VanishAuditInitiator::Account;
    let execution = run_vanish_request_with_ops(&auth.pubkey, initiator, &DefaultVanishRequestOps)?;

    let result = serde_json::json!({
        "vanished": execution.vanished(),
        "pubkey": auth.pubkey,
        "fully_deleted": execution.fully_deleted,
        "unlinked": execution.unlinked,
        "errors": execution.errors,
        "malformed_hash_exceptions": execution.malformed_hash_exceptions,
        "pending": execution.pending,
        "budget_refused": execution.budget_refused,
    });

    let mut resp = json_response(
        vanish_response_status(execution.errors, execution.pending, execution.budget_refused),
        &result,
    );
    if execution.pending > 0 {
        add_no_cache_headers(&mut resp);
    }
    add_cors_headers(&mut resp);
    Ok(resp)
}

/// POST /admin/api/vanish - Admin-initiated vanish (for funnelcake janitor NIP-62 integration)
fn handle_admin_vanish(req: Request) -> Result<Response> {
    // Prefer webhook_secret so webhook callers do not burn a slot on admin_token.
    admin::validate_admin_auth_prefer_webhook(&req)?;

    // Parse request body
    let body = req.into_body_str();
    let request: serde_json::Value = serde_json::from_str(&body)
        .map_err(|e| BlossomError::BadRequest(format!("Invalid JSON: {}", e)))?;

    let pubkey = request["pubkey"]
        .as_str()
        .ok_or_else(|| BlossomError::BadRequest("Missing 'pubkey' field".into()))?
        .to_lowercase();

    let reason = request["reason"]
        .as_str()
        .unwrap_or("Admin-initiated vanish");

    // Validate pubkey format (64 hex chars)
    if pubkey.len() != 64 || !pubkey.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(BlossomError::BadRequest("Invalid pubkey format".into()));
    }

    let initiator = VanishAuditInitiator::Admin;
    let execution = run_vanish_request_with_ops(&pubkey, initiator, &DefaultVanishRequestOps)?;

    let result = serde_json::json!({
        "vanished": execution.vanished(),
        "pubkey": pubkey,
        "reason": reason,
        "fully_deleted": execution.fully_deleted,
        "unlinked": execution.unlinked,
        "errors": execution.errors,
        "malformed_hash_exceptions": execution.malformed_hash_exceptions,
        "pending": execution.pending,
        "budget_refused": execution.budget_refused,
    });

    let mut resp = json_response(
        vanish_response_status(execution.errors, execution.pending, execution.budget_refused),
        &result,
    );
    if execution.pending > 0 {
        add_no_cache_headers(&mut resp);
    }
    add_cors_headers(&mut resp);
    Ok(resp)
}

/// GET /list/<pubkey> - List user's blobs
fn handle_list(req: Request, path: &str) -> Result<Response> {
    let pubkey = path
        .strip_prefix("/list/")
        .ok_or_else(|| BlossomError::BadRequest("Invalid list path".into()))?;

    // Check if authenticated as the owner (to include restricted blobs)
    let is_owner = viewer_pubkey(&req)?
        .map(|viewer| viewer.eq_ignore_ascii_case(pubkey))
        .unwrap_or(false);

    // While the account's vanish runs, its list may briefly hold an entry that a soft delete
    // already removed: the vanish fallback can overwrite the list from a snapshot taken just
    // before that removal (issue #427). The list then stays nonempty and the vanish erases the
    // entry on its next pass; until then the owner's view leaves out deleted blobs. The marker
    // is read before the list, so a list read during the vanish is never paired with a marker
    // read after it cleared.
    let hide_deleted = is_owner && crate::metadata::is_vanish_in_progress(pubkey)?;

    // Get blobs with metadata
    let mut blobs = list_blobs_with_metadata(pubkey, is_owner)?;
    if hide_deleted {
        blobs.retain(|metadata| metadata.status != BlobStatus::Deleted);
    }

    // Convert to descriptors
    let base_url = get_base_url(&req);
    let descriptors: Vec<BlobDescriptor> =
        blobs.iter().map(|m| m.to_descriptor(&base_url)).collect();

    let mut resp = json_response(StatusCode::OK, &descriptors);
    add_cors_headers(&mut resp);

    Ok(resp)
}

/// PUT /report - BUD-09 blob reporting
/// Accepts a NIP-56 report event in the body to report problematic content
fn handle_report(mut req: Request) -> Result<Response> {
    // Parse the report event from body
    let body = req.take_body().into_string();
    let report_event: serde_json::Value = serde_json::from_str(&body)
        .map_err(|e| BlossomError::BadRequest(format!("Invalid JSON: {}", e)))?;

    // Validate it's a NIP-56 report event (kind 1984)
    let kind = report_event["kind"]
        .as_u64()
        .ok_or_else(|| BlossomError::BadRequest("Missing 'kind' field".into()))?;

    if kind != 1984 {
        return Err(BlossomError::BadRequest(format!(
            "Invalid event kind: expected 1984 (NIP-56 report), got {}",
            kind
        )));
    }

    // Extract x tags (blob sha256 hashes being reported)
    let tags = report_event["tags"]
        .as_array()
        .ok_or_else(|| BlossomError::BadRequest("Missing 'tags' field".into()))?;

    let mut reported_hashes: Vec<String> = Vec::new();
    let mut report_type: Option<String> = None;

    for tag in tags {
        let tag_arr = tag.as_array();
        if let Some(arr) = tag_arr {
            if arr.len() >= 2 {
                let tag_name = arr[0].as_str().unwrap_or("");
                let tag_value = arr[1].as_str().unwrap_or("");

                if tag_name == "x" && tag_value.len() == 64 {
                    // Validate it's a valid hex hash
                    if tag_value.chars().all(|c| c.is_ascii_hexdigit()) {
                        reported_hashes.push(tag_value.to_string());
                    }
                }

                // Capture report type from "report" tag if present
                if tag_name == "report" {
                    report_type = Some(tag_value.to_string());
                }
            }
        }
    }

    if reported_hashes.is_empty() {
        return Err(BlossomError::BadRequest(
            "No valid 'x' tags found with blob hashes".into(),
        ));
    }

    // Get report content (description)
    let content = report_event["content"].as_str().unwrap_or("");

    // Get reporter pubkey
    let reporter = report_event["pubkey"]
        .as_str()
        .ok_or_else(|| BlossomError::BadRequest("Missing 'pubkey' field".into()))?;

    // Log the report for operator review
    // In production, this would be stored in a database or sent to a moderation queue
    eprintln!(
        "BUD-09 REPORT: reporter={}, hashes={:?}, type={:?}, content={}",
        reporter, reported_hashes, report_type, content
    );

    // Check which blobs actually exist
    let mut found_blobs = 0;
    for hash in &reported_hashes {
        if let Ok(Some(_)) = get_blob_metadata(hash) {
            found_blobs += 1;
        }
    }

    // Return success - report received
    let response = serde_json::json!({
        "status": "received",
        "reported_blobs": reported_hashes.len(),
        "found_blobs": found_blobs,
        "message": "Report submitted for review"
    });

    let mut resp = json_response(StatusCode::OK, &response);
    add_cors_headers(&mut resp);

    Ok(resp)
}

/// PUT /mirror - BUD-04 blob mirroring
/// Downloads a blob from a remote URL and stores it locally
/// Proxies to Cloud Run which handles the actual fetch, hash, and upload
fn handle_mirror(mut req: Request) -> Result<Response> {
    // Validate auth (upload permission required)
    let auth = validate_auth(&req, AuthAction::Upload)?;
    refuse_write_during_vanish(&auth.pubkey, "mirror")?;
    let encoding_requested = upload_encoding_requested(&req)?;

    // Parse request body as JSON
    let body = req.take_body().into_string();
    if body.is_empty() {
        return Err(BlossomError::BadRequest("Request body required".into()));
    }

    let mirror_req: serde_json::Value = serde_json::from_str(&body)
        .map_err(|e| BlossomError::BadRequest(format!("Invalid JSON: {}", e)))?;

    // Extract and validate URL
    let url = mirror_req["url"]
        .as_str()
        .ok_or_else(|| BlossomError::BadRequest("Missing 'url' field".into()))?;

    // Basic URL validation
    if !url.starts_with("http://") && !url.starts_with("https://") {
        return Err(BlossomError::BadRequest(
            "Invalid URL: must start with http:// or https://".into(),
        ));
    }

    // Get expected hash from auth event's x tag (optional per BUD-04)
    let expected_hash = auth.get_hash();

    // Refuse hidden media before the upload service fetches anything.
    if let Some(hash) = expected_hash {
        if !is_valid_sha256_hex(hash) {
            return Err(BlossomError::AuthInvalid(
                "Invalid hash tag in auth event".into(),
            ));
        }
        let _ = require_upload_eligible(hash, &auth.pubkey)?;
    }

    let base_url = get_base_url(&req);

    // Proxy to Cloud Run /migrate endpoint which handles the actual work
    // This avoids WASM memory limits for large blobs
    // Include owner pubkey for GCS metadata durability
    let migrate_body = if let Some(hash) = &expected_hash {
        serde_json::json!({
            "source_url": url,
            "expected_hash": hash,
            "owner": &auth.pubkey
        })
    } else {
        serde_json::json!({
            "source_url": url,
            "owner": &auth.pubkey
        })
    };

    let migrate_json = serde_json::to_string(&migrate_body)
        .map_err(|e| BlossomError::Internal(format!("JSON error: {}", e)))?;

    let mut proxy_req = Request::new(
        fastly::http::Method::POST,
        format!("https://{}/migrate", UPLOAD_SERVICE_HOST),
    );
    proxy_req.set_header("Host", UPLOAD_SERVICE_HOST);
    proxy_req.set_header("Content-Type", "application/json");
    proxy_req.set_header("Content-Length", migrate_json.len().to_string());
    proxy_req.set_body(migrate_json);

    let mut proxy_resp = proxy_req
        .send(UPLOAD_SERVICE_BACKEND)
        .map_err(|e| BlossomError::Internal(format!("Failed to proxy to Cloud Run: {}", e)))?;

    if !proxy_resp.get_status().is_success() {
        let status = proxy_resp.get_status();
        let body = proxy_resp.take_body().into_string();
        return Err(BlossomError::Internal(format!(
            "Mirror failed ({}): {}",
            status, body
        )));
    }

    // Parse Cloud Run response
    let resp_body = proxy_resp.take_body().into_string();
    let cloud_run_resp: serde_json::Value = serde_json::from_str(&resp_body)
        .map_err(|e| BlossomError::Internal(format!("Invalid Cloud Run response: {}", e)))?;

    let hash = cloud_run_resp["sha256"]
        .as_str()
        .ok_or_else(|| BlossomError::Internal("Missing sha256 in response".into()))?
        .to_string();

    let size = cloud_run_resp["size"].as_u64().unwrap_or(0);
    let content_type = cloud_run_resp["type"]
        .as_str()
        .unwrap_or("application/octet-stream")
        .to_string();
    let verified_gcs_generation = cloud_run_resp["storage_generation"]
        .as_str()
        .filter(|value| blossom_core::canary::is_valid_gcs_generation(value))
        .map(str::to_owned);

    if !is_valid_sha256_hex(&hash) {
        return Err(BlossomError::Internal(
            "Invalid sha256 in mirror response".into(),
        ));
    }

    // An unsigned mirror only learns the hash here, and a ban can land while the
    // fetch runs. Check before any metadata, transcription, or descriptor.
    let existing_metadata = require_upload_eligible(&hash, &auth.pubkey)?;
    camera_proof::note(&hash, &content_type, camera_proof::Route::Mirror);

    // Check if metadata already exists
    if let Some(mut metadata) = existing_metadata {
        if !encoding_requested && metadata.video_encoding_allowed {
            metadata = crate::metadata::restrict_video_encoding(&hash)?;
        }

        if is_transcribable_mime_type(&metadata.mime_type) && metadata.transcript_status.is_none() {
            metadata.transcript_status = Some(TranscriptStatus::Pending);
            let _ = put_blob_metadata(&metadata);
        }
        eagerly_trigger_transcription_if_needed(
            &hash,
            &auth.pubkey,
            &metadata.mime_type,
            metadata.transcript_status,
        );
        let descriptor = metadata.to_descriptor(&base_url);
        let mut resp = json_response(StatusCode::OK, &descriptor);
        add_cors_headers(&mut resp);
        return Ok(resp);
    }

    // Store metadata
    let metadata = BlobMetadata {
        archive_storage: None,
        verified_gcs_generation,
        video_encoding_allowed: encoding_requested && is_video_mime_type(&content_type),
        sha256: hash.clone(),
        size,
        mime_type: content_type.clone(),
        uploaded: current_timestamp(),
        owner: auth.pubkey.clone(),
        status: BlobStatus::Pending,
        owner_private: false,
        quarantine_hold_ids: Vec::new(),
        thumbnail: None,
        moderation: None,
        transcode_status: if is_video_mime_type(&content_type) {
            Some(TranscodeStatus::Pending)
        } else {
            None
        },
        transcode_error_code: None,
        transcode_error_message: None,
        transcode_last_attempt_at: None,
        transcode_retry_after: None,
        transcode_attempt_count: 0,
        transcode_terminal: false,
        transcode_generation: None,
        dim: None, // Set by transcoder webhook when transcoding completes
        transcript_status: if is_transcribable_mime_type(&content_type) {
            Some(TranscriptStatus::Pending)
        } else {
            None
        },
        transcript_error_code: None,
        transcript_error_message: None,
        transcript_last_attempt_at: None,
        transcript_retry_after: None,
        transcript_attempt_count: 0,
        transcript_terminal: false,
        transcript_generation: None,
        transcript_dispatch_claim_id: None,
        transcript_compensated_claim_id: None,
        transcript_last_non_authoritative_generation: None,
    };

    put_blob_metadata(&metadata)?;
    add_to_user_list(&auth.pubkey, &hash)?;

    // Update admin indices (best effort - don't fail mirror if these fail)
    let _ = update_stats_on_add(&metadata);
    let _ = add_to_recent_index(&hash);
    // Add user to index if new, increment unique_uploaders count
    if let Ok(is_new) = add_to_user_index(&auth.pubkey) {
        if is_new {
            let _ = crate::metadata::increment_unique_uploaders();
        }
    }
    eagerly_trigger_transcription_if_needed(
        &hash,
        &auth.pubkey,
        &content_type,
        metadata.transcript_status,
    );

    // Return blob descriptor per BUD-04
    let descriptor = metadata.to_descriptor(&base_url);
    let mut resp = json_response(StatusCode::OK, &descriptor);
    add_cors_headers(&mut resp);

    Ok(resp)
}

/// POST /admin/api/backfill-vtt - Trigger VTT transcription for all video/audio blobs missing transcripts
/// Iterates through user index, finds transcribable blobs without VTT, and triggers transcription.
/// Query params: ?offset=N&limit=M (paginate through users, default limit=50)
#[derive(Debug, Clone, serde::Serialize)]
struct TranscriptBackfillCandidate {
    sha256: String,
    owner: String,
    uploaded: String,
    transcript_status: Option<String>,
    retry_after_epoch_secs: Option<u64>,
    cooldown_remaining_secs: Option<u64>,
}

/// Fastly Compute caps total backend HTTP requests per invocation at 32.
/// Each backfill candidate uses origin-preferred CAS reads (`kv-origin-api`),
/// one worker dispatch (`transcoder`), and at least two origin-preferred reads
/// reserved for immediate compensation if dispatch fails synchronously (with
/// explicit `(recover_hash, recover_claim_id)` handoff if repeated CAS
/// conflicts still exhaust the remaining budget).
const ADMIN_BACKFILL_MAX_BACKEND_REQUESTS: usize = 32;
/// Minimum backend requests required to safely start one backfill candidate:
/// 1 origin read for claim + 1 worker dispatch + 2 origin reads reserved for
/// dispatch-failure compensation.
const ADMIN_BACKFILL_CANDIDATE_RESERVE_REQUESTS: usize = 4;
/// Backend requests held back from the claim CAS cap so dispatch + compensation
/// retain headroom even if a claim experiences multiple CAS retries.
const ADMIN_BACKFILL_POST_CLAIM_RESERVE_REQUESTS: usize = 3;

fn admin_backfill_claim_origin_cap(
    triggered: u32,
    max_triggers: u32,
    origin_requests: usize,
    dispatch_requests: usize,
) -> Option<usize> {
    if triggered >= max_triggers {
        return None;
    }
    let used = origin_requests.saturating_add(dispatch_requests);
    let remaining = ADMIN_BACKFILL_MAX_BACKEND_REQUESTS.checked_sub(used)?;
    if remaining < ADMIN_BACKFILL_CANDIDATE_RESERVE_REQUESTS {
        return None;
    }
    Some(remaining.saturating_sub(ADMIN_BACKFILL_POST_CLAIM_RESERVE_REQUESTS))
}

fn admin_backfill_compensation_origin_cap(
    origin_requests: usize,
    dispatch_requests: usize,
) -> usize {
    ADMIN_BACKFILL_MAX_BACKEND_REQUESTS
        .saturating_sub(origin_requests.saturating_add(dispatch_requests))
}

fn backfill_batch_cursor_at(
    resume_offset: usize,
    end: usize,
    total: usize,
    hit_trigger_limit: bool,
) -> (bool, Option<usize>) {
    if hit_trigger_limit && resume_offset < total {
        return (true, Some(resume_offset));
    }

    if end < total {
        return (true, Some(end));
    }

    (false, None)
}

fn backfill_batch_cursor(
    offset: usize,
    end: usize,
    total: usize,
    hit_trigger_limit: bool,
) -> (bool, Option<usize>) {
    backfill_batch_cursor_at(offset, end, total, hit_trigger_limit)
}

fn run_admin_backfill_users_batch<GetUserBlobs, ProcessHash>(
    pubkeys_to_process: &[String],
    offset: usize,
    hash_offset: usize,
    end: usize,
    total_users: usize,
    mut get_user_blobs: GetUserBlobs,
    mut process_hash: ProcessHash,
) -> (bool, Option<usize>, Option<usize>, bool)
where
    GetUserBlobs: FnMut(&str) -> Vec<String>,
    ProcessHash: FnMut(&str) -> bool,
{
    let mut hit_limit = false;
    let mut resume_offset = offset;
    let mut resume_hash_offset: Option<usize> = None;

    for (user_idx, pubkey) in pubkeys_to_process.iter().enumerate() {
        if hit_limit {
            break;
        }

        let hashes = get_user_blobs(pubkey);
        let start_hash_idx = if user_idx == 0 { hash_offset } else { 0 };
        for (hash_idx, hash) in hashes.iter().enumerate().skip(start_hash_idx) {
            if hit_limit {
                break;
            }
            if process_hash(hash) {
                hit_limit = true;
                resume_offset = offset + user_idx;
                resume_hash_offset = Some(hash_idx);
                break;
            }
        }
    }

    let (has_more, next_offset) =
        backfill_batch_cursor_at(resume_offset, end, total_users, hit_limit);
    let next_hash_offset = if has_more && hit_limit {
        resume_hash_offset
    } else {
        None
    };

    (has_more, next_offset, next_hash_offset, hit_limit)
}

fn admin_backfill_startup_recovery_restore_update(
    now_epoch_secs: u64,
    expected_processing_claim_id: String,
) -> TranscriptMetadataUpdate {
    TranscriptMetadataUpdate {
        last_attempt_at: Some(crate::admin_sweep::format_unix_seconds_iso(now_epoch_secs)),
        now_epoch_secs: Some(now_epoch_secs),
        expected_processing_claim_id: Some(expected_processing_claim_id),
        ..TranscriptMetadataUpdate::default()
    }
}

fn handle_admin_backfill_vtt(req: Request) -> Result<Response> {
    // Accept webhook secret (same as transcoder uses) OR admin session
    let webhook_ok = fastly::secret_store::SecretStore::open("blossom_secrets")
        .ok()
        .and_then(|store| store.get("webhook_secret"))
        .and_then(|secret| {
            let expected = String::from_utf8(secret.plaintext().to_vec()).unwrap_or_default();
            let provided = req
                .get_header(header::AUTHORIZATION)
                .and_then(|h| h.to_str().ok())
                .and_then(|s| s.strip_prefix("Bearer "))?;
            if provided.trim() == expected.trim() {
                Some(())
            } else {
                None
            }
        })
        .is_some();

    if !webhook_ok {
        admin::validate_admin_auth(&req)?;
    }

    let url = req.get_url();
    let query_pairs: std::collections::HashMap<_, _> = url
        .query_pairs()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();

    let offset: usize = query_pairs
        .get("offset")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let hash_offset: usize = query_pairs
        .get("hash_offset")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let limit: usize = query_pairs
        .get("limit")
        .and_then(|v| v.parse().ok())
        .unwrap_or(50);
    let scope = query_pairs
        .get("scope")
        .map(|value| value.as_str())
        .unwrap_or("users");
    let dry_run = query_pairs
        .get("dry_run")
        .map(|value| value == "true")
        .unwrap_or(false);
    let recover_hash = query_pairs
        .get("recover_hash")
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    let recover_claim_id = query_pairs
        .get("recover_claim_id")
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    let startup_recovery = match (recover_hash, recover_claim_id) {
        (None, None) => None,
        (Some(hash), Some(claim_id)) => {
            if dry_run {
                return Err(BlossomError::BadRequest(
                    "recover_hash and recover_claim_id cannot be combined with dry_run=true"
                        .into(),
                ));
            }
            if !is_valid_sha256_hex(&hash)
                || parse_admin_backfill_recovery_token(&claim_id).is_none()
            {
                return Err(BlossomError::BadRequest(
                    "Invalid recover_hash or recover_claim_id".into(),
                ));
            }
            Some((hash, claim_id))
        }
        _ => {
            return Err(BlossomError::BadRequest(
                "recover_hash and recover_claim_id must be provided together".into(),
            ));
        }
    };

    // Max triggers per request to avoid Fastly Compute timeout (~30s wall time)
    let max_triggers: u32 = query_pairs
        .get("max_triggers")
        .and_then(|v| v.parse().ok())
        .unwrap_or(10);

    // Reset stale "processing" items back to pending so they get re-triggered
    let reset_processing: bool = query_pairs
        .get("reset_processing")
        .map(|v| v == "true")
        .unwrap_or(false);

    // Force re-transcription of "complete" items (to re-run with updated phantom detection)
    let force_retranscribe: bool = query_pairs
        .get("force_retranscribe")
        .map(|v| v == "true")
        .unwrap_or(false);

    let now_epoch_secs = unix_timestamp_secs();
    let mut triggered = 0u32;
    let mut already_complete = 0u32;
    let mut already_processing = 0u32;
    let mut cooling_down = 0u32;
    let mut reset_count = 0u32;
    let mut not_transcribable = 0u32;
    let mut errors = 0u32;
    let mut hit_limit = false;
    let dispatch_requests = std::cell::Cell::new(0usize);
    let mut candidates = Vec::new();
    let mut processed_hashes = 0usize;
    let mut pending_recovery: Option<(String, String)> = None;
    let mut recovered_blob: Option<BlobMetadata> = None;
    let mut erased_recovery_hash: Option<String> = None;

    if let Some((ref hash, ref claim_token)) = startup_recovery {
        let (pure_claim_id, fence_kv_gen) = parse_admin_backfill_recovery_token(claim_token)
            .ok_or_else(|| {
                BlossomError::BadRequest("Invalid recover_hash or recover_claim_id".into())
            })?;
        let comp_origin_cap = admin_backfill_compensation_origin_cap(
            crate::kv_origin::request_count(),
            dispatch_requests.get(),
        );
        let recovery_outcome = admin_backfill_recover_pending_claim_with_io(|| {
            let _comp_cap = crate::kv_origin::scope_request_cap(comp_origin_cap);
            crate::metadata::recover_transcript_claim_authoritatively(
                hash,
                TranscriptStatus::Pending,
                admin_backfill_startup_recovery_restore_update(
                    now_epoch_secs,
                    pure_claim_id.to_string(),
                ),
                None,
                fence_kv_gen,
            )
        });
        match recovery_outcome {
            AdminBackfillRecoveryOutcome::Recovered(observed) => {
                recovered_blob = Some(observed);
            }
            AdminBackfillRecoveryOutcome::Erased => {
                erased_recovery_hash = Some(hash.clone());
            }
            AdminBackfillRecoveryOutcome::StillPending => {
                errors += 1;
                hit_limit = true;
                pending_recovery = Some((hash.clone(), claim_token.clone()));
            }
        }
    }

    let startup_recovery_failed = pending_recovery.is_some();

    let mut process_hash = |hash: &str| -> bool {
        if erased_recovery_hash.as_deref() == Some(hash) {
            return false;
        }
        let metadata = match recovered_blob
            .as_ref()
            .filter(|recovered| recovered.sha256 == hash)
        {
            Some(recovered) => recovered.clone(),
            None => {
                let Ok(Some(metadata)) = crate::metadata::get_blob_metadata_uncached(hash) else {
                    return false;
                };
                metadata
            }
        };

        processed_hashes += 1;

        if !is_transcribable_mime_type(&metadata.mime_type) {
            not_transcribable += 1;
            return false;
        }

        match metadata.transcript_status {
            Some(TranscriptStatus::Complete) if !force_retranscribe => {
                already_complete += 1;
                return false;
            }
            Some(TranscriptStatus::Complete) => {
                reset_count += 1;
            }
            Some(TranscriptStatus::Processing)
                if !reset_processing
                    || crate::metadata::is_recently_dispatched_processing(
                        &metadata,
                        now_epoch_secs,
                    ) =>
            {
                already_processing += 1;
                return false;
            }
            Some(TranscriptStatus::Processing) => {
                reset_count += 1;
            }
            _ => {}
        }

        if metadata
            .transcript_retry_after
            .map(|retry_after| retry_after > now_epoch_secs)
            .unwrap_or(false)
            && !force_retranscribe
        {
            cooling_down += 1;
            return false;
        }

        if dry_run {
            candidates.push(TranscriptBackfillCandidate {
                sha256: metadata.sha256.clone(),
                owner: metadata.owner.clone(),
                uploaded: metadata.uploaded.clone(),
                transcript_status: metadata
                    .transcript_status
                    .map(|status| format!("{:?}", status).to_lowercase()),
                retry_after_epoch_secs: metadata.transcript_retry_after,
                cooldown_remaining_secs: metadata
                    .transcript_retry_after
                    .map(|retry_after| retry_after.saturating_sub(now_epoch_secs))
                    .filter(|remaining| *remaining > 0),
            });
            return false;
        }

        let Some(claim_origin_cap) = admin_backfill_claim_origin_cap(
            triggered,
            max_triggers,
            crate::kv_origin::request_count(),
            dispatch_requests.get(),
        ) else {
            return true;
        };

        // Preflight authenticated transcription dispatch, revalidate backfill
        // eligibility inside KV CAS (respecting explicit `force_retranscribe`
        // and `reset_processing` flags), confirm our exact `claim_id`
        // committed, and dispatch with `verify_existing_vtt = true` so queue
        // saturation delivers `transcription_queue_full` recovery even when a
        // primary VTT already exists (while suppressing recovery if a
        // concurrent worker holds the GCS lock).
        let claim_id = next_dispatch_token(0);
        let mut blob_update = edge_transcript_metadata_update_now(TranscriptStatus::Processing);
        blob_update.now_epoch_secs = Some(now_epoch_secs);
        blob_update.playback_admission = Some(PlaybackTranscriptAdmissionMode::AdminBackfill {
            force_retranscribe,
            reset_processing,
        });
        blob_update.dispatch_claim_id = Some(claim_id.clone());
        let pre_claim_fp = crate::metadata::PreClaimRecoveryFingerprint::from_metadata(&metadata);
        let budget_exhaustions_before = crate::kv_origin::budget_exhaustion_count();
        match admin_backfill_claim_and_dispatch_with_io(
            &claim_id,
            preflight_authenticated_transcription_dispatch,
            |attempted_kv_gen| {
                let _origin_cap = crate::kv_origin::scope_request_cap(claim_origin_cap);
                crate::metadata::update_transcript_status_with_observed_and_attempted_generation(
                    hash,
                    TranscriptStatus::Processing,
                    blob_update,
                    attempted_kv_gen,
                )
            },
            || {
                dispatch_requests.set(dispatch_requests.get().saturating_add(1));
                trigger_on_demand_transcription_with_claim(
                    hash,
                    &metadata.owner,
                    None,
                    None,
                    None,
                    Some(claim_id.as_str()),
                    true,
                )
            },
            |claimed, fence_kv_gen| {
                let comp_origin_cap = admin_backfill_compensation_origin_cap(
                    crate::kv_origin::request_count(),
                    dispatch_requests.get(),
                );
                let _comp_cap = crate::kv_origin::scope_request_cap(comp_origin_cap);
                crate::metadata::recover_transcript_claim_authoritatively(
                    hash,
                    TranscriptStatus::Failed,
                    playback_dispatch_failed_restore_update(now_epoch_secs, claimed.to_string()),
                    Some(&pre_claim_fp),
                    fence_kv_gen,
                )
            },
        ) {
            AdminBackfillDispatchOutcome::Triggered => triggered += 1,
            AdminBackfillDispatchOutcome::SkippedComplete => already_complete += 1,
            AdminBackfillDispatchOutcome::SkippedProcessing => already_processing += 1,
            AdminBackfillDispatchOutcome::SkippedCooldown => cooling_down += 1,
            AdminBackfillDispatchOutcome::SkippedOther => {}
            AdminBackfillDispatchOutcome::ErrorNeedsCompensationRecovery { claim_id } => {
                errors += 1;
                pending_recovery = Some((hash.to_string(), claim_id));
                return true;
            }
            AdminBackfillDispatchOutcome::Error => {
                errors += 1;
                if crate::kv_origin::budget_exhaustion_count() > budget_exhaustions_before {
                    // Origin request cap was reached mid-CAS; stop immediately
                    // with a resumable cursor rather than advancing past
                    // undispatched candidates.
                    return true;
                }
            }
        }
        false
    };

    let (has_more, next_offset, next_hash_offset, processed_users) =
        if startup_recovery_failed {
            // Startup recovery itself did not confirm relinquishment; preserve
            // the exact cursor and pending recovery token for the next batch.
            (
                true,
                Some(offset),
                (scope != "recent").then_some(hash_offset),
                (scope != "recent").then_some(0),
            )
        } else if scope == "recent" {
            let recent_index = crate::metadata::get_recent_index()?;
            let total_hashes = recent_index.hashes.len();
            let end = std::cmp::min(offset + limit, total_hashes);
            let hashes_to_process = if offset < total_hashes {
                &recent_index.hashes[offset..end]
            } else {
                &[] as &[String]
            };

            let mut resume_offset = offset;
            for (idx, hash) in hashes_to_process.iter().enumerate() {
                if hit_limit {
                    break;
                }
                if process_hash(hash) {
                    hit_limit = true;
                    resume_offset = offset + idx;
                    break;
                }
            }

            let (has_more, next_offset) =
                backfill_batch_cursor_at(resume_offset, end, total_hashes, hit_limit);

            (has_more, next_offset, None, None)
        } else {
            let user_index = crate::metadata::get_user_index()?;
            let total_users = user_index.pubkeys.len();
            let end = std::cmp::min(offset + limit, total_users);
            let pubkeys_to_process = if offset < total_users {
                &user_index.pubkeys[offset..end]
            } else {
                &[] as &[String]
            };

            let (has_more, next_offset, next_hash_offset, users_hit_limit) =
                run_admin_backfill_users_batch(
                    pubkeys_to_process,
                    offset,
                    hash_offset,
                    end,
                    total_users,
                    |pubkey| crate::metadata::get_user_blobs(pubkey).unwrap_or_default(),
                    process_hash,
                );
            hit_limit = users_hit_limit;

            (
                has_more,
                next_offset,
                next_hash_offset,
                Some(pubkeys_to_process.len()),
            )
        };

    let (recover_hash_out, recover_claim_id_out) = match pending_recovery {
        Some((hash, claim_id)) => (Some(hash), Some(claim_id)),
        None => (None, None),
    };

    let response = serde_json::json!({
        "success": true,
        "batch": {
            "scope": scope,
            "offset": offset,
            "hash_offset": if scope == "recent" { None } else { Some(hash_offset) },
            "limit": limit,
            "processed_users": processed_users,
            "processed_hashes": processed_hashes,
            "next_offset": next_offset,
            "next_hash_offset": next_hash_offset,
            "recover_hash": recover_hash_out,
            "recover_claim_id": recover_claim_id_out,
            "has_more": has_more
        },
        "results": {
            "dry_run": dry_run,
            "triggered": triggered,
            "already_complete": already_complete,
            "already_processing": already_processing,
            "cooling_down": cooling_down,
            "not_transcribable": not_transcribable,
            "reset_from_processing": reset_count,
            "errors": errors,
            "hit_trigger_limit": hit_limit,
            "candidates": candidates
        }
    });

    let mut resp = json_response(StatusCode::OK, &response);
    add_cors_headers(&mut resp);
    Ok(resp)
}

/// POST /admin/moderate - Webhook from divine-moderation-service
/// Receives moderation decisions and updates blob status
fn handle_admin_moderate(mut req: Request) -> Result<Response> {
    let req_id = crate::req_id::for_request(&req);

    // Try to get webhook secret from secret store (optional) via request_bindings
    // so downstream purge paths accurately account for Fastly's 5-secret limit.
    let expected_secret: Option<String> = crate::request_bindings::secret("webhook_secret")
        .ok()
        .flatten();

    // Get Authorization header
    let auth_header = req
        .get_header(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .map(|s| s.to_string());

    // Validate secret if configured
    if let Some(ref expected) = expected_secret {
        match auth_header {
            Some(ref header) if header.starts_with("Bearer ") => {
                let provided = header.strip_prefix("Bearer ").unwrap_or("");
                if provided != expected.trim() {
                    eprintln!("[req={}] [ADMIN] Invalid webhook secret", req_id);
                    return Err(BlossomError::Forbidden("Invalid webhook secret".into()));
                }
            }
            _ => {
                eprintln!(
                    "[req={}] [ADMIN] Missing or invalid Authorization header",
                    req_id
                );
                return Err(BlossomError::AuthRequired("Webhook secret required".into()));
            }
        }
    } else {
        // Fail closed: reject requests if webhook_secret is not configured
        eprintln!(
            "[req={}] [ADMIN] webhook_secret not configured, rejecting request",
            req_id
        );
        return Err(BlossomError::Forbidden(
            "Webhook secret not configured".into(),
        ));
    }

    // Parse JSON body
    let body = req.take_body().into_string();
    let payload: serde_json::Value = serde_json::from_str(&body)
        .map_err(|e| BlossomError::BadRequest(format!("Invalid JSON: {}", e)))?;

    let sha256 = payload["sha256"]
        .as_str()
        .ok_or_else(|| BlossomError::BadRequest("Missing 'sha256' field".into()))?;

    let action = payload["action"]
        .as_str()
        .ok_or_else(|| BlossomError::BadRequest("Missing 'action' field".into()))?;

    eprintln!(
        "[req={}] [ADMIN] Moderation webhook: sha256={}, action={}",
        req_id, sha256, action
    );

    validate_sha256_format(sha256)?;
    let expected_statuses = parse_expected_statuses(payload.get("expected_status"))?;

    // Creator-delete: thin adapter over handle_creator_delete so /admin/moderate
    // and /admin/api/moderate produce the same response contract.
    //
    // Audit strategy: write `creator_delete_attempt` before the helper call and
    // `creator_delete` after success. A failure path leaves an attempt entry
    // without a paired success, which operators can query for directly. This
    // closes the audit gap that would otherwise exist if a soft-delete
    // succeeded but the physical byte delete failed (soft-delete is durable
    // even though we propagate the error to the caller).
    if action.eq_ignore_ascii_case("DELETE") {
        let metadata = get_blob_metadata_uncached(sha256)?
            .ok_or_else(|| BlossomError::NotFound("Blob not found".into()))?;

        if let Some(ref allowed) = expected_statuses {
            if !allowed.contains(&metadata.status) {
                let response = build_status_conflict_response(sha256, metadata.status, allowed);
                let mut resp = json_response(StatusCode::CONFLICT, &response);
                add_cors_headers(&mut resp);
                return Ok(resp);
            }
        }

        let reason = payload["reason"]
            .as_str()
            .unwrap_or("Creator-initiated deletion via kind 5");

        let physical_delete_enabled = config_flag_enabled("ENABLE_PHYSICAL_DELETE", false);

        let meta_json = serde_json::to_string(&metadata).ok();

        write_audit_log(
            sha256,
            "creator_delete_attempt",
            &metadata.owner,
            None,
            meta_json.as_deref(),
            Some(reason),
        );

        let outcome = match handle_creator_delete_conditional(
            sha256,
            &metadata,
            reason,
            physical_delete_enabled,
            &req_id,
            expected_statuses.as_deref(),
        )
        .map_err(|e| {
            eprintln!(
                "[req={}] [CREATOR-DELETE] handle_creator_delete failed for {}: {}",
                req_id, sha256, e
            );
            e
        })? {
            ConditionalCreatorDeleteOutcome::Deleted(outcome) => outcome,
            ConditionalCreatorDeleteOutcome::Conflict { current_status } => {
                let response = build_status_conflict_response(
                    sha256,
                    current_status,
                    expected_statuses.as_deref().unwrap_or(&[]),
                );
                let mut resp = json_response(StatusCode::CONFLICT, &response);
                add_cors_headers(&mut resp);
                return Ok(resp);
            }
        };

        write_audit_log(
            sha256,
            "creator_delete",
            &metadata.owner,
            None,
            meta_json.as_deref(),
            Some(reason),
        );

        let response = build_creator_delete_response(sha256, &outcome);
        let mut resp = json_response(StatusCode::OK, &response);
        add_cors_headers(&mut resp);
        return Ok(resp);
    }

    let new_status = map_webhook_moderate_action(action)?;

    // Update blob status conditionally against an uncached KV read.
    match update_blob_status_conditional(sha256, new_status, expected_statuses.as_deref()) {
        Ok(ConditionalStatusUpdate::Updated { .. }) => {
            eprintln!("[ADMIN] Updated blob {} to status {:?}", sha256, new_status);

            // Purge VCL cache so the new status takes effect immediately.
            // Banned/restricted content will 404 on next request; approved content will 200.
            storage::purge_policy_cache(sha256)?;

            let response = serde_json::json!({
                "success": true,
                "sha256": sha256,
                "status": format!("{:?}", new_status).to_lowercase(),
                "message": "Blob status updated"
            });
            let mut resp = json_response(StatusCode::OK, &response);
            add_cors_headers(&mut resp);
            Ok(resp)
        }
        Ok(ConditionalStatusUpdate::Conflict { current_status }) => {
            eprintln!(
                "[ADMIN] Refused conditional update on blob {}: current_status={}",
                sha256,
                current_status.as_api_str()
            );
            let response = build_status_conflict_response(
                sha256,
                current_status,
                expected_statuses.as_deref().unwrap_or(&[]),
            );
            let mut resp = json_response(StatusCode::CONFLICT, &response);
            add_cors_headers(&mut resp);
            Ok(resp)
        }
        Err(BlossomError::NotFound(_)) => {
            eprintln!("[ADMIN] Blob {} not found", sha256);
            let response = serde_json::json!({
                "success": false,
                "sha256": sha256,
                "error": "Blob not found"
            });
            let mut resp = json_response(StatusCode::NOT_FOUND, &response);
            add_cors_headers(&mut resp);
            Ok(resp)
        }
        Err(e) => {
            eprintln!("[ADMIN] Failed to update blob {}: {:?}", sha256, e);
            Err(e)
        }
    }
}

/// This header only removes processing permission; it does not establish provenance.
fn upload_encoding_requested(req: &Request) -> Result<bool> {
    match req.get_header("X-Divine-Video-Processing") {
        None => Ok(true),
        Some(value) if value.to_str().ok() == Some("copy-only") => Ok(false),
        Some(_) => Err(BlossomError::BadRequest(
            "X-Divine-Video-Processing must be copy-only when supplied".into(),
        )),
    }
}

fn handle_media_processing_policy(req: &Request, path: &str) -> Result<Response> {
    validate_transcoder_webhook(req, "MEDIA_POLICY")?;
    let hash = path.strip_prefix("/internal/media-policy/").unwrap_or("");
    if hash.len() != 64 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(BlossomError::BadRequest("Invalid media hash".into()));
    }
    // POP KV reads can be stale even without the application cache. Only the
    // origin may grant encoding permission; missing configuration must retry.
    let metadata = match crate::kv_origin::lookup(&format!("blob:{}", hash.to_lowercase()))? {
        Some(Some(entry)) => serde_json::from_slice::<Option<BlobMetadata>>(&entry.body)
            .map_err(|_| BlossomError::MetadataError("Invalid media policy metadata".into()))?,
        _ => None,
    };
    let Some(metadata) = metadata else {
        let mut response = json_response(StatusCode::SERVICE_UNAVAILABLE,
            &serde_json::json!({"error":"Media policy is not available yet"}));
        response.set_header("Retry-After", "5");
        return Ok(response);
    };
    if !metadata.sha256.eq_ignore_ascii_case(hash) {
        return Err(BlossomError::MetadataError("Media policy hash mismatch".into()));
    }
    let policy = if metadata.allows_video_encoding() { "allow_encode" } else { "copy_only" };
    Ok(json_response(StatusCode::OK, &serde_json::json!({"sha256":hash,"policy":policy})))
}

/// Report a blob's exact moderation status to services that may only process
/// publicly active media, such as offline AI-processing pilots.
///
/// Public blob routes hide banned, deleted and restricted media behind a 404 and
/// serve pending media like active media. This route reveals the exact status, so
/// it accepts only the dedicated `media_status_read_token`; neither the moderation
/// webhook secret nor the admin token grants it. The record comes from the KV
/// origin, never the POP-local cache, which can still say `active` after a ban.
/// Callers must treat anything other than a 200 with `status: "active"` and
/// `quarantined: false` as ineligible. Media its owner made private is reported
/// as `restricted`.
fn handle_media_status(req: &Request, path: &str) -> Result<Response> {
    let Some(provided) = admin::extract_bearer_token(req) else {
        return Err(BlossomError::AuthRequired("Media status token required".into()));
    };
    admin::validate_bearer_token_against_secret_keys(&provided, &["media_status_read_token"])?;
    let hash = path.strip_prefix("/internal/media-status/").unwrap_or("");
    if hash.len() != 64 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(BlossomError::BadRequest("Invalid media hash".into()));
    }
    let hash = hash.to_lowercase();
    let metadata = match crate::kv_origin::lookup(&format!("blob:{hash}"))? {
        // Without origin reads the answer could only come from a possibly stale cache.
        None => {
            let mut response = json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                &serde_json::json!({"error":"Media status is not available"}),
            );
            response.set_header("Retry-After", "5");
            return Ok(response);
        }
        Some(None) => None,
        Some(Some(entry)) => serde_json::from_slice::<Option<BlobMetadata>>(&entry.body)
            .map_err(|_| BlossomError::MetadataError("Invalid media status metadata".into()))?,
    };
    let Some(metadata) = metadata else {
        return Err(BlossomError::NotFound("Blob not found".into()));
    };
    if !metadata.sha256.eq_ignore_ascii_case(&hash) {
        return Err(BlossomError::MetadataError("Media status hash mismatch".into()));
    }
    let quarantined = !get_quarantine_holds(&hash)?.active_ids().is_empty();
    Ok(json_response(
        StatusCode::OK,
        &serde_json::json!({
            "sha256": hash,
            // Callers know only the moderation states, so media its owner made
            // private must not read as `active`.
            "status": metadata.serving_status().as_api_str(),
            "quarantined": quarantined,
        }),
    ))
}

/// Report anonymous public visibility metadata for Bunny's read-only origin
/// through an internal cacheable Bunny Pull Zone.
///
/// Requires `X-Divine-Policy-Token` matching `bunny_policy_read_token` (using a
/// custom header instead of `Authorization` so Bunny can cache `200` responses
/// by canonical URL). Reads directly from the Fastly KV origin (`kv_origin`)
/// so a post-purge cache miss can never refill from stale POP `simple_cache` or
/// eventually consistent edge KV replicas. Returns `503 no-store` if KV origin
/// reads are unconfigured or unavailable (letting Bunny fall back to live
/// `HEAD`). Denials (`401`/`404`) and non-public responses are always
/// `no-store`.
fn handle_internal_public_policy(req: &Request, path: &str) -> Result<Response> {
    let provided = req
        .get_header_str("x-divine-policy-token")
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| BlossomError::AuthRequired("Public policy token required".into()))?;
    admin::validate_bearer_token_against_secret_keys(provided, &["bunny_policy_read_token"])?;
    if req.get_query_str().is_some() {
        return Err(BlossomError::BadRequest(
            "Query parameters are not allowed on public policy".into(),
        ));
    }
    let hash = path.strip_prefix("/internal/public-policy/").unwrap_or("");
    if hash.len() != 64
        || !hash
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(BlossomError::BadRequest(
            "Public policy requires a lowercase 64-char hex hash".into(),
        ));
    }

    let metadata = match metadata::public_policy_metadata_from_origin(hash)? {
        // Without origin reads a cacheable 200 could refill from a stale POP KV replica.
        None => {
            let mut response = json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                &serde_json::json!({"error": "Public policy origin is not available"}),
            );
            response.set_header("Retry-After", "5");
            add_no_cache_headers(&mut response);
            response.set_header("CDN-Cache-Control", "no-store");
            return Ok(response);
        }
        Some(None) => return Err(BlossomError::NotFound("Blob not found".into())),
        Some(Some(metadata)) => metadata,
    };
    if !metadata.sha256.eq_ignore_ascii_case(hash) {
        return Err(BlossomError::MetadataError(
            "Public policy hash mismatch".into(),
        ));
    }

    match metadata.access_for(None, false) {
        BlobAccess::Allowed => {}
        BlobAccess::NotFound => return Err(BlossomError::NotFound("Blob not found".into())),
        BlobAccess::AgeGated => return Err(BlossomError::AuthRequired("age_restricted".into())),
    }

    let public_cache = blob_cache_policy(metadata.serving_status()) != BlobCachePolicy::PrivateNoStore
        && !metadata
            .mime_type
            .eq_ignore_ascii_case("application/octet-stream");

    let mut resp = json_response(
        StatusCode::OK,
        &serde_json::json!({
            "sha256": hash,
            "content_type": metadata.mime_type,
            "size": metadata.size,
            "public_cache": public_cache,
        }),
    );
    resp.set_header("X-Sha256", hash);
    resp.set_header("X-Content-Length", metadata.size.to_string());
    resp.set_header("X-Content-Type-Options", "nosniff");
    resp.set_header("Surrogate-Control", "no-store");
    resp.set_header("Surrogate-Key", hash);
    if public_cache {
        resp.set_header("Cache-Control", "public, max-age=0, s-maxage=86400");
        resp.set_header("CDN-Cache-Control", "public, max-age=86400");
        resp.set_header("CDN-Tag", hash);
    } else {
        resp.set_header("Cache-Control", "private, no-store");
        resp.set_header("CDN-Cache-Control", "no-store");
    }
    Ok(resp)
}

fn validate_transcoder_webhook(req: &Request, label: &str) -> Result<()> {
    let Some(provided) = admin::extract_bearer_token(req) else {
        eprintln!("[{}] Missing or invalid Authorization header", label);
        return Err(BlossomError::AuthRequired("Webhook secret required".into()));
    };

    match admin::validate_bearer_token_against_secret_keys(
        &provided,
        &["webhook_secret", "transcoder_webhook_secret"],
    ) {
        Ok(()) => Ok(()),
        Err(BlossomError::Forbidden(message)) if message == "Secret store not available" => {
            eprintln!("[{}] secret store not available, rejecting request", label);
            Err(BlossomError::Forbidden("Secret store not available".into()))
        }
        Err(_) => {
            eprintln!("[{}] Invalid webhook secret", label);
            Err(BlossomError::Forbidden("Invalid webhook secret".into()))
        }
    }
}

fn config_flag_enabled(key: &str, default: bool) -> bool {
    match crate::admin::get_config(key) {
        Some(value) => match value.trim().to_ascii_lowercase().as_str() {
            "true" | "1" => true,
            "false" | "0" => false,
            _ => default,
        },
        None => default,
    }
}

fn derivative_generation_guard_enabled() -> bool {
    config_flag_enabled("REQUIRE_DERIVATIVE_STATUS_GENERATION", true)
}

fn ignored_generation_response(
    sha256: &str,
    reason: &str,
    incoming: Option<u64>,
    stored: Option<u64>,
) -> Response {
    let response = serde_json::json!({
        "success": true,
        "sha256": sha256,
        "ignored": reason,
        "incoming_generation": incoming,
        "stored_generation": stored
    });
    let mut resp = json_response(StatusCode::OK, &response);
    add_cors_headers(&mut resp);
    resp
}

fn derivative_reconciliation_response(sha256: &str, label: &str, status: &str) -> Response {
    let response = serde_json::json!({
        "success": true,
        "sha256": sha256,
        "reconciliation": "pending",
        "message": format!("{} status accepted for later reconciliation", label),
        "status": status
    });
    let mut resp = json_response(StatusCode::ACCEPTED, &response);
    add_cors_headers(&mut resp);
    resp
}

fn generation_ignore_response(
    outcome: StatusUpdateOutcome,
    sha256: &str,
    label: &str,
) -> Option<Response> {
    let (reason, incoming, stored, log_detail) = match outcome {
        StatusUpdateOutcome::Applied => return None,
        StatusUpdateOutcome::StaleGeneration { incoming, stored } => (
            "stale_generation",
            incoming,
            stored,
            format!("incoming gen {:?} < stored {:?}", incoming, stored),
        ),
        StatusUpdateOutcome::DuplicateGeneration { incoming, stored } => (
            "duplicate_generation",
            incoming,
            stored,
            format!("incoming gen {:?} == stored {:?}", incoming, stored),
        ),
        StatusUpdateOutcome::MissingGeneration { stored } => (
            "missing_generation",
            None,
            stored,
            format!("stored gen {:?}", stored),
        ),
        StatusUpdateOutcome::MalformedGeneration { stored } => (
            "malformed_generation",
            None,
            stored,
            format!("stored gen {:?}", stored),
        ),
        StatusUpdateOutcome::IgnoredNonAuthoritative { incoming, stored } => (
            "non_authoritative_ignored",
            incoming,
            stored,
            format!(
                "non-authoritative failure ignored for completed/terminal transcript (incoming gen {:?}, stored {:?})",
                incoming, stored
            ),
        ),
        StatusUpdateOutcome::DeferredActiveRetryFence { retry_after } => (
            "active_retry_fence",
            None,
            None,
            format!(
                "update deferred while active retry_after fence ({}) is in effect",
                retry_after
            ),
        ),
    };
    eprintln!(
        "[{}] Ignoring {} callback for {}: {}",
        label, reason, sha256, log_detail
    );
    Some(ignored_generation_response(
        sha256, reason, incoming, stored,
    ))
}

/// POST /admin/transcode-status - Webhook from divine-transcoder service
/// Updates transcode status for a blob after HLS generation
fn handle_transcode_status(mut req: Request) -> Result<Response> {
    validate_transcoder_webhook(&req, "TRANSCODE")?;

    // Parse JSON body
    let body = req.take_body().into_string();
    let payload: serde_json::Value = serde_json::from_str(&body)
        .map_err(|e| BlossomError::BadRequest(format!("Invalid JSON: {}", e)))?;

    let parsed = parse_transcode_status_webhook_payload(&payload, unix_timestamp_secs())?;
    let sha256 = parsed.sha256.as_str();

    eprintln!(
        "[TRANSCODE] Status webhook: sha256={}, status={:?}, new_size={:?}, dim={:?}, error_code={:?}, terminal={}",
        sha256,
        parsed.status,
        parsed.new_size,
        parsed.dim,
        parsed.error_code,
        parsed.terminal
    );

    validate_sha256_format(sha256)?;

    // Update transcode status (and optionally file size and dimensions if provided)
    use crate::metadata::update_transcode_status_with_metadata;
    match update_transcode_status_with_metadata(
        sha256,
        parsed.status,
        parsed.new_size,
        parsed.dim.clone(),
        TranscodeMetadataUpdate {
            error_code: parsed.error_code.clone(),
            error_message: parsed.error_message.clone(),
            last_attempt_at: Some(current_timestamp()),
            retry_after: parsed.retry_after_epoch_secs,
            terminal: Some(parsed.terminal),
            increment_attempt_count: matches!(parsed.status, TranscodeStatus::Failed),
            generation: parsed.generation,
            require_generation_after_versioned: derivative_generation_guard_enabled(),
            malformed_generation: parsed.malformed_generation,
        },
    ) {
        Ok(outcome) => {
            if let Some(resp) = generation_ignore_response(outcome, sha256, "TRANSCODE") {
                return Ok(resp);
            }
            if let Some(ref d) = parsed.dim {
                eprintln!(
                    "[TRANSCODE] Updated blob {} to transcode status {:?} with dim {}",
                    sha256, parsed.status, d
                );
            } else if let Some(size) = parsed.new_size {
                eprintln!(
                    "[TRANSCODE] Updated blob {} to transcode status {:?} with new size {}",
                    sha256, parsed.status, size
                );
            } else {
                eprintln!(
                    "[TRANSCODE] Updated blob {} to transcode status {:?}",
                    sha256, parsed.status
                );
            }

            // Purge VCL cache on transcode completion so any cached 202 is evicted
            // and clients get the actual content on next request.
            if matches!(
                parsed.status,
                TranscodeStatus::Complete | TranscodeStatus::Failed
            ) {
                purge_edge_cache(sha256);
            }

            let response = serde_json::json!({
                "success": true,
                "sha256": sha256,
                "transcode_status": format!("{:?}", parsed.status).to_lowercase(),
                "message": "Transcode status updated"
            });
            let mut resp = json_response(StatusCode::OK, &response);
            add_cors_headers(&mut resp);
            Ok(resp)
        }
        Err(BlossomError::NotFound(_)) => {
            eprintln!(
                "[TRANSCODE] Reconciliation pending for missing blob {} status={:?} error_code={:?} retry_after={:?}",
                sha256,
                parsed.status,
                parsed.error_code,
                parsed.retry_after_epoch_secs
            );
            Ok(derivative_reconciliation_response(
                sha256,
                "Transcode",
                &format!("{:?}", parsed.status).to_lowercase(),
            ))
        }
        Err(e) => {
            eprintln!("[TRANSCODE] Failed to update blob {}: {:?}", sha256, e);
            Err(e)
        }
    }
}

/// POST /admin/transcript-status - Webhook from divine-transcoder service
/// Updates transcript status for a blob after VTT generation
fn handle_transcript_status(mut req: Request) -> Result<Response> {
    validate_transcoder_webhook(&req, "TRANSCRIPT")?;

    // Parse JSON body
    let body = req.take_body().into_string();
    let payload: serde_json::Value = serde_json::from_str(&body)
        .map_err(|e| BlossomError::BadRequest(format!("Invalid JSON: {}", e)))?;

    let parsed = parse_transcript_status_webhook_payload(&payload, unix_timestamp_secs())?;
    let sha256 = parsed.sha256.as_str();

    eprintln!(
        "[TRANSCRIPT] Status webhook: sha256={}, status={:?}, job_id={:?}",
        sha256, parsed.status, parsed.job_id
    );

    validate_sha256_format(sha256)?;

    use crate::metadata::update_transcript_status_with_observed;
    match update_transcript_status_with_observed(
        sha256,
        parsed.status,
        TranscriptMetadataUpdate {
            error_code: parsed.error_code.clone(),
            error_message: parsed.error_message.clone(),
            last_attempt_at: Some(current_timestamp()),
            retry_after: parsed.retry_after_epoch_secs,
            terminal: Some(parsed.terminal),
            increment_attempt_count: matches!(parsed.status, TranscriptStatus::Failed)
                && !crate::metadata::is_non_authoritative_transcript_failure(
                    parsed.error_code.as_deref(),
                ),
            generation: parsed.generation,
            require_generation_after_versioned: derivative_generation_guard_enabled(),
            malformed_generation: parsed.malformed_generation,
            now_epoch_secs: Some(unix_timestamp_secs()),
            webhook_claim_id: parsed.dispatch_claim_id.clone(),
            ..TranscriptMetadataUpdate::default()
        },
    ) {
        Ok((outcome, authoritative_blob)) => {
            // Evaluate duplicate-terminal recovery directly from the
            // authoritative blob record that produced the CAS outcome (never
            // via a separate potentially-stale edge read). Covers both Complete
            // and authoritative Failed redeliveries after partial KV writes, as
            // well as tracked `transcription_queue_full` refunds when the blob
            // is already Complete/terminal.
            let duplicate_terminal_reconcile = should_reconcile_duplicate_terminal_subtitle_job(
                outcome,
                &parsed,
                Some(&authoritative_blob),
            );
            let tracked_non_authoritative_reconcile =
                should_reconcile_tracked_non_authoritative_on_preserved_blob(outcome, &parsed);
            let addressed_stale_complete_reconcile =
                should_reconcile_addressed_stale_complete_subtitle_job(
                    outcome,
                    &parsed,
                    Some(&authoritative_blob),
                );
            let addressed_stale_authoritative_failure_reconcile = !duplicate_terminal_reconcile
                && should_reconcile_addressed_stale_authoritative_failure_subtitle_job(
                    outcome, &parsed,
                );
            let addressed_stale_terminal_reconcile = addressed_stale_complete_reconcile
                || addressed_stale_authoritative_failure_reconcile;
            if !duplicate_terminal_reconcile
                && !tracked_non_authoritative_reconcile
                && !addressed_stale_terminal_reconcile
            {
                if let Some(resp) = generation_ignore_response(outcome, sha256, "TRANSCRIPT") {
                    return Ok(resp);
                }
            }
            if duplicate_terminal_reconcile {
                eprintln!(
                    "[TRANSCRIPT] Reconciling subtitle job for duplicate {:?} webhook {} (gen {:?})",
                    parsed.status, sha256, parsed.generation
                );
            } else if addressed_stale_complete_reconcile {
                eprintln!(
                    "[TRANSCRIPT] Reconciling explicitly addressed subtitle job {:?} for stale Complete {} (gen {:?})",
                    parsed.job_id, sha256, parsed.generation
                );
            } else if addressed_stale_authoritative_failure_reconcile {
                eprintln!(
                    "[TRANSCRIPT] Reconciling explicitly addressed subtitle job {:?} for stale authoritative Failed {} (gen {:?})",
                    parsed.job_id, sha256, parsed.generation
                );
            } else if tracked_non_authoritative_reconcile {
                eprintln!(
                    "[TRANSCRIPT] Reconciling tracked {:?} subtitle job on preserved blob {}",
                    parsed.error_code, sha256
                );
            } else {
                eprintln!(
                    "[TRANSCRIPT] Updated blob {} to transcript status {:?}",
                    sha256, parsed.status
                );
            }

            // Purge VCL/content caches immediately after blob completion (or on
            // duplicate-completion recovery) independently of the fallible
            // subtitle-job CAS so partial webhook failures never leave stale
            // VTT responses cached behind a completed transcript.
            if should_purge_transcript_caches_for_webhook(
                outcome,
                parsed.status,
                parsed.error_code.as_deref(),
                duplicate_terminal_reconcile,
            ) {
                purge_transcript_content_cache(sha256);
                purge_edge_cache(sha256);
            }

            // If a subtitle job exists, keep it in sync with webhook status and
            // metadata via origin-preferred lookups and generation-checked KV
            // CAS so neither a newly published hash mapping nor a newly created
            // job_id can be missed on a stale edge replica.
            let subtitle_job_id = if let Some(ref id) = parsed.job_id {
                Some(id.clone())
            } else {
                get_subtitle_job_id_by_hash_authoritative(sha256)?
            };

            if let Some(ref job_id) = subtitle_job_id {
                let mut seen_attempt = false;
                let cas_outcome = update_subtitle_job_conditionally_origin_preferred_status(
                    job_id,
                    |job| {
                        if addressed_stale_terminal_reconcile {
                            apply_addressed_stale_terminal_to_subtitle_job_cas(
                                job,
                                sha256,
                                &parsed,
                                &mut seen_attempt,
                            )
                        } else {
                            apply_transcript_webhook_to_subtitle_job_cas(
                                job,
                                sha256,
                                &parsed,
                                &mut seen_attempt,
                            )
                        }
                    },
                )?;
                if let Some(updated_job_id) =
                    resolve_webhook_subtitle_job_cas_outcome(cas_outcome)?
                {
                    let is_non_authoritative = matches!(parsed.status, TranscriptStatus::Failed)
                        && crate::metadata::is_non_authoritative_transcript_failure(
                            parsed.error_code.as_deref(),
                        );
                    if !is_non_authoritative && !addressed_stale_terminal_reconcile {
                        // Add-only backfill so delayed callbacks for a superseded
                        // job_id never overwrite a newer hash-to-job mapping.
                        let _ = set_subtitle_job_id_for_hash_if_absent(sha256, &updated_job_id)?;
                    }
                }
            }

            // If an authoritative Complete callback carried an explicit job_id
            // (e.g., lock owner job A) while a concurrent `force: true` job B
            // became canonical and hit lock contention (`already_processing`),
            // reconcile canonical job B to Ready as well. Skip for stale-blob
            // addressed recovery so newer canonical jobs/mappings stay untouched.
            if matches!(parsed.status, TranscriptStatus::Complete)
                && parsed.job_id.is_some()
                && !addressed_stale_terminal_reconcile
            {
                if let Some(canonical_job_id) = get_subtitle_job_id_by_hash_authoritative(sha256)? {
                    if parsed.job_id.as_deref() != Some(canonical_job_id.as_str()) {
                        let mut seen_canonical = false;
                        let canonical_cas =
                            update_subtitle_job_conditionally_origin_preferred_status(
                                &canonical_job_id,
                                |job| {
                                    apply_transcript_webhook_to_subtitle_job_cas(
                                        job,
                                        sha256,
                                        &parsed,
                                        &mut seen_canonical,
                                    )
                                },
                            )?;
                        let _ = resolve_webhook_subtitle_job_cas_outcome(canonical_cas)?;
                    }
                }
            }

            if duplicate_terminal_reconcile
                || tracked_non_authoritative_reconcile
                || addressed_stale_terminal_reconcile
            {
                if let Some(resp) = generation_ignore_response(outcome, sha256, "TRANSCRIPT") {
                    return Ok(resp);
                }
            }

            let response = serde_json::json!({
                "success": true,
                "sha256": sha256,
                "transcript_status": format!("{:?}", parsed.status).to_lowercase(),
                "message": "Transcript status updated"
            });
            let mut resp = json_response(StatusCode::OK, &response);
            add_cors_headers(&mut resp);
            Ok(resp)
        }
        Err(BlossomError::NotFound(_)) => {
            eprintln!(
                "[TRANSCRIPT] Reconciliation pending for missing blob {} status={:?} error_code={:?} retry_after={:?}",
                sha256,
                parsed.status,
                parsed.error_code,
                parsed.retry_after_epoch_secs
            );
            Ok(derivative_reconciliation_response(
                sha256,
                "Transcript",
                &format!("{:?}", parsed.status).to_lowercase(),
            ))
        }
        Err(e) => {
            eprintln!("[TRANSCRIPT] Failed to update blob {}: {:?}", sha256, e);
            Err(e)
        }
    }
}

/// GET / - Landing page
fn handle_landing_page() -> Response {
    let html = include_str!("landing.html");

    let mut resp = Response::from_status(StatusCode::OK);
    resp.set_header(header::CONTENT_TYPE, "text/html; charset=utf-8");
    resp.set_body(html);
    resp
}

/// Create JSON response
fn json_response<T: serde::Serialize>(status: StatusCode, body: &T) -> Response {
    let json = serde_json::to_string(body).unwrap_or_else(|_| "{}".into());
    let mut resp = Response::from_status(status);
    resp.set_header(header::CONTENT_TYPE, "application/json");
    resp.set_body(json);
    resp
}

/// Extract the leading SHA-256 hash from a hash-addressed path
/// (`/<hash>`, `/<hash>.mp4`, `/<hash>/hls/...`), matching the prefix shape
/// that vcl/recv.vcl routes to the Compute lookup backend. Returns the
/// lowercased hash so the key matches the Surrogate-Key set on successful
/// responses.
fn surrogate_key_hash_from_path(path: &str) -> Option<String> {
    let hash = path.strip_prefix('/')?.get(..64)?;
    if hash.len() == 64 && hash.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(hash.to_lowercase())
    } else {
        None
    }
}

/// Create error response
fn error_response(error: &BlossomError) -> Response {
    let mut resp = Response::from_status(error.status_code());
    resp.set_header(header::CONTENT_TYPE, "application/json");

    let body = serde_json::json!({
        "error": error.message()
    });
    resp.set_body(body.to_string());
    add_cors_headers(&mut resp);

    if let BlossomError::ServiceUnavailable { retry_after, .. } = error {
        resp.set_header("Cache-Control", "no-store");
        if let Some(value) = retry_after {
            resp.set_header(header::RETRY_AFTER, value);
        }
    }

    // Cap how long CDN caches 404s from access-controlled blobs.
    // Without this, moderation status changes (e.g. Restricted -> Active)
    // stay invisible at the edge until Fastly's default TTL expires.
    if error.status_code() == StatusCode::NOT_FOUND {
        resp.set_header("Cache-Control", "no-store");
        resp.set_header("Surrogate-Control", "max-age=60");
    }

    resp
}

fn apply_cache_headers(resp: &mut Response, headers: &CacheHeaders<'_>) {
    resp.set_header("Cache-Control", headers.cache_control);
    resp.set_header("Surrogate-Control", headers.surrogate_control);
    resp.set_header("Surrogate-Key", headers.surrogate_key);
}

/// Cache headers for *derived* content: renditions, HLS manifests and segments,
/// and transcripts.
///
/// Unlike the blob, these are not immutable. The transcoder regenerates renditions
/// via `/backfill-fmp4`, and `scan_and_repair_vtts.py` rewrites transcripts — both
/// while the URL stays the same. Marking them `immutable` tells a browser never to
/// revalidate, even on reload, and browser caches cannot be purged; a client that
/// fetched a broken transcript would keep it for the full year.
///
/// The edge TTL stays long because `purge_edge_cache` can invalidate it instantly by
/// Surrogate-Key. Only the browser TTL needs to be short enough that a repair reaches
/// clients that already cached the old version.
fn add_derivative_cache_headers(resp: &mut Response, hash: &str) {
    apply_cache_headers(resp, &mutable_derivative_cache_headers(hash));
}

/// Apply the delivery cache policy to a blob response. Generic MIME can be
/// corrected after publish, so a stale KV read must never refill an immutable
/// delivery entry with the generic header.
fn add_blob_response_cache_headers(resp: &mut Response, hash: &str, status: Option<BlobStatus>) {
    let policy = match (status, has_generic_blob_mime(resp)) {
        (Some(status), false) => blob_cache_policy(status),
        _ => BlobCachePolicy::PrivateNoStore,
    };
    apply_cache_headers(resp, &cache_headers_for_policy(policy, hash));
}

fn has_generic_blob_mime(response: &Response) -> bool {
    response
        .get_header_str("Content-Type")
        .is_some_and(|value| value.eq_ignore_ascii_case("application/octet-stream"))
}

/// Cache headers for authenticated or admin-only content that must not be
/// stored in shared caches.
fn add_private_cache_headers(resp: &mut Response, hash: &str) {
    apply_cache_headers(
        resp,
        &cache_headers_for_policy(BlobCachePolicy::PrivateNoStore, hash),
    );
}

/// Mark a response as explicitly uncacheable (used for 202 in-progress responses).
/// Defence-in-depth: VCL vcl_fetch also marks 202s uncacheable, but belt-and-suspenders.
fn add_no_cache_headers(resp: &mut Response) {
    resp.set_header("Cache-Control", "no-store");
    resp.set_header("Surrogate-Control", "no-store");
}

const MAX_BUNNY_EDGE_PURGE_ZONES: usize = 2;
const BUNNY_BATCH_PURGE_REQUEST_MARGIN: usize = 2;
const FASTLY_PURGE_SERVICES: &[(&str, &str)] = &[
    ("ML7R82HKfmTaqTpHExIDVN", "VCL"),     // divine.video website
    ("pOvEEWykEbpnylqst1KTrR", "Compute"), // media.divine.video (Blossom)
];

std::thread_local! {
    static DEFER_BUNNY_EDGE_PURGE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

pub(crate) struct DeferBunnyEdgePurge {
    previous: bool,
}

impl Drop for DeferBunnyEdgePurge {
    fn drop(&mut self) {
        DEFER_BUNNY_EDGE_PURGE.with(|flag| flag.set(self.previous));
    }
}

/// Defer Bunny edge purges within `purge_edge_cache` so callers that still
/// need origin credentials (e.g. legacy physical creator delete) do not spend a
/// Fastly secret slot or issue duplicate Bunny purges before origin erasure.
pub(crate) fn defer_bunny_edge_purge() -> DeferBunnyEdgePurge {
    let previous = DEFER_BUNNY_EDGE_PURGE.with(|flag| flag.replace(true));
    DeferBunnyEdgePurge { previous }
}

fn normalize_bunny_purge_hash(surrogate_key: &str) -> Option<String> {
    if surrogate_key.len() == 64 && surrogate_key.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(surrogate_key.to_ascii_lowercase())
    } else {
        None
    }
}

fn is_valid_bunny_purge_zone(zone: &str) -> bool {
    if zone.is_empty() || zone.len() > 253 || !zone.contains('.') {
        return false;
    }
    zone.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn parse_bunny_edge_purge_zones(raw: &str) -> Option<Vec<String>> {
    let mut zones = Vec::new();
    for part in raw.split(',') {
        let zone = part.trim().to_ascii_lowercase();
        if zone.is_empty() {
            continue;
        }
        if !is_valid_bunny_purge_zone(&zone) {
            return None;
        }
        if !zones.contains(&zone) {
            zones.push(zone);
        }
    }
    if zones.is_empty() || zones.len() > MAX_BUNNY_EDGE_PURGE_ZONES {
        return None;
    }
    Some(zones)
}

fn build_bunny_edge_purge_url(zone: &str, surrogate_key: &str) -> Option<String> {
    let hash = normalize_bunny_purge_hash(surrogate_key)?;
    if !is_valid_bunny_purge_zone(zone) {
        return None;
    }
    let zone = zone.to_ascii_lowercase();
    let purge_url = format!("https%3A%2F%2F{zone}%2F{hash}%2A");
    Some(format!(
        "https://api.bunny.net/purge?url={purge_url}&async=false"
    ))
}

fn build_bunny_policy_cache_edge_purge_url(zone: &str, surrogate_key: &str) -> Option<String> {
    let hash = normalize_bunny_purge_hash(surrogate_key)?;
    if !is_valid_bunny_purge_zone(zone) {
        return None;
    }
    let zone = zone.to_ascii_lowercase();
    let purge_url = format!("https%3A%2F%2F{zone}%2Finternal%2Fpublic-policy%2F{hash}");
    Some(format!(
        "https://api.bunny.net/purge?url={purge_url}&async=false"
    ))
}

fn parse_purge_header_secret(raw: &str) -> Option<fastly::http::HeaderValue> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    fastly::http::HeaderValue::from_str(trimmed).ok()
}

fn collect_bunny_batch_hashes(surrogate_keys: &[String]) -> Vec<String> {
    let mut hashes = Vec::new();
    for key in surrogate_keys {
        let Some(hash) = normalize_bunny_purge_hash(key) else {
            continue;
        };
        if !hashes.contains(&hash) {
            hashes.push(hash);
        }
    }
    hashes
}

fn bunny_batch_purge_hash_limit(zone_count: usize, fastly_requests_sent: usize) -> usize {
    if zone_count == 0 {
        return 0;
    }
    let reserved = fastly_requests_sent.saturating_add(BUNNY_BATCH_PURGE_REQUEST_MARGIN);
    COMPUTE_BACKEND_REQUEST_LIMIT.saturating_sub(reserved) / zone_count
}

/// Purge content from the Fastly VCL/Compute caches by Surrogate-Key and from
/// configured outer Bunny CDN delivery zones (`bunny_delivery_zones`) by hash
/// prefix wildcard. Best-effort: logs errors but never fails the calling request.
pub(crate) fn purge_edge_cache(surrogate_key: &str) {
    purge_fastly_edge_cache(surrogate_key);
    if !DEFER_BUNNY_EDGE_PURGE.with(std::cell::Cell::get) {
        purge_bunny_edge_cache(surrogate_key);
    }
}

/// Batch purge for callers approving multiple hashes in one execution.
/// Sends multi-key Fastly purges first, then bounds Bunny wildcard purges so
/// total backend requests stay within Fastly Compute's 32-request ceiling.
pub(crate) fn purge_edge_cache_batch(surrogate_keys: &[String]) {
    let fastly_requests_sent = purge_fastly_edge_cache_batch(surrogate_keys);
    if !DEFER_BUNNY_EDGE_PURGE.with(std::cell::Cell::get) {
        purge_bunny_edge_cache_batch(surrogate_keys, fastly_requests_sent);
    }
}

fn read_fastly_purge_token(key_label: &str) -> Option<fastly::http::HeaderValue> {
    if !crate::request_bindings::can_read_secret("fastly_api_token") {
        eprintln!(
            "[PURGE] Fastly purge skipped for {}: secret read budget exhausted",
            key_label
        );
        return None;
    }
    match storage::get_secret("fastly_api_token")
        .ok()
        .and_then(|token| parse_purge_header_secret(&token))
    {
        Some(token) => Some(token),
        None => {
            eprintln!("[PURGE] fastly_api_token not configured or invalid, skipping Fastly cache purge");
            None
        }
    }
}

fn purge_fastly_edge_cache(surrogate_key: &str) {
    let Some(api_token) = read_fastly_purge_token(surrogate_key) else {
        return;
    };

    for &(service_id, label) in FASTLY_PURGE_SERVICES {
        let url = format!(
            "https://api.fastly.com/service/{}/purge/{}",
            service_id, surrogate_key
        );

        let mut purge_req = Request::new(Method::POST, &url);
        purge_req.set_header("Host", "api.fastly.com");
        purge_req.set_header("Fastly-Key", api_token.clone());
        purge_req.set_header("Accept", "application/json");

        match purge_req.send("fastly_api") {
            Ok(resp) => {
                let status = resp.get_status();
                if status.is_success() {
                    eprintln!("[PURGE] {} cache purged for key={}", label, surrogate_key);
                } else {
                    eprintln!(
                        "[PURGE] {} purge failed for key={}: HTTP {}",
                        label,
                        surrogate_key,
                        status.as_u16()
                    );
                }
            }
            Err(e) => {
                eprintln!(
                    "[PURGE] {} purge request failed for key={}: {}",
                    label, surrogate_key, e
                );
            }
        }
    }
}

fn purge_fastly_edge_cache_batch(surrogate_keys: &[String]) -> usize {
    let hashes = collect_bunny_batch_hashes(surrogate_keys);
    if hashes.is_empty() {
        return 0;
    }
    let Some(api_token) = read_fastly_purge_token("batch") else {
        return 0;
    };

    let mut sent = 0usize;
    for chunk in hashes.chunks(256) {
        let joined = chunk.join(" ");
        let Ok(header_val) = fastly::http::HeaderValue::from_str(&joined) else {
            eprintln!("[PURGE] Fastly batch purge skipped chunk: invalid Surrogate-Key header");
            continue;
        };
        for &(service_id, label) in FASTLY_PURGE_SERVICES {
            let url = format!("https://api.fastly.com/service/{}/purge", service_id);
            let mut purge_req = Request::new(Method::POST, &url);
            purge_req.set_header("Host", "api.fastly.com");
            purge_req.set_header("Fastly-Key", api_token.clone());
            purge_req.set_header("Accept", "application/json");
            purge_req.set_header("Surrogate-Key", header_val.clone());

            sent += 1;
            match purge_req.send("fastly_api") {
                Ok(resp) => {
                    let status = resp.get_status();
                    if status.is_success() {
                        eprintln!(
                            "[PURGE] {} batch cache purged for {} key(s)",
                            label,
                            chunk.len()
                        );
                    } else {
                        eprintln!(
                            "[PURGE] {} batch purge failed for {} key(s): HTTP {}",
                            label,
                            chunk.len(),
                            status.as_u16()
                        );
                    }
                }
                Err(e) => {
                    eprintln!(
                        "[PURGE] {} batch purge request failed for {} key(s): {}",
                        label,
                        chunk.len(),
                        e
                    );
                }
            }
        }
    }
    sent
}

fn load_bunny_edge_purge_context(
    key_label: &str,
) -> Option<(Option<String>, Vec<String>, fastly::http::HeaderValue)> {
    let zones = match storage::optional_config("bunny_delivery_zones") {
        Ok(Some(raw)) if !raw.trim().is_empty() => match parse_bunny_edge_purge_zones(&raw) {
            Some(zones) => zones,
            None => {
                eprintln!(
                    "[PURGE] Invalid bunny_delivery_zones config, skipping Bunny delivery cache purge for key={}",
                    key_label
                );
                Vec::new()
            }
        },
        Ok(Some(_)) | Ok(None) => Vec::new(),
        Err(e) => {
            eprintln!(
                "[PURGE] Bunny purge config lookup failed for key={}: {}",
                key_label, e
            );
            Vec::new()
        }
    };
    let policy_zone = match storage::bunny_policy_cache_zone() {
        Ok(zone) => zone,
        Err(e) => {
            eprintln!(
                "[PURGE] Invalid bunny_policy_cache_zone config for key={key_label}: {e}"
            );
            None
        }
    };
    if zones.is_empty() && policy_zone.is_none() {
        return None;
    }
    if !crate::request_bindings::can_read_secret("bunny_api_key") {
        eprintln!(
            "[PURGE] Bunny purge skipped for key={}: secret read budget exhausted",
            key_label
        );
        return None;
    }
    let api_key = match storage::get_secret("bunny_api_key")
        .ok()
        .and_then(|key| parse_purge_header_secret(&key))
    {
        Some(key) => key,
        None => {
            eprintln!(
                "[PURGE] bunny_api_key not configured or invalid, skipping Bunny cache purge for key={}",
                key_label
            );
            return None;
        }
    };
    Some((policy_zone, zones, api_key))
}

fn send_bunny_edge_purge_urls(
    hash: &str,
    urls: &[String],
    api_key: &fastly::http::HeaderValue,
) {
    let mut pending = Vec::new();
    for url in urls {
        let mut purge_req = Request::new(Method::POST, url);
        purge_req.set_header("Host", "api.bunny.net");
        purge_req.set_header("AccessKey", api_key.clone());
        match purge_req.send_async("bunny_api") {
            Ok(handle) => pending.push(handle),
            Err(e) => {
                eprintln!(
                    "[PURGE] Bunny purge request failed for key={} ({}): {}",
                    hash, url, e
                );
            }
        }
    }

    while !pending.is_empty() {
        let (result, remaining) = fastly::http::request::select(pending);
        pending = remaining;
        match result {
            Ok(resp) => {
                let status = resp.get_status();
                let target = resp
                    .get_backend_request()
                    .map(|r| r.get_url_str())
                    .unwrap_or("unknown");
                if status.is_success() {
                    eprintln!("[PURGE] Bunny cache purged for key={} ({})", hash, target);
                } else {
                    eprintln!(
                        "[PURGE] Bunny purge failed for key={} ({}): HTTP {}",
                        hash,
                        target,
                        status.as_u16()
                    );
                }
            }
            Err(e) => {
                let err_msg = e.to_string();
                let sent = e.into_sent_req();
                eprintln!(
                    "[PURGE] Bunny purge request failed for key={} ({}): {}",
                    hash,
                    sent.get_url_str(),
                    err_msg
                );
            }
        }
    }
}

fn dispatch_bunny_purge_for_hash(
    hash: &str,
    policy_zone: Option<&str>,
    zones: &[String],
    api_key: &fastly::http::HeaderValue,
) {
    // Purge the policy cache strictly before media delivery zones so a
    // subsequent miss cannot refill the media cache from stale edge policy.
    if let Some(url) =
        policy_zone.and_then(|zone| build_bunny_policy_cache_edge_purge_url(zone, hash))
    {
        send_bunny_edge_purge_urls(hash, &[url], api_key);
    }
    let delivery_urls: Vec<String> = zones
        .iter()
        .filter_map(|zone| build_bunny_edge_purge_url(zone, hash))
        .collect();
    if !delivery_urls.is_empty() {
        send_bunny_edge_purge_urls(hash, &delivery_urls, api_key);
    }
}

pub(crate) fn purge_bunny_edge_cache(surrogate_key: &str) {
    let Some(hash) = normalize_bunny_purge_hash(surrogate_key) else {
        return;
    };
    let Some((policy_zone, zones, api_key)) = load_bunny_edge_purge_context(&hash) else {
        return;
    };
    dispatch_bunny_purge_for_hash(&hash, policy_zone.as_deref(), &zones, &api_key);
}

fn purge_bunny_edge_cache_batch(surrogate_keys: &[String], fastly_requests_sent: usize) {
    let hashes = collect_bunny_batch_hashes(surrogate_keys);
    if hashes.is_empty() {
        return;
    }
    let Some((policy_zone, zones, api_key)) = load_bunny_edge_purge_context("batch") else {
        return;
    };
    let total_zones = zones.len() + usize::from(policy_zone.is_some());
    let max_hashes = bunny_batch_purge_hash_limit(total_zones, fastly_requests_sent);
    if max_hashes == 0 {
        eprintln!(
            "[PURGE] Bunny batch purge skipped for {} hash(es): backend request budget exhausted",
            hashes.len()
        );
        return;
    }
    for hash in hashes.iter().take(max_hashes) {
        dispatch_bunny_purge_for_hash(hash, policy_zone.as_deref(), &zones, &api_key);
    }
    if hashes.len() > max_hashes {
        eprintln!(
            "[PURGE] Bunny batch purge truncated after {}/{} hashes to stay within Compute backend request budget",
            max_hashes,
            hashes.len()
        );
    }
}

fn add_cors_headers(resp: &mut Response) {
    resp.set_header("Access-Control-Allow-Origin", "*");
    resp.set_header(
        "Access-Control-Allow-Methods",
        "GET, HEAD, PUT, POST, DELETE, OPTIONS",
    );
    resp.set_header(
        "Access-Control-Allow-Headers",
        "Authorization, Content-Type, X-Sha256, X-SHA-256, X-Content-Length, X-Content-Type, X-Request-Id, X-Divine-Video-Processing",
    );
    resp.set_header("Access-Control-Expose-Headers", upload_exposed_headers());
}

#[derive(Debug, PartialEq, Eq)]
struct UploadCapabilityHeaders {
    extensions: &'static str,
    control_host: String,
    data_host: &'static str,
    resumable_threshold_bytes: u64,
    direct_upload_max_bytes: u64,
}

fn upload_exposed_headers() -> &'static str {
    // Retry-After lets a browser client read the throttle backoff on a 429.
    "X-Sha256, X-Content-Length, X-C2PA-Manifest-Id, X-Source-Sha256, X-Content-SHA256, X-Audio-Duration, X-Audio-Size, X-Divine-Upload-Extensions, X-Divine-Upload-Control-Host, X-Divine-Upload-Data-Host, X-Divine-Upload-Resumable-Threshold, X-Divine-Direct-Upload-Max-Bytes, X-Reason, Retry-After, Content-Language, X-Divine-Machine-Translated"
}

fn upload_control_host(public_host: Option<&str>) -> String {
    public_host.unwrap_or("media.divine.video").to_string()
}

fn upload_capability_headers(control_host: &str) -> UploadCapabilityHeaders {
    UploadCapabilityHeaders {
        extensions: DIVINE_UPLOAD_EXTENSION_RESUMABLE,
        control_host: control_host.to_string(),
        data_host: UPLOAD_SERVICE_HOST,
        resumable_threshold_bytes: RESUMABLE_UPLOAD_THRESHOLD_BYTES,
        direct_upload_max_bytes: DIRECT_UPLOAD_MAX_BYTES,
    }
}

fn add_upload_capability_headers(resp: &mut Response, control_host: &str) {
    let headers = upload_capability_headers(control_host);
    resp.set_header("X-Divine-Upload-Extensions", headers.extensions);
    resp.set_header("X-Divine-Upload-Control-Host", headers.control_host);
    resp.set_header("X-Divine-Upload-Data-Host", headers.data_host);
    resp.set_header(
        "X-Divine-Upload-Resumable-Threshold",
        headers.resumable_threshold_bytes.to_string(),
    );
    resp.set_header(
        "X-Divine-Direct-Upload-Max-Bytes",
        headers.direct_upload_max_bytes.to_string(),
    );
    add_no_cache_headers(resp);
}

/// CORS preflight response
fn cors_preflight_response() -> Response {
    let mut resp = Response::from_status(StatusCode::NO_CONTENT);
    add_cors_headers(&mut resp);
    resp.set_header("Access-Control-Max-Age", "86400");
    resp
}

/// Get base URL for blob descriptors from request Host header.
/// Prefers X-Original-Host (set by VCL when service-chaining) over the Host header,
/// so that BlobDescriptor URLs reflect the public-facing domain.
fn get_base_url(req: &Request) -> String {
    format!(
        "https://{}",
        upload_control_host(get_public_host(req).as_deref())
    )
}

fn get_public_host(req: &Request) -> Option<String> {
    req.get_header_str("X-Original-Host")
        .or_else(|| req.get_header(header::HOST).and_then(|h| h.to_str().ok()))
        .map(str::to_string)
}

/// Infer MIME type from file extension in path
fn infer_mime_from_path(path: &str) -> Option<&'static str> {
    let path_lower = path.to_lowercase();

    // Video types
    if path_lower.ends_with(".mp4") || path_lower.ends_with(".m4v") {
        return Some("video/mp4");
    }
    if path_lower.ends_with(".webm") {
        return Some("video/webm");
    }
    if path_lower.ends_with(".mov") {
        return Some("video/quicktime");
    }
    if path_lower.ends_with(".avi") {
        return Some("video/x-msvideo");
    }
    if path_lower.ends_with(".mkv") {
        return Some("video/x-matroska");
    }
    if path_lower.ends_with(".ogv") {
        return Some("video/ogg");
    }

    // Image types
    if path_lower.ends_with(".jpg") || path_lower.ends_with(".jpeg") {
        return Some("image/jpeg");
    }
    if path_lower.ends_with(".png") {
        return Some("image/png");
    }
    if path_lower.ends_with(".gif") {
        return Some("image/gif");
    }
    if path_lower.ends_with(".webp") {
        return Some("image/webp");
    }
    if path_lower.ends_with(".svg") {
        return Some("image/svg+xml");
    }
    if path_lower.ends_with(".avif") {
        return Some("image/avif");
    }

    // Audio types
    if path_lower.ends_with(".mp3") {
        return Some("audio/mpeg");
    }
    if path_lower.ends_with(".wav") {
        return Some("audio/wav");
    }
    if path_lower.ends_with(".ogg") || path_lower.ends_with(".oga") {
        return Some("audio/ogg");
    }
    if path_lower.ends_with(".flac") {
        return Some("audio/flac");
    }
    if path_lower.ends_with(".m4a") {
        return Some("audio/mp4");
    }
    if path_lower.ends_with(".vtt") {
        return Some("text/vtt");
    }

    None
}

#[cfg(test)]
mod tests {
    use super::{
        add_audio_response_headers, add_blob_response_cache_headers, backfill_batch_cursor,
        classify_audio_reuse_availability, classify_vanish_hashes,
        complete_transcode_admission_metadata, decide_transcode_fetch_action,
        decide_transcript_fetch_action, derivative_reconciliation_response, error_response,
        ignored_generation_response, is_alias_only_audio_blob, local_derivative_cleanup_result,
        next_vanish_wave_range, parse_transcode_status_webhook_payload,
        parse_transcript_status_webhook_payload, parse_upload_service_response,
        reconcile_vanish_list_completion, run_vanish_request_with_ops, settle_vanish_list_update,
        should_defer_physical_for_uncommitted_completions, should_delete_derived_audio_blob,
        should_eagerly_trigger_transcription, should_probe_delivery,
        should_record_upload_service_transcode_failure,
        should_record_upload_service_transcript_failure,
        should_reset_transcode_failure_on_clean_upload,
        should_reset_transcript_failure_on_clean_upload, should_set_audio_content_length,
        should_start_vanish_wave, should_stop_phased_vanish,
        should_stop_without_rotating_on_kv_origin_defer, simple_cache,
        surrogate_key_hash_from_path,
        trusted_upload_service_terminal_derivative_error, upload_capability_headers,
        upload_control_host, upload_exposed_headers, upload_from_resumable_completion,
        vanish_blob_disposition, vanish_pending_count, vanish_refusal_outcome, vanish_response_status, VanishRefusalOutcome,
        vanish_shared_update_error_count, vanish_storage_hashes, vanish_timing_record,
        AudioReuseAvailability, DerivativeObservation, PreparedDerivedAudioCleanup,
        TranscodeFetchAction, TranscriptFetchAction, TranscriptPendingState, VanishBlobDisposition,
        VanishErrorStage, VanishErrorStages, VanishExecution, VanishRequestOps,
        VanishTimingCounters, B2_VANISH_KV_FANOUT, DELIVERY_PROBE_BUDGET_RESERVE,
        VANISH_B2_WAVES_PER_EXECUTION, VANISH_KV_FANOUT, VANISH_PHASED_KV_ONLY_WAVES_PER_EXECUTION,
        VANISH_PHASED_MAX_KV_ORIGIN_REQUESTS, VANISH_TIME_BUDGET,
    };
    use crate::blossom::{
        BlobStatus, ResumableUploadCompleteResponse, TranscodeStatus, TranscriptStatus,
    };
    use crate::error::{BlossomError, Result as BlossomResult};
    use crate::storage::{DeliveryProbeCounts, VanishStorageTimings};
    use blossom_core::cache_policy::BlobCachePolicy;
    use fastly::http::StatusCode;
    use fastly::Response;
    use std::cell::RefCell;
    use std::collections::{HashSet, VecDeque};
    use std::time::Duration;

    // divine-upload-server#52: the upload server can require Blossom's
    // service token on /thumbnail/<hash>.
    #[test]
    fn generic_blob_mime_is_not_cached_by_delivery() {
        let mut response = Response::from_status(StatusCode::PARTIAL_CONTENT);
        response.set_header("Content-Type", "application/octet-stream");
        add_blob_response_cache_headers(&mut response, "abc123", Some(BlobStatus::Active));
        assert_eq!(response.get_header_str("Cache-Control"), Some("private, no-store"));
        assert_eq!(response.get_header_str("Surrogate-Control"), Some("no-store"));
        assert_eq!(response.get_header_str("Surrogate-Key"), Some("abc123"));
    }

    #[test]
    fn upload_thumbnail_request_sends_no_service_token_without_one() {
        let req = super::upload_thumbnail_request(&"a".repeat(64), None, None);
        assert_eq!(
            req.get_url_str(),
            format!("https://upload.divine.video/thumbnail/{}", "a".repeat(64))
        );
        assert_eq!(req.get_header_str("Host"), Some("upload.divine.video"));
        assert!(req
            .get_header(super::THUMBNAIL_SERVICE_TOKEN_HEADER)
            .is_none());
    }

    #[test]
    fn upload_thumbnail_request_sends_the_trimmed_service_token() {
        let req = super::upload_thumbnail_request(&"a".repeat(64), Some("  svc-token \n"), None);
        assert_eq!(
            req.get_header_str(super::THUMBNAIL_SERVICE_TOKEN_HEADER),
            Some("svc-token")
        );
    }

    #[test]
    fn upload_thumbnail_request_carries_the_triggering_request_id() {
        let id = |request_id| {
            super::upload_thumbnail_request(&"a".repeat(64), Some("svc-token"), request_id)
                .get_header_str("x-request-id")
                .map(str::to_owned)
        };
        assert_eq!(
            id(Some("abc-123_x")).as_deref(),
            Some("blossom-thumbnail-abc-123_x")
        );
        assert_eq!(id(None).as_deref(), Some("blossom-thumbnail"));
        assert_eq!(
            id(Some("a b\"c=d")).as_deref(),
            Some("blossom-thumbnail-abcd")
        );
        assert_eq!(id(Some(" ;")).as_deref(), Some("blossom-thumbnail"));
        let long = "f".repeat(200);
        assert_eq!(
            id(Some(&long)),
            Some(format!("blossom-thumbnail-{}", "f".repeat(64)))
        );
    }

    #[test]
    fn upload_thumbnail_request_ignores_a_blank_or_invalid_token() {
        for token in ["", "   ", "bad\u{7f}token", "t\u{f6}ken", "two words"] {
            let req = super::upload_thumbnail_request(&"a".repeat(64), Some(token), None);
            assert!(
                req.get_header(super::THUMBNAIL_SERVICE_TOKEN_HEADER)
                    .is_none(),
                "{token:?}"
            );
        }
    }

    #[test]
    fn thumbnail_service_token_is_absent_when_the_secret_store_is_unavailable() {
        // The unit-test manifest defines no blossom_secrets store at all. The
        // production pre-secret state (store present, key absent) is covered by
        // run-thumbnail-token-tests.py.
        let _scope = crate::request_bindings::begin();
        assert_eq!(super::thumbnail_service_token(), None);
    }

    // Run by scripts/run-thumbnail-token-tests.py against a loopback
    // upload_service that echoes the token it received in x-seen-token.
    #[test]
    #[ignore = "requires a loopback upload service; run-thumbnail-token-tests.py"]
    fn thumbnail_token_loopback_sends_the_configured_secret() {
        let _scope = crate::request_bindings::begin();
        let resp = super::generate_thumbnail_on_demand(&"a".repeat(64), Some("loopreq1")).unwrap();
        assert_eq!(resp.get_header_str("x-seen-token"), Some("loopback-token"));
        assert_eq!(
            resp.get_header_str("x-seen-request-id"),
            Some("blossom-thumbnail-loopreq1")
        );
        // The upload hop's private/no-store and Vary don't reach Blossom's response.
        assert!(resp.get_header("Cache-Control").is_none());
        assert!(resp.get_header("Vary").is_none());
    }

    #[test]
    #[ignore = "requires a loopback upload service; run-thumbnail-token-tests.py"]
    fn thumbnail_token_loopback_sends_nothing_when_the_key_is_missing() {
        let _scope = crate::request_bindings::begin();
        let resp = super::generate_thumbnail_on_demand(&"a".repeat(64), None).unwrap();
        assert_eq!(resp.get_header_str("x-seen-token"), Some("-"));
    }

    #[test]
    #[ignore = "requires a loopback upload service; run-thumbnail-token-tests.py"]
    fn thumbnail_token_loopback_never_forwards_a_viewer_token() {
        let resp = viewer_thumbnail_through_blossom();
        assert_eq!(resp.get_header_str("x-seen-token"), Some("loopback-token"));
        assert_eq!(
            resp.get_header_str("x-seen-request-id"),
            Some("blossom-thumbnail-viewer-req-1")
        );
    }

    // With no key configured nothing overwrites the header, so a viewer's
    // token that leaked into the upload call would show up here.
    #[test]
    #[ignore = "requires a loopback upload service; run-thumbnail-token-tests.py"]
    fn thumbnail_token_loopback_never_forwards_a_viewer_token_without_a_key() {
        let resp = viewer_thumbnail_through_blossom();
        assert_eq!(resp.get_header_str("x-seen-token"), Some("-"));
    }

    #[test]
    #[ignore = "requires a loopback upload service; run-thumbnail-token-tests.py"]
    fn thumbnail_token_loopback_b2_miss_reserves_budget_for_token() {
        let _scope = crate::request_bindings::begin();
        let hash = "b".repeat(64);
        let mut req = fastly::Request::get(format!("https://media.divine.video/{hash}.jpg"));
        req.set_header("Authorization", "Bearer loopback-admin");
        req.set_header("x-request-id", "b2-miss-req-1");
        let resp = super::handle_get_blob(req, &format!("/{hash}.jpg")).unwrap();
        assert_eq!(resp.get_status(), StatusCode::OK);
        assert_eq!(resp.get_header_str("x-seen-token"), Some("loopback-token"));
        assert_eq!(
            resp.get_header_str("x-seen-request-id"),
            Some("blossom-thumbnail-b2-miss-req-1")
        );
    }

    #[test]
    #[ignore = "requires a loopback upload service; run-thumbnail-token-tests.py"]
    fn thumbnail_token_loopback_head_sends_token_and_request_id() {
        let _scope = crate::request_bindings::begin();
        let hash = "b".repeat(64);
        let resp = super::handle_head_blob(&format!("/{hash}.jpg"), Some("head-req-1"), None).unwrap();
        assert_eq!(resp.get_status(), StatusCode::OK);
    }

    /// A viewer's thumbnail request carrying its own token and request id, as
    /// handle_main leaves it (handle_main pins x-request-id on every request).
    fn viewer_thumbnail_through_blossom() -> Response {
        let _scope = crate::request_bindings::begin();
        let hash = "b".repeat(64);
        let mut req = fastly::Request::get(format!("https://media.divine.video/{hash}.jpg"));
        req.set_header("X-Divine-Thumbnail-Token", "viewer-supplied");
        req.set_header("x-request-id", "viewer-req-1");
        let resp = super::handle_get_blob(req, &format!("/{hash}.jpg")).unwrap();
        assert_eq!(resp.get_status(), StatusCode::OK);
        resp
    }

    #[test]
    fn upload_thumbnail_cache_headers_do_not_reach_blossom_responses() {
        let mut resp = Response::from_status(StatusCode::OK);
        resp.set_header("Content-Type", "image/jpeg");
        resp.set_header("Cache-Control", "private, no-store");
        resp.set_header("Vary", "x-divine-thumbnail-token");
        super::strip_upload_cache_headers(&mut resp);
        assert!(resp.get_header("Cache-Control").is_none());
        assert!(resp.get_header("Vary").is_none());
        assert_eq!(resp.get_header_str("Content-Type"), Some("image/jpeg"));
    }

    struct TestVanishRequestOps {
        calls: RefCell<Vec<&'static str>>,
        executions: RefCell<VecDeque<VanishExecution>>,
        mark_fails: bool,
        audit_fails: bool,
        clear_fails: bool,
        lock: RefCell<LockState>,
        audit_prepare_fails: bool,
    }

    #[derive(Clone, Copy, PartialEq, Debug)]
    enum LockState {
        Free,
        Held,
        Unavailable,
    }

    impl TestVanishRequestOps {
        fn new(executions: Vec<VanishExecution>) -> Self {
            Self {
                calls: RefCell::new(Vec::new()),
                executions: RefCell::new(executions.into()),
                mark_fails: false,
                audit_fails: false,
                clear_fails: false,
                lock: RefCell::new(LockState::Free),
                audit_prepare_fails: false,
            }
        }
    }

    impl VanishRequestOps for TestVanishRequestOps {
        fn mark_in_progress(&self, _pubkey: &str, _operation_id: &str) -> BlossomResult<()> {
            self.calls.borrow_mut().push("mark");
            if self.mark_fails {
                Err(BlossomError::MetadataError("mark failed".into()))
            } else {
                Ok(())
            }
        }

        fn execute(&self, _pubkey: &str) -> VanishExecution {
            self.calls.borrow_mut().push("execute");
            self.executions
                .borrow_mut()
                .pop_front()
                .expect("test execution must be configured")
        }

        fn complete_audits(
            &self,
            _pubkey: &str,
            _initiator: crate::storage::VanishAuditInitiator,
            _state: &mut crate::metadata::VanishAuditState,
        ) -> BlossomResult<()> {
            self.calls.borrow_mut().push("complete_audits");
            if self.audit_fails {
                Err(BlossomError::MetadataError("audit failed".into()))
            } else {
                Ok(())
            }
        }

        fn clear_in_progress(&self, _pubkey: &str) -> BlossomResult<()> {
            self.calls.borrow_mut().push("clear");
            if self.clear_fails {
                Err(BlossomError::MetadataError("clear failed".into()))
            } else {
                Ok(())
            }
        }

        fn acquire_lock(&self, _pubkey: &str) -> BlossomResult<bool> {
            self.calls.borrow_mut().push("lock");
            let mut lock = self.lock.borrow_mut();
            match *lock {
                LockState::Free => {
                    *lock = LockState::Held;
                    Ok(true)
                }
                LockState::Held => Ok(false),
                LockState::Unavailable => Err(BlossomError::MetadataError("kv down".into())),
            }
        }

        fn release_lock(&self, _pubkey: &str) -> BlossomResult<()> {
            self.calls.borrow_mut().push("unlock");
            *self.lock.borrow_mut() = LockState::Free;
            Ok(())
        }

        fn prepare_audit(
            &self,
            _pubkey: &str,
            _initiator: crate::storage::VanishAuditInitiator,
        ) -> BlossomResult<crate::metadata::VanishAuditState> {
            self.calls.borrow_mut().push("audit");
            if self.audit_prepare_fails {
                return Err(BlossomError::MetadataError("audit unavailable".into()));
            }
            Ok(crate::metadata::VanishAuditState::new(
                "operation".into(),
                "authorized-at".into(),
            ))
        }
    }

    fn vanish_execution(errors: u32, pending: u32, finalized: bool) -> VanishExecution {
        VanishExecution {
            errors,
            pending,
            finalized,
            ..VanishExecution::default()
        }
    }

    #[test]
    fn a_refused_source_gets_one_outcome_and_never_finalizes() {
        assert_eq!(vanish_refusal_outcome(false, false), VanishRefusalOutcome::Proceed);
        assert_eq!(vanish_refusal_outcome(false, true), VanishRefusalOutcome::Proceed);
        assert_eq!(vanish_refusal_outcome(true, false), VanishRefusalOutcome::Refused);
        // Held and refused counts once as pending, without finalization.
        assert_eq!(
            vanish_refusal_outcome(true, true),
            VanishRefusalOutcome::AlreadyPending
        );
    }

    #[test]
    fn vanish_response_distinguishes_continuation_from_terminal_failure() {
        assert_eq!(vanish_response_status(0, 0, 0), StatusCode::OK);
        assert_eq!(vanish_response_status(0, 1, 0), StatusCode::ACCEPTED);
        assert_eq!(
            vanish_response_status(1, 0, 0),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(vanish_response_status(1, 1, 0), StatusCode::ACCEPTED);
    }

    #[test]
    fn vanish_budget_refusal_is_its_own_outcome() {
        // A refusal alone is not a server error and not pending work.
        assert_eq!(vanish_response_status(0, 0, 1), StatusCode::CONFLICT);
        // Real failures and remaining work still take precedence.
        assert_eq!(
            vanish_response_status(1, 0, 1),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(vanish_response_status(0, 1, 1), StatusCode::ACCEPTED);
        // An account with refused hashes is never reported vanished.
        let refused = VanishExecution {
            budget_refused: 1,
            finalized: true,
            ..VanishExecution::default()
        };
        assert!(!refused.vanished());
    }

    #[test]
    fn vanish_errors_are_attributed_to_one_stage_each() {
        let mut execution = VanishExecution::default();
        for stage in [
            VanishErrorStage::PhaseBegin,
            VanishErrorStage::StorageFailed,
            VanishErrorStage::PhaseRecord,
            VanishErrorStage::FinalIntent,
            VanishErrorStage::FinalIntent,
            VanishErrorStage::ListUpdate,
            VanishErrorStage::Other,
        ] {
            execution.add_error(stage);
        }
        assert_eq!(execution.errors, 7);
        assert_eq!(
            execution.error_stages,
            VanishErrorStages {
                phase_begin: 1,
                storage_failed: 1,
                phase_record: 1,
                final_intent: 2,
                list_update: 1,
                other: 1,
            }
        );
    }

    #[test]
    fn vanish_storage_hashes_interleave_sources_and_derived_audio() {
        let first = "a".repeat(64);
        let first_audio = "b".repeat(64);
        let second = "c".repeat(64);
        let blobs = vec![
            blossom_core::delete_policy::PreparedVanishBlob {
                hash: first.clone(),
                metadata: None,
            },
            blossom_core::delete_policy::PreparedVanishBlob {
                hash: second.clone(),
                metadata: None,
            },
        ];
        let derived = vec![PreparedDerivedAudioCleanup {
            source_hash: first.clone(),
            audio_hash: first_audio.clone(),
        }];

        assert_eq!(
            vanish_storage_hashes(&blobs, &derived),
            vec![first, first_audio, second]
        );
    }

    #[test]
    fn vanish_marker_precedes_mutation_and_survives_interruption_until_retry_completes() {
        let ops = TestVanishRequestOps::new(vec![
            vanish_execution(1, 0, false),
            vanish_execution(0, 0, true),
        ]);

        let interrupted = run_vanish_request_with_ops(
            &"a".repeat(64),
            crate::storage::VanishAuditInitiator::Account,
            &ops,
        )
        .expect("interrupted execution is a retryable response");
        assert!(!interrupted.vanished());
        assert_eq!(
            *ops.calls.borrow(),
            vec!["lock", "audit", "mark", "execute", "unlock"]
        );

        let completed = run_vanish_request_with_ops(
            &"a".repeat(64),
            crate::storage::VanishAuditInitiator::Account,
            &ops,
        )
        .expect("retry should complete");
        assert!(completed.vanished());
        assert_eq!(
            *ops.calls.borrow(),
            vec![
                "lock",
                "audit",
                "mark",
                "execute",
                "unlock",
                "lock",
                "audit",
                "mark",
                "execute",
                "complete_audits",
                "clear",
                "unlock"
            ]
        );
    }

    #[test]
    fn vanish_marker_write_failure_prevents_blob_mutation() {
        let mut ops = TestVanishRequestOps::new(vec![vanish_execution(0, 0, true)]);
        ops.mark_fails = true;

        assert!(run_vanish_request_with_ops(
            &"b".repeat(64),
            crate::storage::VanishAuditInitiator::Admin,
            &ops,
        )
        .is_err());
        // The lock is released even when the marker cannot be written.
        assert_eq!(*ops.calls.borrow(), vec!["lock", "audit", "mark", "unlock"]);
        assert_eq!(*ops.lock.borrow(), LockState::Free);
    }

    #[test]
    fn vanish_audit_failure_inside_the_lock_still_releases_it() {
        let mut ops = TestVanishRequestOps::new(vec![vanish_execution(0, 0, true)]);
        ops.audit_prepare_fails = true;
        assert!(run_vanish_request_with_ops(
            &"e".repeat(64),
            crate::storage::VanishAuditInitiator::Account,
            &ops,
        )
        .is_err());
        assert_eq!(*ops.calls.borrow(), vec!["lock", "audit", "unlock"]);
        assert_eq!(*ops.lock.borrow(), LockState::Free);
    }

    #[test]
    fn overlapping_vanish_request_changes_nothing_and_stays_pending() {
        let ops = TestVanishRequestOps::new(vec![vanish_execution(0, 0, true)]);
        *ops.lock.borrow_mut() = LockState::Held;

        let overlapped = run_vanish_request_with_ops(
            &"d".repeat(64),
            crate::storage::VanishAuditInitiator::Account,
            &ops,
        )
        .expect("a held lock is a retryable response");
        // No marker write, erasure, audit or clear: the holder owns all of them.
        assert_eq!(*ops.calls.borrow(), vec!["lock"]);
        assert!(!overlapped.vanished());
        assert_eq!(overlapped.errors, 0);
        assert_eq!(
            vanish_response_status(
                overlapped.errors,
                overlapped.pending,
                overlapped.budget_refused,
            ),
            StatusCode::ACCEPTED
        );
        // It also leaves the holder's lock in place.
        assert_eq!(*ops.lock.borrow(), LockState::Held);

        *ops.lock.borrow_mut() = LockState::Unavailable;
        assert!(run_vanish_request_with_ops(
            &"d".repeat(64),
            crate::storage::VanishAuditInitiator::Account,
            &ops,
        )
        .is_err());
        assert_eq!(*ops.calls.borrow(), vec!["lock", "lock"]);
    }

    #[test]
    fn vanish_completion_failure_keeps_the_request_retryable() {
        for failure in ["audit", "clear"] {
            let mut ops = TestVanishRequestOps::new(vec![vanish_execution(0, 0, true)]);
            ops.audit_fails = failure == "audit";
            ops.clear_fails = failure == "clear";

            let execution = run_vanish_request_with_ops(
                &"c".repeat(64),
                crate::storage::VanishAuditInitiator::Account,
                &ops,
            )
            .expect("completion failures become retryable responses");

            assert!(!execution.vanished());
            if failure == "audit" {
                assert_eq!(
                    *ops.calls.borrow(),
                    vec![
                        "lock",
                        "audit",
                        "mark",
                        "execute",
                        "complete_audits",
                        "unlock"
                    ]
                );
            } else {
                assert_eq!(
                    *ops.calls.borrow(),
                    vec![
                        "lock",
                        "audit",
                        "mark",
                        "execute",
                        "complete_audits",
                        "clear",
                        "unlock"
                    ]
                );
            }
        }
    }

    #[test]
    fn vanish_shared_update_failure_always_records_an_error() {
        assert_eq!(vanish_shared_update_error_count(0, 0), 1);
        assert_eq!(vanish_shared_update_error_count(10, 0), 10);
    }

    fn failed_list_update() -> crate::error::Result<bool> {
        Err(BlossomError::MetadataError(
            "list for vanish update changed too many times".into(),
        ))
    }

    #[test]
    fn failed_vanish_list_reorder_stays_pending_without_an_error() {
        // One blob was physically erased and waits for its final purge, so the
        // list update had nothing to remove.
        let mut execution = VanishExecution {
            pending: 3,
            ..VanishExecution::default()
        };

        assert!(!settle_vanish_list_update(
            &mut execution,
            failed_list_update(),
            Vec::new(),
            0,
            true,
            false,
        ));

        assert_eq!(execution.errors, 0);
        assert_eq!(execution.error_stages, VanishErrorStages::default());
        assert_eq!(execution.pending, 3);
        assert_eq!(execution.list_reorder_deferred, 1);
        assert!(!execution.vanished());
        assert_eq!(
            vanish_response_status(execution.errors, execution.pending, execution.budget_refused),
            StatusCode::ACCEPTED
        );
    }

    #[test]
    fn failed_vanish_list_reorder_keeps_errors_from_other_stages() {
        let mut execution = VanishExecution {
            pending: 1,
            ..VanishExecution::default()
        };
        execution.add_error(VanishErrorStage::StorageFailed);

        settle_vanish_list_update(
            &mut execution,
            failed_list_update(),
            Vec::new(),
            0,
            true,
            false,
        );

        assert_eq!(execution.errors, 1);
        assert_eq!(execution.error_stages.storage_failed, 1);
        assert_eq!(execution.error_stages.list_update, 0);
    }

    #[test]
    fn failed_vanish_list_removal_or_completion_is_still_an_error() {
        // (completed, malformed, pending, refused, physical wave ran, complete)
        for (completed, malformed, pending, budget_refused, physical, complete, errors) in [
            (2, 0, 5, 0, true, false, 2),
            (0, 1, 5, 0, true, false, 1),
            (0, 0, 0, 0, true, true, 1),
            (0, 0, 0, 0, true, false, 1),
            // No physical wave ran, so the origin read was still affordable.
            (0, 0, 5, 0, false, false, 1),
            (0, 0, 5, 1, false, false, 1),
        ] {
            let mut execution = VanishExecution {
                pending,
                budget_refused,
                ..VanishExecution::default()
            };
            let outcomes = (0..completed)
                .map(|_| crate::delete_policy::VanishBlobOutcome::FullyDeleted)
                .collect();

            assert!(!settle_vanish_list_update(
                &mut execution,
                failed_list_update(),
                outcomes,
                malformed,
                physical,
                complete,
            ));

            assert_eq!(execution.errors, errors);
            assert_eq!(execution.error_stages.list_update, errors);
            assert_eq!(execution.list_reorder_deferred, 0);
            assert_eq!(execution.fully_deleted, 0);
            assert!(!execution.vanished());
        }
    }

    #[test]
    fn concurrent_vanish_addition_is_reported_as_pending() {
        let mut execution = VanishExecution {
            fully_deleted: 10,
            ..VanishExecution::default()
        };

        assert!(!reconcile_vanish_list_completion(
            &mut execution,
            true,
            false,
        ));
        assert_eq!(execution.pending, 1);
        assert_eq!(
            vanish_response_status(execution.errors, execution.pending, execution.budget_refused),
            StatusCode::ACCEPTED
        );
    }

    #[test]
    fn vanish_hashes_are_classified_without_a_blob_cap() {
        let hashes: Vec<String> = (0..21).map(|index| format!("{:064X}", index)).collect();

        let (selected, malformed) = classify_vanish_hashes(&hashes);

        assert_eq!(selected.len(), 21);
        assert!(malformed.is_empty());
        assert!(selected.iter().all(|hash| hash == &hash.to_lowercase()));
    }

    #[test]
    fn vanish_batch_separates_malformed_entries_before_cleanup() {
        let valid = "a".repeat(64);
        let malformed = "not-a-hash".to_string();

        let (selected, exceptions) = classify_vanish_hashes(&[malformed.clone(), valid.clone()]);

        assert_eq!(selected, vec![valid]);
        assert_eq!(exceptions, vec![malformed]);
    }

    #[test]
    fn vanish_waves_always_start_the_first_and_stop_on_budget() {
        assert!(should_start_vanish_wave(
            false,
            VANISH_TIME_BUDGET,
            VANISH_TIME_BUDGET,
            VANISH_TIME_BUDGET,
        ));
        assert!(!should_start_vanish_wave(
            true,
            Duration::from_millis(6_000),
            Duration::from_millis(5_000),
            VANISH_TIME_BUDGET,
        ));
        assert!(should_start_vanish_wave(
            true,
            Duration::from_millis(3_000),
            Duration::from_millis(2_000),
            VANISH_TIME_BUDGET,
        ));
    }

    #[test]
    fn delivery_probe_runs_only_while_the_budget_has_room() {
        let reserve = DELIVERY_PROBE_BUDGET_RESERVE;

        assert!(should_probe_delivery(
            Duration::from_millis(0),
            reserve,
            VANISH_TIME_BUDGET,
        ));
        assert!(should_probe_delivery(
            Duration::from_millis(8_000),
            reserve,
            VANISH_TIME_BUDGET,
        ));
        assert!(!should_probe_delivery(
            Duration::from_millis(8_001),
            reserve,
            VANISH_TIME_BUDGET,
        ));
        assert!(!should_probe_delivery(
            VANISH_TIME_BUDGET,
            reserve,
            VANISH_TIME_BUDGET,
        ));
    }

    #[test]
    fn vanish_wave_ranges_advance_by_fanout_and_leave_pending_entries() {
        let budget = Duration::from_millis(10_000);
        let first = next_vanish_wave_range(
            25,
            0,
            VANISH_KV_FANOUT,
            Duration::from_millis(12_000),
            Duration::from_millis(12_000),
            budget,
        )
        .expect("the first wave must always start");
        assert_eq!(first, 0..10);

        let second = next_vanish_wave_range(
            25,
            first.end,
            VANISH_KV_FANOUT,
            Duration::from_millis(3_000),
            Duration::from_millis(2_000),
            budget,
        )
        .expect("a wave that fits the budget should start");
        assert_eq!(second, 10..20);

        assert_eq!(25usize.saturating_sub(second.end), 5);
        assert!(next_vanish_wave_range(
            25,
            second.end,
            VANISH_KV_FANOUT,
            Duration::from_millis(8_000),
            Duration::from_millis(2_000),
            budget,
        )
        .is_none());
    }

    #[test]
    fn vanish_wave_ranges_bound_malformed_entry_classification() {
        let hashes = (0..25)
            .map(|index| format!("malformed-{index}"))
            .collect::<Vec<_>>();
        let first = next_vanish_wave_range(
            hashes.len(),
            0,
            VANISH_KV_FANOUT,
            Duration::ZERO,
            Duration::ZERO,
            VANISH_TIME_BUDGET,
        )
        .expect("the first wave must start");

        let (valid, malformed) = classify_vanish_hashes(&hashes[first.clone()]);

        assert!(valid.is_empty());
        assert_eq!(malformed.len(), 10);
        assert_eq!(hashes.len().saturating_sub(first.end), 15);
    }

    #[test]
    fn deferred_b2_version_drains_count_as_pending_not_errors() {
        assert_eq!(vanish_pending_count(5, 1, 0), 4);
        assert_eq!(vanish_pending_count(5, 1, 1), 5);
        assert_eq!(vanish_pending_count(1, 1, 1), 1);
        assert_eq!(vanish_pending_count(0, 0, 0), 0);
    }

    #[test]
    fn vanish_finalizes_only_after_b2_versions_are_gone() {
        let hash = "a".repeat(64);
        let empty: HashSet<String> = HashSet::new();
        let failed = HashSet::from([hash.clone()]);
        let remaining = HashSet::from([hash.clone()]);

        // A propagating counterpart must not hide a real erase failure.
        for (source, audio) in [(&failed, &empty), (&empty, &failed)] {
            assert_eq!(
                vanish_blob_disposition(&hash, source, &empty, audio, &empty, true),
                VanishBlobDisposition::Failed
            );
        }
        assert_eq!(
            vanish_blob_disposition(&hash, &empty, &empty, &empty, &empty, true),
            VanishBlobDisposition::Deferred
        );
        assert_eq!(
            vanish_blob_disposition(&hash, &failed, &remaining, &empty, &empty, false),
            VanishBlobDisposition::Failed
        );
        assert_eq!(
            vanish_blob_disposition(&hash, &empty, &remaining, &empty, &empty, false),
            VanishBlobDisposition::Deferred
        );
        assert_eq!(
            vanish_blob_disposition(&hash, &empty, &empty, &empty, &remaining, false),
            VanishBlobDisposition::Deferred
        );
        assert_eq!(
            vanish_blob_disposition(&hash, &empty, &empty, &remaining, &empty, false),
            VanishBlobDisposition::Failed
        );
        assert_eq!(
            vanish_blob_disposition(&hash, &empty, &empty, &empty, &empty, false),
            VanishBlobDisposition::Finalize
        );
    }

    #[test]
    fn b2_vanish_wave_limits_storage_to_one_source_blob() {
        let first = next_vanish_wave_range(
            10,
            0,
            B2_VANISH_KV_FANOUT,
            Duration::ZERO,
            Duration::ZERO,
            VANISH_TIME_BUDGET,
        )
        .expect("the first wave must start");

        assert_eq!(first, 0..1);
    }

    #[test]
    fn phased_vanish_stops_on_physical_wave_or_kv_caps_not_single_kv_only_wave() {
        assert!(!should_stop_phased_vanish(0, 1, 0));
        assert!(!should_stop_phased_vanish(
            0,
            VANISH_PHASED_KV_ONLY_WAVES_PER_EXECUTION - 1,
            VANISH_PHASED_MAX_KV_ORIGIN_REQUESTS - 1,
        ));
        assert!(should_stop_phased_vanish(
            VANISH_B2_WAVES_PER_EXECUTION,
            0,
            0,
        ));
        assert!(should_stop_phased_vanish(
            0,
            VANISH_PHASED_KV_ONLY_WAVES_PER_EXECUTION,
            0,
        ));
        assert!(should_stop_phased_vanish(
            0,
            1,
            VANISH_PHASED_MAX_KV_ORIGIN_REQUESTS,
        ));
    }

    #[test]
    fn phased_b2_defers_physical_wave_when_completions_await_list_commit() {
        assert!(should_defer_physical_for_uncommitted_completions(
            true, true, true, false, true
        ));
        assert!(!should_defer_physical_for_uncommitted_completions(
            true, true, true, false, false
        ));
        assert!(!should_defer_physical_for_uncommitted_completions(
            true, false, true, false, true
        ));
        assert!(!should_defer_physical_for_uncommitted_completions(
            true, true, false, false, true
        ));
        assert!(!should_defer_physical_for_uncommitted_completions(
            true, true, true, true, true
        ));
    }

    #[test]
    fn phased_kv_origin_defer_stops_without_rotating_after_earlier_waves() {
        assert!(should_stop_without_rotating_on_kv_origin_defer(
            true, 1, false
        ));
        assert!(!should_stop_without_rotating_on_kv_origin_defer(
            true, 0, false
        ));
        assert!(!should_stop_without_rotating_on_kv_origin_defer(
            true, 1, true
        ));
        assert!(!should_stop_without_rotating_on_kv_origin_defer(
            false, 1, false
        ));
    }

    #[test]
    fn local_derivative_cleanup_requires_every_deterministic_delete() {
        assert!(local_derivative_cleanup_result(true, &[])
            .expect("local mode should decide cleanup locally")
            .is_ok());
        assert!(
            local_derivative_cleanup_result(true, &["delete failed".into()])
                .expect("local mode should decide cleanup locally")
                .is_err()
        );
        assert!(local_derivative_cleanup_result(false, &[]).is_none());
    }

    #[test]
    fn upload_service_response_records_failure_fields_but_clamps_broad_invalid_media_terminal() {
        let resp = serde_json::json!({
            "sha256": "c".repeat(64),
            "size": 5016_u64,
            "thumbnail_url": null,
            "dim": null,
            "transcode_error_code": "invalid_media",
            "transcode_error_message": "ffprobe failed: moov atom not found",
            "transcode_terminal": true,
            "transcript_error_code": "invalid_media",
            "transcript_error_message": "ffprobe failed: moov atom not found",
            "transcript_terminal": true
        });

        let upload = parse_upload_service_response(&resp, "video/webm", 0).unwrap();

        assert_eq!(upload.sha256, "c".repeat(64));
        assert_eq!(upload.size, 5016);
        assert_eq!(upload.content_type, "video/webm");
        assert_eq!(
            upload.transcode_error_code.as_deref(),
            Some("invalid_media")
        );
        assert_eq!(
            upload.transcode_error_message.as_deref(),
            Some("ffprobe failed: moov atom not found")
        );
        assert!(!upload.transcode_terminal);
        assert_eq!(
            upload.transcript_error_code.as_deref(),
            Some("invalid_media")
        );
        assert!(!upload.transcript_terminal);
    }

    #[test]
    fn upload_service_response_honors_trusted_terminal_error_codes() {
        let resp = serde_json::json!({
            "sha256": "d".repeat(64),
            "size": 10_u64,
            "transcode_error_code": "unsupported_media_type",
            "transcode_terminal": true,
            "transcript_error_code": "unsupported_media_type",
            "transcript_terminal": true
        });

        let upload = parse_upload_service_response(&resp, "video/example", 99).unwrap();

        assert_eq!(upload.size, 10);
        assert!(upload.transcode_terminal);
        assert!(upload.transcript_terminal);
    }

    #[test]
    fn upload_service_response_defaults_when_failure_fields_are_absent() {
        let resp = serde_json::json!({
            "sha256": "e".repeat(64),
            "thumbnail_url": "https://cdn.example.com/thumb.jpg",
            "dim": "1920x1080"
        });

        let upload = parse_upload_service_response(&resp, "video/mp4", 512).unwrap();

        assert_eq!(upload.size, 512);
        assert_eq!(upload.transcode_error_code, None);
        assert!(!upload.transcode_terminal);
        assert_eq!(upload.transcript_error_code, None);
        assert!(!upload.transcript_terminal);
        assert_eq!(
            upload.transcode_observation,
            DerivativeObservation::Evaluated
        );
        assert_eq!(
            upload.transcript_observation,
            DerivativeObservation::Evaluated
        );
        assert_eq!(
            upload.thumbnail_url.as_deref(),
            Some("https://cdn.example.com/thumb.jpg")
        );
        assert_eq!(upload.dim.as_deref(), Some("1920x1080"));
    }

    #[test]
    fn upload_service_response_requires_sha256() {
        let resp = serde_json::json!({ "size": 10_u64 });

        assert!(parse_upload_service_response(&resp, "video/mp4", 10).is_err());
    }

    #[test]
    fn direct_audio_upload_leaves_derivative_observations_unavailable() {
        let resp = serde_json::json!({
            "sha256": "a".repeat(64),
            "size": 2048_u64
        });

        let upload = parse_upload_service_response(&resp, "audio/mpeg", 0).unwrap();

        assert_eq!(
            upload.transcode_observation,
            DerivativeObservation::Unavailable
        );
        assert_eq!(
            upload.transcript_observation,
            DerivativeObservation::Unavailable
        );
    }

    #[test]
    fn upload_service_terminal_trust_requires_code_and_allowlist_match() {
        assert!(trusted_upload_service_terminal_derivative_error(
            Some("unsupported_media_type"),
            true
        ));
        assert!(!trusted_upload_service_terminal_derivative_error(
            Some("invalid_media"),
            true
        ));
        assert!(!trusted_upload_service_terminal_derivative_error(
            None, true
        ));
        assert!(!trusted_upload_service_terminal_derivative_error(
            Some("unsupported_media_type"),
            false
        ));
    }

    #[test]
    fn upload_service_dedupe_failure_decisions_preserve_complete_status() {
        assert!(should_record_upload_service_transcode_failure(
            Some(TranscodeStatus::Pending),
            Some("invalid_media")
        ));
        assert!(!should_record_upload_service_transcode_failure(
            Some(TranscodeStatus::Complete),
            Some("invalid_media")
        ));
        assert!(should_record_upload_service_transcript_failure(
            Some(TranscriptStatus::Failed),
            Some("invalid_media")
        ));
        assert!(!should_record_upload_service_transcript_failure(
            Some(TranscriptStatus::Complete),
            Some("invalid_media")
        ));
    }

    #[test]
    fn upload_service_dedupe_failure_does_not_stomp_in_flight_derivatives() {
        assert!(!should_record_upload_service_transcode_failure(
            Some(TranscodeStatus::Processing),
            Some("invalid_media")
        ));
        assert!(!should_record_upload_service_transcript_failure(
            Some(TranscriptStatus::Processing),
            Some("invalid_media")
        ));
    }

    #[test]
    fn resumable_completion_leaves_derivative_observations_unavailable() {
        let upload = upload_from_resumable_completion(ResumableUploadCompleteResponse {
            sha256: "f".repeat(64),
            size: 1024,
            content_type: "video/mp4".to_string(),
            thumbnail_url: None,
            dim: None,
            storage_generation: Some("424242".to_string()),
        });

        assert_eq!(
            upload.transcode_observation,
            DerivativeObservation::Unavailable
        );
        assert_eq!(
            upload.transcript_observation,
            DerivativeObservation::Unavailable
        );
        assert_eq!(upload.storage_generation.as_deref(), Some("424242"));

        let invalid = upload_from_resumable_completion(ResumableUploadCompleteResponse {
            sha256: "f".repeat(64),
            size: 1024,
            content_type: "video/mp4".to_string(),
            thumbnail_url: None,
            dim: None,
            storage_generation: Some("0".to_string()),
        });
        assert_eq!(invalid.storage_generation, None);

        let valid_resp = serde_json::json!({
            "sha256": "e".repeat(64),
            "size": 1024_u64,
            "storage_generation": "1712345678901234"
        });
        assert_eq!(
            parse_upload_service_response(&valid_resp, "video/mp4", 0)
                .unwrap()
                .storage_generation
                .as_deref(),
            Some("1712345678901234")
        );
        let bad_resp = serde_json::json!({
            "sha256": "e".repeat(64),
            "size": 1024_u64,
            "storage_generation": "01"
        });
        assert_eq!(
            parse_upload_service_response(&bad_resp, "video/mp4", 0)
                .unwrap()
                .storage_generation,
            None
        );
    }

    #[test]
    fn evaluated_clean_upload_resets_missing_or_failed_derivative_state_only() {
        assert!(should_reset_transcode_failure_on_clean_upload(
            "video/mp4",
            Some(TranscodeStatus::Failed),
            DerivativeObservation::Evaluated,
            None
        ));
        assert!(should_reset_transcode_failure_on_clean_upload(
            "video/mp4",
            None,
            DerivativeObservation::Evaluated,
            None
        ));
        assert!(!should_reset_transcode_failure_on_clean_upload(
            "video/mp4",
            Some(TranscodeStatus::Complete),
            DerivativeObservation::Evaluated,
            None
        ));
        assert!(!should_reset_transcode_failure_on_clean_upload(
            "image/jpeg",
            Some(TranscodeStatus::Failed),
            DerivativeObservation::Evaluated,
            None
        ));
        assert!(should_reset_transcript_failure_on_clean_upload(
            "video/mp4",
            Some(TranscriptStatus::Failed),
            DerivativeObservation::Evaluated,
            None
        ));
        assert!(!should_reset_transcript_failure_on_clean_upload(
            "video/mp4",
            Some(TranscriptStatus::Complete),
            DerivativeObservation::Evaluated,
            None
        ));
    }

    #[test]
    fn unavailable_upload_preserves_failed_derivative_state() {
        assert!(!should_reset_transcode_failure_on_clean_upload(
            "video/mp4",
            Some(TranscodeStatus::Failed),
            DerivativeObservation::Unavailable,
            None
        ));
        assert!(!should_reset_transcript_failure_on_clean_upload(
            "video/mp4",
            Some(TranscriptStatus::Failed),
            DerivativeObservation::Unavailable,
            None
        ));
    }

    #[test]
    fn parses_transcript_webhook_error_code_fields() {
        let payload = serde_json::json!({
            "sha256": "50dfc6758bb3cdf823ef33315e72642ebb881a0b1d0f6b0d8bade0f0fad30c3a",
            "status": "failed",
            "error_code": "normalize_failed",
            "error_message": "bad transcript body"
        });

        let parsed = parse_transcript_status_webhook_payload(&payload, 1_000).unwrap();

        assert_eq!(parsed.error_code.as_deref(), Some("normalize_failed"));
        assert_eq!(parsed.error_message.as_deref(), Some("bad transcript body"));
        assert_eq!(parsed.retry_after_epoch_secs, None);
    }

    #[test]
    fn parses_transcript_webhook_retry_after_for_provider_rate_limited() {
        let payload = serde_json::json!({
            "sha256": "50dfc6758bb3cdf823ef33315e72642ebb881a0b1d0f6b0d8bade0f0fad30c3a",
            "status": "failed",
            "error_code": "provider_rate_limited",
            "retry_after": 15
        });

        let parsed = parse_transcript_status_webhook_payload(&payload, 1_000).unwrap();

        assert_eq!(parsed.error_code.as_deref(), Some("provider_rate_limited"));
        assert_eq!(parsed.retry_after_epoch_secs, Some(1_015));
    }

    #[test]
    fn parses_transcode_webhook_generation() {
        let payload = serde_json::json!({
            "sha256": "50dfc6758bb3cdf823ef33315e72642ebb881a0b1d0f6b0d8bade0f0fad30c3a",
            "status": "complete",
            "generation": 1_700_000_000_123_u64
        });

        let parsed = parse_transcode_status_webhook_payload(&payload, 1_000).unwrap();

        assert_eq!(parsed.generation, Some(1_700_000_000_123));
        assert!(!parsed.malformed_generation);
    }

    #[test]
    fn parses_transcript_webhook_generation() {
        let payload = serde_json::json!({
            "sha256": "50dfc6758bb3cdf823ef33315e72642ebb881a0b1d0f6b0d8bade0f0fad30c3a",
            "status": "processing",
            "generation": 42_u64
        });

        let parsed = parse_transcript_status_webhook_payload(&payload, 1_000).unwrap();

        assert_eq!(parsed.generation, Some(42));
        assert!(!parsed.malformed_generation);
    }

    #[test]
    fn parses_missing_webhook_generation_as_legacy_absent() {
        let payload = serde_json::json!({
            "sha256": "50dfc6758bb3cdf823ef33315e72642ebb881a0b1d0f6b0d8bade0f0fad30c3a",
            "status": "complete"
        });

        let parsed = parse_transcode_status_webhook_payload(&payload, 1_000).unwrap();

        assert_eq!(parsed.generation, None);
        assert!(!parsed.malformed_generation);
    }

    #[test]
    fn parses_malformed_webhook_generation_distinctly() {
        let payload = serde_json::json!({
            "sha256": "50dfc6758bb3cdf823ef33315e72642ebb881a0b1d0f6b0d8bade0f0fad30c3a",
            "status": "failed",
            "generation": "123"
        });

        let parsed = parse_transcode_status_webhook_payload(&payload, 1_000).unwrap();

        assert_eq!(parsed.generation, None);
        assert!(parsed.malformed_generation);
    }

    #[test]
    fn ignored_generation_response_returns_successful_ignore() {
        let hash = "50dfc6758bb3cdf823ef33315e72642ebb881a0b1d0f6b0d8bade0f0fad30c3a";
        let resp = ignored_generation_response(hash, "stale_generation", Some(3), Some(5));

        assert_eq!(resp.get_status(), StatusCode::OK);
        assert_eq!(
            resp.get_header_str("Access-Control-Allow-Origin"),
            Some("*")
        );
        assert!(resp
            .into_body_str()
            .contains("\"ignored\":\"stale_generation\""));
    }

    #[test]
    fn ignored_generation_response_can_omit_incoming_generation() {
        let hash = "50dfc6758bb3cdf823ef33315e72642ebb881a0b1d0f6b0d8bade0f0fad30c3a";
        let resp = ignored_generation_response(hash, "missing_generation", None, Some(5));

        assert_eq!(resp.get_status(), StatusCode::OK);
        assert!(resp
            .into_body_str()
            .contains("\"ignored\":\"missing_generation\""));
    }

    #[test]
    fn derivative_reconciliation_response_acknowledges_missing_blob() {
        let hash = "50dfc6758bb3cdf823ef33315e72642ebb881a0b1d0f6b0d8bade0f0fad30c3a";
        let resp = derivative_reconciliation_response(hash, "Transcode", "failed");

        assert_eq!(resp.get_status(), StatusCode::ACCEPTED);
        assert!(resp
            .into_body_str()
            .contains("\"reconciliation\":\"pending\""));
    }

    #[test]
    fn transcript_fetch_action_recovers_abandoned_processing() {
        for last_attempt in [Some("1970-01-01T00:00:00Z"), None, Some("malformed")] {
            assert_eq!(
                decide_transcript_fetch_action(
                    Some(TranscriptStatus::Processing),
                    last_attempt,
                    None,
                    0,
                    false,
                    901
                ),
                TranscriptFetchAction::Trigger {
                    retry_after_secs: 10,
                    should_repair: false
                },
            );
        }
    }

    #[test]
    fn transcript_processing_lease_boundary_and_clock_skew() {
        for now in [0, 899] {
            assert_eq!(
                decide_transcript_fetch_action(
                    Some(TranscriptStatus::Processing),
                    Some("1970-01-01T00:00:00Z"),
                    None,
                    0,
                    false,
                    now
                ),
                TranscriptFetchAction::Accepted {
                    state: TranscriptPendingState::InProgress,
                    retry_after_secs: 5
                }
            );
        }
        assert_eq!(
            decide_transcript_fetch_action(
                Some(TranscriptStatus::Processing),
                Some("1970-01-01T00:00:00Z"),
                None,
                0,
                false,
                900
            ),
            TranscriptFetchAction::Trigger {
                retry_after_secs: 10,
                should_repair: false
            }
        );
        assert_eq!(
            decide_transcript_fetch_action(
                Some(TranscriptStatus::Processing),
                Some("1970-01-01T00:16:40Z"),
                None,
                0,
                false,
                900
            ),
            TranscriptFetchAction::Accepted {
                state: TranscriptPendingState::InProgress,
                retry_after_secs: 5
            }
        );
    }

    #[test]
    fn stale_transcript_processing_preserves_retry_limits() {
        assert_eq!(
            decide_transcript_fetch_action(
                Some(TranscriptStatus::Processing),
                None,
                Some(1030),
                1,
                false,
                1000
            ),
            TranscriptFetchAction::Accepted {
                state: TranscriptPendingState::CoolingDown,
                retry_after_secs: 30
            }
        );
        assert_eq!(
            decide_transcript_fetch_action(
                Some(TranscriptStatus::Processing),
                None,
                None,
                3,
                false,
                1000
            ),
            TranscriptFetchAction::Terminal
        );
        assert_eq!(
            decide_transcript_fetch_action(
                Some(TranscriptStatus::Processing),
                None,
                None,
                0,
                true,
                1000
            ),
            TranscriptFetchAction::Terminal
        );
    }

    #[test]
    fn transcript_attempt_timestamp_validates_calendar_and_format() {
        use super::transcript_attempt_epoch_secs;
        assert_eq!(
            transcript_attempt_epoch_secs("1970-01-01T00:00:00Z"),
            Some(0)
        );
        assert_eq!(
            transcript_attempt_epoch_secs("2000-02-29T12:34:56Z"),
            Some(951827696)
        );
        assert_eq!(
            transcript_attempt_epoch_secs("2026-11-06T00:00:00Z"),
            Some(1793923200)
        );
        for value in [
            "",
            "malformed",
            "1970-00-01T00:00:00Z",
            "1970-01-00T00:00:00Z",
            "1970-02-29T00:00:00Z",
            "2100-02-29T00:00:00Z",
            "1970-04-31T00:00:00Z",
            "1970-01-01T24:00:00Z",
            "1970-01-01T00:60:00Z",
            "1970-01-01T00:00:60Z",
            "1970-01-01T00:00:00+00:00",
            "1970-01-01T00:00:00.1Z",
            "é970-01-01T00:00:00Z",
            "1969-01-01T00:00:00Z",
        ] {
            assert_eq!(transcript_attempt_epoch_secs(value), None, "{value}");
        }
    }

    #[test]
    fn transcript_fetch_action_cools_down_when_retry_after_is_in_future() {
        assert_eq!(
            decide_transcript_fetch_action(
                Some(TranscriptStatus::Failed),
                Some("1970-01-01T00:16:40Z"),
                Some(1_030),
                1,
                false,
                1_000,
            ),
            TranscriptFetchAction::Accepted {
                state: TranscriptPendingState::CoolingDown,
                retry_after_secs: 30,
            }
        );
    }

    #[test]
    fn transcript_fetch_action_keeps_processing_items_in_progress() {
        assert_eq!(
            decide_transcript_fetch_action(
                Some(TranscriptStatus::Processing),
                Some("1970-01-01T00:16:40Z"),
                None,
                0,
                false,
                1_000,
            ),
            TranscriptFetchAction::Accepted {
                state: TranscriptPendingState::InProgress,
                retry_after_secs: 5,
            }
        );
    }

    #[test]
    fn transcript_fetch_action_triggers_pending_items_without_cooldown() {
        assert_eq!(
            decide_transcript_fetch_action(
                Some(TranscriptStatus::Pending),
                Some("1970-01-01T00:16:40Z"),
                None,
                0,
                false,
                1_000,
            ),
            TranscriptFetchAction::Trigger {
                retry_after_secs: 10,
                should_repair: false,
            }
        );
    }

    #[test]
    fn transcript_fetch_action_repairs_missing_vtt_for_complete_status() {
        assert_eq!(
            decide_transcript_fetch_action(
                Some(TranscriptStatus::Complete),
                Some("1970-01-01T00:16:40Z"),
                None,
                0,
                false,
                1_000,
            ),
            TranscriptFetchAction::Trigger {
                retry_after_secs: 10,
                should_repair: true,
            }
        );
    }

    #[test]
    fn transcript_fetch_action_retries_failed_items_under_cap() {
        assert_eq!(
            decide_transcript_fetch_action(
                Some(TranscriptStatus::Failed),
                Some("1970-01-01T00:16:40Z"),
                None,
                2,
                false,
                1_000,
            ),
            TranscriptFetchAction::Trigger {
                retry_after_secs: 10,
                should_repair: false,
            }
        );
    }

    #[test]
    fn transcript_fetch_action_stops_retrying_at_cap() {
        assert_eq!(
            decide_transcript_fetch_action(
                Some(TranscriptStatus::Failed),
                Some("1970-01-01T00:16:40Z"),
                None,
                3,
                false,
                1_000,
            ),
            TranscriptFetchAction::Terminal
        );
    }

    #[test]
    fn transcript_fetch_action_honors_terminal_failure() {
        assert_eq!(
            decide_transcript_fetch_action(
                Some(TranscriptStatus::Failed),
                Some("1970-01-01T00:16:40Z"),
                None,
                1,
                true,
                1_000,
            ),
            TranscriptFetchAction::Terminal
        );
    }

    #[test]
    fn eagerly_triggers_transcription_for_pending_transcribable_media() {
        assert!(should_eagerly_trigger_transcription(
            "video/mp4",
            Some(TranscriptStatus::Pending)
        ));
        assert!(should_eagerly_trigger_transcription("audio/mp4", None));
    }

    #[test]
    fn does_not_eagerly_trigger_transcription_for_non_pending_or_non_transcribable_media() {
        assert!(!should_eagerly_trigger_transcription("image/jpeg", None));
        assert!(!should_eagerly_trigger_transcription(
            "video/mp4",
            Some(TranscriptStatus::Processing)
        ));
        assert!(!should_eagerly_trigger_transcription(
            "video/mp4",
            Some(TranscriptStatus::Complete)
        ));
        assert!(!should_eagerly_trigger_transcription(
            "video/mp4",
            Some(TranscriptStatus::Failed)
        ));
    }

    #[test]
    fn backfill_cursor_retries_same_window_after_hitting_trigger_limit() {
        assert_eq!(backfill_batch_cursor(50, 100, 250, true), (true, Some(50)));
    }

    #[test]
    fn backfill_cursor_advances_when_batch_completes_without_hitting_limit() {
        assert_eq!(
            backfill_batch_cursor(50, 100, 250, false),
            (true, Some(100))
        );
    }

    #[test]
    fn backfill_cursor_finishes_on_last_page_without_hitting_limit() {
        assert_eq!(backfill_batch_cursor(200, 250, 250, false), (false, None));
    }

    #[test]
    fn transcode_fetch_action_retries_failed_items_under_cap() {
        assert_eq!(
            decide_transcode_fetch_action(Some(TranscodeStatus::Failed), None, 2, false, 1_000,),
            TranscodeFetchAction::Trigger {
                retry_after_secs: 10,
                should_repair: false,
            }
        );
    }

    #[test]
    fn transcode_fetch_action_stops_retrying_at_cap() {
        assert_eq!(
            decide_transcode_fetch_action(Some(TranscodeStatus::Failed), None, 3, false, 1_000,),
            TranscodeFetchAction::Terminal
        );
    }

    #[test]
    fn transcode_fetch_action_repairs_missing_manifest_for_complete_status() {
        assert_eq!(
            decide_transcode_fetch_action(Some(TranscodeStatus::Complete), None, 0, false, 1_000,),
            TranscodeFetchAction::Trigger {
                retry_after_secs: 10,
                should_repair: true,
            }
        );
    }

    #[test]
    fn transcode_admission_cas_conflict_is_advisory_only_after_durable_queue_ack() {
        let before: crate::blossom::BlobMetadata = serde_json::from_value(serde_json::json!({
            "sha256": "c4".repeat(32),
            "size": 100,
            "type": "video/mp4",
            "uploaded": "2026-01-01T00:00:00Z",
            "owner": "b2".repeat(32),
            "status": "active",
            "transcode_status": "pending"
        }))
        .unwrap();
        let json = serde_json::to_string(&before).unwrap();
        let exhaustion = crate::metadata::mark_transcode_admitted_with_io(
            &before,
            || Ok(Some((json.clone(), 1))),
            |_, _, _| Ok(false),
        )
        .expect_err("rejected conditional writes must exhaust retries");

        let durable_key = "hls-admitted:test:durable".to_string();
        assert!(complete_transcode_admission_metadata(
            durable_key.clone(),
            true,
            Err(BlossomError::MetadataError(exhaustion.clone())),
        )
        .is_ok());
        assert!(matches!(simple_cache::get(durable_key), Ok(Some(_))));

        let legacy_key = "hls-admitted:test:legacy".to_string();
        let legacy_err = complete_transcode_admission_metadata(
            legacy_key.clone(),
            false,
            Err(BlossomError::MetadataError(exhaustion)),
        )
        .expect_err("legacy async dispatch must not mask CAS exhaustion");
        assert_eq!(
            error_response(&legacy_err).get_status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert!(matches!(simple_cache::get(legacy_key), Ok(None)));

        let budget_durable_key = "hls-admitted:test:budget-durable".to_string();
        assert!(complete_transcode_admission_metadata(
            budget_durable_key.clone(),
            true,
            Err(BlossomError::MetadataError(
                crate::metadata::TRANSCODE_ADMISSION_ORIGIN_BUDGET_ERROR.into(),
            )),
        )
        .is_ok());
        assert!(matches!(simple_cache::get(budget_durable_key), Ok(Some(_))));

        let budget_legacy_key = "hls-admitted:test:budget-legacy".to_string();
        let budget_legacy_err = complete_transcode_admission_metadata(
            budget_legacy_key.clone(),
            false,
            Err(BlossomError::MetadataError(
                crate::metadata::TRANSCODE_ADMISSION_ORIGIN_BUDGET_ERROR.into(),
            )),
        )
        .expect_err("legacy async dispatch must not mask exhausted origin secret budget");
        assert_eq!(
            error_response(&budget_legacy_err).get_status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert!(matches!(simple_cache::get(budget_legacy_key), Ok(None)));

        let io_key = "hls-admitted:test:io-err".to_string();
        let io_err = complete_transcode_admission_metadata(
            io_key.clone(),
            true,
            Err(BlossomError::MetadataError(
                "Failed to store transcode admission: timeout".into(),
            )),
        )
        .expect_err("non-CAS metadata I/O error must still fail with 500");
        assert_eq!(
            error_response(&io_err).get_status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert!(matches!(simple_cache::get(io_key), Ok(None)));
    }

    #[test]
    fn audio_reuse_availability_classifies_lookup_outcomes() {
        let allowed: BlossomResult<bool> = Ok(true);
        let denied: BlossomResult<bool> = Ok(false);
        let unavailable: BlossomResult<bool> = Err(BlossomError::Internal("down".into()));

        assert_eq!(
            classify_audio_reuse_availability(&allowed),
            AudioReuseAvailability::Allowed
        );
        assert_eq!(
            classify_audio_reuse_availability(&denied),
            AudioReuseAvailability::Denied
        );
        assert_eq!(
            classify_audio_reuse_availability(&unavailable),
            AudioReuseAvailability::LookupUnavailable
        );
    }

    #[test]
    fn alias_only_audio_blob_requires_reverse_refs_without_public_blob_refs() {
        assert!(is_alias_only_audio_blob(true, &[]));
        assert!(!is_alias_only_audio_blob(false, &[]));
        assert!(!is_alias_only_audio_blob(
            true,
            &[String::from("pubkey"), String::from("another")]
        ));
    }

    #[test]
    fn derived_audio_cleanup_only_deletes_when_no_sources_or_blob_refs_remain() {
        assert!(should_delete_derived_audio_blob(&[], &[]));
        assert!(!should_delete_derived_audio_blob(
            &[String::from("source")],
            &[]
        ));
        assert!(!should_delete_derived_audio_blob(
            &[],
            &[String::from("pubkey")]
        ));
    }

    #[test]
    fn audio_response_headers_keep_partial_content_length_from_storage() {
        assert!(!should_set_audio_content_length(
            StatusCode::PARTIAL_CONTENT
        ));
    }

    #[test]
    fn audio_response_headers_set_full_content_length_for_complete_responses() {
        assert!(should_set_audio_content_length(StatusCode::OK));
        assert!(should_set_audio_content_length(StatusCode::CREATED));
    }

    #[test]
    fn upload_capability_headers_advertise_resumable_extension() {
        let resp = upload_capability_headers("media.divine.video");

        assert_eq!(resp.extensions, "resumable-sessions");
    }

    #[test]
    fn upload_capability_headers_advertise_control_and_data_hosts() {
        let resp = upload_capability_headers("media.divine.video");

        assert_eq!(resp.control_host, "media.divine.video");
        assert_eq!(resp.data_host, "upload.divine.video");
        assert_eq!(resp.resumable_threshold_bytes, 1_048_576);
        assert_eq!(resp.direct_upload_max_bytes, 16_777_216);
    }

    #[test]
    fn upload_control_host_defaults_to_media_domain() {
        assert_eq!(upload_control_host(None), "media.divine.video");
        assert_eq!(
            upload_control_host(Some("staging-media.divine.video")),
            "staging-media.divine.video"
        );
    }

    #[test]
    fn upload_capability_headers_are_exposed_for_cors() {
        let exposed_headers = upload_exposed_headers();

        assert!(exposed_headers.contains("X-Divine-Upload-Extensions"));
        assert!(exposed_headers.contains("X-Divine-Upload-Control-Host"));
        assert!(exposed_headers.contains("X-Divine-Upload-Data-Host"));
        assert!(exposed_headers.contains("X-Divine-Upload-Resumable-Threshold"));
        assert!(exposed_headers.contains("X-Divine-Direct-Upload-Max-Bytes"));
        // Browser clients must be able to read the 429 throttle backoff.
        assert!(exposed_headers.contains("Retry-After"));
    }

    #[test]
    fn upload_requirements_advertise_resumable_threshold_and_direct_cap() {
        use super::{handle_upload_requirements, Method, Request};

        for method in [Method::HEAD, Method::GET] {
            let req = Request::new(method, "https://media.divine.video/upload");
            let mut resp = handle_upload_requirements(req).unwrap();
            assert_eq!(resp.get_status(), StatusCode::OK);
            assert_eq!(
                resp.get_header_str("X-Divine-Upload-Resumable-Threshold"),
                Some("1048576")
            );
            assert_eq!(
                resp.get_header_str("X-Divine-Direct-Upload-Max-Bytes"),
                Some("16777216")
            );
            let body: serde_json::Value =
                serde_json::from_str(&resp.take_body().into_string()).unwrap();
            assert_eq!(body["resumable_threshold_bytes"], 1_048_576);
            assert_eq!(body["direct_upload_max_bytes"], 16_777_216);
        }
    }

    #[test]
    fn upload_preflight_accepts_resumable_sized_files_above_direct_cap() {
        use super::{handle_upload_requirements, Method, Request, DIRECT_UPLOAD_MAX_BYTES};

        let req = Request::new(Method::HEAD, "https://media.divine.video/upload")
            .with_header("X-SHA-256", "a".repeat(64))
            .with_header("X-Content-Length", (DIRECT_UPLOAD_MAX_BYTES + 1).to_string());
        let resp = handle_upload_requirements(req).unwrap();
        assert_eq!(resp.get_status(), StatusCode::OK);
        assert_eq!(
            resp.get_header_str("X-Divine-Upload-Resumable-Threshold"),
            Some("1048576")
        );
        assert_eq!(
            resp.get_header_str("X-Divine-Direct-Upload-Max-Bytes"),
            Some("16777216")
        );
    }

    #[test]
    fn map_upload_service_error_preserves_413_payload_too_large() {
        let html_err = super::map_upload_service_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "<html><head><title>413 Request Entity Too Large</title></head></html>",
        );
        assert_eq!(html_err.status_code(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(html_err.kind(), "payload_too_large");
        assert!(html_err.message().contains("POST /upload/init"));
        assert!(!html_err.message().contains("<html>"));

        let json_err = super::map_upload_service_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            r#"{"error":"Body too large for direct upload"}"#,
        );
        assert_eq!(json_err.status_code(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(json_err.message(), "Body too large for direct upload");
    }

    #[test]
    fn direct_upload_size_validation_enforces_direct_and_max_caps() {
        use super::{validate_direct_upload_size, DIRECT_UPLOAD_MAX_BYTES, MAX_UPLOAD_SIZE};

        assert!(validate_direct_upload_size(0).is_ok());
        assert!(validate_direct_upload_size(DIRECT_UPLOAD_MAX_BYTES).is_ok());

        let over_direct = validate_direct_upload_size(DIRECT_UPLOAD_MAX_BYTES + 1)
            .expect_err("direct PUT above direct cap must fail");
        assert_eq!(over_direct.status_code(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(over_direct.kind(), "payload_too_large");
        assert!(over_direct.message().contains("POST /upload/init"));

        let over_max = validate_direct_upload_size(MAX_UPLOAD_SIZE + 1)
            .expect_err("direct PUT above max upload size must fail");
        assert_eq!(over_max.status_code(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(over_max.kind(), "payload_too_large");
    }

    #[test]
    fn upload_preflight_validates_digest_without_lookup() {
        use super::{handle_upload_requirements, Method, Request};

        // This fixture has no storage backend or metadata store.
        for method in [Method::HEAD, Method::GET] {
            let req = Request::new(method, "https://media.divine.video/upload")
                .with_header("X-SHA-256", "a".repeat(64))
                .with_header("X-Content-Length", "10");
            let resp = handle_upload_requirements(req).unwrap();
            assert_eq!(resp.get_status(), StatusCode::OK);
            assert_eq!(
                resp.get_header_str("X-Reason"),
                Some("Upload would be accepted")
            );
            assert!(resp.get_header("X-Exists").is_none());
        }
    }

    #[test]
    fn pending_blob_get_uses_short_browser_cache_with_purgeable_edge_ttl() {
        let mut resp = Response::from_status(StatusCode::OK);

        add_blob_response_cache_headers(&mut resp, "abc123", Some(BlobStatus::Pending));

        assert_eq!(
            resp.get_header_str("Cache-Control"),
            Some("public, max-age=86400")
        );
        assert_eq!(
            resp.get_header_str("Surrogate-Control"),
            Some("max-age=31536000")
        );
        assert_eq!(resp.get_header_str("Surrogate-Key"), Some("abc123"));
    }

    #[test]
    fn active_blob_get_keeps_immutable_cache_policy() {
        let mut resp = Response::from_status(StatusCode::OK);

        add_blob_response_cache_headers(&mut resp, "abc123", Some(BlobStatus::Active));

        assert_eq!(
            resp.get_header_str("Cache-Control"),
            Some("public, max-age=31536000, immutable"),
        );
        assert_eq!(
            resp.get_header_str("Surrogate-Control"),
            Some("max-age=31536000")
        );
        assert_eq!(resp.get_header_str("Surrogate-Key"), Some("abc123"));
    }

    #[test]
    fn moderated_blob_get_statuses_are_not_cacheable() {
        for status in [
            BlobStatus::Restricted,
            BlobStatus::AgeRestricted,
            BlobStatus::Banned,
            BlobStatus::Deleted,
        ] {
            let mut resp = Response::from_status(StatusCode::OK);

            add_blob_response_cache_headers(&mut resp, "abc123", Some(status));

            assert_eq!(
                resp.get_header_str("Cache-Control"),
                Some("private, no-store")
            );
            assert_eq!(resp.get_header_str("Surrogate-Control"), Some("no-store"));
            assert_eq!(resp.get_header_str("Surrogate-Key"), Some("abc123"));
        }
    }

    #[test]
    fn blob_get_without_metadata_fails_closed_to_private_cache() {
        let mut resp = Response::from_status(StatusCode::OK);

        add_blob_response_cache_headers(&mut resp, "abc123", None);

        assert_eq!(
            resp.get_header_str("Cache-Control"),
            Some("private, no-store")
        );
        assert_eq!(resp.get_header_str("Surrogate-Control"), Some("no-store"));
        assert_eq!(resp.get_header_str("Surrogate-Key"), Some("abc123"));
    }

    #[test]
    fn audio_responses_follow_the_source_cache_policy() {
        for (policy, cache_control) in [
            (
                BlobCachePolicy::ImmutablePublic,
                "public, max-age=31536000, immutable",
            ),
            (BlobCachePolicy::RevocablePublic, "public, max-age=86400"),
            (BlobCachePolicy::PrivateNoStore, "private, no-store"),
        ] {
            let mut resp = Response::from_status(StatusCode::OK);

            add_audio_response_headers(&mut resp, "src123", policy, "audio/mp4", 42, 1.5);

            assert_eq!(resp.get_header_str("Cache-Control"), Some(cache_control));
            // Audio responses are keyed by the source video hash so moderation
            // purges invalidate them together with the source.
            assert_eq!(resp.get_header_str("Surrogate-Key"), Some("src123"));
        }
    }

    #[test]
    fn complete_rejects_unknown_upload_session_with_404() {
        let resp = error_response(&BlossomError::NotFound("Upload session not found".into()));

        assert_eq!(resp.get_status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn error_response_404_has_short_cdn_ttl() {
        let resp = error_response(&BlossomError::NotFound("Blob not found".into()));

        assert_eq!(resp.get_status(), StatusCode::NOT_FOUND);
        assert_eq!(resp.get_header_str("Cache-Control"), Some("no-store"),);
        assert_eq!(resp.get_header_str("Surrogate-Control"), Some("max-age=60"),);
    }

    #[test]
    fn error_response_non_404_has_no_cdn_cache_headers() {
        let resp = error_response(&BlossomError::BadRequest("bad input".into()));

        assert_eq!(resp.get_status(), StatusCode::BAD_REQUEST);
        assert_eq!(resp.get_header_str("Cache-Control"), None);
        assert_eq!(resp.get_header_str("Surrogate-Control"), None);
    }

    #[test]
    fn surrogate_key_hash_from_path_extracts_hash_addressed_prefixes() {
        let hash = "a".repeat(64);
        let upper_hash = "A".repeat(64);

        assert_eq!(
            surrogate_key_hash_from_path(&format!("/{hash}")),
            Some(hash.clone())
        );
        assert_eq!(
            surrogate_key_hash_from_path(&format!("/{hash}.mp4")),
            Some(hash.clone())
        );
        assert_eq!(
            surrogate_key_hash_from_path(&format!("/{hash}/hls/master.m3u8")),
            Some(hash.clone())
        );
        assert_eq!(
            surrogate_key_hash_from_path(&format!("/{upper_hash}")),
            Some(hash.clone())
        );

        assert_eq!(surrogate_key_hash_from_path("/"), None);
        assert_eq!(surrogate_key_hash_from_path("/upload"), None);
        assert_eq!(surrogate_key_hash_from_path("/admin/api/stats"), None);
        assert_eq!(
            surrogate_key_hash_from_path(&format!("/{}", "a".repeat(63))),
            None
        );
        assert_eq!(
            surrogate_key_hash_from_path(&format!("/{}z", "a".repeat(63))),
            None
        );
    }

    #[test]
    fn vanish_timing_record_carries_the_delivery_probe_counters() {
        let counters = VanishTimingCounters {
            selected: 4,
            erase_candidates: 2,
            storage_attempts: 1,
            fully_deleted: 2,
            unlinked: 1,
            errors: 0,
            malformed_hash_exceptions: 0,
            pending: 0,
            budget_refused: 3,
            error_stages: VanishErrorStages {
                phase_begin: 1,
                storage_failed: 2,
                phase_record: 3,
                final_intent: 4,
                list_update: 5,
                other: 6,
            },
            list_reorder_deferred: 7,
            phase_propagating: 2,
            final_intents_queued: 1,
            prepare_ms: 12,
            kv_finalize_ms: 34,
            total_ms: 56,
        };
        let record = vanish_timing_record(
            &counters,
            &VanishStorageTimings {
                b2_replica_ms: 17,
                purge_bunny_ms: 19,
                ..VanishStorageTimings::default()
            },
            DeliveryProbeCounts {
                checked: 2,
                present: 1,
                inconclusive: 0,
                errors: 0,
                ms: 9,
            },
            0,
        );

        assert_eq!(record["b2_replica_ms"], 17);
        assert_eq!(record["purge_bunny_ms"], 19);
        assert_eq!(record["delivery_probe_ms"], 9);
        assert_eq!(record["delivery_probe_checked"], 2);
        assert_eq!(record["delivery_probe_present"], 1);
        assert_eq!(record["delivery_probe_inconclusive"], 0);
        assert_eq!(record["delivery_probe_errors"], 0);
        assert_eq!(record["delivery_probe_skipped"], 0);
        assert_eq!(record["selected"], 4);
        assert_eq!(record["fully_deleted"], 2);
        assert_eq!(record["total_ms"], 56);
        assert_eq!(record["budget_refused"], 3);
        assert_eq!(record["phase_begin_errors"], 1);
        assert_eq!(record["storage_failed_errors"], 2);
        assert_eq!(record["phase_record_errors"], 3);
        assert_eq!(record["final_intent_errors"], 4);
        assert_eq!(record["list_update_errors"], 5);
        assert_eq!(record["list_reorder_deferred"], 7);
        assert_eq!(record["phase_propagating"], 2);
        assert_eq!(record["final_intents_queued"], 1);
        assert_eq!(record["other_errors"], 6);
    }

    #[test]
    fn vanish_timing_record_marks_a_skipped_delivery_probe() {
        let record = vanish_timing_record(
            &VanishTimingCounters::default(),
            &VanishStorageTimings::default(),
            DeliveryProbeCounts::default(),
            1,
        );

        assert_eq!(record["delivery_probe_skipped"], 1);
        assert_eq!(record["delivery_probe_checked"], 0);
        assert_eq!(record["delivery_probe_errors"], 0);
        assert_eq!(record["total_ms"], 0);
    }

    #[test]
    fn build_bunny_policy_cache_edge_purge_url_uses_exact_canonical_path() {
        use super::build_bunny_policy_cache_edge_purge_url;
        let upper = "A".repeat(64);
        let lower = "a".repeat(64);
        assert_eq!(
            build_bunny_policy_cache_edge_purge_url("Policy-Cache.B-Cdn.Net", &upper),
            Some(format!(
                "https://api.bunny.net/purge?url=https%3A%2F%2Fpolicy-cache.b-cdn.net%2Finternal%2Fpublic-policy%2F{lower}&async=false"
            ))
        );
        assert_eq!(
            build_bunny_policy_cache_edge_purge_url("policy-cache.b-cdn.net", "not-a-sha256"),
            None
        );
        assert_eq!(
            build_bunny_policy_cache_edge_purge_url("policy-cache.b-cdn.net/bad", &lower),
            None
        );
    }

    #[test]
    fn parse_bunny_edge_purge_zones_normalizes_deduplicates_and_validates() {
        use super::parse_bunny_edge_purge_zones;
        assert_eq!(
            parse_bunny_edge_purge_zones(" Media.Divine.Video , divine-media-cdn.b-cdn.net "),
            Some(vec![
                "media.divine.video".to_string(),
                "divine-media-cdn.b-cdn.net".to_string(),
            ])
        );
        assert_eq!(
            parse_bunny_edge_purge_zones("media.divine.video,MEDIA.DIVINE.VIDEO"),
            Some(vec!["media.divine.video".to_string()])
        );
        assert_eq!(parse_bunny_edge_purge_zones(""), None);
        assert_eq!(parse_bunny_edge_purge_zones("   ,  "), None);
        assert_eq!(parse_bunny_edge_purge_zones("localhost"), None);
        assert_eq!(
            parse_bunny_edge_purge_zones("https://media.divine.video"),
            None
        );
        assert_eq!(parse_bunny_edge_purge_zones(".media.divine.video"), None);
        assert_eq!(parse_bunny_edge_purge_zones("media..divine.video"), None);
        assert_eq!(parse_bunny_edge_purge_zones("media.-divine.video"), None);
        assert_eq!(parse_bunny_edge_purge_zones("media-.divine.video"), None);
        assert_eq!(
            parse_bunny_edge_purge_zones(&format!("{}.divine.video", "a".repeat(64))),
            None
        );
        assert_eq!(
            parse_bunny_edge_purge_zones("a.example.com,b.example.com,c.example.com"),
            None
        );
    }

    #[test]
    fn build_bunny_edge_purge_url_uses_lowercase_hash_wildcard() {
        use super::build_bunny_edge_purge_url;
        let upper = "A".repeat(64);
        let lower = "a".repeat(64);
        assert_eq!(
            build_bunny_edge_purge_url("Media.Divine.Video", &upper),
            Some(format!(
                "https://api.bunny.net/purge?url=https%3A%2F%2Fmedia.divine.video%2F{lower}%2A&async=false"
            ))
        );
        assert_eq!(
            build_bunny_edge_purge_url("media.divine.video", "not-a-sha256"),
            None
        );
        assert_eq!(
            build_bunny_edge_purge_url("media.divine.video/bad", &lower),
            None
        );
    }

    #[test]
    fn parse_purge_header_secret_trims_and_rejects_invalid_header_bytes() {
        use super::parse_purge_header_secret;
        let valid = parse_purge_header_secret("  secret-token\r\n").expect("trimmed token valid");
        assert_eq!(valid.to_str().unwrap(), "secret-token");
        assert!(parse_purge_header_secret("   \n").is_none());
        assert!(parse_purge_header_secret("line1\nline2").is_none());
    }

    #[test]
    fn defer_bunny_edge_purge_restores_previous_state() {
        use super::{defer_bunny_edge_purge, DEFER_BUNNY_EDGE_PURGE};
        assert!(!DEFER_BUNNY_EDGE_PURGE.with(std::cell::Cell::get));
        {
            let _outer = defer_bunny_edge_purge();
            assert!(DEFER_BUNNY_EDGE_PURGE.with(std::cell::Cell::get));
            {
                let _inner = defer_bunny_edge_purge();
                assert!(DEFER_BUNNY_EDGE_PURGE.with(std::cell::Cell::get));
            }
            assert!(DEFER_BUNNY_EDGE_PURGE.with(std::cell::Cell::get));
        }
        assert!(!DEFER_BUNNY_EDGE_PURGE.with(std::cell::Cell::get));
    }

    #[test]
    fn collect_bunny_batch_hashes_normalizes_deduplicates_and_filters() {
        use super::collect_bunny_batch_hashes;
        let upper_a = "A".repeat(64);
        let lower_a = "a".repeat(64);
        let lower_b = "b".repeat(64);
        let keys = vec![
            upper_a,
            "not-a-hash".to_string(),
            lower_a.clone(),
            lower_b.clone(),
        ];
        assert_eq!(collect_bunny_batch_hashes(&keys), vec![lower_a, lower_b]);
    }

    #[test]
    fn bunny_batch_purge_hash_limit_stays_within_compute_budget() {
        use super::bunny_batch_purge_hash_limit;
        assert_eq!(bunny_batch_purge_hash_limit(2, 2), 14);
        assert_eq!(bunny_batch_purge_hash_limit(1, 2), 28);
        assert_eq!(bunny_batch_purge_hash_limit(2, 30), 0);
        assert_eq!(bunny_batch_purge_hash_limit(0, 2), 0);
    }

    #[test]
    fn zero_byte_derivative_response_detects_empty_200_and_416_objects() {
        let mut empty_200 = Response::from_status(StatusCode::OK);
        empty_200.set_header("Content-Length", "0");
        assert!(super::is_zero_byte_derivative_response(&empty_200));

        let mut empty_stored_200 = Response::from_status(StatusCode::OK);
        empty_stored_200.set_header("x-goog-stored-content-length", "0");
        assert!(super::is_zero_byte_derivative_response(&empty_stored_200));

        let mut empty_416 = Response::from_status(StatusCode::RANGE_NOT_SATISFIABLE);
        empty_416.set_header("Content-Range", "bytes */0");
        assert!(super::is_zero_byte_derivative_response(&empty_416));

        let mut valid_200 = Response::from_status(StatusCode::OK);
        valid_200.set_header("Content-Length", "1048576");
        assert!(!super::is_zero_byte_derivative_response(&valid_200));

        let mut valid_206 = Response::from_status(StatusCode::PARTIAL_CONTENT);
        valid_206.set_header("Content-Length", "1024");
        valid_206.set_header("Content-Range", "bytes 0-1023/1048576");
        assert!(!super::is_zero_byte_derivative_response(&valid_206));

        let mut nonempty_416 = Response::from_status(StatusCode::RANGE_NOT_SATISFIABLE);
        nonempty_416.set_header("Content-Range", "bytes */1048576");
        assert!(!super::is_zero_byte_derivative_response(&nonempty_416));
    }

    #[test]
    fn derivative_probe_treats_empty_and_missing_objects_as_absent() {
        let mut empty_416 = Response::from_status(StatusCode::RANGE_NOT_SATISFIABLE);
        empty_416.set_header("Content-Range", "bytes */0");
        assert!(!super::probe_response_indicates_present(Ok(empty_416)));

        let mut empty_200 = Response::from_status(StatusCode::OK);
        empty_200.set_header("Content-Length", "0");
        assert!(!super::probe_response_indicates_present(Ok(empty_200)));

        assert!(!super::probe_response_indicates_present(Err(
            BlossomError::NotFound("missing".into())
        )));

        let mut valid_206 = Response::from_status(StatusCode::PARTIAL_CONTENT);
        valid_206.set_header("Content-Length", "1");
        valid_206.set_header("Content-Range", "bytes 0-0/1048576");
        assert!(super::probe_response_indicates_present(Ok(valid_206)));

        let mut valid_200 = Response::from_status(StatusCode::OK);
        valid_200.set_header("Content-Length", "1048576");
        assert!(super::probe_response_indicates_present(Ok(valid_200)));
    }

    #[test]
    fn ts_backfill_probe_skips_pending_and_processing_transcodes() {
        let make_meta = |status: Option<TranscodeStatus>, terminal: bool| -> crate::blossom::BlobMetadata {
            serde_json::from_value(serde_json::json!({
                "sha256": "a".repeat(64),
                "size": 1000,
                "type": "video/mp4",
                "uploaded": "2026-01-01T00:00:00Z",
                "owner": "b".repeat(64),
                "status": "active",
                "transcode_status": status,
                "transcode_terminal": terminal,
            }))
            .unwrap()
        };

        assert!(!super::should_probe_ts_for_fmp4_backfill(&make_meta(
            Some(TranscodeStatus::Pending),
            false
        )));
        assert!(!super::should_probe_ts_for_fmp4_backfill(&make_meta(
            Some(TranscodeStatus::Processing),
            false
        )));
        assert!(super::should_probe_ts_for_fmp4_backfill(&make_meta(
            Some(TranscodeStatus::Failed),
            true
        )));
        assert!(super::should_probe_ts_for_fmp4_backfill(&make_meta(
            Some(TranscodeStatus::Complete),
            false
        )));
        assert!(super::should_probe_ts_for_fmp4_backfill(&make_meta(None, false)));
    }

    #[test]
    fn recent_transcode_short_circuit_respects_admission_marker_and_completion() {
        let hash = "d1".repeat(32);
        let make_meta = |status: Option<TranscodeStatus>, terminal: bool| -> crate::blossom::BlobMetadata {
            serde_json::from_value(serde_json::json!({
                "sha256": hash,
                "size": 1000,
                "type": "video/mp4",
                "uploaded": "2026-01-01T00:00:00Z",
                "owner": "b".repeat(64),
                "status": "active",
                "transcode_status": status,
                "transcode_terminal": terminal,
            }))
            .unwrap()
        };

        assert!(!super::should_short_circuit_recent_transcode(
            &hash,
            &make_meta(Some(TranscodeStatus::Pending), false)
        ));

        let _ = simple_cache::get_or_set(
            super::transcode_admitted_cache_key(&hash),
            "submitted",
            Duration::from_secs(10),
        );

        assert!(super::should_short_circuit_recent_transcode(
            &hash,
            &make_meta(Some(TranscodeStatus::Pending), false)
        ));
        assert!(super::should_short_circuit_recent_transcode(
            &hash,
            &make_meta(Some(TranscodeStatus::Processing), false)
        ));
        assert!(!super::should_short_circuit_recent_transcode(
            &hash,
            &make_meta(Some(TranscodeStatus::Complete), false)
        ));
        assert!(!super::should_short_circuit_recent_transcode(
            &hash,
            &make_meta(Some(TranscodeStatus::Failed), true)
        ));
    }
}

#[cfg(test)]
mod subtitle_translation_tests;

#[cfg(test)]
mod upload_routing_tests;

#[cfg(test)]
#[path = "hls_alias_tests.rs"]
mod hls_alias_tests;

#[cfg(test)]
mod derived_origin_provenance_tests {
    #[test]
    #[ignore = "requires synthetic private origins; run-media-origin-tests.py"]
    fn derived_body_fallback_source_contract() {
        for path in ["fixture/fallback/master.m3u8", "fixture/fallback/main.vtt"] {
            let fetch = || {
                if path.ends_with(".m3u8") {
                    super::download_hls_content(path, None)
                } else {
                    super::download_transcript_content(path)
                }
            };
            let mut first = fetch().unwrap();
            assert_eq!(first.get_header_str("X-Divine-Source"), Some("gcs"));
            assert_eq!(first.take_body().into_string(), "gcs bytes");
            let mut hit = fetch().unwrap();
            assert_eq!(hit.get_header_str("X-Divine-Source"), Some("unknown"));
            assert_eq!(hit.take_body().into_string(), "gcs bytes");
        }
    }

    #[test]
    #[ignore = "requires synthetic private origins; run-media-origin-tests.py"]
    fn derived_body_cache_source_contract() {
        for path in ["fixture/hls/master.m3u8", "fixture/vtt/main.vtt"] {
            let fetch = || {
                if path.ends_with(".m3u8") {
                    super::download_hls_content(path, None)
                } else {
                    super::download_transcript_content(path)
                }
            };
            let mut first = fetch().unwrap();
            assert_eq!(first.get_header_str("X-Divine-Source"), Some("b2"));
            assert_eq!(first.take_body().into_string(), "b2 bytes");
            let mut hit = fetch().unwrap();
            assert_eq!(hit.get_header_str("X-Divine-Source"), Some("unknown"));
            assert_eq!(hit.take_body().into_string(), "b2 bytes");
        }
    }
}

#[cfg(test)]
mod transcoder_origin_tests {
    use super::{
        apply_subtitle_job_failure, apply_transcript_webhook_to_subtitle_job,
        decide_transcript_fetch_action, is_transcript_backpressure_error,
        reconcile_stale_processing_subtitle_job, resolve_transcoder_origin,
        subtitle_job_should_redispatch, ParsedTranscriptStatusWebhook, SubtitleJob,
        SubtitleJobStatus, TranscriptFetchAction, TranscriptStatus, CLOUD_RUN_TRANSCODER_HOST,
        HETZNER_TRANSCODE_ADMISSION_BACKEND, HETZNER_TRANSCODE_ADMISSION_HOST,
        SUBTITLE_JOB_STALE_PROCESSING_SECS, SUBTITLE_MAX_ATTEMPTS, TRANSCODER_BACKEND,
        TRANSCRIPT_BACKPRESSURE_ERROR_CODE,
    };

    #[test]
    fn subtitle_job_backpressure_preserves_attempt_budget_and_recovers_stale_processing() {
        let mut job = SubtitleJob {
            job_id: "sub_test".to_string(),
            video_sha256: "a".repeat(64),
            status: SubtitleJobStatus::Queued,
            text_track_url: None,
            language: Some("en".to_string()),
            duration_ms: None,
            cue_count: None,
            sha256: "a".repeat(64),
            attempt_count: 0,
            max_attempts: SUBTITLE_MAX_ATTEMPTS,
            next_retry_at_unix: None,
            error_code: None,
            error_message: None,
            dispatch_token: None,
            last_webhook_generation: None,
            created_at: "2026-12-28T00:00:00Z".to_string(),
            updated_at: "2026-12-28T00:00:00Z".to_string(),
        };

        // Five consecutive queue-full rejections must never burn attempt_count
        // or poison-queue the subtitle job.
        for _ in 0..5 {
            job.status = SubtitleJobStatus::Processing;
            job.attempt_count = job.attempt_count.saturating_add(1);
            apply_subtitle_job_failure(
                &mut job,
                Some(TRANSCRIPT_BACKPRESSURE_ERROR_CODE.to_string()),
                Some("transcription queue full".to_string()),
                None,
            );
            assert_eq!(job.status, SubtitleJobStatus::Failed);
            assert_eq!(job.attempt_count, 0);
            assert!(job.next_retry_at_unix.is_some());
            assert!(is_transcript_backpressure_error(job.error_code.as_deref()));
            let retry_at = job.next_retry_at_unix.unwrap();
            assert!(!subtitle_job_should_redispatch(&job, retry_at - 1));
            assert!(subtitle_job_should_redispatch(&job, retry_at));
        }

        // Playback-triggered fetch also stays non-terminal across backpressure
        // because attempt_count is not incremented.
        assert!(matches!(
            decide_transcript_fetch_action(
                Some(TranscriptStatus::Failed),
                Some("2026-12-28T00:00:00Z"),
                Some(1_800_000_005),
                0,
                false,
                1_800_000_010,
            ),
            TranscriptFetchAction::Trigger { .. }
        ));

        // Repeated lost rejection callbacks through max_attempts: even when
        // attempt_count == max_attempts in Processing, stale reconciliation
        // (>900s) transitions to retryable Failed for both pollers and creators.
        let started_epoch = super::transcript_attempt_epoch_secs("2026-12-28T00:00:00Z").unwrap();
        job.status = SubtitleJobStatus::Processing;
        job.attempt_count = SUBTITLE_MAX_ATTEMPTS;
        job.updated_at = "2026-12-28T00:00:00Z".to_string();
        assert!(!reconcile_stale_processing_subtitle_job(
            &mut job,
            started_epoch + SUBTITLE_JOB_STALE_PROCESSING_SECS - 1
        ));
        assert!(reconcile_stale_processing_subtitle_job(
            &mut job,
            started_epoch + SUBTITLE_JOB_STALE_PROCESSING_SECS
        ));
        assert_eq!(job.status, SubtitleJobStatus::Failed);
        assert_eq!(job.attempt_count, SUBTITLE_MAX_ATTEMPTS - 1);
        assert!(subtitle_job_should_redispatch(
            &job,
            started_epoch + SUBTITLE_JOB_STALE_PROCESSING_SECS
        ));

        // Jobless playback queue-full rejection must NOT refund genuine failure
        // count on an existing subtitle job.
        let hash = "a".repeat(64);
        let mut genuine_failed = job.clone();
        genuine_failed.status = SubtitleJobStatus::Failed;
        genuine_failed.attempt_count = 2;
        genuine_failed.error_code = Some("provider_error".to_string());
        let jobless_backpressure = ParsedTranscriptStatusWebhook {
            sha256: hash.clone(),
            status: TranscriptStatus::Failed,
            job_id: None,
            dispatch_token: None,
            dispatch_claim_id: None,
            language: None,
            duration_ms: None,
            cue_count: None,
            retry_after_epoch_secs: Some(1_800_000_005),
            error_code: Some(TRANSCRIPT_BACKPRESSURE_ERROR_CODE.to_string()),
            error_message: Some("transcription queue full".to_string()),
            terminal: false,
            generation: Some(10),
            malformed_generation: false,
        };
        assert!(!apply_transcript_webhook_to_subtitle_job(
            &mut genuine_failed,
            &hash,
            &jobless_backpressure
        ));
        assert_eq!(genuine_failed.attempt_count, 2);
        assert_eq!(genuine_failed.error_code.as_deref(), Some("provider_error"));

        // Matching tracked Processing job (with matching dispatch_token) DOES get refunded cleanly.
        let mut tracked_processing = job.clone();
        tracked_processing.status = SubtitleJobStatus::Processing;
        tracked_processing.attempt_count = 2;
        tracked_processing.dispatch_token = Some("disp_A".to_string());
        let matching_backpressure = ParsedTranscriptStatusWebhook {
            job_id: Some("sub_test".to_string()),
            dispatch_token: Some("disp_A".to_string()),
            dispatch_claim_id: None,
            ..jobless_backpressure.clone()
        };
        assert!(apply_transcript_webhook_to_subtitle_job(
            &mut tracked_processing,
            &hash,
            &matching_backpressure
        ));
        assert_eq!(tracked_processing.status, SubtitleJobStatus::Failed);
        assert_eq!(tracked_processing.attempt_count, 1);

        // Ready job is never overwritten by backpressure.
        let mut ready_job = job;
        ready_job.status = SubtitleJobStatus::Ready;
        assert!(!apply_transcript_webhook_to_subtitle_job(
            &mut ready_job,
            &hash,
            &matching_backpressure
        ));
        assert_eq!(ready_job.status, SubtitleJobStatus::Ready);

        // Queue-full backpressure, pre-lock failures, and lock lease expiry must
        // never advance transcript_generation so a non-owner failure cannot cause
        // an authoritative worker's completion to be discarded as stale.
        assert!(!crate::metadata::should_advance_transcript_generation(
            TranscriptStatus::Failed,
            Some(TRANSCRIPT_BACKPRESSURE_ERROR_CODE),
        ));
        assert!(!crate::metadata::should_advance_transcript_generation(
            TranscriptStatus::Failed,
            Some("lock_failed"),
        ));
        assert!(crate::metadata::should_advance_transcript_generation(
            TranscriptStatus::Failed,
            Some("lock_lease_expired"),
        ));
        assert!(crate::metadata::should_advance_transcript_generation(
            TranscriptStatus::Failed,
            Some("provider_error"),
        ));
        assert!(crate::metadata::should_advance_transcript_generation(
            TranscriptStatus::Complete,
            None,
        ));
    }

    #[test]
    fn subtitle_job_cas_preserves_concurrent_completion_and_redispatch_against_non_authoritative_failures()
    {
        let hash = "b".repeat(64);
        let initial_processing = SubtitleJob {
            job_id: "sub_cas".to_string(),
            video_sha256: hash.clone(),
            status: SubtitleJobStatus::Processing,
            text_track_url: None,
            language: Some("en".to_string()),
            duration_ms: None,
            cue_count: None,
            sha256: hash.clone(),
            attempt_count: 1,
            max_attempts: SUBTITLE_MAX_ATTEMPTS,
            next_retry_at_unix: None,
            error_code: None,
            error_message: None,
            dispatch_token: Some("disp_attempt_1".to_string()),
            last_webhook_generation: None,
            created_at: "2026-12-28T00:00:00Z".to_string(),
            updated_at: "2026-12-28T00:00:00Z".to_string(),
        };

        for error_code in [
            TRANSCRIPT_BACKPRESSURE_ERROR_CODE,
            "lock_failed",
            "lock_lease_expired",
        ] {
            let webhook = ParsedTranscriptStatusWebhook {
                sha256: hash.clone(),
                status: TranscriptStatus::Failed,
                job_id: Some("sub_cas".to_string()),
                dispatch_token: Some("disp_attempt_1".to_string()),
                dispatch_claim_id: None,
                language: None,
                duration_ms: None,
                cue_count: None,
                retry_after_epoch_secs: Some(1_800_000_005),
                error_code: Some(error_code.to_string()),
                error_message: Some("non-owner failure".to_string()),
                terminal: false,
                generation: Some(101),
                malformed_generation: false,
            };

            // Case 1: Concurrent completion commits Ready between initial read (gen 1)
            // and conditional write. CAS conflict forces reload of Ready -> aborts.
            let mut concurrent_ready = initial_processing.clone();
            concurrent_ready.status = SubtitleJobStatus::Ready;
            concurrent_ready.dispatch_token = None;
            concurrent_ready.text_track_url = Some(format!("https://media.divine.video/{hash}.vtt"));

            let mut reads = vec![
                Some((serde_json::to_string(&initial_processing).unwrap(), 1u64)),
                Some((serde_json::to_string(&concurrent_ready).unwrap(), 2u64)),
            ]
            .into_iter();
            let mut write_attempts = 0usize;
            let mut seen_attempt = false;
            let updated = crate::metadata::update_subtitle_job_with_io(
                |job| {
                    super::apply_transcript_webhook_to_subtitle_job_cas(
                        job,
                        &hash,
                        &webhook,
                        &mut seen_attempt,
                    )
                },
                &mut || Ok(reads.next().flatten()),
                &mut |_, generation, _| {
                    write_attempts += 1;
                    assert_eq!(generation, Some(1));
                    Ok(false)
                },
            )
            .unwrap();
            assert_eq!(updated, None, "{error_code} must abort after Ready conflict");
            assert_eq!(write_attempts, 1);

            // Case 2: Concurrent redispatch commits a fresh Processing attempt
            // (even within the same second!) between initial read (gen 1) and
            // conditional write. CAS conflict must abort instead of refunding or
            // clobbering the new Processing attempt.
            let mut concurrent_redispatch = initial_processing.clone();
            concurrent_redispatch.dispatch_token = Some("disp_attempt_2".to_string());
            let mut reads = vec![
                Some((serde_json::to_string(&initial_processing).unwrap(), 1u64)),
                Some((serde_json::to_string(&concurrent_redispatch).unwrap(), 2u64)),
            ]
            .into_iter();
            let mut write_attempts = 0usize;
            let mut seen_attempt = false;
            let updated = crate::metadata::update_subtitle_job_with_io(
                |job| {
                    super::apply_transcript_webhook_to_subtitle_job_cas(
                        job,
                        &hash,
                        &webhook,
                        &mut seen_attempt,
                    )
                },
                &mut || Ok(reads.next().flatten()),
                &mut |_, generation, _| {
                    write_attempts += 1;
                    assert_eq!(generation, Some(1));
                    Ok(false)
                },
            )
            .unwrap();
            assert_eq!(
                updated, None,
                "{error_code} must abort after concurrent redispatch conflict"
            );
            assert_eq!(write_attempts, 1);

            // Case 2b: Fresh dispatch B is ALREADY visible on the VERY FIRST lookup
            // before attempt A's delayed callback arrives (no CAS conflict!).
            // Mismatched (or absent) dispatch_token must reject with ZERO writes.
            for delayed_token in [Some("disp_attempt_1".to_string()), None] {
                let delayed_webhook = ParsedTranscriptStatusWebhook {
                    dispatch_token: delayed_token,
                    dispatch_claim_id: None,
                    ..webhook.clone()
                };
                let mut reads = vec![Some((
                    serde_json::to_string(&concurrent_redispatch).unwrap(),
                    2u64,
                ))]
                .into_iter();
                let mut write_attempts = 0usize;
                let mut seen_attempt = false;
                let updated = crate::metadata::update_subtitle_job_with_io(
                    |job| {
                        super::apply_transcript_webhook_to_subtitle_job_cas(
                            job,
                            &hash,
                            &delayed_webhook,
                            &mut seen_attempt,
                        )
                    },
                    &mut || Ok(reads.next().flatten()),
                    &mut |_, _, _| {
                        write_attempts += 1;
                        Ok(true)
                    },
                )
                .unwrap();
                assert_eq!(
                    updated, None,
                    "{error_code} for old attempt must not fail newer dispatch visible on first read"
                );
                assert_eq!(write_attempts, 0);
            }

            // Case 2c: Same-token CAS conflict (e.g. delayed `processing` callback
            // updated updated_at on the SAME active dispatch_token between read
            // gen 1 and conditional write). Reload still carries the matching
            // active dispatch_token, so CAS retries and commits the refund!
            let mut same_token_updated = initial_processing.clone();
            same_token_updated.updated_at = "2026-12-28T00:00:02Z".to_string();
            let mut reads = vec![
                Some((serde_json::to_string(&initial_processing).unwrap(), 1u64)),
                Some((serde_json::to_string(&same_token_updated).unwrap(), 2u64)),
            ]
            .into_iter();
            let mut attempts = 0usize;
            let mut committed: Option<SubtitleJob> = None;
            let mut seen_tokenless = false;
            let updated = crate::metadata::update_subtitle_job_with_io(
                |job| {
                    super::apply_transcript_webhook_to_subtitle_job_cas(
                        job,
                        &hash,
                        &webhook,
                        &mut seen_tokenless,
                    )
                },
                &mut || Ok(reads.next().flatten()),
                &mut |json, generation, _| {
                    attempts += 1;
                    if attempts == 1 {
                        assert_eq!(generation, Some(1));
                        return Ok(false);
                    }
                    assert_eq!(generation, Some(2));
                    committed = Some(serde_json::from_str(&json).unwrap());
                    Ok(true)
                },
            )
            .unwrap();
            assert_eq!(
                updated.as_deref(),
                Some("sub_cas"),
                "{error_code} must retry and apply refund on same-token CAS conflict"
            );
            assert_eq!(attempts, 2);
            let committed = committed.expect("same-token conflict must commit refund on retry");
            assert_eq!(committed.status, SubtitleJobStatus::Failed);
            assert_eq!(committed.attempt_count, 0);
            assert_eq!(committed.dispatch_token, None);
        }

        // Case 3: Authoritative Complete still retries CAS after a conflict and commits Ready.
        let complete_webhook = ParsedTranscriptStatusWebhook {
            sha256: hash.clone(),
            status: TranscriptStatus::Complete,
            job_id: Some("sub_cas".to_string()),
            dispatch_token: Some("disp_attempt_1".to_string()),
            dispatch_claim_id: None,
            language: Some("en".to_string()),
            duration_ms: Some(6000),
            cue_count: Some(2),
            retry_after_epoch_secs: None,
            error_code: None,
            error_message: None,
            terminal: false,
            generation: Some(100),
            malformed_generation: false,
        };
        let mut reads = vec![
            Some((serde_json::to_string(&initial_processing).unwrap(), 1u64)),
            Some((serde_json::to_string(&initial_processing).unwrap(), 2u64)),
        ]
        .into_iter();
        let mut committed_job: Option<SubtitleJob> = None;
        let mut attempts = 0usize;
        let mut seen_attempt = false;
        let updated = crate::metadata::update_subtitle_job_with_io(
            |job| {
                super::apply_transcript_webhook_to_subtitle_job_cas(
                    job,
                    &hash,
                    &complete_webhook,
                    &mut seen_attempt,
                )
            },
            &mut || Ok(reads.next().flatten()),
            &mut |json, generation, _| {
                attempts += 1;
                if attempts == 1 {
                    assert_eq!(generation, Some(1));
                    return Ok(false);
                }
                assert_eq!(generation, Some(2));
                committed_job = Some(serde_json::from_str(&json).unwrap());
                Ok(true)
            },
        )
        .unwrap();
        assert_eq!(updated.as_deref(), Some("sub_cas"));
        assert_eq!(attempts, 2);
        let committed_job = committed_job.expect("Complete must commit after CAS retry");
        assert_eq!(committed_job.status, SubtitleJobStatus::Ready);
        assert_eq!(committed_job.cue_count, Some(2));
        assert_eq!(committed_job.dispatch_token, None);
    }

    #[test]
    fn subtitle_job_redispatch_cas_preserves_concurrent_completion_and_guards_dispatch_errors() {
        let hash = "c".repeat(64);
        let started_epoch = super::transcript_attempt_epoch_secs("2026-12-28T00:00:00Z").unwrap();
        let now_epoch = started_epoch + SUBTITLE_JOB_STALE_PROCESSING_SECS + 5;
        let expired_processing = SubtitleJob {
            job_id: "sub_redispatch".to_string(),
            video_sha256: hash.clone(),
            status: SubtitleJobStatus::Processing,
            text_track_url: None,
            language: Some("en".to_string()),
            duration_ms: None,
            cue_count: None,
            sha256: hash.clone(),
            attempt_count: 1,
            max_attempts: SUBTITLE_MAX_ATTEMPTS,
            next_retry_at_unix: None,
            error_code: None,
            error_message: None,
            dispatch_token: Some("disp_old".to_string()),
            last_webhook_generation: None,
            created_at: "2026-12-28T00:00:00Z".to_string(),
            updated_at: "2026-12-28T00:00:00Z".to_string(),
        };

        // Interleaving: POST reads expired Processing (gen 1); completion webhook
        // commits Ready (gen 2) before POST's conditional write lands. CAS reloads
        // Ready, aborts redispatch, and returns the Ready job without overwriting.
        let mut concurrent_ready = expired_processing.clone();
        concurrent_ready.status = SubtitleJobStatus::Ready;
        concurrent_ready.dispatch_token = None;
        concurrent_ready.text_track_url = Some(format!("https://media.divine.video/{hash}.vtt"));

        let mut reads = vec![
            Some((serde_json::to_string(&expired_processing).unwrap(), 1u64)),
            Some((serde_json::to_string(&concurrent_ready).unwrap(), 2u64)),
        ]
        .into_iter();
        let mut write_attempts = 0usize;
        let mut last_observed: Option<SubtitleJob> = None;
        let claimed = crate::metadata::update_subtitle_job_with_io(
            |job| {
                super::claim_subtitle_job_for_redispatch_step(
                    job,
                    now_epoch,
                    "2026-12-28T00:15:05Z",
                    "disp_new",
                    None,
                    &mut last_observed,
                )
            },
            &mut || Ok(reads.next().flatten()),
            &mut |_, generation, _| {
                write_attempts += 1;
                assert_eq!(generation, Some(1));
                Ok(false)
            },
        )
        .unwrap();
        assert!(claimed.is_none(), "redispatch must not claim Ready job");
        assert_eq!(write_attempts, 1);
        assert_eq!(
            last_observed.expect("must return observed Ready job").status,
            SubtitleJobStatus::Ready
        );

        // Dispatch-error CAS guard must never overwrite Ready or a newer dispatch token.
        let mut writes = 0usize;
        let mut reads = vec![Some((
            serde_json::to_string(&concurrent_ready).unwrap(),
            2u64,
        ))]
        .into_iter();
        let updated = crate::metadata::update_subtitle_job_with_io(
            |job| super::record_subtitle_job_dispatch_failure_step(job, "disp_new", "network err"),
            &mut || Ok(reads.next().flatten()),
            &mut |_, _, _| {
                writes += 1;
                Ok(true)
            },
        )
        .unwrap();
        assert!(updated.is_none());
        assert_eq!(writes, 0);
    }

    #[test]
    fn non_authoritative_failures_refund_tracked_job_budget_and_dedup_duplicate_callbacks() {
        let hash = "d".repeat(64);
        for error_code in [
            TRANSCRIPT_BACKPRESSURE_ERROR_CODE,
            "lock_failed",
            "lock_lease_expired",
        ] {
            // Start with 1 genuine prior inference failure recorded.
            let mut job = SubtitleJob {
                job_id: "sub_budget".to_string(),
                video_sha256: hash.clone(),
                status: SubtitleJobStatus::Failed,
                text_track_url: None,
                language: Some("en".to_string()),
                duration_ms: None,
                cue_count: None,
                sha256: hash.clone(),
                attempt_count: 1,
                max_attempts: SUBTITLE_MAX_ATTEMPTS,
                next_retry_at_unix: Some(1_700_000_000),
                error_code: Some("provider_error".to_string()),
                error_message: Some("genuine prior failure".to_string()),
                dispatch_token: None,
                last_webhook_generation: Some(50),
                created_at: "2026-12-28T00:00:00Z".to_string(),
                updated_at: "2026-12-28T00:00:00Z".to_string(),
            };

            // Five distinct dispatches all hitting the non-authoritative failure
            // (with duplicate callback delivery for each) must preserve the 1
            // genuine failure count, never reach SUBTITLE_MAX_ATTEMPTS, and
            // remain redispatchable.
            for round in 1..=5u32 {
                let token = format!("disp_{error_code}_{round}");
                job.status = SubtitleJobStatus::Processing;
                job.attempt_count = job.attempt_count.saturating_add(1);
                job.dispatch_token = Some(token.clone());
                job.next_retry_at_unix = None;

                let callback = ParsedTranscriptStatusWebhook {
                    sha256: hash.clone(),
                    status: TranscriptStatus::Failed,
                    job_id: Some("sub_budget".to_string()),
                    dispatch_token: Some(token),
                    dispatch_claim_id: None,
                    language: None,
                    duration_ms: None,
                    cue_count: None,
                    retry_after_epoch_secs: Some(1_800_000_005),
                    error_code: Some(error_code.to_string()),
                    error_message: Some("non-owner failure".to_string()),
                    terminal: false,
                    generation: Some(100 + u64::from(round)),
                    malformed_generation: false,
                };

                assert!(
                    apply_transcript_webhook_to_subtitle_job(&mut job, &hash, &callback),
                    "first delivery for {error_code} round {round} must apply"
                );
                assert_eq!(job.status, SubtitleJobStatus::Failed);
                assert_eq!(job.attempt_count, 1, "genuine prior failure must remain counted");
                assert_eq!(job.dispatch_token, None);
                let expected_job_gen = if error_code == "lock_lease_expired" {
                    Some(100 + u64::from(round))
                } else {
                    Some(50)
                };
                assert_eq!(
                    job.last_webhook_generation,
                    expected_job_gen,
                    "{error_code} last_webhook_generation mismatch"
                );
                let retry_at = job.next_retry_at_unix.expect("must set retry_after");
                assert!(subtitle_job_should_redispatch(&job, retry_at));

                // Duplicate delivery of the exact same callback must be ignored
                // and must NOT double-refund attempt_count down to 0.
                assert!(
                    !apply_transcript_webhook_to_subtitle_job(&mut job, &hash, &callback),
                    "duplicate delivery for {error_code} round {round} must be ignored"
                );
                assert_eq!(job.attempt_count, 1);

                // Intervening delayed `processing` callback (gen 100) for the
                // refunded dispatch must NOT reopen Failed -> Processing, and a
                // subsequent duplicate non-authoritative callback must NOT
                // double-refund the genuine prior failure.
                let delayed_processing = ParsedTranscriptStatusWebhook {
                    status: TranscriptStatus::Processing,
                    error_code: None,
                    error_message: None,
                    retry_after_epoch_secs: None,
                    generation: Some(100),
                    ..callback.clone()
                };
                assert!(
                    !apply_transcript_webhook_to_subtitle_job(&mut job, &hash, &delayed_processing),
                    "delayed processing must not reopen refunded attempt for {error_code}"
                );
                assert_eq!(job.status, SubtitleJobStatus::Failed);
                assert!(
                    !apply_transcript_webhook_to_subtitle_job(&mut job, &hash, &callback),
                    "duplicate {error_code} after delayed processing must not double-refund"
                );
                assert_eq!(
                    job.attempt_count, 1,
                    "genuine prior failure count must stay 1 across lease_expired -> delayed processing -> duplicate"
                );
            }
        }
    }

    #[test]
    fn subtitle_job_generation_guard_blocks_delayed_authoritative_callbacks_regressing_ready() {
        let hash = "e".repeat(64);
        let processing_job = SubtitleJob {
            job_id: "sub_gen".to_string(),
            video_sha256: hash.clone(),
            status: SubtitleJobStatus::Processing,
            text_track_url: None,
            language: Some("en".to_string()),
            duration_ms: None,
            cue_count: None,
            sha256: hash.clone(),
            attempt_count: 1,
            max_attempts: SUBTITLE_MAX_ATTEMPTS,
            next_retry_at_unix: None,
            error_code: None,
            error_message: None,
            dispatch_token: Some("disp_1".to_string()),
            last_webhook_generation: None,
            created_at: "2026-12-28T00:00:00Z".to_string(),
            updated_at: "2026-12-28T00:00:00Z".to_string(),
        };

        // Step 1: Complete (gen 101) commits Ready and persists last_webhook_generation = Some(101).
        let complete = ParsedTranscriptStatusWebhook {
            sha256: hash.clone(),
            status: TranscriptStatus::Complete,
            job_id: Some("sub_gen".to_string()),
            dispatch_token: Some("disp_1".to_string()),
            dispatch_claim_id: None,
            language: Some("en".to_string()),
            duration_ms: Some(5000),
            cue_count: Some(3),
            retry_after_epoch_secs: None,
            error_code: None,
            error_message: None,
            terminal: false,
            generation: Some(101),
            malformed_generation: false,
        };
        let mut ready_job = processing_job.clone();
        assert!(apply_transcript_webhook_to_subtitle_job(
            &mut ready_job,
            &hash,
            &complete
        ));
        assert_eq!(ready_job.status, SubtitleJobStatus::Ready);
        assert_eq!(ready_job.last_webhook_generation, Some(101));

        // Step 2: Delayed `processing` (gen 100) AND delayed authoritative `failed`
        // (gen 99) resume after their blob updates succeeded earlier; Ready is
        // already visible on the FIRST subtitle-job lookup (no CAS conflict).
        // Both must be rejected with ZERO writes.
        let delayed_processing = ParsedTranscriptStatusWebhook {
            status: TranscriptStatus::Processing,
            generation: Some(100),
            ..complete.clone()
        };
        let delayed_failed = ParsedTranscriptStatusWebhook {
            status: TranscriptStatus::Failed,
            error_code: Some("provider_error".to_string()),
            error_message: Some("old attempt failed".to_string()),
            generation: Some(99),
            ..complete.clone()
        };
        for delayed in [&delayed_processing, &delayed_failed] {
            let mut reads = vec![Some((serde_json::to_string(&ready_job).unwrap(), 2u64))]
                .into_iter();
            let mut writes = 0usize;
            let mut seen_attempt = false;
            let updated = crate::metadata::update_subtitle_job_with_io(
                |job| {
                    super::apply_transcript_webhook_to_subtitle_job_cas(
                        job,
                        &hash,
                        delayed,
                        &mut seen_attempt,
                    )
                },
                &mut || Ok(reads.next().flatten()),
                &mut |_, _, _| {
                    writes += 1;
                    Ok(true)
                },
            )
            .unwrap();
            assert_eq!(
                updated, None,
                "delayed {:?} (gen {:?}) must not regress Ready (gen 101)",
                delayed.status, delayed.generation
            );
            assert_eq!(writes, 0);
        }

        // Backward-compatible generationless Ready job (last_webhook_generation == None)
        // must reject delayed Processing, unversioned Failed, AND versioned Failed
        // callbacks (e.g. a delayed failure arriving after a generationless backfill).
        let mut legacy_ready = ready_job;
        legacy_ready.last_webhook_generation = None;
        assert!(!apply_transcript_webhook_to_subtitle_job(
            &mut legacy_ready,
            &hash,
            &delayed_processing
        ));
        let versioned_failed = ParsedTranscriptStatusWebhook {
            generation: Some(999),
            ..delayed_failed.clone()
        };
        assert!(!apply_transcript_webhook_to_subtitle_job(
            &mut legacy_ready,
            &hash,
            &versioned_failed
        ));
        let unversioned_failed = ParsedTranscriptStatusWebhook {
            generation: None,
            ..delayed_failed
        };
        assert!(!apply_transcript_webhook_to_subtitle_job(
            &mut legacy_ready,
            &hash,
            &unversioned_failed
        ));
        assert_eq!(legacy_ready.status, SubtitleJobStatus::Ready);
    }

    #[test]
    fn subtitle_job_honors_preserved_lock_retry_after_and_blocks_premature_redispatch() {
        let hash = "f".repeat(64);
        let now = super::unix_timestamp_secs();
        let preserved_lease_end = now + 185; // 180s remaining lock lease + 5s buffer

        let mut job = SubtitleJob {
            job_id: "sub_preserved".to_string(),
            video_sha256: hash.clone(),
            status: SubtitleJobStatus::Processing,
            text_track_url: None,
            language: Some("en".to_string()),
            duration_ms: None,
            cue_count: None,
            sha256: hash.clone(),
            attempt_count: 1,
            max_attempts: SUBTITLE_MAX_ATTEMPTS,
            next_retry_at_unix: None,
            error_code: None,
            error_message: None,
            dispatch_token: Some("disp_preserved".to_string()),
            last_webhook_generation: None,
            created_at: "2026-12-28T00:00:00Z".to_string(),
            updated_at: "2026-12-28T00:00:00Z".to_string(),
        };

        let lease_expired_webhook = ParsedTranscriptStatusWebhook {
            sha256: hash.clone(),
            status: TranscriptStatus::Failed,
            job_id: Some("sub_preserved".to_string()),
            dispatch_token: Some("disp_preserved".to_string()),
            dispatch_claim_id: None,
            language: None,
            duration_ms: None,
            cue_count: None,
            retry_after_epoch_secs: Some(preserved_lease_end),
            error_code: Some("lock_lease_expired".to_string()),
            error_message: Some("publication budget expired".to_string()),
            terminal: false,
            generation: Some(200),
            malformed_generation: false,
        };

        assert!(apply_transcript_webhook_to_subtitle_job(
            &mut job,
            &hash,
            &lease_expired_webhook
        ));
        assert_eq!(job.status, SubtitleJobStatus::Failed);
        assert_eq!(job.attempt_count, 0);
        assert!(
            job.next_retry_at_unix.unwrap() >= preserved_lease_end,
            "next_retry_at_unix must honor worker-supplied remaining preserved lease"
        );

        // Premature retries during the preserved 180s lock window (e.g. +5s, +179s)
        // must NOT claim a doomed Processing job that the worker would reject with
        // already_processing.
        assert!(!subtitle_job_should_redispatch(&job, now + 5));
        assert!(!subtitle_job_should_redispatch(
            &job,
            preserved_lease_end - 1
        ));
        // Once the preserved lock has expired, redispatch is permitted.
        assert!(subtitle_job_should_redispatch(
            &job,
            job.next_retry_at_unix.unwrap()
        ));
    }

    #[test]
    fn concurrent_initial_subtitle_creation_uses_add_only_claim_and_avoids_duplicate_dispatch() {
        let hash = "1".repeat(64);
        let make_job = |job_id: &str| SubtitleJob {
            job_id: job_id.to_string(),
            video_sha256: hash.clone(),
            status: SubtitleJobStatus::Queued,
            text_track_url: Some(format!("https://media.divine.video/{hash}.vtt")),
            language: Some("en".to_string()),
            duration_ms: None,
            cue_count: None,
            sha256: hash.clone(),
            attempt_count: 0,
            max_attempts: SUBTITLE_MAX_ATTEMPTS,
            next_retry_at_unix: None,
            error_code: None,
            error_message: None,
            dispatch_token: None,
            last_webhook_generation: None,
            created_at: "2026-12-28T00:00:00Z".to_string(),
            updated_at: "2026-12-28T00:00:00Z".to_string(),
        };

        // Shared in-memory KV: both Creator A and Creator B observe no mapping.
        let stored_jobs: std::cell::RefCell<std::collections::HashMap<String, SubtitleJob>> =
            std::cell::RefCell::new(std::collections::HashMap::new());
        let hash_mapping: std::cell::RefCell<Option<String>> = std::cell::RefCell::new(None);
        let deleted_jobs: std::cell::RefCell<Vec<String>> = std::cell::RefCell::new(Vec::new());

        let load_mapping_state = || -> crate::error::Result<crate::metadata::AuthoritativeSubtitleMapping> {
            match hash_mapping.borrow().as_ref() {
                None => Ok(crate::metadata::AuthoritativeSubtitleMapping::Absent),
                Some(id) => match stored_jobs.borrow().get(id).cloned() {
                    Some(job) => Ok(crate::metadata::AuthoritativeSubtitleMapping::Present(job)),
                    None => Ok(crate::metadata::AuthoritativeSubtitleMapping::Unresolved {
                        job_id: id.clone(),
                    }),
                },
            }
        };

        let (winner_job, won_a) = super::claim_initial_subtitle_job_with_io(
            make_job("sub_A"),
            |job| {
                stored_jobs
                    .borrow_mut()
                    .insert(job.job_id.clone(), job.clone());
                Ok(())
            },
            |job_id| {
                let mut mapping = hash_mapping.borrow_mut();
                if mapping.is_none() {
                    *mapping = Some(job_id.to_string());
                    Ok(true)
                } else {
                    Ok(false)
                }
            },
            load_mapping_state,
            |job_id| {
                stored_jobs.borrow_mut().remove(job_id);
                deleted_jobs.borrow_mut().push(job_id.to_string());
                Ok(())
            },
        )
        .unwrap();
        assert!(won_a);
        assert_eq!(winner_job.job_id, "sub_A");
        assert!(deleted_jobs.borrow().is_empty());

        // Creator B loses the add-only mapping, reloads Creator A's winning job,
        // cleans up its own losing candidate record WITHOUT deleting sub_A,
        // and does NOT win claim (so it never dispatches a duplicate attempt).
        let (returned_to_b, won_b) = super::claim_initial_subtitle_job_with_io(
            make_job("sub_B"),
            |job| {
                stored_jobs
                    .borrow_mut()
                    .insert(job.job_id.clone(), job.clone());
                Ok(())
            },
            |job_id| {
                let mut mapping = hash_mapping.borrow_mut();
                if mapping.is_none() {
                    *mapping = Some(job_id.to_string());
                    Ok(true)
                } else {
                    Ok(false)
                }
            },
            load_mapping_state,
            |job_id| {
                stored_jobs.borrow_mut().remove(job_id);
                deleted_jobs.borrow_mut().push(job_id.to_string());
                Ok(())
            },
        )
        .unwrap();
        assert!(!won_b, "losing concurrent creator must not dispatch");
        assert_eq!(returned_to_b.job_id, "sub_A");
        assert_eq!(hash_mapping.borrow().as_deref(), Some("sub_A"));
        assert!(
            stored_jobs.borrow().contains_key("sub_A"),
            "winner record must never be deleted"
        );
        assert!(
            !stored_jobs.borrow().contains_key("sub_B"),
            "confirmed losing candidate must be cleaned up from KV"
        );
        assert_eq!(deleted_jobs.borrow().as_slice(), &["sub_B"]);

        // Visible mapping followed by a transient missing job (Unresolved) and
        // subsequent materialization (Present): zero replacement writes, zero
        // duplicate dispatches, returns sub_A, cleans up sub_C.
        let load_attempts = std::cell::Cell::new(0usize);
        let (returned_retry, won_retry) = super::claim_initial_subtitle_job_with_io(
            make_job("sub_C"),
            |job| {
                stored_jobs
                    .borrow_mut()
                    .insert(job.job_id.clone(), job.clone());
                Ok(())
            },
            |_| Ok(false),
            || {
                let n = load_attempts.get() + 1;
                load_attempts.set(n);
                if n == 1 {
                    Ok(crate::metadata::AuthoritativeSubtitleMapping::Unresolved {
                        job_id: "sub_A".to_string(),
                    })
                } else {
                    load_mapping_state()
                }
            },
            |job_id| {
                stored_jobs.borrow_mut().remove(job_id);
                deleted_jobs.borrow_mut().push(job_id.to_string());
                Ok(())
            },
        )
        .unwrap();
        assert!(!won_retry, "must not displace live winner or duplicate dispatch");
        assert_eq!(load_attempts.get(), 2);
        assert_eq!(returned_retry.job_id, "sub_A");
        assert_eq!(hash_mapping.borrow().as_deref(), Some("sub_A"));
        assert!(!stored_jobs.borrow().contains_key("sub_C"));

        // If winner still cannot be read after retries (Unresolved), return
        // retryable 503 without replacing the live mapping; clean up only the
        // confirmed-losing candidate.
        let err = super::claim_initial_subtitle_job_with_io(
            make_job("sub_D"),
            |job| {
                stored_jobs
                    .borrow_mut()
                    .insert(job.job_id.clone(), job.clone());
                Ok(())
            },
            |_| Ok(false),
            || {
                Ok(crate::metadata::AuthoritativeSubtitleMapping::Unresolved {
                    job_id: "sub_A".to_string(),
                })
            },
            |job_id| {
                stored_jobs.borrow_mut().remove(job_id);
                deleted_jobs.borrow_mut().push(job_id.to_string());
                Ok(())
            },
        )
        .expect_err("must return retryable error when winning job is temporarily invisible");
        assert!(matches!(err, crate::error::BlossomError::ServiceUnavailable { .. }));
        assert_eq!(hash_mapping.borrow().as_deref(), Some("sub_A"));
        assert!(!stored_jobs.borrow().contains_key("sub_D"));

        // Ambiguous mapping-write timeout: immediate read-back returns Absent,
        // then the timed-out mapping commits later! Candidate MUST NOT be
        // deleted (so the delayed commit never dangles) AND must be
        // dispatch-token-conditionally compensated to retryable Failed with
        // refunded attempt_count so the delayed canonical job is immediately
        // eligible for prompt redispatch instead of stalling for 900s.
        let ambig_jobs: std::cell::RefCell<std::collections::HashMap<String, SubtitleJob>> =
            std::cell::RefCell::new(std::collections::HashMap::new());
        let ambig_mapping: std::cell::RefCell<Option<String>> = std::cell::RefCell::new(None);
        let mut timed_out_candidate = make_job("sub_timed_out");
        timed_out_candidate.status = SubtitleJobStatus::Processing;
        timed_out_candidate.attempt_count = 1;
        timed_out_candidate.dispatch_token = Some("disp_timed_out".to_string());
        let ambig_err = super::claim_initial_subtitle_job_with_compensation_io(
            timed_out_candidate,
            |job| {
                ambig_jobs
                    .borrow_mut()
                    .insert(job.job_id.clone(), job.clone());
                Ok(())
            },
            |_| Err(crate::error::BlossomError::MetadataError("kv write timed out".into())),
            || Ok(crate::metadata::AuthoritativeSubtitleMapping::Absent),
            |id| {
                ambig_jobs.borrow_mut().remove(id);
                Ok(())
            },
            |job_id, expected_token, err_msg| {
                let mut jobs = ambig_jobs.borrow_mut();
                let updated = jobs.get_mut(job_id).and_then(|current| {
                    super::restore_subtitle_job_unsubmitted_mapping_failed_step(
                        current,
                        expected_token,
                        err_msg,
                    )
                });
                Ok(updated)
            },
        )
        .expect_err("timed-out mapping write must propagate error");
        assert!(matches!(ambig_err, crate::error::BlossomError::MetadataError(_)));
        let preserved = ambig_jobs
            .borrow()
            .get("sub_timed_out")
            .cloned()
            .expect("candidate must be preserved when mapping write outcome is ambiguous");
        assert_eq!(preserved.status, SubtitleJobStatus::Failed);
        assert_eq!(preserved.attempt_count, 0, "unsubmitted attempt must be refunded");
        assert_eq!(preserved.dispatch_token, None);
        assert_eq!(preserved.next_retry_at_unix, None);
        assert_eq!(preserved.error_code.as_deref(), Some("mapping_publish_failed"));

        // Delayed mapping commit arrives after read-back: next creator sees a
        // live job that is IMMEDIATELY eligible for redispatch (never stranded
        // in Processing for 900s, never dangling 503!).
        *ambig_mapping.borrow_mut() = Some("sub_timed_out".to_string());
        let (reloaded_after_timeout, won_after_timeout) =
            super::claim_initial_subtitle_job_with_io(
                make_job("sub_next_creator"),
                |job| {
                    ambig_jobs
                        .borrow_mut()
                        .insert(job.job_id.clone(), job.clone());
                    Ok(())
                },
                |_| Ok(false),
                || match ambig_mapping.borrow().as_ref() {
                    Some(id) => Ok(match ambig_jobs.borrow().get(id).cloned() {
                        Some(j) => crate::metadata::AuthoritativeSubtitleMapping::Present(j),
                        None => crate::metadata::AuthoritativeSubtitleMapping::Unresolved {
                            job_id: id.clone(),
                        },
                    }),
                    None => Ok(crate::metadata::AuthoritativeSubtitleMapping::Absent),
                },
                |id| {
                    ambig_jobs.borrow_mut().remove(id);
                    Ok(())
                },
            )
            .unwrap();
        assert!(!won_after_timeout);
        assert_eq!(reloaded_after_timeout.job_id, "sub_timed_out");
        assert!(
            super::subtitle_job_should_redispatch(&reloaded_after_timeout, 1_766_900_000),
            "compensated timed-out candidate must be immediately eligible for redispatch once delayed mapping commits"
        );

        // Compensation step must NOT regress Ready or overwrite a superseding dispatch token.
        let mut concurrent_ready = make_job("sub_ready");
        concurrent_ready.status = SubtitleJobStatus::Ready;
        assert!(super::restore_subtitle_job_unsubmitted_mapping_failed_step(
            &mut concurrent_ready,
            "disp_timed_out",
            "kv write timed out",
        )
        .is_none());
        let mut superseding = make_job("sub_superseded");
        superseding.status = SubtitleJobStatus::Processing;
        superseding.dispatch_token = Some("disp_newer".to_string());
        assert!(super::restore_subtitle_job_unsubmitted_mapping_failed_step(
            &mut superseding,
            "disp_timed_out",
            "kv write timed out",
        )
        .is_none());

        // Repeated fenced requests against an existing authoritative mapping
        // must return the existing canonical job with ZERO candidate KV writes.
        let put_calls = std::cell::Cell::new(0usize);
        for _ in 0..3 {
            let resolved = super::resolve_or_claim_deferred_subtitle_job_with_io(
                load_mapping_state,
                || make_job("sub_never_created"),
                |_| {
                    put_calls.set(put_calls.get() + 1);
                    Ok(())
                },
                |_| Ok(false),
                |_| Ok(()),
            )
            .unwrap();
            assert_eq!(resolved.job_id, "sub_A");
        }
        assert_eq!(
            put_calls.get(),
            0,
            "repeated fenced requests must not persist candidate jobs when canonical mapping exists"
        );
        assert_eq!(stored_jobs.borrow().len(), 1);
    }

    #[test]
    fn initial_subtitle_creation_and_redispatch_honor_blob_active_retry_after_fence() {
        let hash = "2".repeat(64);
        let now = 1_800_000_000u64;
        let fenced_until = now + 185;
        let mut blob: crate::blossom::BlobMetadata = serde_json::from_value(serde_json::json!({
            "sha256": hash,
            "size": 100,
            "type": "video/mp4",
            "uploaded": "2026-12-28T00:00:00Z",
            "owner": "a".repeat(64),
            "status": "active",
            "transcript_status": "failed",
            "transcript_error_code": "lock_lease_expired",
            "transcript_error_message": "publication budget expired",
            "transcript_retry_after": fenced_until,
            "transcript_generation": 77,
            "video_encoding_allowed": true
        }))
        .unwrap();

        // Active blob retry_after is detected when Failed and retry_after > now.
        assert_eq!(
            super::active_blob_transcript_retry_after(&blob, now),
            Some(fenced_until)
        );
        assert_eq!(
            super::active_blob_transcript_retry_after(&blob, fenced_until),
            None
        );

        // No subtitle mapping existed yet: initial ordinary POST creates a
        // deferred retryable Failed job without dispatching while fenced.
        let deferred = super::build_deferred_subtitle_job_from_blob(
            &hash,
            format!("https://media.divine.video/{hash}.vtt"),
            Some("en".to_string()),
            &blob,
            fenced_until,
            "2026-12-28T00:00:00Z".to_string(),
        );
        assert_eq!(deferred.status, SubtitleJobStatus::Failed);
        assert_eq!(deferred.attempt_count, 0);
        assert_eq!(deferred.next_retry_at_unix, Some(fenced_until));
        assert_eq!(deferred.last_webhook_generation, Some(77));
        assert!(!subtitle_job_should_redispatch(&deferred, now + 5));
        assert!(!subtitle_job_should_redispatch(&deferred, fenced_until - 1));
        assert!(subtitle_job_should_redispatch(&deferred, fenced_until));

        // Even an existing Failed job with an earlier next_retry_at_unix must
        // not redispatch while the blob itself is fenced.
        let mut earlier_failed = deferred.clone();
        earlier_failed.next_retry_at_unix = Some(now - 10);
        let mut observed = None;
        let claimed = super::claim_subtitle_job_for_redispatch_step(
            &mut earlier_failed,
            now,
            "2026-12-28T00:00:00Z",
            "disp_blocked",
            Some(fenced_until),
            &mut observed,
        );
        assert!(claimed.is_none());
        assert!(observed.is_some());

        // Non-Failed blob never blocks creation.
        blob.transcript_status = Some(TranscriptStatus::Processing);
        assert_eq!(super::active_blob_transcript_retry_after(&blob, now), None);

        // Interleaving: POST read an unfenced blob and claimed Processing with
        // token `disp_raced`, then a jobless worker committed an active fence
        // before POST's blob CAS ran. Blob CAS returns DeferredActiveRetryFence,
        // and restore_subtitle_job_deferred_by_fence_step restores the claimed
        // job back to retryable Failed without consuming an attempt or overwriting
        // a concurrent Ready/newer dispatch.
        let mut raced_job = deferred;
        raced_job.status = SubtitleJobStatus::Processing;
        raced_job.attempt_count = 1;
        raced_job.dispatch_token = Some("disp_raced".to_string());
        let restored = super::restore_subtitle_job_deferred_by_fence_step(
            &mut raced_job,
            "disp_raced",
            fenced_until,
        )
        .expect("matching claimed job must be restored to deferred Failed");
        assert_eq!(restored.status, SubtitleJobStatus::Failed);
        assert_eq!(restored.attempt_count, 0);
        assert_eq!(restored.next_retry_at_unix, Some(fenced_until));
        assert_eq!(restored.dispatch_token, None);
        // Mismatched token or Ready state is never overwritten.
        assert!(super::restore_subtitle_job_deferred_by_fence_step(
            &mut raced_job,
            "disp_raced",
            fenced_until,
        )
        .is_none());
    }

    #[test]
    fn duplicate_completion_webhook_reconciles_subtitle_job_after_partial_failure() {
        let hash = "3".repeat(64);
        let committed_blob: crate::blossom::BlobMetadata =
            serde_json::from_value(serde_json::json!({
                "sha256": hash,
                "size": 100,
                "type": "video/mp4",
                "uploaded": "2026-12-28T00:00:00Z",
                "owner": "a".repeat(64),
                "status": "active",
                "transcript_status": "complete",
                "transcript_generation": 101,
                "video_encoding_allowed": true
            }))
            .unwrap();

        // Duplicate Complete (gen 101) matching committed Complete blob (gen 101)
        // is eligible for idempotent subtitle-job reconciliation AND cache purge.
        let dup_outcome = crate::metadata::StatusUpdateOutcome::DuplicateGeneration {
            incoming: Some(101),
            stored: Some(101),
        };
        let complete = ParsedTranscriptStatusWebhook {
            sha256: hash.clone(),
            status: TranscriptStatus::Complete,
            job_id: Some("sub_reconcile".to_string()),
            dispatch_token: Some("disp_1".to_string()),
            dispatch_claim_id: None,
            language: Some("en".to_string()),
            duration_ms: Some(6000),
            cue_count: Some(2),
            retry_after_epoch_secs: None,
            error_code: None,
            error_message: None,
            terminal: false,
            generation: Some(101),
            malformed_generation: false,
        };
        let stale_complete = ParsedTranscriptStatusWebhook {
            generation: Some(100),
            ..complete.clone()
        };
        let failed_same_gen = ParsedTranscriptStatusWebhook {
            status: TranscriptStatus::Failed,
            error_code: Some("provider_error".to_string()),
            error_message: Some("whisper error".to_string()),
            ..complete.clone()
        };
        assert!(super::should_reconcile_duplicate_terminal_subtitle_job(
            dup_outcome,
            &complete,
            Some(&committed_blob),
        ));
        assert!(super::should_purge_transcript_caches_for_webhook(
            dup_outcome,
            TranscriptStatus::Complete,
            None,
            true,
        ));
        assert!(!super::should_purge_transcript_caches_for_webhook(
            dup_outcome,
            TranscriptStatus::Complete,
            None,
            false,
        ));
        assert!(super::should_purge_transcript_caches_for_webhook(
            crate::metadata::StatusUpdateOutcome::Applied,
            TranscriptStatus::Complete,
            None,
            false,
        ));
        // Stale Complete (gen 100) is NOT a duplicate-terminal match, BUT when
        // it carries an explicit job_id + dispatch_token and the authoritative
        // blob is Complete at a newer watermark (e.g. forced job B completed at
        // gen 200 or preserved-blob lease_expired advanced watermark to 200),
        // the explicitly addressed still-Processing job A recovers to Ready
        // while newer canonical job B and the blob watermark stay untouched.
        let stale_outcome = crate::metadata::StatusUpdateOutcome::StaleGeneration {
            incoming: Some(100),
            stored: Some(200),
        };
        let mut newer_complete_blob = committed_blob.clone();
        newer_complete_blob.transcript_generation = Some(200);
        assert!(!super::should_reconcile_duplicate_terminal_subtitle_job(
            stale_outcome,
            &stale_complete,
            Some(&newer_complete_blob),
        ));
        assert!(super::should_reconcile_addressed_stale_complete_subtitle_job(
            stale_outcome,
            &stale_complete,
            Some(&newer_complete_blob),
        ));
        assert!(!super::should_purge_transcript_caches_for_webhook(
            stale_outcome,
            TranscriptStatus::Complete,
            None,
            false,
        ));
        let mut job_a = SubtitleJob {
            job_id: "sub_reconcile".to_string(),
            video_sha256: hash.clone(),
            status: SubtitleJobStatus::Processing,
            text_track_url: None,
            sha256: hash.clone(),
            language: None,
            duration_ms: None,
            cue_count: None,
            error_code: None,
            error_message: None,
            attempt_count: 1,
            max_attempts: SUBTITLE_MAX_ATTEMPTS,
            next_retry_at_unix: None,
            dispatch_token: Some("disp_1".to_string()),
            last_webhook_generation: Some(99),
            created_at: "2026-12-28T00:00:00Z".to_string(),
            updated_at: "2026-12-28T00:00:00Z".to_string(),
        };
        let mut seen_a = false;
        let recovered_a = super::apply_addressed_stale_complete_to_subtitle_job_cas(
            &mut job_a,
            &hash,
            &stale_complete,
            &mut seen_a,
        );
        assert!(recovered_a.is_some());
        assert_eq!(job_a.status, SubtitleJobStatus::Ready);
        assert_eq!(job_a.language.as_deref(), Some("en"));
        assert_eq!(job_a.dispatch_token, None);
        assert_eq!(newer_complete_blob.transcript_generation, Some(200));

        // Mismatched dispatch_token or already-Ready job (e.g. canonical job B)
        // MUST NOT be modified by stale Complete redelivery.
        let mut job_b_ready = SubtitleJob {
            job_id: "sub_b".to_string(),
            status: SubtitleJobStatus::Ready,
            language: Some("fr".to_string()),
            dispatch_token: None,
            last_webhook_generation: Some(200),
            ..job_a.clone()
        };
        let mut seen_b = false;
        assert!(super::apply_addressed_stale_complete_to_subtitle_job_cas(
            &mut job_b_ready,
            &hash,
            &stale_complete,
            &mut seen_b,
        )
        .is_none());
        assert_eq!(job_b_ready.language.as_deref(), Some("fr"));

        let mut wrong_token_job = SubtitleJob {
            job_id: "sub_reconcile".to_string(),
            status: SubtitleJobStatus::Processing,
            dispatch_token: Some("disp_other".to_string()),
            last_webhook_generation: Some(99),
            ..job_a.clone()
        };
        let mut seen_wrong = false;
        assert!(super::apply_addressed_stale_complete_to_subtitle_job_cas(
            &mut wrong_token_job,
            &hash,
            &stale_complete,
            &mut seen_wrong,
        )
        .is_none());
        assert_eq!(wrong_token_job.status, SubtitleJobStatus::Processing);

        // Also reject stale Complete when blob is NOT Complete (e.g. Failed).
        let mut failed_blob = newer_complete_blob.clone();
        failed_blob.transcript_status = Some(TranscriptStatus::Failed);
        assert!(!super::should_reconcile_addressed_stale_complete_subtitle_job(
            stale_outcome,
            &stale_complete,
            Some(&failed_blob),
        ));

        // Stale authoritative Failed redelivery: tracked job A failed at gen 101
        // (blob committed Failed(101), job KV update failed transiently), then a
        // jobless playback retry acquired the released lock and advanced blob
        // generation to Processing(102). A's failure redelivery hits
        // StaleGeneration but reconciles addressed active job A cleanly without
        // touching newer blob gen 102, canonical mapping, or refunding the
        // genuine provider attempt.
        let stale_auth_failed = super::ParsedTranscriptStatusWebhook {
            sha256: hash.clone(),
            status: TranscriptStatus::Failed,
            job_id: Some("sub_stale_fail".to_string()),
            dispatch_token: Some("disp_fail_a".to_string()),
            dispatch_claim_id: None,
            language: None,
            duration_ms: None,
            cue_count: None,
            error_code: Some("provider_error".to_string()),
            error_message: Some("upstream 500".to_string()),
            retry_after_epoch_secs: None,
            terminal: false,
            generation: Some(101),
            malformed_generation: false,
        };
        let stale_fail_outcome = crate::metadata::StatusUpdateOutcome::StaleGeneration {
            incoming: Some(101),
            stored: Some(102),
        };
        assert!(super::should_reconcile_addressed_stale_authoritative_failure_subtitle_job(
            stale_fail_outcome,
            &stale_auth_failed,
        ));
        assert!(!super::should_purge_transcript_caches_for_webhook(
            stale_fail_outcome,
            TranscriptStatus::Failed,
            stale_auth_failed.error_code.as_deref(),
            false,
        ));

        let mut active_fail_job = SubtitleJob {
            job_id: "sub_stale_fail".to_string(),
            video_sha256: hash.clone(),
            status: SubtitleJobStatus::Processing,
            text_track_url: None,
            sha256: hash.clone(),
            language: None,
            duration_ms: None,
            cue_count: None,
            error_code: None,
            error_message: None,
            attempt_count: 1,
            max_attempts: SUBTITLE_MAX_ATTEMPTS,
            next_retry_at_unix: None,
            dispatch_token: Some("disp_fail_a".to_string()),
            last_webhook_generation: Some(100),
            created_at: "2026-12-28T00:00:00Z".to_string(),
            updated_at: "2026-12-28T00:00:00Z".to_string(),
        };
        let mut seen_fail = false;
        assert_eq!(
            super::apply_addressed_stale_terminal_to_subtitle_job_cas(
                &mut active_fail_job,
                &hash,
                &stale_auth_failed,
                &mut seen_fail,
            )
            .as_deref(),
            Some("sub_stale_fail")
        );
        assert_eq!(active_fail_job.status, SubtitleJobStatus::Failed);
        assert_eq!(
            active_fail_job.attempt_count, 1,
            "genuine provider failure must NOT be refunded"
        );
        assert_eq!(active_fail_job.dispatch_token, None);
        assert_eq!(active_fail_job.last_webhook_generation, Some(101));
        assert_eq!(active_fail_job.error_code.as_deref(), Some("provider_error"));

        // Second redelivery is an idempotent no-op.
        assert!(super::apply_addressed_stale_terminal_to_subtitle_job_cas(
            &mut active_fail_job,
            &hash,
            &stale_auth_failed,
            &mut seen_fail,
        )
        .is_none());

        // Guards: reject Ready job, superseding dispatch token, mismatched job_id,
        // cross-hash mismatch, equal/newer job generation, tokenless failure,
        // and non-authoritative failure.
        let mut ready_guard = SubtitleJob {
            job_id: "sub_stale_fail".to_string(),
            status: SubtitleJobStatus::Ready,
            dispatch_token: None,
            last_webhook_generation: Some(100),
            ..active_fail_job.clone()
        };
        assert!(super::apply_addressed_stale_terminal_to_subtitle_job_cas(
            &mut ready_guard,
            &hash,
            &stale_auth_failed,
            &mut seen_fail,
        )
        .is_none());
        assert_eq!(ready_guard.status, SubtitleJobStatus::Ready);

        let mut superseded_guard = SubtitleJob {
            job_id: "sub_stale_fail".to_string(),
            status: SubtitleJobStatus::Processing,
            dispatch_token: Some("disp_fail_b".to_string()),
            last_webhook_generation: Some(100),
            ..active_fail_job.clone()
        };
        assert!(super::apply_addressed_stale_terminal_to_subtitle_job_cas(
            &mut superseded_guard,
            &hash,
            &stale_auth_failed,
            &mut seen_fail,
        )
        .is_none());
        assert_eq!(superseded_guard.status, SubtitleJobStatus::Processing);

        let mut newer_job_gen = SubtitleJob {
            job_id: "sub_stale_fail".to_string(),
            status: SubtitleJobStatus::Processing,
            dispatch_token: Some("disp_fail_a".to_string()),
            last_webhook_generation: Some(101),
            ..active_fail_job.clone()
        };
        assert!(super::apply_addressed_stale_terminal_to_subtitle_job_cas(
            &mut newer_job_gen,
            &hash,
            &stale_auth_failed,
            &mut seen_fail,
        )
        .is_none());

        let mut other_id_guard = SubtitleJob {
            job_id: "sub_other_id".to_string(),
            status: SubtitleJobStatus::Processing,
            dispatch_token: Some("disp_fail_a".to_string()),
            last_webhook_generation: Some(100),
            ..active_fail_job.clone()
        };
        assert!(super::apply_addressed_stale_terminal_to_subtitle_job_cas(
            &mut other_id_guard,
            &hash,
            &stale_auth_failed,
            &mut seen_fail,
        )
        .is_none());

        let other_hash = "9".repeat(64);
        let mut cross_hash_guard = SubtitleJob {
            job_id: "sub_stale_fail".to_string(),
            status: SubtitleJobStatus::Processing,
            dispatch_token: Some("disp_fail_a".to_string()),
            last_webhook_generation: Some(100),
            ..active_fail_job.clone()
        };
        assert!(super::apply_addressed_stale_terminal_to_subtitle_job_cas(
            &mut cross_hash_guard,
            &other_hash,
            &stale_auth_failed,
            &mut seen_fail,
        )
        .is_none());

        let mut tokenless_fail = stale_auth_failed.clone();
        tokenless_fail.dispatch_token = None;
        assert!(!super::should_reconcile_addressed_stale_authoritative_failure_subtitle_job(
            stale_fail_outcome,
            &tokenless_fail,
        ));

        let mut non_auth_fail = stale_auth_failed.clone();
        non_auth_fail.error_code = Some("transcription_queue_full".to_string());
        assert!(!super::should_reconcile_addressed_stale_authoritative_failure_subtitle_job(
            stale_fail_outcome,
            &non_auth_fail,
        ));

        // Equal-generation intervening edge claim: job A committed Failed(101)
        // on the blob (job KV write failed transiently), then a playback request
        // reclaimed the missing VTT so the blob became Processing(101) with an
        // edge dispatch_claim_id (generation unchanged). A's normalize_failed(101)
        // redelivery hits DuplicateGeneration on the blob, leaves the active
        // edge claim completely untouched (0 blob writes), and still reconciles
        // addressed job A to Failed without refunding its genuine attempt.
        let mut reclaimed_blob = committed_blob.clone();
        reclaimed_blob.transcript_status = Some(TranscriptStatus::Processing);
        reclaimed_blob.transcript_generation = Some(101);
        reclaimed_blob.transcript_dispatch_claim_id = Some("playback_reclaim_1".to_string());
        let mut eq_fail = stale_auth_failed.clone();
        eq_fail.error_code = Some("normalize_failed".to_string());
        let eq_blob_upd = crate::metadata::TranscriptMetadataUpdate {
            error_code: eq_fail.error_code.clone(),
            error_message: eq_fail.error_message.clone(),
            increment_attempt_count: true,
            generation: eq_fail.generation,
            require_generation_after_versioned: true,
            ..Default::default()
        };
        let (eq_outcome, observed_reclaimed) =
            crate::metadata::update_transcript_status_with_io_and_observed(
                TranscriptStatus::Failed,
                &eq_blob_upd,
                &mut || Ok(Some((serde_json::to_string(&Some(reclaimed_blob.clone())).unwrap(), 4))),
                &mut |_, _, _| {
                    panic!("equal-generation failure redelivery must not overwrite reclaimed edge Processing claim")
                },
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            eq_outcome,
            crate::metadata::StatusUpdateOutcome::DuplicateGeneration {
                incoming: Some(101),
                stored: Some(101),
            }
        );
        assert_eq!(observed_reclaimed.transcript_status, Some(TranscriptStatus::Processing));
        assert_eq!(
            observed_reclaimed.transcript_dispatch_claim_id.as_deref(),
            Some("playback_reclaim_1")
        );
        assert!(!super::should_reconcile_duplicate_terminal_subtitle_job(
            eq_outcome,
            &eq_fail,
            Some(&observed_reclaimed),
        ));
        assert!(super::should_reconcile_addressed_stale_authoritative_failure_subtitle_job(
            eq_outcome,
            &eq_fail,
        ));
        let mut eq_job_a = SubtitleJob {
            job_id: "sub_stale_fail".to_string(),
            status: SubtitleJobStatus::Processing,
            attempt_count: 1,
            dispatch_token: Some("disp_fail_a".to_string()),
            last_webhook_generation: Some(100),
            ..active_fail_job.clone()
        };
        let mut seen_eq = false;
        assert_eq!(
            super::apply_addressed_stale_terminal_to_subtitle_job_cas(
                &mut eq_job_a,
                &hash,
                &eq_fail,
                &mut seen_eq,
            )
            .as_deref(),
            Some("sub_stale_fail")
        );
        assert_eq!(eq_job_a.status, SubtitleJobStatus::Failed);
        assert_eq!(eq_job_a.attempt_count, 1);
        assert_eq!(eq_job_a.dispatch_token, None);
        assert_eq!(eq_job_a.last_webhook_generation, Some(101));
        assert_eq!(eq_job_a.error_code.as_deref(), Some("normalize_failed"));
        assert!(!super::should_reconcile_duplicate_terminal_subtitle_job(
            crate::metadata::StatusUpdateOutcome::StaleGeneration {
                incoming: Some(100),
                stored: Some(101),
            },
            &stale_complete,
            Some(&committed_blob),
        ));
        assert!(!super::should_reconcile_duplicate_terminal_subtitle_job(
            crate::metadata::StatusUpdateOutcome::DuplicateGeneration {
                incoming: Some(101),
                stored: Some(101),
            },
            &failed_same_gen,
            Some(&committed_blob),
        ));

        // Simulate partial delivery: blob committed gen 101, first subtitle-job
        // KV write failed, job stayed Processing. Redelivery reconciles to Ready,
        // and a subsequent redelivery is a zero-write idempotent no-op.
        let stored_job = SubtitleJob {
            job_id: "sub_reconcile".to_string(),
            video_sha256: hash.clone(),
            status: SubtitleJobStatus::Processing,
            text_track_url: None,
            language: Some("en".to_string()),
            duration_ms: None,
            cue_count: None,
            sha256: hash.clone(),
            attempt_count: 1,
            max_attempts: SUBTITLE_MAX_ATTEMPTS,
            next_retry_at_unix: None,
            error_code: None,
            error_message: None,
            dispatch_token: Some("disp_1".to_string()),
            last_webhook_generation: None,
            created_at: "2026-12-28T00:00:00Z".to_string(),
            updated_at: "2026-12-28T00:00:00Z".to_string(),
        };

        // Delivery 1: subtitle-job KV write errors transiently -> job remains Processing.
        let mut seen = false;
        let err = crate::metadata::update_subtitle_job_with_io(
            |job| super::apply_transcript_webhook_to_subtitle_job_cas(job, &hash, &complete, &mut seen),
            &mut || Ok(Some((serde_json::to_string(&stored_job).unwrap(), 1u64))),
            &mut |_, _, _| Err("transient KV error".into()),
        );
        assert!(err.is_err());
        assert_eq!(stored_job.status, SubtitleJobStatus::Processing);

        // Delivery 2 (redelivery after DuplicateGeneration on blob): reconciles job to Ready!
        let mut seen = false;
        let mut writes = 0usize;
        let state = std::cell::RefCell::new(stored_job);
        let updated = crate::metadata::update_subtitle_job_with_io(
            |job| super::apply_transcript_webhook_to_subtitle_job_cas(job, &hash, &complete, &mut seen),
            &mut || Ok(Some((serde_json::to_string(&*state.borrow()).unwrap(), 1u64))),
            &mut |json, _, _| {
                writes += 1;
                *state.borrow_mut() = serde_json::from_str(&json).unwrap();
                Ok(true)
            },
        )
        .unwrap();
        assert_eq!(updated.as_deref(), Some("sub_reconcile"));
        assert_eq!(writes, 1);
        assert_eq!(state.borrow().status, SubtitleJobStatus::Ready);
        assert_eq!(state.borrow().last_webhook_generation, Some(101));

        // Delivery 3 (already Ready at gen 101): zero-write idempotent no-op.
        let mut seen = false;
        let mut third_writes = 0usize;
        let updated_again = crate::metadata::update_subtitle_job_with_io(
            |job| super::apply_transcript_webhook_to_subtitle_job_cas(job, &hash, &complete, &mut seen),
            &mut || Ok(Some((serde_json::to_string(&*state.borrow()).unwrap(), 2u64))),
            &mut |_, _, _| {
                third_writes += 1;
                Ok(true)
            },
        )
        .unwrap();
        assert_eq!(updated_again, None);
        assert_eq!(third_writes, 0);
    }

    #[test]
    fn dispatch_orchestration_requires_applied_blob_mutation_and_handles_fence_and_errors() {
        let hash = "4".repeat(64);
        let now = 1_800_000_000u64;
        let fence_until = now + 185;
        let make_claimed = || SubtitleJob {
            job_id: "sub_orch".to_string(),
            video_sha256: hash.clone(),
            status: SubtitleJobStatus::Processing,
            text_track_url: Some(format!("https://media.divine.video/{hash}.vtt")),
            language: Some("en".to_string()),
            duration_ms: None,
            cue_count: None,
            sha256: hash.clone(),
            attempt_count: 1,
            max_attempts: SUBTITLE_MAX_ATTEMPTS,
            next_retry_at_unix: None,
            error_code: None,
            error_message: None,
            dispatch_token: Some("disp_orch_1".to_string()),
            last_webhook_generation: None,
            created_at: "2026-12-28T00:00:00Z".to_string(),
            updated_at: "2026-12-28T00:00:00Z".to_string(),
        };

        // 1. Blob CAS returns DeferredActiveRetryFence -> zero worker calls,
        //    claimed job restored to retryable Failed with attempt refunded.
        let mut job = make_claimed();
        let mut worker_calls = 0usize;
        let dispatched = super::execute_claimed_subtitle_job_dispatch_with_io(
            &mut job,
            now,
            || {
                Ok(crate::metadata::StatusUpdateOutcome::DeferredActiveRetryFence {
                    retry_after: fence_until,
                })
            },
            |retry_after| {
                let mut copy = make_claimed();
                Ok(super::restore_subtitle_job_deferred_by_fence_step(
                    &mut copy,
                    "disp_orch_1",
                    retry_after,
                ))
            },
            |_| panic!("validation-failed restore not expected"),
            || Ok(None),
            || {
                worker_calls += 1;
                Ok(())
            },
            |_| panic!("dispatch error not expected"),
        )
        .unwrap();
        assert!(!dispatched);
        assert_eq!(worker_calls, 0);
        assert_eq!(job.status, SubtitleJobStatus::Failed);
        assert_eq!(job.attempt_count, 0);
        assert_eq!(job.next_retry_at_unix, Some(fence_until));

        // 2. Blob CAS returns DeferredActiveRetryFence AND compensating job CAS
        //    fails -> zero worker calls AND returns retryable 503 (never Ok(Processing)).
        let mut job = make_claimed();
        let mut worker_calls = 0usize;
        let err = super::execute_claimed_subtitle_job_dispatch_with_io(
            &mut job,
            now,
            || {
                Ok(crate::metadata::StatusUpdateOutcome::DeferredActiveRetryFence {
                    retry_after: fence_until,
                })
            },
            |_| Err(crate::error::BlossomError::MetadataError("kv down".into())),
            |_| Ok(None),
            || Ok(None),
            || {
                worker_calls += 1;
                Ok(())
            },
            |_| Ok(None),
        )
        .expect_err("failed compensating CAS must propagate retryable error");
        assert_eq!(worker_calls, 0);
        assert!(matches!(err, crate::error::BlossomError::ServiceUnavailable { .. }));

        // 3. Concurrent jobless completion commits Ready right after initial
        //    mapping publication (before dispatch finishes): blob CAS defers,
        //    compensating CAS sees Ready (returns None), canonical reload
        //    returns Ready without overwriting it and zero worker calls.
        let mut ready_canonical = make_claimed();
        ready_canonical.status = SubtitleJobStatus::Ready;
        ready_canonical.dispatch_token = None;
        ready_canonical.last_webhook_generation = Some(200);
        let mut job = make_claimed();
        let mut worker_calls = 0usize;
        let dispatched = super::execute_claimed_subtitle_job_dispatch_with_io(
            &mut job,
            now,
            || {
                Ok(crate::metadata::StatusUpdateOutcome::DeferredActiveRetryFence {
                    retry_after: fence_until,
                })
            },
            |retry_after| {
                let mut current = ready_canonical.clone();
                Ok(super::restore_subtitle_job_deferred_by_fence_step(
                    &mut current,
                    "disp_orch_1",
                    retry_after,
                ))
            },
            |_| Ok(None),
            || Ok(Some(ready_canonical.clone())),
            || {
                worker_calls += 1;
                Ok(())
            },
            |_| Ok(None),
        )
        .unwrap();
        assert!(!dispatched);
        assert_eq!(worker_calls, 0);
        assert_eq!(job.status, SubtitleJobStatus::Ready);
        assert_eq!(job.last_webhook_generation, Some(200));

        // 4. Blob fence validation fails with KV error -> zero worker calls,
        //    matching claim refunded, returns retryable 503.
        let mut job = make_claimed();
        let mut worker_calls = 0usize;
        let err = super::execute_claimed_subtitle_job_dispatch_with_io(
            &mut job,
            now,
            || Err(crate::error::BlossomError::MetadataError("kv throttled".into())),
            |_| Ok(None),
            |retry_after| {
                let mut copy = make_claimed();
                Ok(super::restore_subtitle_job_validation_failed_step(
                    &mut copy,
                    "disp_orch_1",
                    retry_after,
                ))
            },
            || Ok(None),
            || {
                worker_calls += 1;
                Ok(())
            },
            |_| Ok(None),
        )
        .expect_err("failed blob validation must propagate retryable 503");
        assert_eq!(worker_calls, 0);
        assert!(matches!(err, crate::error::BlossomError::ServiceUnavailable { .. }));
        assert_eq!(job.status, SubtitleJobStatus::Failed);
        assert_eq!(job.attempt_count, 0);

        // 5. Initial mapping succeeds and dispatch fails immediately afterward ->
        //    persisted job is already recoverable Processing (never stranded Queued),
        //    and stale reconciliation recovers it after 900s without force.
        let mut interrupted = make_claimed();
        let started_epoch =
            super::transcript_attempt_epoch_secs(&interrupted.updated_at).unwrap();
        assert!(reconcile_stale_processing_subtitle_job(
            &mut interrupted,
            started_epoch + SUBTITLE_JOB_STALE_PROCESSING_SECS
        ));
        assert_eq!(interrupted.status, SubtitleJobStatus::Failed);
        assert_eq!(interrupted.attempt_count, 0);

        // 6. Playback dispatch honors DeferredActiveRetryFence with zero worker calls.
        let mut playback_worker_calls = 0usize;
        let result = super::dispatch_playback_transcription_with_io(
            now,
            15,
            || {
                Ok(crate::metadata::StatusUpdateOutcome::DeferredActiveRetryFence {
                    retry_after: fence_until,
                })
            },
            || {
                playback_worker_calls += 1;
                Ok(())
            },
            || panic!("must not restore when blob update was deferred"),
        );
        assert_eq!(playback_worker_calls, 0);
        assert_eq!(result, super::PlaybackTranscriptDispatch::CoolingDown(185));

        let mut playback_worker_calls = 0usize;
        let result = super::dispatch_playback_transcription_with_io(
            now,
            15,
            || Ok(crate::metadata::StatusUpdateOutcome::Applied),
            || {
                playback_worker_calls += 1;
                Ok(())
            },
            || panic!("must not restore when worker dispatch succeeded"),
        );
        assert_eq!(playback_worker_calls, 1);
        assert_eq!(result, super::PlaybackTranscriptDispatch::Triggered(15));

        // 7. Stale edge miss or stale old-token read during compensation while
        //    our own undispatched Processing claim is still visible at origin:
        //    orchestration must NEVER return Ok(false) with Processing — it must
        //    return retryable 503. And origin-preferred compensation reading
        //    the matching Processing claim succeeds cleanly.
        let mut job = make_claimed();
        let mut worker_calls = 0usize;
        let mut restore_calls = 0usize;
        let err = super::execute_claimed_subtitle_job_dispatch_with_io(
            &mut job,
            now,
            || {
                Ok(crate::metadata::StatusUpdateOutcome::DeferredActiveRetryFence {
                    retry_after: fence_until,
                })
            },
            |_| {
                restore_calls += 1;
                Ok(None)
            }, // Simulate edge miss or stale old-token read returning None
            |_| Ok(None),
            || Ok(Some(make_claimed())), // Origin still shows our undispatched Processing token!
            || {
                worker_calls += 1;
                Ok(())
            },
            |_| Ok(None),
        )
        .expect_err("must not return Ok(false) when own undispatched Processing claim remains live");
        assert_eq!(worker_calls, 0);
        assert_eq!(restore_calls, 2);
        assert!(matches!(err, crate::error::BlossomError::ServiceUnavailable { .. }));

        // Origin-preferred lookup resolves our newly created claim even when edge
        // missed or held an older dispatch token.
        let mut old_token_edge = make_claimed();
        old_token_edge.dispatch_token = Some("disp_previous_stale".to_string());
        let origin_current = make_claimed();
        let mut origin_reads = vec![Some((
            serde_json::to_string(&origin_current).unwrap(),
            2u64,
        ))]
        .into_iter();
        let mut committed_restored: Option<SubtitleJob> = None;
        let restored = crate::metadata::update_subtitle_job_with_io(
            |current| {
                super::restore_subtitle_job_deferred_by_fence_step(
                    current,
                    "disp_orch_1",
                    fence_until,
                )
            },
            &mut || Ok(origin_reads.next().flatten()),
            &mut |json, gen, _| {
                assert_eq!(gen, Some(2));
                committed_restored = Some(serde_json::from_str(&json).unwrap());
                Ok(true)
            },
        )
        .unwrap()
        .expect("origin-preferred compensation must refund matching Processing claim");
        assert_eq!(restored.status, SubtitleJobStatus::Failed);
        assert_eq!(restored.attempt_count, 0);
        assert_eq!(restored.next_retry_at_unix, Some(fence_until));
        assert!(committed_restored.is_some());

        // 8. Public subtitle creation (even with force: true) never bypasses an
        //    active preserved-lock retry fence on blob CAS.
        let mut fenced_blob: crate::blossom::BlobMetadata =
            serde_json::from_value(serde_json::json!({
                "sha256": hash,
                "size": 100,
                "type": "video/mp4",
                "uploaded": "2026-12-28T00:00:00Z",
                "owner": "a".repeat(64),
                "status": "active",
                "transcript_status": "failed",
                "transcript_error_code": "lock_lease_expired",
                "transcript_retry_after": fence_until,
                "transcript_generation": 50,
                "video_encoding_allowed": true
            }))
            .unwrap();
        let mut forced_create_update =
            super::edge_transcript_metadata_update_now(TranscriptStatus::Processing);
        forced_create_update.now_epoch_secs = Some(now);
        let mut reads = vec![Some((
            serde_json::to_string(&Some(fenced_blob.clone())).unwrap(),
            1u64,
        ))]
        .into_iter();
        let mut writes = 0usize;
        let (outcome, observed) = crate::metadata::update_transcript_status_with_io_and_observed(
            TranscriptStatus::Processing,
            &forced_create_update,
            &mut || Ok(reads.next().flatten()),
            &mut |_, _, _| {
                writes += 1;
                Ok(true)
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(writes, 0);
        assert_eq!(
            outcome,
            crate::metadata::StatusUpdateOutcome::DeferredActiveRetryFence {
                retry_after: fence_until,
            }
        );
        assert_eq!(observed.transcript_retry_after, Some(fence_until));
        fenced_blob.transcript_retry_after = Some(fence_until);
        assert_eq!(
            super::active_blob_transcript_retry_after(&fenced_blob, now),
            Some(fence_until)
        );
    }

    #[test]
    fn forced_creation_with_stale_metadata_never_displaces_canonical_mapping_when_fenced() {
        let hash = "6".repeat(64);
        let now = 1_800_000_000u64;
        let fence_until = now + 240;

        let job_a = SubtitleJob {
            job_id: "sub_canonical_A".to_string(),
            video_sha256: hash.clone(),
            status: SubtitleJobStatus::Ready,
            text_track_url: Some(format!("https://media.divine.video/{hash}.vtt")),
            language: Some("en".to_string()),
            duration_ms: Some(6000),
            cue_count: Some(2),
            sha256: hash.clone(),
            attempt_count: 1,
            max_attempts: SUBTITLE_MAX_ATTEMPTS,
            next_retry_at_unix: None,
            error_code: None,
            error_message: None,
            dispatch_token: None,
            last_webhook_generation: Some(50),
            created_at: "2026-12-28T00:00:00Z".to_string(),
            updated_at: "2026-12-28T00:00:00Z".to_string(),
        };
        let forced_candidate_b = SubtitleJob {
            job_id: "sub_forced_B".to_string(),
            video_sha256: hash.clone(),
            status: SubtitleJobStatus::Processing,
            text_track_url: Some(format!("https://media.divine.video/{hash}.vtt")),
            language: Some("en".to_string()),
            duration_ms: None,
            cue_count: None,
            sha256: hash.clone(),
            attempt_count: 1,
            max_attempts: SUBTITLE_MAX_ATTEMPTS,
            next_retry_at_unix: None,
            error_code: None,
            error_message: None,
            dispatch_token: Some("disp_forced_B".to_string()),
            last_webhook_generation: None,
            created_at: "2026-12-28T00:00:00Z".to_string(),
            updated_at: "2026-12-28T00:00:00Z".to_string(),
        };

        // Interleaving:
        // 1. Job A is canonical. POP observed stale unfenced blob metadata.
        // 2. Origin committed a preserved-lock retry fence before blob CAS ran.
        // 3. Public `force: true` runs execute_forced_subtitle_job_dispatch_with_io:
        //    blob CAS returns DeferredActiveRetryFence BEFORE any job write or
        //    mapping replacement.
        let stored_jobs: std::cell::RefCell<std::collections::HashMap<String, SubtitleJob>> =
            std::cell::RefCell::new(std::collections::HashMap::from([(
                job_a.job_id.clone(),
                job_a.clone(),
            )]));
        let canonical_mapping: std::cell::RefCell<Option<String>> =
            std::cell::RefCell::new(Some(job_a.job_id.clone()));
        let put_calls = std::cell::Cell::new(0usize);
        let mut set_mapping_calls = 0usize;
        let mut worker_calls = 0usize;

        let (returned, dispatched) = super::execute_forced_subtitle_job_dispatch_with_io(
            forced_candidate_b.clone(),
            || {
                Ok(crate::metadata::StatusUpdateOutcome::DeferredActiveRetryFence {
                    retry_after: fence_until,
                })
            },
            |_| {
                super::resolve_or_claim_deferred_subtitle_job_with_io(
                    || {
                        Ok(match canonical_mapping
                            .borrow()
                            .as_ref()
                            .and_then(|id| stored_jobs.borrow().get(id).cloned())
                        {
                            Some(job) => {
                                crate::metadata::AuthoritativeSubtitleMapping::Present(job)
                            }
                            None => crate::metadata::AuthoritativeSubtitleMapping::Absent,
                        })
                    },
                    || panic!("must not build deferred candidate when canonical job A exists"),
                    |_| {
                        put_calls.set(put_calls.get() + 1);
                        Ok(())
                    },
                    |_| Ok(false),
                    |_| Ok(()),
                )
            },
            |_| {
                put_calls.set(put_calls.get() + 1);
                Ok(())
            },
            |id| {
                set_mapping_calls += 1;
                *canonical_mapping.borrow_mut() = Some(id.to_string());
                Ok(())
            },
            |_| {
                worker_calls += 1;
                Ok(())
            },
            |_, _, _| Ok(None),
            |_, _, _| Ok(None),
        )
        .unwrap();

        assert!(!dispatched);
        assert_eq!(returned.job_id, "sub_canonical_A");
        assert_eq!(canonical_mapping.borrow().as_deref(), Some("sub_canonical_A"));
        assert_eq!(put_calls.get(), 0, "must not persist orphan candidate B");
        assert_eq!(set_mapping_calls, 0, "must not displace canonical mapping A");
        assert_eq!(worker_calls, 0);
        assert_eq!(stored_jobs.borrow().len(), 1);

        // Full sequence (Findings 1 & 2): starting from a Complete blob (gen 50),
        // public `force: true` admission preserves Complete on the blob while
        // creating/dispatching forced job B; queue rejection refunds job B to
        // retryable Failed while blob stays Complete; a SECOND ordinary POST
        // redispatching job B ALSO preserves Complete on the blob, so a second
        // queue rejection STILL leaves the blob Complete!
        let complete_blob: crate::blossom::BlobMetadata =
            serde_json::from_value(serde_json::json!({
                "sha256": hash,
                "size": 100,
                "type": "video/mp4",
                "uploaded": "2026-12-28T00:00:00Z",
                "owner": "a".repeat(64),
                "status": "active",
                "transcript_status": "complete",
                "transcript_generation": 50,
                "video_encoding_allowed": true
            }))
            .unwrap();
        let blob_state = std::cell::RefCell::new(complete_blob);
        let blob_writes = std::cell::Cell::new(0usize);
        let mut forced_worker_calls = 0usize;
        let (mut forced_job, forced_dispatched) =
            super::execute_forced_subtitle_job_dispatch_with_io(
                forced_candidate_b,
                || {
                    let mut upd =
                        super::edge_transcript_metadata_update_now(TranscriptStatus::Processing);
                    upd.now_epoch_secs = Some(now);
                    upd.preserve_completed_status = true;
                    let snap = blob_state.borrow().clone();
                    let mut reads = vec![Some((serde_json::to_string(&Some(snap)).unwrap(), 1u64))]
                        .into_iter();
                    let (outcome, _) =
                        crate::metadata::update_transcript_status_with_io_and_observed(
                            TranscriptStatus::Processing,
                            &upd,
                            &mut || Ok(reads.next().flatten()),
                            &mut |json, _, _| {
                                blob_writes.set(blob_writes.get() + 1);
                                *blob_state.borrow_mut() =
                                    serde_json::from_str::<Option<crate::blossom::BlobMetadata>>(
                                        &json,
                                    )
                                    .unwrap()
                                    .unwrap();
                                Ok(true)
                            },
                        )
                        .unwrap()
                        .unwrap();
                    Ok(outcome)
                },
                |_| panic!("unfenced Complete blob must not defer"),
                |job| {
                    stored_jobs
                        .borrow_mut()
                        .insert(job.job_id.clone(), job.clone());
                    Ok(())
                },
                |id| {
                    *canonical_mapping.borrow_mut() = Some(id.to_string());
                    Ok(())
                },
                |_| {
                    forced_worker_calls += 1;
                    Ok(())
                },
                |_, _, _| Ok(None),
                |_, _, _| Ok(None),
            )
            .unwrap();
        assert!(forced_dispatched);
        assert_eq!(forced_worker_calls, 1);
        assert_eq!(blob_writes.get(), 0, "forced admission must not downgrade Complete blob");
        assert_eq!(
            blob_state.borrow().transcript_status,
            Some(TranscriptStatus::Complete)
        );
        assert_eq!(blob_state.borrow().transcript_generation, Some(50));

        // Now saturated worker sends tracked `transcription_queue_full` for forced_job.
        let qf_update = crate::metadata::TranscriptMetadataUpdate {
            error_code: Some("transcription_queue_full".to_string()),
            generation: Some(51),
            ..Default::default()
        };
        let snap = blob_state.borrow().clone();
        let mut qf_reads =
            vec![Some((serde_json::to_string(&Some(snap)).unwrap(), 1u64))].into_iter();
        let (qf_outcome, observed_after_qf) =
            crate::metadata::update_transcript_status_with_io_and_observed(
                TranscriptStatus::Failed,
                &qf_update,
                &mut || Ok(qf_reads.next().flatten()),
                &mut |json, _, _| {
                    blob_writes.set(blob_writes.get() + 1);
                    *blob_state.borrow_mut() =
                        serde_json::from_str::<Option<crate::blossom::BlobMetadata>>(&json)
                            .unwrap()
                            .unwrap();
                    Ok(true)
                },
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            blob_writes.get(),
            1,
            "first-seen queue_full persists only the non-authoritative watermark while keeping Complete"
        );
        assert!(matches!(
            qf_outcome,
            crate::metadata::StatusUpdateOutcome::IgnoredNonAuthoritative { .. }
        ));
        assert_eq!(
            observed_after_qf.transcript_status,
            Some(TranscriptStatus::Complete)
        );
        assert_eq!(observed_after_qf.transcript_generation, Some(50));
        assert_eq!(
            observed_after_qf.transcript_last_non_authoritative_generation,
            Some(51)
        );
        let qf_webhook = ParsedTranscriptStatusWebhook {
            sha256: hash.clone(),
            status: TranscriptStatus::Failed,
            job_id: Some(forced_job.job_id.clone()),
            dispatch_token: forced_job.dispatch_token.clone(),
            dispatch_claim_id: None,
            language: None,
            duration_ms: None,
            cue_count: None,
            retry_after_epoch_secs: None,
            error_code: Some("transcription_queue_full".to_string()),
            error_message: Some("queue full".to_string()),
            terminal: false,
            generation: Some(51),
            malformed_generation: false,
        };
        assert!(super::should_reconcile_tracked_non_authoritative_on_preserved_blob(
            qf_outcome,
            &qf_webhook,
        ));
        let mut seen = false;
        assert!(super::apply_transcript_webhook_to_subtitle_job_cas(
            &mut forced_job,
            &hash,
            &qf_webhook,
            &mut seen,
        )
        .is_some());
        assert_eq!(forced_job.status, SubtitleJobStatus::Failed);
        assert_eq!(forced_job.attempt_count, 0);
        let retry_at = forced_job.next_retry_at_unix.unwrap();

        // Ordinary POST retry after retry delay expires (Finding 2): claims the
        // refunded forced job and runs claimed dispatch with preserve_completed_status,
        // keeping Complete intact through a second queue rejection!
        let mut observed_retry = None;
        let mut retried_job = super::claim_subtitle_job_for_redispatch_step(
            &mut forced_job,
            retry_at + 1,
            "2026-12-28T00:01:00Z",
            "disp_ordinary_retry_2",
            None,
            &mut observed_retry,
        )
        .expect("refunded forced job must be redispatchable after retry delay");
        let mut retry_worker_calls = 0usize;
        let dispatched_again = super::execute_claimed_subtitle_job_dispatch_with_io(
            &mut retried_job,
            retry_at + 1,
            || {
                let mut upd =
                    super::edge_transcript_metadata_update_now(TranscriptStatus::Processing);
                upd.now_epoch_secs = Some(retry_at + 1);
                upd.preserve_completed_status = true;
                let snap = blob_state.borrow().clone();
                let mut reads =
                    vec![Some((serde_json::to_string(&Some(snap)).unwrap(), 1u64))].into_iter();
                let (outcome, _) = crate::metadata::update_transcript_status_with_io_and_observed(
                    TranscriptStatus::Processing,
                    &upd,
                    &mut || Ok(reads.next().flatten()),
                    &mut |_, _, _| {
                        blob_writes.set(blob_writes.get() + 1);
                        Ok(true)
                    },
                )
                .unwrap()
                .unwrap();
                Ok(outcome)
            },
            |_| Ok(None),
            |_| Ok(None),
            || Ok(None),
            || {
                retry_worker_calls += 1;
                Ok(())
            },
            |_| Ok(None),
        )
        .unwrap();
        assert!(dispatched_again);
        assert_eq!(retry_worker_calls, 1);
        assert_eq!(blob_writes.get(), 1, "ordinary retry must also preserve Complete blob with zero additional writes");
        assert_eq!(
            blob_state.borrow().transcript_status,
            Some(TranscriptStatus::Complete)
        );
        // Second queue rejection STILL leaves Complete untouched (and same-gen
        // replay performs zero additional writes) and refunds retried_job!
        let snap2 = blob_state.borrow().clone();
        let mut qf_reads_2 =
            vec![Some((serde_json::to_string(&Some(snap2)).unwrap(), 1u64))].into_iter();
        let (qf_outcome_2, _) = crate::metadata::update_transcript_status_with_io_and_observed(
            TranscriptStatus::Failed,
            &qf_update,
            &mut || Ok(qf_reads_2.next().flatten()),
            &mut |_, _, _| {
                blob_writes.set(blob_writes.get() + 1);
                Ok(true)
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(blob_writes.get(), 1);
        assert!(matches!(
            qf_outcome_2,
            crate::metadata::StatusUpdateOutcome::IgnoredNonAuthoritative { .. }
        ));
        let qf_webhook_2 = ParsedTranscriptStatusWebhook {
            dispatch_token: retried_job.dispatch_token.clone(),
            dispatch_claim_id: None,
            generation: Some(52),
            ..qf_webhook
        };
        let mut seen2 = false;
        assert!(super::apply_transcript_webhook_to_subtitle_job_cas(
            &mut retried_job,
            &hash,
            &qf_webhook_2,
            &mut seen2,
        )
        .is_some());
        assert_eq!(retried_job.status, SubtitleJobStatus::Failed);
        assert_eq!(retried_job.attempt_count, 0);

        // Ambiguous forced mapping-write timeout: candidate job MUST be
        // preserved (not deleted, so a delayed mapping commit never dangles)
        // AND dispatch-token-conditionally compensated to retryable Failed with
        // refunded attempt_count so it is immediately eligible for prompt
        // redispatch once the delayed mapping commits.
        let unmapped_candidate = SubtitleJob {
            job_id: "sub_unmapped_err".to_string(),
            video_sha256: hash.clone(),
            status: SubtitleJobStatus::Processing,
            text_track_url: None,
            language: None,
            duration_ms: None,
            cue_count: None,
            sha256: hash.clone(),
            attempt_count: 1,
            max_attempts: SUBTITLE_MAX_ATTEMPTS,
            next_retry_at_unix: None,
            error_code: None,
            error_message: None,
            dispatch_token: Some("disp_err".to_string()),
            last_webhook_generation: None,
            created_at: "2026-12-28T00:00:00Z".to_string(),
            updated_at: "2026-12-28T00:00:00Z".to_string(),
        };
        let err = super::execute_forced_subtitle_job_dispatch_with_io(
            unmapped_candidate,
            || Ok(crate::metadata::StatusUpdateOutcome::Applied),
            |_| panic!("unused"),
            |job| {
                stored_jobs
                    .borrow_mut()
                    .insert(job.job_id.clone(), job.clone());
                Ok(())
            },
            |_| Err(crate::error::BlossomError::MetadataError("kv timeout".into())),
            |_| panic!("worker must not run after mapping error"),
            |_, _, _| Ok(None),
            |job_id, expected_token, err_msg| {
                let mut jobs = stored_jobs.borrow_mut();
                let updated = jobs.get_mut(job_id).and_then(|current| {
                    super::restore_subtitle_job_unsubmitted_mapping_failed_step(
                        current,
                        expected_token,
                        err_msg,
                    )
                });
                Ok(updated)
            },
        )
        .expect_err("mapping error must propagate");
        assert!(err.0.is_none());
        let preserved_forced = stored_jobs
            .borrow()
            .get("sub_unmapped_err")
            .cloned()
            .expect("candidate must remain preserved after ambiguous forced mapping timeout");
        assert_eq!(preserved_forced.status, SubtitleJobStatus::Failed);
        assert_eq!(
            preserved_forced.attempt_count, 0,
            "unsubmitted forced attempt must be refunded"
        );
        assert_eq!(preserved_forced.dispatch_token, None);
        assert_eq!(preserved_forced.next_retry_at_unix, None);
        assert_eq!(
            preserved_forced.error_code.as_deref(),
            Some("mapping_publish_failed")
        );
        assert!(
            super::subtitle_job_should_redispatch(&preserved_forced, now),
            "compensated forced candidate must be immediately eligible for redispatch once delayed mapping becomes visible"
        );
    }

    #[test]
    fn authoritative_failure_redelivery_and_tracked_queue_full_on_completed_blob_reconcile_safely() {
        let hash = "7".repeat(64);

        // 1. Authoritative provider failure commits blob (Failed, gen 201),
        //    subtitle-job write fails transiently, webhook is redelivered.
        let failed_blob: crate::blossom::BlobMetadata =
            serde_json::from_value(serde_json::json!({
                "sha256": hash,
                "size": 100,
                "type": "video/mp4",
                "uploaded": "2026-12-28T00:00:00Z",
                "owner": "a".repeat(64),
                "status": "active",
                "transcript_status": "failed",
                "transcript_error_code": "provider_error",
                "transcript_generation": 201,
                "transcript_attempt_count": 1,
                "video_encoding_allowed": true
            }))
            .unwrap();
        let failed_webhook = ParsedTranscriptStatusWebhook {
            sha256: hash.clone(),
            status: TranscriptStatus::Failed,
            job_id: Some("sub_fail_rec".to_string()),
            dispatch_token: Some("disp_fail_1".to_string()),
            dispatch_claim_id: None,
            language: None,
            duration_ms: None,
            cue_count: None,
            retry_after_epoch_secs: None,
            error_code: Some("provider_error".to_string()),
            error_message: Some("whisper crashed".to_string()),
            terminal: false,
            generation: Some(201),
            malformed_generation: false,
        };
        let dup_outcome = crate::metadata::StatusUpdateOutcome::DuplicateGeneration {
            incoming: Some(201),
            stored: Some(201),
        };
        assert!(super::should_reconcile_duplicate_terminal_subtitle_job(
            dup_outcome,
            &failed_webhook,
            Some(&failed_blob),
        ));

        // First redelivery reconciles Processing job to Failed with gen 201.
        let mut job = SubtitleJob {
            job_id: "sub_fail_rec".to_string(),
            video_sha256: hash.clone(),
            status: SubtitleJobStatus::Processing,
            text_track_url: None,
            language: Some("en".to_string()),
            duration_ms: None,
            cue_count: None,
            sha256: hash.clone(),
            attempt_count: 1,
            max_attempts: SUBTITLE_MAX_ATTEMPTS,
            next_retry_at_unix: None,
            error_code: None,
            error_message: None,
            dispatch_token: Some("disp_fail_1".to_string()),
            last_webhook_generation: None,
            created_at: "2026-12-28T00:00:00Z".to_string(),
            updated_at: "2026-12-28T00:00:00Z".to_string(),
        };
        let mut seen = false;
        assert!(super::apply_transcript_webhook_to_subtitle_job_cas(
            &mut job,
            &hash,
            &failed_webhook,
            &mut seen,
        )
        .is_some());
        assert_eq!(job.status, SubtitleJobStatus::Failed);
        assert_eq!(job.attempt_count, 1, "authoritative failure preserves attempt count");
        assert_eq!(job.last_webhook_generation, Some(201));
        assert_eq!(job.dispatch_token, None);

        // Repeated redelivery of gen 201 is an idempotent no-op.
        let mut seen_repeat = false;
        assert!(super::apply_transcript_webhook_to_subtitle_job_cas(
            &mut job,
            &hash,
            &failed_webhook,
            &mut seen_repeat,
        )
        .is_none());

        // Older failure redelivery (disp_fail_1) must NEVER affect a subsequent
        // dispatch (disp_fail_2) even if last_webhook_generation was unset.
        let mut newer_dispatch = SubtitleJob {
            status: SubtitleJobStatus::Processing,
            attempt_count: 2,
            dispatch_token: Some("disp_fail_2".to_string()),
            last_webhook_generation: None,
            ..job.clone()
        };
        let mut seen_newer = false;
        assert!(
            super::apply_transcript_webhook_to_subtitle_job_cas(
                &mut newer_dispatch,
                &hash,
                &failed_webhook,
                &mut seen_newer,
            )
            .is_none(),
            "older dispatch failure must not fail a newer dispatch token"
        );
        assert_eq!(newer_dispatch.status, SubtitleJobStatus::Processing);

        // Delayed tokenless authoritative Failed callback carrying the SAME
        // job_id must also be rejected against a tokenized active Processing
        // job — both on first CAS lookup AND after a CAS conflict — while a
        // persisted tokenless legacy job still accepts it (Finding 5).
        let tokenless_same_job_failed = ParsedTranscriptStatusWebhook {
            dispatch_token: None,
            dispatch_claim_id: None,
            ..failed_webhook.clone()
        };
        let mut seen_tl = false;
        assert!(
            super::apply_transcript_webhook_to_subtitle_job_cas(
                &mut newer_dispatch,
                &hash,
                &tokenless_same_job_failed,
                &mut seen_tl,
            )
            .is_none(),
            "missing dispatch_token must not fail a tokenized active Processing job"
        );
        // Simulate CAS conflict where first read saw legacy tokenless job, then
        // conflict reload sees newer tokenized Processing job: must abort cleanly.
        let legacy_tokenless_job = SubtitleJob {
            status: SubtitleJobStatus::Processing,
            dispatch_token: None,
            last_webhook_generation: None,
            ..job.clone()
        };
        let mut cas_reads = vec![
            Some((serde_json::to_string(&legacy_tokenless_job).unwrap(), 1u64)),
            Some((serde_json::to_string(&newer_dispatch).unwrap(), 2u64)),
        ]
        .into_iter();
        let mut cas_writes = 0usize;
        let mut seen_cas = false;
        let cas_res = crate::metadata::update_subtitle_job_with_io(
            |cur| {
                super::apply_transcript_webhook_to_subtitle_job_cas(
                    cur,
                    &hash,
                    &tokenless_same_job_failed,
                    &mut seen_cas,
                )
            },
            &mut || Ok(cas_reads.next().flatten()),
            &mut |_, gen, _| {
                cas_writes += 1;
                Ok(gen != Some(1)) // First attempt conflicts; reload sees newer_dispatch
            },
        )
        .unwrap();
        assert!(
            cas_res.is_none(),
            "tokenless callback must abort after CAS reload sees tokenized dispatch"
        );
        assert_eq!(cas_writes, 1);

        // Persisted tokenless legacy job still accepts tokenless authoritative Failed.
        let mut legacy_only = legacy_tokenless_job;
        let mut seen_legacy = false;
        assert!(super::apply_transcript_webhook_to_subtitle_job_cas(
            &mut legacy_only,
            &hash,
            &tokenless_same_job_failed,
            &mut seen_legacy,
        )
        .is_some());
        assert_eq!(legacy_only.status, SubtitleJobStatus::Failed);

        // Finding 3: Eager jobless worker holds lock when tracked job is created.
        // Tracked dispatch loses lock -> worker sends `already_processing`
        // carrying (job_id, dispatch_token). Edge preserves Processing blob
        // (IgnoredNonAuthoritative) and refunds tracked job (clearing
        // dispatch_token). When eager jobless worker later fails (job_id=None,
        // dispatch_token=None), tracked job receives the authoritative failure.
        let processing_blob: crate::blossom::BlobMetadata =
            serde_json::from_value(serde_json::json!({
                "sha256": hash,
                "size": 100,
                "type": "video/mp4",
                "uploaded": "2026-12-28T00:00:00Z",
                "owner": "a".repeat(64),
                "status": "active",
                "transcript_status": "processing",
                "transcript_generation": 290,
                "video_encoding_allowed": true
            }))
            .unwrap();
        let ap_update = crate::metadata::TranscriptMetadataUpdate {
            error_code: Some("already_processing".to_string()),
            generation: Some(295),
            ..Default::default()
        };
        let mut ap_reads = vec![Some((
            serde_json::to_string(&Some(processing_blob)).unwrap(),
            1u64,
        ))]
        .into_iter();
        let mut ap_blob_writes = 0usize;
        let (ap_outcome, ap_observed) =
            crate::metadata::update_transcript_status_with_io_and_observed(
                TranscriptStatus::Failed,
                &ap_update,
                &mut || Ok(ap_reads.next().flatten()),
                &mut |_, _, _| {
                    ap_blob_writes += 1;
                    Ok(true)
                },
            )
            .unwrap()
            .unwrap();
        assert_eq!(ap_blob_writes, 0, "already_processing must not mutate blob");
        assert!(matches!(
            ap_outcome,
            crate::metadata::StatusUpdateOutcome::IgnoredNonAuthoritative { .. }
        ));
        assert_eq!(ap_observed.transcript_status, Some(TranscriptStatus::Processing));

        let ap_webhook = ParsedTranscriptStatusWebhook {
            sha256: hash.clone(),
            status: TranscriptStatus::Failed,
            job_id: Some("sub_lost_to_eager".to_string()),
            dispatch_token: Some("disp_lost_1".to_string()),
            dispatch_claim_id: None,
            language: None,
            duration_ms: None,
            cue_count: None,
            retry_after_epoch_secs: Some(1_800_000_005),
            error_code: Some("already_processing".to_string()),
            error_message: Some("Transcript lock already held by another worker".to_string()),
            terminal: false,
            generation: Some(295),
            malformed_generation: false,
        };
        assert!(super::should_reconcile_tracked_non_authoritative_on_preserved_blob(
            ap_outcome,
            &ap_webhook,
        ));
        let mut tracked_lost_job = SubtitleJob {
            job_id: "sub_lost_to_eager".to_string(),
            video_sha256: hash.clone(),
            status: SubtitleJobStatus::Processing,
            text_track_url: None,
            language: Some("en".to_string()),
            duration_ms: None,
            cue_count: None,
            sha256: hash.clone(),
            attempt_count: 1,
            max_attempts: SUBTITLE_MAX_ATTEMPTS,
            next_retry_at_unix: None,
            error_code: None,
            error_message: None,
            dispatch_token: Some("disp_lost_1".to_string()),
            last_webhook_generation: None,
            created_at: "2026-12-28T00:00:00Z".to_string(),
            updated_at: "2026-12-28T00:00:00Z".to_string(),
        };
        let mut seen_ap = false;
        assert!(super::apply_transcript_webhook_to_subtitle_job_cas(
            &mut tracked_lost_job,
            &hash,
            &ap_webhook,
            &mut seen_ap,
        )
        .is_some());
        assert_eq!(tracked_lost_job.status, SubtitleJobStatus::Failed);
        assert_eq!(tracked_lost_job.attempt_count, 0);
        assert_eq!(tracked_lost_job.dispatch_token, None);

        // Eager jobless owner subsequently fails with authoritative provider_error
        // (job_id=None, dispatch_token=None): updates the refunded tracked job cleanly.
        let eager_owner_failed = ParsedTranscriptStatusWebhook {
            sha256: hash.clone(),
            status: TranscriptStatus::Failed,
            job_id: None,
            dispatch_token: None,
            dispatch_claim_id: None,
            language: None,
            duration_ms: None,
            cue_count: None,
            retry_after_epoch_secs: None,
            error_code: Some("provider_error".to_string()),
            error_message: Some("eager worker failed".to_string()),
            terminal: false,
            generation: Some(300),
            malformed_generation: false,
        };
        let mut seen_eager = false;
        assert!(super::apply_transcript_webhook_to_subtitle_job_cas(
            &mut tracked_lost_job,
            &hash,
            &eager_owner_failed,
            &mut seen_eager,
        )
        .is_some());
        assert_eq!(tracked_lost_job.status, SubtitleJobStatus::Failed);
        assert_eq!(
            tracked_lost_job.error_code.as_deref(),
            Some("provider_error")
        );
        assert_eq!(tracked_lost_job.last_webhook_generation, Some(300));

        // Finding 3 (stale generation race): concurrent owner's Processing
        // callback (gen 305) lands BEFORE loser's pre-lock `already_processing`
        // callback (gen 301). Blob returns StaleGeneration (unchanged), while
        // exact-token match still refunds the matching tracked Processing job!
        let stale_outcome = crate::metadata::StatusUpdateOutcome::StaleGeneration {
            incoming: Some(301),
            stored: Some(305),
        };
        let stale_ap_webhook = ParsedTranscriptStatusWebhook {
            job_id: Some("sub_stale_ap".to_string()),
            dispatch_token: Some("disp_stale_ap".to_string()),
            dispatch_claim_id: None,
            generation: Some(301),
            ..ap_webhook.clone()
        };
        assert!(super::should_reconcile_tracked_non_authoritative_on_preserved_blob(
            stale_outcome,
            &stale_ap_webhook,
        ));
        let mut stale_ap_job = SubtitleJob {
            job_id: "sub_stale_ap".to_string(),
            status: SubtitleJobStatus::Processing,
            attempt_count: 1,
            dispatch_token: Some("disp_stale_ap".to_string()),
            last_webhook_generation: Some(305),
            ..tracked_lost_job.clone()
        };
        let mut seen_stale_ap = false;
        assert!(super::apply_transcript_webhook_to_subtitle_job_cas(
            &mut stale_ap_job,
            &hash,
            &stale_ap_webhook,
            &mut seen_stale_ap,
        )
        .is_some());
        assert_eq!(stale_ap_job.status, SubtitleJobStatus::Failed);
        assert_eq!(stale_ap_job.attempt_count, 0);
        assert_eq!(stale_ap_job.dispatch_token, None);

        // Finding 4: Stale by-hash GET / POST completed-transcript backfill
        // revalidates blob against origin AND uses authoritative mapping +
        // add-only claim with loser cleanup.
        // Case A: cached Complete vs newer origin Failed -> must NOT publish Ready!
        assert_eq!(
            super::completed_transcript_backfill_generation(Some(&failed_blob)),
            None,
            "origin Failed must block Ready backfill even when POP cache saw Complete"
        );
        // Case B: origin already has a canonical job -> returns it with 0 writes.
        let origin_job = SubtitleJob {
            job_id: "sub_origin_existing".to_string(),
            status: SubtitleJobStatus::Ready,
            ..tracked_lost_job.clone()
        };
        let backfill_puts = std::cell::Cell::new(0usize);
        let resolved_existing = super::resolve_or_claim_deferred_subtitle_job_with_io(
            || {
                Ok(crate::metadata::AuthoritativeSubtitleMapping::Present(
                    origin_job.clone(),
                ))
            },
            || panic!("must not build backfill candidate when origin has canonical job"),
            |_| {
                backfill_puts.set(backfill_puts.get() + 1);
                Ok(())
            },
            |_| Ok(false),
            |_| Ok(()),
        )
        .unwrap();
        assert_eq!(resolved_existing.job_id, "sub_origin_existing");
        assert_eq!(backfill_puts.get(), 0);

        // Case C: origin initially empty, concurrent creator wins mapping before
        // backfill's add-only mapping executes -> returns concurrent winner AND
        // deletes the losing backfill candidate.
        let lookup_count = std::cell::Cell::new(0usize);
        let backfill_deleted = std::cell::RefCell::new(Vec::<String>::new());
        let resolved_race = super::resolve_or_claim_deferred_subtitle_job_with_io(
            || {
                let n = lookup_count.get() + 1;
                lookup_count.set(n);
                if n == 1 {
                    Ok(crate::metadata::AuthoritativeSubtitleMapping::Absent)
                } else {
                    Ok(crate::metadata::AuthoritativeSubtitleMapping::Present(
                        origin_job.clone(),
                    ))
                }
            },
            || SubtitleJob {
                job_id: "sub_backfill_loser".to_string(),
                status: SubtitleJobStatus::Ready,
                ..tracked_lost_job.clone()
            },
            |_| Ok(()),
            |_| Ok(false), // Concurrent creator won mapping!
            |id| {
                backfill_deleted.borrow_mut().push(id.to_string());
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(resolved_race.job_id, "sub_origin_existing");
        assert_eq!(
            backfill_deleted.borrow().as_slice(),
            &["sub_backfill_loser"]
        );

        // Finding 2 (missing tracked job vs intentional CAS no-op):
        // Delivery 1 commits blob (Complete, gen 400), but subtitle job is
        // temporarily invisible -> update_subtitle_job_with_io_status returns
        // NotFound (causing tracked webhook to return retryable 503!).
        // Delivery 2 sees DuplicateGeneration on blob + job visible -> Updated
        // transitions job to Ready. Delivery 3 returns Unchanged (idempotent 200).
        let complete_400 = ParsedTranscriptStatusWebhook {
            sha256: hash.clone(),
            status: TranscriptStatus::Complete,
            job_id: Some("sub_lagging_vis".to_string()),
            dispatch_token: Some("disp_lag_1".to_string()),
            dispatch_claim_id: None,
            language: Some("en".to_string()),
            duration_ms: Some(6000),
            cue_count: Some(2),
            retry_after_epoch_secs: None,
            error_code: None,
            error_message: None,
            terminal: false,
            generation: Some(400),
            malformed_generation: false,
        };
        let mut seen_d1 = false;
        let d1_outcome = crate::metadata::update_subtitle_job_with_io_status(
            |j| {
                super::apply_transcript_webhook_to_subtitle_job_cas(
                    j,
                    &hash,
                    &complete_400,
                    &mut seen_d1,
                )
            },
            &mut || Ok(None), // Temporarily invisible!
            &mut |_, _, _| Ok(true),
        )
        .unwrap();
        assert_eq!(d1_outcome, crate::metadata::SubtitleJobCasOutcome::NotFound);

        let lagging_job = SubtitleJob {
            job_id: "sub_lagging_vis".to_string(),
            status: SubtitleJobStatus::Processing,
            dispatch_token: Some("disp_lag_1".to_string()),
            last_webhook_generation: None,
            ..tracked_lost_job.clone()
        };
        let mut committed_d2: Option<SubtitleJob> = None;
        let mut seen_d2 = false;
        let mut d2_reads = vec![Some((serde_json::to_string(&lagging_job).unwrap(), 1u64))]
            .into_iter();
        let d2_outcome = crate::metadata::update_subtitle_job_with_io_status(
            |j| {
                super::apply_transcript_webhook_to_subtitle_job_cas(
                    j,
                    &hash,
                    &complete_400,
                    &mut seen_d2,
                )
            },
            &mut || Ok(d2_reads.next().flatten()),
            &mut |json, _, _| {
                committed_d2 = Some(serde_json::from_str(&json).unwrap());
                Ok(true)
            },
        )
        .unwrap();
        assert_eq!(
            d2_outcome,
            crate::metadata::SubtitleJobCasOutcome::Updated("sub_lagging_vis".to_string())
        );
        let ready_d2 = committed_d2.unwrap();
        assert_eq!(ready_d2.status, SubtitleJobStatus::Ready);

        let mut seen_d3 = false;
        let mut d3_reads =
            vec![Some((serde_json::to_string(&ready_d2).unwrap(), 2u64))].into_iter();
        let d3_outcome = crate::metadata::update_subtitle_job_with_io_status(
            |j| {
                super::apply_transcript_webhook_to_subtitle_job_cas(
                    j,
                    &hash,
                    &complete_400,
                    &mut seen_d3,
                )
            },
            &mut || Ok(d3_reads.next().flatten()),
            &mut |_, _, _| panic!("idempotent repeat must not write"),
        )
        .unwrap();
        assert_eq!(d3_outcome, crate::metadata::SubtitleJobCasOutcome::Unchanged);

        // Finding 3 (readable primary VTT + missing required backup + lost
        // terminal callback): expired Processing (>= 900s) MUST NOT be promoted
        // directly to Complete; it triggers worker verification/repair instead!
        let expired_processing_blob: crate::blossom::BlobMetadata =
            serde_json::from_value(serde_json::json!({
                "sha256": hash,
                "size": 100,
                "type": "video/mp4",
                "uploaded": "2026-12-28T00:00:00Z",
                "owner": "a".repeat(64),
                "status": "active",
                "transcript_status": "processing",
                "transcript_last_attempt_at": "2026-12-28T00:00:00Z",
                "transcript_generation": 80,
                "video_encoding_allowed": true
            }))
            .unwrap();
        let started_epoch = super::transcript_attempt_epoch_secs("2026-12-28T00:00:00Z").unwrap();
        let mut passive_calls = 0usize;
        let mut worker_verify_calls = 0usize;
        let rec = super::reconcile_readable_vtt_playback_with_io(
            &expired_processing_blob,
            started_epoch + 900,
            || true,
            || {
                passive_calls += 1;
                false
            },
            || {
                Ok((
                    crate::metadata::StatusUpdateOutcome::Applied,
                    expired_processing_blob.clone(),
                ))
            },
            || {
                worker_verify_calls += 1;
                Ok(())
            },
            |_| panic!("must not restore when worker verification succeeded"),
        );
        assert_eq!(rec, super::ReadableVttReconciliation::TriggeredWorkerVerification);
        assert_eq!(passive_calls, 0, "expired Processing must never be promoted passively");
        assert_eq!(worker_verify_calls, 1, "expired Processing must trigger worker backup verification");

        // If origin already transitioned to Complete, no worker verification call runs.
        let mut completed_origin = expired_processing_blob.clone();
        completed_origin.transcript_status = Some(TranscriptStatus::Complete);
        let mut worker_verify_calls_2 = 0usize;
        let rec_already_complete = super::reconcile_readable_vtt_playback_with_io(
            &expired_processing_blob,
            started_epoch + 900,
            || true,
            || false,
            || {
                Ok((
                    crate::metadata::StatusUpdateOutcome::Applied,
                    completed_origin.clone(),
                ))
            },
            || {
                worker_verify_calls_2 += 1;
                Ok(())
            },
            |_| panic!("must not restore when origin is already Complete"),
        );
        assert_eq!(rec_already_complete, super::ReadableVttReconciliation::Noop);
        assert_eq!(worker_verify_calls_2, 0);

        // Finding 3 (jobless completion resolving an authoritative hash mapping
        // whose job record is temporarily invisible): resolve_webhook_subtitle_job_cas_outcome
        // returns retryable 503 (Retry-After: 2) for NotFound regardless of
        // whether the ID came from parsed.job_id or the hash mapping, and
        // duplicate-generation redelivery reconciles the job to Ready once visible.
        let jobless_complete_405 = ParsedTranscriptStatusWebhook {
            sha256: hash.clone(),
            status: TranscriptStatus::Complete,
            job_id: None, // Jobless eager worker completion!
            dispatch_token: None,
            dispatch_claim_id: None,
            language: Some("en".to_string()),
            duration_ms: Some(6000),
            cue_count: Some(2),
            retry_after_epoch_secs: None,
            error_code: None,
            error_message: None,
            terminal: false,
            generation: Some(405),
            malformed_generation: false,
        };
        let mut seen_j1 = false;
        let j1_cas = crate::metadata::update_subtitle_job_with_io_status(
            |j| {
                super::apply_transcript_webhook_to_subtitle_job_cas(
                    j,
                    &hash,
                    &jobless_complete_405,
                    &mut seen_j1,
                )
            },
            &mut || Ok(None), // Mapping visible, job temporarily invisible!
            &mut |_, _, _| Ok(true),
        )
        .unwrap();
        let j1_err = super::resolve_webhook_subtitle_job_cas_outcome(j1_cas)
            .expect_err("resolved mapping with temporarily invisible job must return retryable 503");
        assert!(matches!(j1_err, crate::error::BlossomError::ServiceUnavailable { .. }));

        // Redelivery after job visibility catches up: blob DuplicateGeneration
        // authorizes reconciliation and job transitions cleanly to Ready!
        let mut committed_j2: Option<SubtitleJob> = None;
        let mut seen_j2 = false;
        let mut j2_reads = vec![Some((serde_json::to_string(&lagging_job).unwrap(), 1u64))]
            .into_iter();
        let j2_cas = crate::metadata::update_subtitle_job_with_io_status(
            |j| {
                super::apply_transcript_webhook_to_subtitle_job_cas(
                    j,
                    &hash,
                    &jobless_complete_405,
                    &mut seen_j2,
                )
            },
            &mut || Ok(j2_reads.next().flatten()),
            &mut |json, _, _| {
                committed_j2 = Some(serde_json::from_str(&json).unwrap());
                Ok(true)
            },
        )
        .unwrap();
        assert_eq!(
            super::resolve_webhook_subtitle_job_cas_outcome(j2_cas).unwrap(),
            Some("sub_lagging_vis".to_string())
        );
        assert_eq!(committed_j2.unwrap().status, SubtitleJobStatus::Ready);

        // Finding 5 (by-hash polling mapping-state resolver): Unresolved returns
        // retryable 503 (never false 404), Present returns the job, Absent returns None.
        let poll_unresolved = super::resolve_by_hash_subtitle_poll_state(
            crate::metadata::AuthoritativeSubtitleMapping::Unresolved {
                job_id: "sub_propagating".to_string(),
            },
            started_epoch + 10,
        )
        .expect_err("unresolved mapping must return retryable 503 instead of 404");
        assert!(matches!(
            poll_unresolved,
            crate::error::BlossomError::ServiceUnavailable { .. }
        ));
        assert!(super::resolve_by_hash_subtitle_poll_state(
            crate::metadata::AuthoritativeSubtitleMapping::Absent,
            started_epoch + 10,
        )
        .unwrap()
        .is_none());
        assert_eq!(
            super::resolve_by_hash_subtitle_poll_state(
                crate::metadata::AuthoritativeSubtitleMapping::Present(origin_job.clone()),
                started_epoch + 10,
            )
            .unwrap()
            .unwrap()
            .job_id,
            "sub_origin_existing"
        );

        // Finding 3 (readable primary VTT with retryable backup failure after
        // cooldown expires): routes through locked worker verification/repair,
        // while preserving terminal failures and active retry fences!
        let retryable_backup_fail_blob: crate::blossom::BlobMetadata =
            serde_json::from_value(serde_json::json!({
                "sha256": hash,
                "size": 100,
                "type": "video/mp4",
                "uploaded": "2026-12-28T00:00:00Z",
                "owner": "a".repeat(64),
                "status": "active",
                "transcript_status": "failed",
                "transcript_error_code": "backup_verification_failed",
                "transcript_retry_after": started_epoch + 60,
                "transcript_attempt_count": 1,
                "transcript_terminal": false,
                "transcript_generation": 85,
                "video_encoding_allowed": true
            }))
            .unwrap();
        let mut repair_worker_calls = 0usize;
        let mut processing_after_refresh = retryable_backup_fail_blob.clone();
        processing_after_refresh.transcript_status = Some(TranscriptStatus::Processing);
        // Before cooldown expires: does NOT dispatch verification.
        assert!(!super::needs_readable_vtt_worker_verification(
            &retryable_backup_fail_blob,
            started_epoch + 30
        ));
        // After cooldown expires: triggers locked worker verification/repair!
        let rec_backup_repair = super::reconcile_readable_vtt_playback_with_io(
            &retryable_backup_fail_blob,
            started_epoch + 61,
            || true,
            || panic!("must not passively backfill failed backup"),
            || {
                Ok((
                    crate::metadata::StatusUpdateOutcome::Applied,
                    processing_after_refresh.clone(),
                ))
            },
            || {
                repair_worker_calls += 1;
                Ok(())
            },
            |_| panic!("must not restore when repair dispatch succeeded"),
        );
        assert_eq!(
            rec_backup_repair,
            super::ReadableVttReconciliation::TriggeredWorkerVerification
        );
        assert_eq!(repair_worker_calls, 1);

        // Terminal failure with readable VTT is NEVER re-dispatched.
        let mut terminal_fail_blob = retryable_backup_fail_blob.clone();
        terminal_fail_blob.transcript_terminal = true;
        assert!(!super::needs_readable_vtt_worker_verification(
            &terminal_fail_blob,
            started_epoch + 1000
        ));

        // Finding 2 (missing-VTT playback dispatch conflict): when a competing
        // terminal Failed update wins inside CAS, dispatch_playback_transcription_with_io
        // dispatches ZERO workers.
        let mut missing_vtt_worker_calls = 0usize;
        let missing_res = super::dispatch_playback_transcription_with_io(
            started_epoch + 900,
            10,
            || {
                Ok(crate::metadata::StatusUpdateOutcome::IgnoredNonAuthoritative {
                    incoming: None,
                    stored: Some(85),
                })
            },
            || {
                missing_vtt_worker_calls += 1;
                Ok(())
            },
            || panic!("must not restore when CAS did not apply"),
        );
        assert_eq!(missing_vtt_worker_calls, 0);
        assert!(matches!(
            missing_res,
            super::PlaybackTranscriptDispatch::CoolingDown(_)
        ));

        // Finding 4 (ordinary POST when stale edge holds retryable failed A
        // while origin maps to active/ready canonical B): returns B with ZERO
        // mutations to A and ZERO dispatches for A.
        let ready_b = SubtitleJob {
            job_id: "sub_canonical_B".to_string(),
            status: SubtitleJobStatus::Ready,
            ..origin_job.clone()
        };
        let mut claim_calls = 0usize;
        let (resolved_b, should_dispatch_b) =
            super::resolve_existing_canonical_subtitle_job_for_ordinary_create_with_io(
                || {
                    Ok(crate::metadata::AuthoritativeSubtitleMapping::Present(
                        ready_b.clone(),
                    ))
                },
                |job_id| {
                    assert_eq!(job_id, "sub_canonical_B", "must never touch superseded job A");
                    claim_calls += 1;
                    Ok((None, Some(ready_b.clone())))
                },
                || Ok(Some("sub_canonical_B".to_string())),
                |_, _| panic!("must not refund when canonical B was returned"),
            )
            .unwrap()
            .unwrap();
        assert_eq!(resolved_b.job_id, "sub_canonical_B");
        assert!(!should_dispatch_b);
        assert_eq!(claim_calls, 1);

        // Concurrent `force: true` replaces A with B between lookup and claim:
        // canonical revalidation refunds superseded A and returns B with
        // should_dispatch == false!
        let failed_a_claimed = SubtitleJob {
            job_id: "sub_superseded_A".to_string(),
            status: SubtitleJobStatus::Processing,
            dispatch_token: Some("disp_superseded_A".to_string()),
            ..origin_job.clone()
        };
        let lookup_step = std::cell::Cell::new(0usize);
        let refunded_ids = std::cell::RefCell::new(Vec::<String>::new());
        let (resolved_after_force, should_dispatch_after_force) =
            super::resolve_existing_canonical_subtitle_job_for_ordinary_create_with_io(
                || {
                    let n = lookup_step.get() + 1;
                    lookup_step.set(n);
                    if n == 1 {
                        Ok(crate::metadata::AuthoritativeSubtitleMapping::Present(
                            failed_a_claimed.clone(),
                        ))
                    } else {
                        Ok(crate::metadata::AuthoritativeSubtitleMapping::Present(
                            ready_b.clone(),
                        ))
                    }
                },
                |_| Ok((Some(failed_a_claimed.clone()), None)),
                || Ok(Some("sub_canonical_B".to_string())), // Forced B won!
                |superseded_id, token| {
                    assert_eq!(token, "disp_superseded_A");
                    refunded_ids.borrow_mut().push(superseded_id.to_string());
                    Ok(true)
                },
            )
            .unwrap()
            .unwrap();
        assert_eq!(resolved_after_force.job_id, "sub_canonical_B");
        assert!(!should_dispatch_after_force);
        assert_eq!(refunded_ids.borrow().as_slice(), &["sub_superseded_A"]);

        // 2. Tracked `transcription_queue_full` arriving when blob is ALREADY
        //    Complete: blob stays Complete (IgnoredNonAuthoritative), stranded
        //    tracked Processing job with matching token is refunded to retryable
        //    Failed, while a Ready job or mismatched token is untouched.
        let complete_blob: crate::blossom::BlobMetadata =
            serde_json::from_value(serde_json::json!({
                "sha256": hash,
                "size": 100,
                "type": "video/mp4",
                "uploaded": "2026-12-28T00:00:00Z",
                "owner": "a".repeat(64),
                "status": "active",
                "transcript_status": "complete",
                "transcript_generation": 250,
                "video_encoding_allowed": true
            }))
            .unwrap();
        let queue_full_update = crate::metadata::TranscriptMetadataUpdate {
            error_code: Some("transcription_queue_full".to_string()),
            generation: Some(251),
            ..Default::default()
        };
        let mut reads = vec![Some((
            serde_json::to_string(&Some(complete_blob.clone())).unwrap(),
            1u64,
        ))]
        .into_iter();
        let mut blob_writes = 0usize;
        let (outcome, observed_blob) =
            crate::metadata::update_transcript_status_with_io_and_observed(
                TranscriptStatus::Failed,
                &queue_full_update,
                &mut || Ok(reads.next().flatten()),
                &mut |_, _, _| {
                    blob_writes += 1;
                    Ok(true)
                },
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            blob_writes, 1,
            "first-seen queue_full persists only the non-authoritative watermark while keeping Complete"
        );
        assert!(matches!(
            outcome,
            crate::metadata::StatusUpdateOutcome::IgnoredNonAuthoritative { .. }
        ));
        assert_eq!(observed_blob.transcript_status, Some(TranscriptStatus::Complete));
        assert_eq!(observed_blob.transcript_generation, Some(250));
        assert_eq!(
            observed_blob.transcript_last_non_authoritative_generation,
            Some(251)
        );

        let queue_full_webhook = ParsedTranscriptStatusWebhook {
            sha256: hash.clone(),
            status: TranscriptStatus::Failed,
            job_id: Some("sub_forced_queue_full".to_string()),
            dispatch_token: Some("disp_qf_1".to_string()),
            dispatch_claim_id: None,
            language: None,
            duration_ms: None,
            cue_count: None,
            retry_after_epoch_secs: None,
            error_code: Some("transcription_queue_full".to_string()),
            error_message: Some("queue full".to_string()),
            terminal: false,
            generation: Some(251),
            malformed_generation: false,
        };
        assert!(super::should_reconcile_tracked_non_authoritative_on_preserved_blob(
            outcome,
            &queue_full_webhook,
        ));

        let mut stranded_forced_job = SubtitleJob {
            job_id: "sub_forced_queue_full".to_string(),
            video_sha256: hash.clone(),
            status: SubtitleJobStatus::Processing,
            text_track_url: None,
            language: Some("en".to_string()),
            duration_ms: None,
            cue_count: None,
            sha256: hash.clone(),
            attempt_count: 1,
            max_attempts: SUBTITLE_MAX_ATTEMPTS,
            next_retry_at_unix: None,
            error_code: None,
            error_message: None,
            dispatch_token: Some("disp_qf_1".to_string()),
            last_webhook_generation: None,
            created_at: "2026-12-28T00:00:00Z".to_string(),
            updated_at: "2026-12-28T00:00:00Z".to_string(),
        };
        let mut seen_qf = false;
        assert!(super::apply_transcript_webhook_to_subtitle_job_cas(
            &mut stranded_forced_job,
            &hash,
            &queue_full_webhook,
            &mut seen_qf,
        )
        .is_some());
        assert_eq!(stranded_forced_job.status, SubtitleJobStatus::Failed);
        assert_eq!(stranded_forced_job.attempt_count, 0);
        assert!(stranded_forced_job.next_retry_at_unix.is_some());

        // Ready job is never touched by queue_full reconciliation.
        let mut already_ready = SubtitleJob {
            status: SubtitleJobStatus::Ready,
            dispatch_token: None,
            ..stranded_forced_job.clone()
        };
        let mut seen_ready = false;
        assert!(super::apply_transcript_webhook_to_subtitle_job_cas(
            &mut already_ready,
            &hash,
            &queue_full_webhook,
            &mut seen_ready,
        )
        .is_none());
        assert_eq!(already_ready.status, SubtitleJobStatus::Ready);
    }

    #[test]
    fn webhook_reconciliation_rejects_mismatched_media_hash_across_all_statuses() {
        let job_hash = "1".repeat(64);
        let webhook_hash = "2".repeat(64);
        let original = SubtitleJob {
            job_id: "sub_unrelated_target".to_string(),
            video_sha256: job_hash.clone(),
            status: SubtitleJobStatus::Processing,
            text_track_url: None,
            language: None,
            duration_ms: None,
            cue_count: None,
            sha256: job_hash.clone(),
            attempt_count: 1,
            max_attempts: SUBTITLE_MAX_ATTEMPTS,
            next_retry_at_unix: None,
            error_code: None,
            error_message: None,
            dispatch_token: Some("tok_real_owner".to_string()),
            last_webhook_generation: Some(10),
            created_at: "2026-12-28T00:00:00Z".to_string(),
            updated_at: "2026-12-28T00:00:00Z".to_string(),
        };

        let payloads = [
            ParsedTranscriptStatusWebhook {
                sha256: webhook_hash.clone(),
                status: TranscriptStatus::Complete,
                job_id: Some(original.job_id.clone()),
                dispatch_token: original.dispatch_token.clone(),
                dispatch_claim_id: None,
                language: Some("en".to_string()),
                duration_ms: Some(5000),
                cue_count: Some(3),
                error_code: None,
                error_message: None,
                retry_after_epoch_secs: None,
                terminal: false,
                generation: Some(99),
                malformed_generation: false,
            },
            ParsedTranscriptStatusWebhook {
                sha256: webhook_hash.clone(),
                status: TranscriptStatus::Failed,
                job_id: Some(original.job_id.clone()),
                dispatch_token: original.dispatch_token.clone(),
                dispatch_claim_id: None,
                language: None,
                duration_ms: None,
                cue_count: None,
                error_code: Some("transcription_queue_full".to_string()),
                error_message: Some("queue full".to_string()),
                retry_after_epoch_secs: Some(1_800_000_005),
                terminal: false,
                generation: Some(99),
                malformed_generation: false,
            },
            ParsedTranscriptStatusWebhook {
                sha256: webhook_hash.clone(),
                status: TranscriptStatus::Failed,
                job_id: Some(original.job_id.clone()),
                dispatch_token: original.dispatch_token.clone(),
                dispatch_claim_id: None,
                language: None,
                duration_ms: None,
                cue_count: None,
                error_code: Some("provider_error".to_string()),
                error_message: Some("boom".to_string()),
                retry_after_epoch_secs: None,
                terminal: true,
                generation: Some(99),
                malformed_generation: false,
            },
        ];

        for webhook in &payloads {
            let mut job = original.clone();
            let mut seen = false;
            let result = super::apply_transcript_webhook_to_subtitle_job_cas(
                &mut job,
                &webhook_hash,
                webhook,
                &mut seen,
            );
            assert!(
                result.is_none(),
                "mismatched hash webhook {:?} must never mutate unrelated job",
                webhook.status
            );
            assert_eq!(job.status, SubtitleJobStatus::Processing);
            assert_eq!(job.dispatch_token.as_deref(), Some("tok_real_owner"));
            assert_eq!(job.last_webhook_generation, Some(10));
            assert_eq!(job.text_track_url, None);
        }
    }

    #[test]
    fn ordinary_redispatch_refunds_claim_when_canonical_revalidation_errors() {
        let hash = "3".repeat(64);
        let existing_job = SubtitleJob {
            job_id: "sub_redispatch_err".to_string(),
            video_sha256: hash.clone(),
            status: SubtitleJobStatus::Failed,
            text_track_url: None,
            language: Some("en".to_string()),
            duration_ms: None,
            cue_count: None,
            sha256: hash.clone(),
            attempt_count: 1,
            max_attempts: SUBTITLE_MAX_ATTEMPTS,
            next_retry_at_unix: Some(1_799_999_000),
            error_code: Some("provider_timeout".to_string()),
            error_message: None,
            dispatch_token: None,
            last_webhook_generation: None,
            created_at: "2026-12-28T00:00:00Z".to_string(),
            updated_at: "2026-12-28T00:00:00Z".to_string(),
        };
        let claimed = SubtitleJob {
            status: SubtitleJobStatus::Processing,
            attempt_count: 2,
            next_retry_at_unix: None,
            dispatch_token: Some("tok_claimed_err".to_string()),
            ..existing_job.clone()
        };

        let refunded = std::cell::RefCell::new(Vec::<(String, String)>::new());
        let res = super::resolve_existing_canonical_subtitle_job_for_ordinary_create_with_io(
            || {
                Ok(crate::metadata::AuthoritativeSubtitleMapping::Present(
                    existing_job.clone(),
                ))
            },
            |_| Ok((Some(claimed.clone()), None)),
            || Err(crate::error::BlossomError::MetadataError("transient KV origin error".into())),
            |job_id, token| {
                refunded
                    .borrow_mut()
                    .push((job_id.to_string(), token.to_string()));
                Ok(true)
            },
        );

        assert!(
            matches!(res, Err(crate::error::BlossomError::ServiceUnavailable { .. })),
            "transient canonical-lookup error must return retryable 503"
        );
        assert_eq!(
            refunded.into_inner(),
            vec![("sub_redispatch_err".to_string(), "tok_claimed_err".to_string())],
            "transient canonical-lookup error must refund the newly claimed dispatch token"
        );

        // Consecutive canonical-lookup AND compensation failures must retry
        // compensation boundedly (2 attempts) and return a 5s retryable 503
        // (never silently succeeding as if the refund completed).
        let refund_attempts = std::cell::Cell::new(0usize);
        let res_both_fail =
            super::resolve_existing_canonical_subtitle_job_for_ordinary_create_with_io(
                || {
                    Ok(crate::metadata::AuthoritativeSubtitleMapping::Present(
                        existing_job.clone(),
                    ))
                },
                |_| Ok((Some(claimed.clone()), None)),
                || Err(crate::error::BlossomError::MetadataError("origin down".into())),
                |_, _| {
                    refund_attempts.set(refund_attempts.get() + 1);
                    Err(crate::error::BlossomError::MetadataError("origin still down".into()))
                },
            );
        assert_eq!(refund_attempts.get(), 2);
        assert!(matches!(
            res_both_fail,
            Err(crate::error::BlossomError::ServiceUnavailable {
                retry_after: Some(ref ra),
                ..
            }) if ra == "5"
        ));

        // Superseded by concurrent force: true + failed compensation must NOT
        // silently return canonical job while hiding the unrefunded claim.
        let res_superseded_comp_fail =
            super::resolve_existing_canonical_subtitle_job_for_ordinary_create_with_io(
                || {
                    Ok(crate::metadata::AuthoritativeSubtitleMapping::Present(
                        existing_job.clone(),
                    ))
                },
                |_| Ok((Some(claimed.clone()), None)),
                || Ok(Some("sub_forced_other".to_string())),
                |_, _| Ok(false),
            );
        assert!(matches!(
            res_superseded_comp_fail,
            Err(crate::error::BlossomError::ServiceUnavailable {
                retry_after: Some(ref ra),
                ..
            }) if ra == "5"
        ));
    }

    #[test]
    fn on_demand_transcription_dispatch_requires_auth_for_trusted_fields() {
        let hash = "4".repeat(64);
        // Plain upload/playback dispatch without job_id, dispatch_token, or
        // verify_existing_vtt does not require a secret slot (even when
        // carrying an opaque edge `dispatch_claim_id` correlation nonce).
        let (plain_payload, plain_auth) = super::build_on_demand_transcription_request_payload(
            &hash,
            "owner",
            None,
            None,
            None,
            Some("disp_edge_claim_1"),
            false,
            None,
        )
        .expect("plain jobless dispatch with dispatch_claim_id must succeed without secret");
        assert!(plain_auth.is_none());
        assert_eq!(plain_payload["dispatch_claim_id"], "disp_edge_claim_1");
        assert!(plain_payload.get("verify_existing_vtt").is_none());

        // Trusted fields fail closed when webhook_secret is missing or blank.
        for (job_id, lang, token, verify) in [
            (Some("sub_1"), None, None, false),
            (None, Some("es"), None, false),
            (None, None, Some("tok_1"), false),
            (None, None, None, true),
        ] {
            assert!(
                super::build_on_demand_transcription_request_payload(
                    &hash, "owner", job_id, lang, token, None, verify, None,
                )
                .is_err(),
                "missing secret must fail closed for ({job_id:?}, {lang:?}, {token:?}, {verify})"
            );
            assert!(
                super::build_on_demand_transcription_request_payload(
                    &hash,
                    "owner",
                    job_id,
                    lang,
                    token,
                    None,
                    verify,
                    Some("   "),
                )
                .is_err(),
                "blank secret must fail closed for ({job_id:?}, {lang:?}, {token:?}, {verify})"
            );
        }

        // Valid secret attaches Bearer header and verify_existing_vtt flag.
        let (verify_payload, verify_auth) = super::build_on_demand_transcription_request_payload(
            &hash,
            "owner",
            None,
            None,
            None,
            Some("disp_verify_1"),
            true,
            Some("  shared-secret  "),
        )
        .expect("verify_existing_vtt with secret must succeed");
        assert_eq!(verify_auth.as_deref(), Some("Bearer shared-secret"));
        assert_eq!(verify_payload["verify_existing_vtt"], true);
        assert_eq!(verify_payload["dispatch_claim_id"], "disp_verify_1");
    }

    #[test]
    fn readable_vtt_verification_recovers_after_queue_full_without_900s_stall() {
        let hash = "5".repeat(64);
        let now_ts = super::current_timestamp();
        let now = super::transcript_attempt_epoch_secs(&now_ts).unwrap();
        // Start with readable primary VTT whose previous backup verification
        // failed and whose retry cooldown has now expired.
        let mut blob = crate::blossom::BlobMetadata {
            archive_storage: None,
            verified_gcs_generation: None,
            video_encoding_allowed: true,
            sha256: hash.clone(),
            size: 1024,
            mime_type: "video/mp4".to_string(),
            uploaded: "2026-01-01T00:00:00Z".to_string(),
            owner: "owner".to_string(),
            status: crate::blossom::BlobStatus::Active,
            owner_private: false,
            quarantine_hold_ids: Vec::new(),
            thumbnail: None,
            moderation: None,
            transcode_status: None,
            transcode_error_code: None,
            transcode_error_message: None,
            transcode_last_attempt_at: None,
            transcode_retry_after: None,
            transcode_attempt_count: 0,
            transcode_terminal: false,
            transcode_generation: None,
            dim: None,
            transcript_status: Some(TranscriptStatus::Failed),
            transcript_error_code: Some("cache_validation_failed".to_string()),
            transcript_error_message: Some("backup missing".to_string()),
            transcript_last_attempt_at: Some("2026-01-01T00:00:00Z".to_string()),
            transcript_retry_after: Some(now - 1),
            transcript_attempt_count: 1,
            transcript_terminal: false,
            transcript_generation: Some(10),
            transcript_dispatch_claim_id: None,
            transcript_compensated_claim_id: None,
            transcript_last_non_authoritative_generation: None,
        };

        // Step 1: Readable-VTT playback CAS transitions blob -> Processing.
        let mut blob_update = super::edge_transcript_metadata_update_now(TranscriptStatus::Processing);
        blob_update.last_attempt_at = Some(now_ts.clone());
        blob_update.now_epoch_secs = Some(now);
        blob_update.playback_admission =
            Some(crate::metadata::PlaybackTranscriptAdmissionMode::ReadableVttVerification);
        blob_update.dispatch_claim_id = Some("playback-claim-1".to_string());
        let stored = std::cell::RefCell::new(serde_json::to_string(&blob).unwrap());
        let (outcome, observed) = crate::metadata::update_transcript_status_with_io_and_observed(
            TranscriptStatus::Processing,
            &blob_update,
            &mut || Ok(Some((stored.borrow().clone(), 1))),
            &mut |json, _, _| {
                *stored.borrow_mut() = json.to_string();
                Ok(true)
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(outcome, crate::metadata::StatusUpdateOutcome::Applied);
        assert_eq!(observed.transcript_status, Some(TranscriptStatus::Processing));
        assert!(!super::needs_readable_vtt_worker_verification(&observed, now + 1));

        // Step 2: Saturated worker receives `verify_existing_vtt: true` and emits
        // `transcription_queue_full` with 5s retry_after. Edge transitions blob
        // back to retryable Failed with short cooldown and preserved attempt_count.
        let qf_update = crate::metadata::TranscriptMetadataUpdate {
            error_code: Some("transcription_queue_full".to_string()),
            error_message: Some("transcription queue full".to_string()),
            retry_after: Some(now + 5),
            terminal: Some(false),
            generation: Some(99),
            now_epoch_secs: Some(now + 1),
            webhook_claim_id: observed.transcript_dispatch_claim_id.clone(),
            ..crate::metadata::TranscriptMetadataUpdate::default()
        };
        let (qf_outcome, after_qf) = crate::metadata::update_transcript_status_with_io_and_observed(
            TranscriptStatus::Failed,
            &qf_update,
            &mut || Ok(Some((stored.borrow().clone(), 2))),
            &mut |json, _, _| {
                *stored.borrow_mut() = json.to_string();
                Ok(true)
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(qf_outcome, crate::metadata::StatusUpdateOutcome::Applied);
        assert_eq!(after_qf.transcript_status, Some(TranscriptStatus::Failed));
        assert_eq!(after_qf.transcript_attempt_count, 1);
        assert_eq!(after_qf.transcript_retry_after, Some(now + 5));

        // Still fenced at now+4, eligible again at now+6 (5s, NOT 900s!).
        assert!(!super::needs_readable_vtt_worker_verification(&after_qf, now + 4));
        assert!(super::needs_readable_vtt_worker_verification(&after_qf, now + 6));

        // Step 3: If another worker completed the backup concurrently, the
        // non-authoritative queue_full callback never downgrades Complete.
        blob.transcript_status = Some(TranscriptStatus::Complete);
        let complete_stored = std::cell::RefCell::new(serde_json::to_string(&blob).unwrap());
        let qf_update_2 = crate::metadata::TranscriptMetadataUpdate {
            error_code: Some("transcription_queue_full".to_string()),
            error_message: Some("transcription queue full".to_string()),
            retry_after: Some(now + 5),
            terminal: Some(false),
            generation: Some(100),
            now_epoch_secs: Some(now + 1),
            ..crate::metadata::TranscriptMetadataUpdate::default()
        };
        let (complete_outcome, after_complete) =
            crate::metadata::update_transcript_status_with_io_and_observed(
                TranscriptStatus::Failed,
                &qf_update_2,
                &mut || Ok(Some((complete_stored.borrow().clone(), 3))),
                &mut |json, _, _| {
                    *complete_stored.borrow_mut() = json.to_string();
                    Ok(true)
                },
            )
            .unwrap()
            .unwrap();
        assert!(matches!(
            complete_outcome,
            crate::metadata::StatusUpdateOutcome::IgnoredNonAuthoritative { .. }
        ));
        assert_eq!(after_complete.transcript_status, Some(TranscriptStatus::Complete));
        assert_eq!(
            after_complete.transcript_last_non_authoritative_generation,
            Some(100)
        );
    }

    #[test]
    fn playback_verification_preflights_secrets_and_restores_on_dispatch_failure() {
        let hash = "8".repeat(64);
        let now_ts = super::current_timestamp();
        let now = super::transcript_attempt_epoch_secs(&now_ts).unwrap();
        let failed_blob = crate::blossom::BlobMetadata {
            archive_storage: None,
            verified_gcs_generation: None,
            video_encoding_allowed: true,
            sha256: hash.clone(),
            size: 1024,
            mime_type: "video/mp4".to_string(),
            uploaded: "2026-01-01T00:00:00Z".to_string(),
            owner: "owner".to_string(),
            status: crate::blossom::BlobStatus::Active,
            owner_private: false,
            quarantine_hold_ids: Vec::new(),
            thumbnail: None,
            moderation: None,
            transcode_status: None,
            transcode_error_code: None,
            transcode_error_message: None,
            transcode_last_attempt_at: None,
            transcode_retry_after: None,
            transcode_attempt_count: 0,
            transcode_terminal: false,
            transcode_generation: None,
            dim: None,
            transcript_status: Some(TranscriptStatus::Failed),
            transcript_error_code: Some("cache_validation_failed".to_string()),
            transcript_error_message: None,
            transcript_last_attempt_at: Some("2026-01-01T00:00:00Z".to_string()),
            transcript_retry_after: Some(now - 1),
            transcript_attempt_count: 1,
            transcript_terminal: false,
            transcript_generation: Some(12),
            transcript_dispatch_claim_id: None,
            transcript_compensated_claim_id: None,
            transcript_last_non_authoritative_generation: None,
        };

        // 1. Secret-budget exhaustion fails preflight BEFORE committing Processing.
        let mut refresh_calls = 0usize;
        let rec_no_budget = super::reconcile_readable_vtt_playback_with_io(
            &failed_blob,
            now,
            || false,
            || panic!("must not passively backfill"),
            || {
                refresh_calls += 1;
                Ok((
                    crate::metadata::StatusUpdateOutcome::Applied,
                    failed_blob.clone(),
                ))
            },
            || panic!("must not dispatch when preflight failed"),
            |_| panic!("must not restore when Processing was never committed"),
        );
        assert_eq!(rec_no_budget, super::ReadableVttReconciliation::Noop);
        assert_eq!(refresh_calls, 0);

        // 2. Synchronous send_async failure after CAS commit restores retryability
        //    conditionally via unique expected_processing_claim_id (5s cooldown,
        //    NOT 900s stall) while ignoring concurrent same-second worker
        //    Processing webhooks and Complete transitions.
        let mut claimed_blob = failed_blob.clone();
        claimed_blob.transcript_status = Some(TranscriptStatus::Processing);
        claimed_blob.transcript_last_attempt_at = Some(now_ts.clone());
        claimed_blob.transcript_dispatch_claim_id = Some("claim_edge_1".to_string());
        let stored = std::cell::RefCell::new(serde_json::to_string(&claimed_blob).unwrap());
        let rec_err = super::reconcile_readable_vtt_playback_with_io(
            &failed_blob,
            now,
            || true,
            || panic!("must not passively backfill"),
            || {
                Ok((
                    crate::metadata::StatusUpdateOutcome::Applied,
                    claimed_blob.clone(),
                ))
            },
            || Err(crate::error::BlossomError::Internal("send_async failed".into())),
            |claim_id| {
                let restore =
                    super::playback_dispatch_failed_restore_update(now, claim_id.to_string());
                let (outcome, _) =
                    crate::metadata::update_transcript_status_with_io_and_observed(
                        TranscriptStatus::Failed,
                        &restore,
                        &mut || Ok(Some((stored.borrow().clone(), 2))),
                        &mut |json, _, _| {
                            *stored.borrow_mut() = json.to_string();
                            Ok(true)
                        },
                    )
                    .unwrap()
                    .unwrap();
                assert_eq!(outcome, crate::metadata::StatusUpdateOutcome::Applied);
            },
        );
        assert_eq!(rec_err, super::ReadableVttReconciliation::DispatchFailed);
        let restored: crate::blossom::BlobMetadata =
            serde_json::from_str(&stored.borrow()).unwrap();
        assert_eq!(restored.transcript_status, Some(TranscriptStatus::Failed));
        assert_eq!(restored.transcript_error_code.as_deref(), Some("dispatch_failed"));
        assert_eq!(restored.transcript_attempt_count, 1);
        assert_eq!(restored.transcript_retry_after, Some(now + 5));
        assert_eq!(restored.transcript_dispatch_claim_id, None);

        // Single-store readable playback on an unversioned Pending blob with an
        // active retry fence (6s and 900s) MUST reject passive promotion with
        // zero writes and emit `no-store` (not cacheable) before expiry.
        for fence_secs in [6u64, 900u64] {
            let mut fenced_pending = failed_blob.clone();
            fenced_pending.transcript_status = Some(TranscriptStatus::Pending);
            fenced_pending.transcript_generation = None;
            fenced_pending.transcript_error_code = None;
            fenced_pending.transcript_attempt_count = 0;
            fenced_pending.transcript_retry_after = Some(now + fence_secs);
            let fp_json = serde_json::to_string(&Some(fenced_pending.clone())).unwrap();
            let rec_fenced = super::reconcile_readable_vtt_playback_with_mode_io(
                &fenced_pending,
                now + 1,
                false,
                || true,
                || {
                    matches!(
                        crate::metadata::update_transcript_status_with_io_and_observed(
                            TranscriptStatus::Complete,
                            &super::playback_transcript_observation_update(now + 1),
                            &mut || Ok(Some((fp_json.clone(), 1))),
                            &mut |_, _, _| {
                                panic!(
                                    "passive backfill must perform zero writes while {fence_secs}s Pending fence is active"
                                )
                            },
                        ),
                        Ok(Some((crate::metadata::StatusUpdateOutcome::Applied, _)))
                    )
                },
                || panic!("single-store fenced Pending must not trigger worker verification"),
                || panic!("single-store fenced Pending must not dispatch"),
                |_| panic!("single-store fenced Pending must not compensate"),
            );
            assert_eq!(
                rec_fenced,
                super::ReadableVttReconciliation::PassiveBackfillAttempted
            );
            assert!(
                !super::should_cache_readable_vtt_response(&fenced_pending, rec_fenced),
                "fenced unversioned Pending ({fence_secs}s) must emit no-store before expiry"
            );
        }

        // Single-store readable playback on a VERSIONED Pending blob (e.g.
        // after clean-upload reset of a versioned Failed blob, followed by
        // preflight failure or compensation back to Pending): passive backfill
        // stays restricted to unversioned records, while worker verification
        // MUST accept and reconcile the versioned Pending record once eligible
        // (and defer while an active retry fence holds).
        let mut versioned_pending = failed_blob.clone();
        versioned_pending.transcript_status = Some(TranscriptStatus::Pending);
        versioned_pending.transcript_generation = Some(500);
        versioned_pending.transcript_error_code = None;
        versioned_pending.transcript_attempt_count = 0;
        versioned_pending.transcript_retry_after = Some(now + 10);
        assert!(
            !super::needs_readable_vtt_worker_verification_with_mode(
                &versioned_pending,
                now + 5,
                false,
            ),
            "fenced versioned Pending must wait until retry fence expires"
        );
        assert!(
            super::needs_readable_vtt_worker_verification_with_mode(
                &versioned_pending,
                now + 11,
                false,
            ),
            "eligible versioned Pending in single-store mode must route to worker verification"
        );
        let vp_store =
            std::cell::RefCell::new(serde_json::to_string(&Some(versioned_pending.clone())).unwrap());
        let mut dispatched_vp = 0usize;
        let rec_vp = super::reconcile_readable_vtt_playback_with_mode_io(
            &versioned_pending,
            now + 11,
            false,
            || true,
            || panic!("versioned Pending must route to worker verification, not passive backfill"),
            || {
                let mut upd = super::edge_transcript_metadata_update_now(TranscriptStatus::Processing);
                upd.now_epoch_secs = Some(now + 11);
                upd.playback_admission =
                    Some(crate::metadata::PlaybackTranscriptAdmissionMode::ReadableVttVerification);
                upd.allow_idle_verification = false;
                upd.dispatch_claim_id = Some("vp-verify-claim".to_string());
                crate::metadata::update_transcript_status_with_io_and_observed(
                    TranscriptStatus::Processing,
                    &upd,
                    &mut || Ok(Some((vp_store.borrow().clone(), 1))),
                    &mut |json, _, _| {
                        *vp_store.borrow_mut() = json.to_string();
                        Ok(true)
                    },
                )
                .map_err(crate::error::BlossomError::MetadataError)?
                .ok_or_else(|| crate::error::BlossomError::NotFound("missing".into()))
            },
            || {
                dispatched_vp += 1;
                Ok(())
            },
            |_| panic!("dispatch succeeded"),
        );
        assert_eq!(
            rec_vp,
            super::ReadableVttReconciliation::TriggeredWorkerVerification
        );
        assert_eq!(dispatched_vp, 1);
        let vp_after: Option<crate::blossom::BlobMetadata> =
            serde_json::from_str(&vp_store.borrow()).unwrap();
        let vp_after = vp_after.unwrap();
        assert_eq!(vp_after.transcript_status, Some(TranscriptStatus::Processing));
        assert_eq!(
            vp_after.transcript_dispatch_claim_id.as_deref(),
            Some("vp-verify-claim")
        );

        // Same-second concurrent worker Processing webhook clears
        // transcript_dispatch_claim_id to None while sharing the exact same
        // whole-second transcript_last_attempt_at -> failed edge compensation
        // MUST return IgnoredNonAuthoritative and leave worker Processing intact!
        let mut worker_processing_same_second = claimed_blob.clone();
        worker_processing_same_second.transcript_dispatch_claim_id = None;
        let restore_vs_same_second_worker =
            super::playback_dispatch_failed_restore_update(now, "claim_edge_1".to_string());
        let (worker_cmp_outcome, _) =
            crate::metadata::update_transcript_status_with_io_and_observed(
                TranscriptStatus::Failed,
                &restore_vs_same_second_worker,
                &mut || {
                    Ok(Some((
                        serde_json::to_string(&worker_processing_same_second).unwrap(),
                        3,
                    )))
                },
                &mut |_, _, _| {
                    panic!("dispatch_failed restore must never overwrite same-second worker Processing")
                },
            )
            .unwrap()
            .unwrap();
        assert!(matches!(
            worker_cmp_outcome,
            crate::metadata::StatusUpdateOutcome::IgnoredNonAuthoritative { .. }
        ));

        // Concurrent Complete is never overwritten by the dispatch_failed restore.
        let mut concurrent_complete = claimed_blob.clone();
        concurrent_complete.transcript_status = Some(TranscriptStatus::Complete);
        concurrent_complete.transcript_dispatch_claim_id = None;
        let restore_vs_complete =
            super::playback_dispatch_failed_restore_update(now, "claim_edge_1".to_string());
        let (cmp_outcome, _) = crate::metadata::update_transcript_status_with_io_and_observed(
            TranscriptStatus::Failed,
            &restore_vs_complete,
            &mut || Ok(Some((serde_json::to_string(&concurrent_complete).unwrap(), 3))),
            &mut |_, _, _| panic!("dispatch_failed restore must never overwrite Complete"),
        )
        .unwrap()
        .unwrap();
        assert!(matches!(
            cmp_outcome,
            crate::metadata::StatusUpdateOutcome::IgnoredNonAuthoritative { .. }
        ));

        // Missing-VTT playback dispatch also restores on synchronous send_async error.
        let mut restored_missing = false;
        let missing_err = super::dispatch_playback_transcription_with_io(
            now,
            10,
            || Ok(crate::metadata::StatusUpdateOutcome::Applied),
            || Err(crate::error::BlossomError::Internal("send_async failed".into())),
            || {
                restored_missing = true;
            },
        );
        assert!(restored_missing);
        assert_eq!(missing_err, super::PlaybackTranscriptDispatch::CoolingDown(5));
    }

    #[test]
    fn canonical_contention_failed_job_reconciles_on_completion_and_poll() {
        let hash = "9".repeat(64);
        // Tracked job A owns lock; force-created canonical job B hit
        // `already_processing` contention -> Failed.
        let mut canonical_b = SubtitleJob {
            job_id: "sub_forced_B".to_string(),
            video_sha256: hash.clone(),
            status: SubtitleJobStatus::Failed,
            text_track_url: None,
            language: Some("en".to_string()),
            duration_ms: None,
            cue_count: None,
            sha256: hash.clone(),
            attempt_count: 0,
            max_attempts: SUBTITLE_MAX_ATTEMPTS,
            next_retry_at_unix: Some(1_800_000_050),
            error_code: Some("already_processing".to_string()),
            error_message: Some("Transcript lock already held by another worker".to_string()),
            dispatch_token: None,
            last_webhook_generation: None,
            created_at: "2026-12-28T00:00:00Z".to_string(),
            updated_at: "2026-12-28T00:00:05Z".to_string(),
        };

        // 1. Job A's authoritative Complete webhook (with job_id = Some("sub_owner_A"))
        //    reconciles canonical job B to Ready when applied to B!
        let complete_from_a = ParsedTranscriptStatusWebhook {
            sha256: hash.clone(),
            status: TranscriptStatus::Complete,
            job_id: Some("sub_owner_A".to_string()),
            dispatch_token: Some("tok_owner_A".to_string()),
            dispatch_claim_id: None,
            language: Some("en".to_string()),
            duration_ms: Some(6000),
            cue_count: Some(3),
            error_code: None,
            error_message: None,
            retry_after_epoch_secs: None,
            terminal: false,
            generation: Some(250),
            malformed_generation: false,
        };
        let mut b_via_webhook = canonical_b.clone();
        let mut seen = false;
        assert_eq!(
            super::apply_transcript_webhook_to_subtitle_job_cas(
                &mut b_via_webhook,
                &hash,
                &complete_from_a,
                &mut seen,
            ),
            Some("sub_forced_B".to_string())
        );
        assert_eq!(b_via_webhook.status, SubtitleJobStatus::Ready);
        assert_eq!(b_via_webhook.error_code, None);
        assert_eq!(b_via_webhook.next_retry_at_unix, None);

        // Ready job preserves established concrete language against later
        // completion callbacks carrying an unverified/different language hint.
        let later_cache_complete = ParsedTranscriptStatusWebhook {
            language: Some("zz".to_string()),
            generation: Some(300),
            ..complete_from_a
        };
        let mut seen_later = false;
        let _ = super::apply_transcript_webhook_to_subtitle_job_cas(
            &mut b_via_webhook,
            &hash,
            &later_cache_complete,
            &mut seen_later,
        );
        assert_eq!(
            b_via_webhook.language.as_deref(),
            Some("en"),
            "concrete language on Ready job must not be overwritten"
        );

        // 2. By-hash poll fallback also reconciles contention-failed canonical
        //    job B against authoritative Complete blob metadata.
        let complete_blob = crate::blossom::BlobMetadata {
            archive_storage: None,
            verified_gcs_generation: None,
            video_encoding_allowed: true,
            sha256: hash.clone(),
            size: 1024,
            mime_type: "video/mp4".to_string(),
            uploaded: "2026-12-28T00:00:00Z".to_string(),
            owner: "owner".to_string(),
            status: crate::blossom::BlobStatus::Active,
            owner_private: false,
            quarantine_hold_ids: Vec::new(),
            thumbnail: None,
            moderation: None,
            transcode_status: None,
            transcode_error_code: None,
            transcode_error_message: None,
            transcode_last_attempt_at: None,
            transcode_retry_after: None,
            transcode_attempt_count: 0,
            transcode_terminal: false,
            transcode_generation: None,
            dim: None,
            transcript_status: Some(TranscriptStatus::Complete),
            transcript_error_code: None,
            transcript_error_message: None,
            transcript_last_attempt_at: None,
            transcript_retry_after: None,
            transcript_attempt_count: 0,
            transcript_terminal: false,
            transcript_generation: Some(250),
            transcript_dispatch_claim_id: None,
            transcript_compensated_claim_id: None,
            transcript_last_non_authoritative_generation: None,
        };
        assert!(super::reconcile_contention_failed_job_with_completed_blob(
            &mut canonical_b,
            Some(&complete_blob),
            "https://media.divine.video",
            &hash,
        ));
        assert_eq!(canonical_b.status, SubtitleJobStatus::Ready);
        assert_eq!(
            canonical_b.language, None,
            "polling reconciliation via blob metadata must clear unverified language hints"
        );
        assert_eq!(
            canonical_b.text_track_url.as_deref(),
            Some(format!("https://media.divine.video/{}.vtt", hash).as_str())
        );
    }

    #[test]
    fn job_id_poll_revalidates_missing_or_expired_edge_records_against_origin() {
        let hash = "a".repeat(64);
        let stale_processing = SubtitleJob {
            job_id: "sub_poll_1".to_string(),
            video_sha256: hash.clone(),
            status: SubtitleJobStatus::Processing,
            text_track_url: None,
            language: Some("en".to_string()),
            duration_ms: None,
            cue_count: None,
            sha256: hash.clone(),
            attempt_count: 1,
            max_attempts: SUBTITLE_MAX_ATTEMPTS,
            next_retry_at_unix: None,
            error_code: None,
            error_message: None,
            dispatch_token: Some("tok_1".to_string()),
            last_webhook_generation: None,
            created_at: "2026-01-01T00:00:00Z".to_string(),
            updated_at: "2026-01-01T00:00:00Z".to_string(),
        };
        let ready_at_origin = SubtitleJob {
            status: SubtitleJobStatus::Ready,
            dispatch_token: None,
            ..stale_processing.clone()
        };
        let now = super::transcript_attempt_epoch_secs("2026-01-01T00:00:00Z").unwrap() + 1000;

        // 1. Lagging edge misses newly created job -> origin returns it (no false 404).
        let polled_new = super::resolve_subtitle_job_poll_with_io(
            || Ok(None),
            || Ok(Some(ready_at_origin.clone())),
            now,
        )
        .unwrap()
        .expect("origin must rescue newly created job missed by edge");
        assert_eq!(polled_new.status, SubtitleJobStatus::Ready);

        // 2. Lagging edge sees expired Processing while origin is already Ready
        //    -> returns Ready (no false processing_timeout!).
        let polled_ready = super::resolve_subtitle_job_poll_with_io(
            || Ok(Some(stale_processing.clone())),
            || Ok(Some(ready_at_origin.clone())),
            now,
        )
        .unwrap()
        .expect("origin must rescue Ready job that looked stale on edge");
        assert_eq!(polled_ready.status, SubtitleJobStatus::Ready);

        // 3. When origin ALSO shows expired Processing -> reconciles to Failed in memory.
        let polled_stale = super::resolve_subtitle_job_poll_with_io(
            || Ok(Some(stale_processing.clone())),
            || Ok(Some(stale_processing.clone())),
            now,
        )
        .unwrap()
        .expect("stale job must still be returned");
        assert_eq!(polled_stale.status, SubtitleJobStatus::Failed);
        assert_eq!(polled_stale.error_code.as_deref(), Some("processing_timeout"));

        // 4. Fresh Ready job on edge skips origin lookup completely.
        let polled_fast = super::resolve_subtitle_job_poll_with_io(
            || Ok(Some(ready_at_origin.clone())),
            || panic!("fresh Ready job on edge must not hit origin"),
            now,
        )
        .unwrap()
        .unwrap();
        assert_eq!(polled_fast.status, SubtitleJobStatus::Ready);
    }

    #[test]
    fn readable_vtt_cache_headers_block_long_caching_while_verification_is_pending() {
        let hash = "b".repeat(64);
        let now_ts = super::current_timestamp();
        let now = super::transcript_attempt_epoch_secs(&now_ts).unwrap();
        let base_blob = crate::blossom::BlobMetadata {
            archive_storage: None,
            verified_gcs_generation: None,
            video_encoding_allowed: true,
            sha256: hash.clone(),
            size: 1024,
            mime_type: "video/mp4".to_string(),
            uploaded: "2026-01-01T00:00:00Z".to_string(),
            owner: "owner".to_string(),
            status: crate::blossom::BlobStatus::Active,
            owner_private: false,
            quarantine_hold_ids: Vec::new(),
            thumbnail: None,
            moderation: None,
            transcode_status: None,
            transcode_error_code: None,
            transcode_error_message: None,
            transcode_last_attempt_at: None,
            transcode_retry_after: None,
            transcode_attempt_count: 0,
            transcode_terminal: false,
            transcode_generation: None,
            dim: None,
            transcript_status: Some(TranscriptStatus::Failed),
            transcript_error_code: Some("transcription_queue_full".to_string()),
            transcript_error_message: None,
            transcript_last_attempt_at: Some(now_ts),
            transcript_retry_after: Some(now + 30),
            transcript_attempt_count: 1,
            transcript_terminal: false,
            transcript_generation: Some(10),
            transcript_dispatch_claim_id: None,
            transcript_compensated_claim_id: None,
            transcript_last_non_authoritative_generation: None,
        };

        // 1. Retryable failure during cooldown (passive backfill refused): must emit no-store.
        let mut resp_cooldown = fastly::Response::from_status(fastly::http::StatusCode::OK);
        let rec_cooldown = super::reconcile_readable_vtt_playback_with_io(
            &base_blob,
            now,
            || true,
            || false,
            || panic!("must not verify during active cooldown"),
            || panic!("must not dispatch during active cooldown"),
            |_| panic!("must not restore"),
        );
        super::apply_readable_vtt_cache_headers(
            &mut resp_cooldown,
            &hash,
            &base_blob,
            false,
            rec_cooldown,
        );
        assert_eq!(
            resp_cooldown.get_header_str("Surrogate-Control"),
            Some("no-store")
        );

        // 2. Exhausted secret budget (preflight failed -> Noop) on unverified blob: no-store.
        let mut resp_budget = fastly::Response::from_status(fastly::http::StatusCode::OK);
        super::apply_readable_vtt_cache_headers(
            &mut resp_budget,
            &hash,
            &base_blob,
            false,
            super::ReadableVttReconciliation::Noop,
        );
        assert_eq!(
            resp_budget.get_header_str("Surrogate-Control"),
            Some("no-store")
        );

        // 3. Synchronous dispatch failure: no-store.
        let mut resp_dispatch_err = fastly::Response::from_status(fastly::http::StatusCode::OK);
        super::apply_readable_vtt_cache_headers(
            &mut resp_dispatch_err,
            &hash,
            &base_blob,
            false,
            super::ReadableVttReconciliation::DispatchFailed,
        );
        assert_eq!(
            resp_dispatch_err.get_header_str("Surrogate-Control"),
            Some("no-store")
        );

        // 4. Verified Complete blob: normal long-lived derivative cache headers apply.
        let mut complete_blob = base_blob.clone();
        complete_blob.transcript_status = Some(TranscriptStatus::Complete);
        let mut resp_complete = fastly::Response::from_status(fastly::http::StatusCode::OK);
        super::apply_readable_vtt_cache_headers(
            &mut resp_complete,
            &hash,
            &complete_blob,
            false,
            super::ReadableVttReconciliation::Noop,
        );
        assert_ne!(
            resp_complete.get_header_str("Surrogate-Control"),
            Some("no-store")
        );

        // 5. Admin reviewing a quarantined/pending-verification transcript MUST
        //    always receive `Cache-Control: private, no-store` AND
        //    `Surrogate-Control: no-store` so `with_quarantine_response_guard`
        //    recognizes the authorized admin review response.
        for rec in [
            super::ReadableVttReconciliation::Noop,
            super::ReadableVttReconciliation::TriggeredWorkerVerification,
            super::ReadableVttReconciliation::DispatchFailed,
        ] {
            let mut admin_resp = fastly::Response::from_status(fastly::http::StatusCode::OK);
            super::apply_readable_vtt_cache_headers(&mut admin_resp, &hash, &base_blob, true, rec);
            assert_eq!(
                admin_resp.get_header_str("Cache-Control"),
                Some("private, no-store"),
                "admin response with {rec:?} must emit private, no-store for quarantine guard"
            );
            assert_eq!(
                admin_resp.get_header_str("Surrogate-Control"),
                Some("no-store")
            );
        }
    }

    #[test]
    fn tracked_and_forced_dispatch_preflight_and_compensate_blob_on_failure() {
        let hash = "c".repeat(64);
        let make_job = || SubtitleJob {
            job_id: "sub_comp_1".to_string(),
            video_sha256: hash.clone(),
            status: SubtitleJobStatus::Processing,
            text_track_url: None,
            language: None,
            duration_ms: None,
            cue_count: None,
            sha256: hash.clone(),
            attempt_count: 1,
            max_attempts: SUBTITLE_MAX_ATTEMPTS,
            next_retry_at_unix: None,
            error_code: None,
            error_message: None,
            dispatch_token: Some("tok_comp_1".to_string()),
            last_webhook_generation: None,
            created_at: "2026-12-28T00:00:00Z".to_string(),
            updated_at: "2026-12-28T00:00:00Z".to_string(),
        };

        // 1. Ordinary tracked path: preflight failure never updates blob and refunds job.
        let mut job = make_job();
        let mut blob_updates = 0usize;
        let mut job_refunds = 0usize;
        let err = super::execute_claimed_subtitle_job_dispatch_with_blob_compensation_io(
            &mut job,
            1_800_000_000,
            || false,
            || {
                blob_updates += 1;
                Ok(crate::metadata::StatusUpdateOutcome::Applied)
            },
            |_| panic!("unexpected deferred restore"),
            |_| {
                job_refunds += 1;
                Ok(None)
            },
            || Ok(None),
            || panic!("must not dispatch on preflight failure"),
            |_| Ok(None),
            || panic!("blob was never mutated"),
        )
        .unwrap_err();
        assert!(matches!(err, crate::error::BlossomError::ServiceUnavailable { .. }));
        assert_eq!(blob_updates, 0);
        assert_eq!(job_refunds, 1);

        // 2. Ordinary tracked path: worker dispatch failure compensates BOTH blob and job.
        let mut job2 = make_job();
        let mut blob_restores = 0usize;
        let mut job_dispatch_errors = 0usize;
        let _ = super::execute_claimed_subtitle_job_dispatch_with_blob_compensation_io(
            &mut job2,
            1_800_000_000,
            || true,
            || Ok(crate::metadata::StatusUpdateOutcome::Applied),
            |_| panic!("unexpected"),
            |_| panic!("unexpected"),
            || Ok(None),
            || Err(crate::error::BlossomError::Internal("send_async failed".into())),
            |_| {
                job_dispatch_errors += 1;
                Ok(None)
            },
            || {
                blob_restores += 1;
            },
        )
        .unwrap_err();
        assert_eq!(blob_restores, 1);
        assert_eq!(job_dispatch_errors, 1);

        // 3. Forced path: put_job failure restores blob; set_hash_mapping failure
        //    restores blob and compensates preserved job; preflight failure skips blob.
        let mut forced_blob_restores = 0usize;
        let _ = super::execute_forced_subtitle_job_dispatch_with_blob_compensation_io(
            make_job(),
            || true,
            || Ok(crate::metadata::StatusUpdateOutcome::Applied),
            |_| panic!("unexpected"),
            |_| Err(crate::error::BlossomError::MetadataError("kv put failed".into())),
            |_| panic!("must not set mapping"),
            |_| panic!("must not dispatch"),
            |_, _, _| Ok(None),
            |_, _, _| Ok(None),
            || {
                forced_blob_restores += 1;
            },
        )
        .unwrap_err();
        assert_eq!(forced_blob_restores, 1);

        let mut mapping_blob_restores = 0usize;
        let mut mapping_job_restores = 0usize;
        let _ = super::execute_forced_subtitle_job_dispatch_with_blob_compensation_io(
            make_job(),
            || true,
            || Ok(crate::metadata::StatusUpdateOutcome::Applied),
            |_| panic!("unexpected"),
            |_| Ok(()),
            |_| Err(crate::error::BlossomError::MetadataError("mapping timeout".into())),
            |_| panic!("must not dispatch"),
            |_, _, _| Ok(None),
            |_, _, _| {
                mapping_job_restores += 1;
                Ok(None)
            },
            || {
                mapping_blob_restores += 1;
            },
        )
        .unwrap_err();
        assert_eq!(mapping_blob_restores, 1);
        assert_eq!(mapping_job_restores, 1);
    }

    #[test]
    fn contradictory_origin_404_with_edge_mapping_retries_and_cache_hit_clears_unverified_lang() {
        // 1. Origin 404 + edge-visible mapping returns retryable 503 (never silently absent).
        let contradictory = crate::metadata::resolve_origin_preferred_subtitle_hash_lookup(
            || Ok(Some(None)),
            || Ok(Some("sub_edge_visible".to_string())),
        )
        .expect_err("origin 404 with edge-visible mapping must retry instead of skipping");
        assert!(matches!(
            contradictory,
            crate::error::BlossomError::ServiceUnavailable { .. }
        ));

        // Confirmed absent on both origin and edge returns Ok(None).
        let absent = crate::metadata::resolve_origin_preferred_subtitle_hash_lookup(
            || Ok(Some(None)),
            || Ok(None),
        )
        .unwrap();
        assert_eq!(absent, None);

        // By-hash polling mapping-and-state resolver ALSO treats origin 404 +
        // edge-visible mapping as Unresolved -> retryable 503 (never false 404).
        let by_hash_mapping = crate::metadata::resolve_subtitle_job_mapping_and_state_with_io(
            || Ok(Some(None)),
            || Ok(Some("sub_lagging_by_hash".to_string())),
            |_| panic!("origin job lookup must not run on origin mapping 404"),
            |_| panic!("edge job lookup must not run when mapping is unresolved"),
        )
        .unwrap();
        assert!(matches!(
            by_hash_mapping,
            crate::metadata::AuthoritativeSubtitleMapping::Unresolved { ref job_id }
                if job_id == "sub_lagging_by_hash"
        ));
        let poll_res = super::resolve_by_hash_subtitle_poll_state(by_hash_mapping, 1_800_000_000);
        assert!(matches!(
            poll_res,
            Err(crate::error::BlossomError::ServiceUnavailable { .. })
        ));

        // 2. Cache-hit completion (language: None) clears any unverified hint on
        //    a Processing job transitioning into Ready, then allows a later
        //    verified completion language to populate Ready.
        let hash = "d".repeat(64);
        let mut job = SubtitleJob {
            job_id: "sub_lang_check".to_string(),
            video_sha256: hash.clone(),
            status: SubtitleJobStatus::Processing,
            text_track_url: None,
            language: Some("es".to_string()), // Unverified caller hint from legacy record
            duration_ms: None,
            cue_count: None,
            sha256: hash.clone(),
            attempt_count: 1,
            max_attempts: SUBTITLE_MAX_ATTEMPTS,
            next_retry_at_unix: None,
            error_code: None,
            error_message: None,
            dispatch_token: Some("tok_lang".to_string()),
            last_webhook_generation: None,
            created_at: "2026-12-28T00:00:00Z".to_string(),
            updated_at: "2026-12-28T00:00:00Z".to_string(),
        };
        let cache_hit_complete = ParsedTranscriptStatusWebhook {
            sha256: hash.clone(),
            status: TranscriptStatus::Complete,
            job_id: Some(job.job_id.clone()),
            dispatch_token: job.dispatch_token.clone(),
            dispatch_claim_id: None,
            language: None,
            duration_ms: None,
            cue_count: None,
            error_code: None,
            error_message: None,
            retry_after_epoch_secs: None,
            terminal: false,
            generation: Some(400),
            malformed_generation: false,
        };
        let mut seen = false;
        assert!(super::apply_transcript_webhook_to_subtitle_job_cas(
            &mut job,
            &hash,
            &cache_hit_complete,
            &mut seen,
        )
        .is_some());
        assert_eq!(job.status, SubtitleJobStatus::Ready);
        assert_eq!(
            job.language, None,
            "cache-hit completion must not retain an unverified requested language"
        );

        // 3. Subtitle media access and force-authorization policy checks.
        let mut blob = crate::blossom::BlobMetadata {
            archive_storage: None,
            verified_gcs_generation: None,
            video_encoding_allowed: true,
            sha256: hash.clone(),
            size: 1024,
            mime_type: "video/mp4".to_string(),
            uploaded: "2026-01-01T00:00:00Z".to_string(),
            owner: "owner_pk".to_string(),
            status: crate::blossom::BlobStatus::Banned,
            owner_private: false,
            quarantine_hold_ids: Vec::new(),
            thumbnail: None,
            moderation: None,
            transcode_status: None,
            transcode_error_code: None,
            transcode_error_message: None,
            transcode_last_attempt_at: None,
            transcode_retry_after: None,
            transcode_attempt_count: 0,
            transcode_terminal: false,
            transcode_generation: None,
            dim: None,
            transcript_status: None,
            transcript_error_code: None,
            transcript_error_message: None,
            transcript_last_attempt_at: None,
            transcript_retry_after: None,
            transcript_attempt_count: 0,
            transcript_terminal: false,
            transcript_generation: None,
            transcript_dispatch_claim_id: None,
            transcript_compensated_claim_id: None,
            transcript_last_non_authoritative_generation: None,
        };
        assert!(matches!(
            super::authorize_subtitle_media_access(&blob, None, false),
            Err(crate::error::BlossomError::NotFound(_))
        ));
        assert!(super::authorize_subtitle_media_access(&blob, None, true).is_ok());
        blob.status = crate::blossom::BlobStatus::AgeRestricted;
        assert!(matches!(
            super::authorize_subtitle_media_access(&blob, None, false),
            Err(crate::error::BlossomError::AuthRequired(_))
        ));
        blob.status = crate::blossom::BlobStatus::Active;
        assert!(super::authorize_subtitle_media_access(&blob, None, false).is_ok());

        // Forced creation requires admin OR owner-signed mutation credential
        // (verified end-to-end with signed events in viewer_auth tests).
        assert!(matches!(
            super::authorize_subtitle_force_create(&blob, None, false, 1_800_000_000),
            Err(crate::error::BlossomError::Forbidden(_))
        ));
        assert!(matches!(
            super::authorize_subtitle_force_create(&blob, Some("Bearer not-nostr"), false, 1_800_000_000),
            Err(crate::error::BlossomError::Forbidden(_))
        ));
        assert!(super::authorize_subtitle_force_create(&blob, None, true, 1_800_000_000).is_ok());

        // 4. Replicated-storage playback verification: idle None/Pending blobs
        //    must NEVER be passively certified Complete (even when VTT was
        //    served from GCS fallback or cache); they route through locked
        //    worker verification and emit no-store until confirmed Complete.
        let idle_blob = crate::blossom::BlobMetadata {
            transcript_status: None,
            ..blob.clone()
        };
        let mut verified_triggers = 0usize;
        let rec_replicated = super::reconcile_readable_vtt_playback_with_mode_io(
            &idle_blob,
            1_800_000_000,
            true,
            || true,
            || panic!("replicated storage must never passively certify idle blob Complete"),
            || {
                let mut claimed = idle_blob.clone();
                claimed.transcript_status = Some(TranscriptStatus::Processing);
                claimed.transcript_dispatch_claim_id = Some("claim_idle_verify".to_string());
                Ok((crate::metadata::StatusUpdateOutcome::Applied, claimed))
            },
            || {
                verified_triggers += 1;
                Ok(())
            },
            |_| panic!("dispatch succeeded"),
        );
        assert_eq!(
            rec_replicated,
            super::ReadableVttReconciliation::TriggeredWorkerVerification
        );
        assert_eq!(verified_triggers, 1);
        let mut resp_replicated = fastly::Response::from_status(fastly::http::StatusCode::OK);
        super::apply_readable_vtt_cache_headers(
            &mut resp_replicated,
            &hash,
            &idle_blob,
            false,
            rec_replicated,
        );
        assert_eq!(
            resp_replicated.get_header_str("Surrogate-Control"),
            Some("no-store"),
            "unverified replicated VTT must not receive long-lived cache headers"
        );

        // 5. Tracked admission preserves an active fresh worker Processing
        //    claim untouched (so failed tracked compensation never overwrites
        //    a live worker holding the GCS lock).
        let now_ts = super::current_timestamp();
        let now = super::transcript_attempt_epoch_secs(&now_ts).unwrap();
        let active_worker_blob = crate::blossom::BlobMetadata {
            transcript_status: Some(TranscriptStatus::Processing),
            transcript_last_attempt_at: Some(now_ts),
            transcript_generation: Some(500),
            transcript_dispatch_claim_id: None,
            transcript_compensated_claim_id: None,
            transcript_last_non_authoritative_generation: None,
            ..blob.clone()
        };
        let mut tracked_update =
            super::edge_transcript_metadata_update_now(TranscriptStatus::Processing);
        tracked_update.now_epoch_secs = Some(now);
        tracked_update.preserve_completed_status = true;
        tracked_update.preserve_active_processing = true;
        tracked_update.dispatch_claim_id = Some("claim_tracked_B".to_string());
        let (tracked_outcome, observed_after_tracked) =
            crate::metadata::update_transcript_status_with_io_and_observed(
                TranscriptStatus::Processing,
                &tracked_update,
                &mut || Ok(Some((serde_json::to_string(&active_worker_blob).unwrap(), 5))),
                &mut |_, _, _| {
                    panic!("tracked admission must not overwrite fresh worker-owned Processing")
                },
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            tracked_outcome,
            crate::metadata::StatusUpdateOutcome::Applied
        );
        assert_eq!(
            observed_after_tracked.transcript_dispatch_claim_id, None,
            "tracked caller must not obtain blob compensation ownership over live worker"
        );

        // 6. Owner-signed mutation credential (`t=media`, matching `x`, valid
        //    `expiration`) succeeds on Restricted and AgeRestricted media while
        //    preserving Banned, Deleted, and quarantine restrictions.
        use k256::schnorr::signature::hazmat::PrehashSigner;
        use k256::schnorr::{Signature, SigningKey};
        use sha2::{Digest, Sha256};
        let sk = SigningKey::from_bytes(&[9u8; 32]).unwrap();
        let owner_hex = hex::encode(sk.verifying_key().to_bytes());
        let make_signed_header = |action: &str, x_hash: &str| {
            let mut ev = crate::blossom::BlossomAuthEvent {
                id: String::new(),
                pubkey: owner_hex.clone(),
                created_at: 1_000,
                kind: 24242,
                tags: vec![
                    vec!["t".into(), action.into()],
                    vec!["x".into(), x_hash.into()],
                    vec!["expiration".into(), "2000".into()],
                ],
                content: String::new(),
                sig: String::new(),
            };
            let canonical = serde_json::json!([0, ev.pubkey, ev.created_at, ev.kind, ev.tags, ev.content]).to_string();
            let id_bytes = Sha256::digest(canonical.as_bytes());
            ev.id = hex::encode(id_bytes);
            let sig: Signature = sk.sign_prehash(&id_bytes).unwrap();
            ev.sig = hex::encode(sig.to_bytes());
            format!(
                "Nostr {}",
                base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD,
                    serde_json::to_vec(&ev).unwrap()
                )
            )
        };
        let owner_media_hdr = make_signed_header("media", &hash);
        let owner_list_hdr = make_signed_header("list", &hash);

        let mut restricted_blob = blob.clone();
        restricted_blob.owner = owner_hex.clone();
        restricted_blob.status = crate::blossom::BlobStatus::Restricted;
        assert!(super::authorize_create_subtitle_job_request(
            &restricted_blob,
            None, // Generic viewer_auth degraded t=media to anonymous
            Some(&owner_media_hdr),
            false,
            true,
            1_100,
        )
        .is_ok());
        assert!(matches!(
            super::authorize_create_subtitle_job_request(
                &restricted_blob,
                Some(&owner_hex),
                Some(&owner_list_hdr),
                false,
                true,
                1_100,
            ),
            Err(crate::error::BlossomError::Forbidden(_))
        ));

        let mut age_blob = restricted_blob.clone();
        age_blob.status = crate::blossom::BlobStatus::AgeRestricted;
        assert!(super::authorize_create_subtitle_job_request(
            &age_blob,
            None,
            Some(&owner_media_hdr),
            false,
            true,
            1_100,
        )
        .is_ok());

        let mut banned_blob = restricted_blob.clone();
        banned_blob.status = crate::blossom::BlobStatus::Banned;
        assert!(matches!(
            super::authorize_create_subtitle_job_request(
                &banned_blob,
                None,
                Some(&owner_media_hdr),
                false,
                true,
                1_100,
            ),
            Err(crate::error::BlossomError::NotFound(_))
        ));

        let mut quarantined_blob = restricted_blob;
        quarantined_blob.status = crate::blossom::BlobStatus::Active;
        quarantined_blob.quarantine_hold_ids = vec!["hold_1".to_string()];
        assert!(matches!(
            super::authorize_create_subtitle_job_request(
                &quarantined_blob,
                None,
                Some(&owner_media_hdr),
                false,
                true,
                1_100,
            ),
            Err(crate::error::BlossomError::NotFound(_))
        ));
    }

    #[test]
    fn concurrent_lock_failed_preserves_fresh_worker_processing_and_reconciles_tracked_job() {
        use crate::blossom::{BlobMetadata, BlobStatus, SubtitleJob, SubtitleJobStatus, TranscriptStatus};
        use crate::metadata::{StatusUpdateOutcome, TranscriptMetadataUpdate};

        let hash = "d".repeat(64);
        let now_ts = super::current_timestamp();
        let now_secs = super::transcript_attempt_epoch_secs(&now_ts).unwrap();

        // 1. Worker A owns the lock and has published fresh worker-owned
        //    Processing metadata (generation = 1001, dispatch_claim_id = None).
        let worker_blob = BlobMetadata {
            archive_storage: None,
            verified_gcs_generation: None,
            video_encoding_allowed: true,
            sha256: hash.clone(),
            size: 4096,
            mime_type: "video/mp4".to_string(),
            uploaded: "2026-01-01T00:00:00Z".to_string(),
            owner: "owner_pk".to_string(),
            status: BlobStatus::Active,
            owner_private: false,
            quarantine_hold_ids: Vec::new(),
            thumbnail: None,
            moderation: None,
            transcode_status: None,
            transcode_error_code: None,
            transcode_error_message: None,
            transcode_last_attempt_at: None,
            transcode_retry_after: None,
            transcode_attempt_count: 0,
            transcode_terminal: false,
            transcode_generation: None,
            dim: None,
            transcript_status: Some(TranscriptStatus::Processing),
            transcript_error_code: None,
            transcript_error_message: None,
            transcript_last_attempt_at: Some(now_ts.clone()),
            transcript_retry_after: None,
            transcript_attempt_count: 0,
            transcript_terminal: false,
            transcript_generation: Some(1001),
            transcript_dispatch_claim_id: None,
            transcript_compensated_claim_id: None,
            transcript_last_non_authoritative_generation: None,
        };
        let stored_blob = std::cell::RefCell::new(serde_json::to_string(&worker_blob).unwrap());

        // 2. Concurrent tracked request B admits with preserve_active_processing
        //    (leaving Worker A's blob untouched).
        let mut admit_b = super::edge_transcript_metadata_update_now(TranscriptStatus::Processing);
        admit_b.now_epoch_secs = Some(now_secs + 1);
        admit_b.preserve_active_processing = true;
        admit_b.dispatch_claim_id = Some("claim-b".to_string());
        let (admit_outcome, after_admit) =
            crate::metadata::update_transcript_status_with_io_and_observed(
                TranscriptStatus::Processing,
                &admit_b,
                &mut || Ok(Some((stored_blob.borrow().clone(), 1))),
                &mut |json, _, _| {
                    *stored_blob.borrow_mut() = json.to_string();
                    Ok(true)
                },
            )
            .unwrap()
            .unwrap();
        assert_eq!(admit_outcome, StatusUpdateOutcome::Applied);
        assert_eq!(after_admit.transcript_dispatch_claim_id, None);
        assert_eq!(after_admit.transcript_generation, Some(1001));

        // 3. Request B loses conditional lock creation + transient GCS read and
        //    emits `lock_failed` with a newer pre-lock generation (1052).
        let lock_failed_update = TranscriptMetadataUpdate {
            error_code: Some("lock_failed".to_string()),
            error_message: Some("transient GCS lock read failure".to_string()),
            last_attempt_at: Some(now_ts.clone()),
            retry_after: Some(now_secs + 6),
            terminal: Some(false),
            increment_attempt_count: false,
            generation: Some(1052),
            require_generation_after_versioned: true,
            now_epoch_secs: Some(now_secs + 1),
            ..TranscriptMetadataUpdate::default()
        };
        let (lf_outcome, after_lf) =
            crate::metadata::update_transcript_status_with_io_and_observed(
                TranscriptStatus::Failed,
                &lock_failed_update,
                &mut || Ok(Some((stored_blob.borrow().clone(), 1))),
                &mut |json, _, _| {
                    *stored_blob.borrow_mut() = json.to_string();
                    Ok(true)
                },
            )
            .unwrap()
            .unwrap();
        assert!(
            matches!(lf_outcome, StatusUpdateOutcome::IgnoredNonAuthoritative { .. }),
            "non-owner lock_failed must preserve fresh worker-owned Processing, got {:?}",
            lf_outcome
        );
        assert_eq!(after_lf.transcript_status, Some(TranscriptStatus::Processing));
        assert_eq!(after_lf.transcript_generation, Some(1001));
        assert_eq!(
            after_lf.transcript_last_non_authoritative_generation,
            Some(1052),
            "ignored contention callback must persist non-authoritative watermark over worker Processing"
        );
        assert_eq!(after_lf.transcript_last_attempt_at.as_deref(), Some(now_ts.as_str()));
        assert!(!super::needs_readable_vtt_worker_verification_with_mode(
            &after_lf,
            now_secs + 1,
            true,
        ));

        // 3b. If Worker A instead reports a retryable `normalize_failed`
        //     (gen 1002, no cooldown) and playback obtains a fresh edge
        //     Processing claim C, redelivery of B's `lock_failed` (gen 1052)
        //     MUST be ignored with ZERO writes because watermark 1052 was
        //     recorded when preserving Worker A's Processing state.
        let stored_fail_branch = std::cell::RefCell::new(stored_blob.borrow().clone());
        let worker_a_fail = TranscriptMetadataUpdate {
            error_code: Some("normalize_failed".to_string()),
            error_message: Some("ffmpeg exited 1".to_string()),
            last_attempt_at: Some(now_ts.clone()),
            retry_after: None,
            terminal: Some(false),
            increment_attempt_count: true,
            generation: Some(1002),
            require_generation_after_versioned: true,
            now_epoch_secs: Some(now_secs + 5),
            ..TranscriptMetadataUpdate::default()
        };
        let (wf_out, after_wf) =
            crate::metadata::update_transcript_status_with_io_and_observed(
                TranscriptStatus::Failed,
                &worker_a_fail,
                &mut || Ok(Some((stored_fail_branch.borrow().clone(), 2))),
                &mut |json, _, _| {
                    *stored_fail_branch.borrow_mut() = json.to_string();
                    Ok(true)
                },
            )
            .unwrap()
            .unwrap();
        assert_eq!(wf_out, StatusUpdateOutcome::Applied);
        assert_eq!(after_wf.transcript_generation, Some(1002));
        assert_eq!(after_wf.transcript_last_non_authoritative_generation, Some(1052));

        let mut claim_c = super::edge_transcript_metadata_update_now(TranscriptStatus::Processing);
        claim_c.now_epoch_secs = Some(now_secs + 6);
        claim_c.playback_admission = Some(crate::metadata::PlaybackTranscriptAdmissionMode::MissingVtt {
            observed_status: Some(TranscriptStatus::Failed),
            observed_generation: Some(1002),
        });
        claim_c.dispatch_claim_id = Some("claim-c".to_string());
        let (cc_out, after_cc) =
            crate::metadata::update_transcript_status_with_io_and_observed(
                TranscriptStatus::Processing,
                &claim_c,
                &mut || Ok(Some((stored_fail_branch.borrow().clone(), 3))),
                &mut |json, _, _| {
                    *stored_fail_branch.borrow_mut() = json.to_string();
                    Ok(true)
                },
            )
            .unwrap()
            .unwrap();
        assert_eq!(cc_out, StatusUpdateOutcome::Applied);
        assert_eq!(after_cc.transcript_dispatch_claim_id.as_deref(), Some("claim-c"));

        let mut redelivered_b = lock_failed_update.clone();
        redelivered_b.now_epoch_secs = Some(now_secs + 7);
        let (dup_b_out, after_dup_b) =
            crate::metadata::update_transcript_status_with_io_and_observed(
                TranscriptStatus::Failed,
                &redelivered_b,
                &mut || Ok(Some((stored_fail_branch.borrow().clone(), 4))),
                &mut |_, _, _| {
                    panic!("redelivered ignored lock_failed (gen 1052) must not clear newer playback claim C")
                },
            )
            .unwrap()
            .unwrap();
        assert!(matches!(
            dup_b_out,
            StatusUpdateOutcome::IgnoredNonAuthoritative { .. }
        ));
        assert_eq!(after_dup_b.transcript_status, Some(TranscriptStatus::Processing));
        assert_eq!(after_dup_b.transcript_dispatch_claim_id.as_deref(), Some("claim-c"));

        // 3c. Delayed FIRST delivery variant (no prior non-authoritative
        //     watermark exists when B's lock_failed first arrives):
        //     Worker A owns gen 1001 -> B generates lock_failed (gen 1052,
        //     retry_after = now + 6, unrelated or absent dispatch_claim_id) ->
        //     A reports normalize_failed (gen 1002) -> playback obtains fresh
        //     edge claim C (`claim-c`) -> B's original webhook finally arrives
        //     (both after its retry deadline AND while still active).
        //     Because B does NOT carry `webhook_claim_id == Some("claim-c")`,
        //     claim C MUST remain intact (never cleared to Failed).
        for (variant_label, b_claim, arrival_offset) in [
            ("expired_no_claim", None, 20u64),
            ("expired_other_claim", Some("claim-b".to_string()), 20u64),
            ("active_other_claim", Some("claim-b".to_string()), 4u64),
        ] {
            let delayed_store =
                std::cell::RefCell::new(serde_json::to_string(&worker_blob).unwrap());
            let (wf2_out, _) = crate::metadata::update_transcript_status_with_io_and_observed(
                TranscriptStatus::Failed,
                &worker_a_fail,
                &mut || Ok(Some((delayed_store.borrow().clone(), 1))),
                &mut |json, _, _| {
                    *delayed_store.borrow_mut() = json.to_string();
                    Ok(true)
                },
            )
            .unwrap()
            .unwrap();
            assert_eq!(wf2_out, StatusUpdateOutcome::Applied);

            let (cc2_out, after_cc2) =
                crate::metadata::update_transcript_status_with_io_and_observed(
                    TranscriptStatus::Processing,
                    &claim_c,
                    &mut || Ok(Some((delayed_store.borrow().clone(), 2))),
                    &mut |json, _, _| {
                        *delayed_store.borrow_mut() = json.to_string();
                        Ok(true)
                    },
                )
                .unwrap()
                .unwrap();
            assert_eq!(cc2_out, StatusUpdateOutcome::Applied);
            assert_eq!(after_cc2.transcript_last_non_authoritative_generation, None);

            let delayed_first_b = TranscriptMetadataUpdate {
                error_code: Some("lock_failed".to_string()),
                error_message: Some("transient GCS lock read failure".to_string()),
                last_attempt_at: Some(now_ts.clone()),
                retry_after: Some(now_secs + 6),
                terminal: Some(false),
                increment_attempt_count: false,
                generation: Some(1052),
                require_generation_after_versioned: true,
                now_epoch_secs: Some(now_secs + arrival_offset),
                webhook_claim_id: b_claim,
                ..TranscriptMetadataUpdate::default()
            };
            let (first_b_out, after_first_b) =
                crate::metadata::update_transcript_status_with_io_and_observed(
                    TranscriptStatus::Failed,
                    &delayed_first_b,
                    &mut || Ok(Some((delayed_store.borrow().clone(), 3))),
                    &mut |json, _, _| {
                        *delayed_store.borrow_mut() = json.to_string();
                        Ok(true)
                    },
                )
                .unwrap()
                .unwrap();
            assert!(
                matches!(first_b_out, StatusUpdateOutcome::IgnoredNonAuthoritative { .. }),
                "delayed first delivery ({variant_label}) must not clear newer edge claim C, got {first_b_out:?}"
            );
            assert_eq!(
                after_first_b.transcript_status,
                Some(TranscriptStatus::Processing),
                "delayed first delivery ({variant_label}) must keep claim C in Processing"
            );
            assert_eq!(
                after_first_b.transcript_dispatch_claim_id.as_deref(),
                Some("claim-c"),
                "delayed first delivery ({variant_label}) must keep claim C's claim ID"
            );
            assert_eq!(
                after_first_b.transcript_last_non_authoritative_generation,
                Some(1052),
                "delayed first delivery ({variant_label}) must persist non-authoritative watermark 1052"
            );
            // If claim C's own worker later wins the GCS lock and emits
            // authoritative Processing (gen 2001), it MUST succeed even if
            // active_other_claim merged a short retry fence onto claim C.
            let worker_c_proc = TranscriptMetadataUpdate {
                last_attempt_at: Some(now_ts.clone()),
                generation: Some(2001),
                require_generation_after_versioned: true,
                now_epoch_secs: Some(now_secs + arrival_offset),
                ..TranscriptMetadataUpdate::default()
            };
            let (wc_out, after_wc) =
                crate::metadata::update_transcript_status_with_io_and_observed(
                    TranscriptStatus::Processing,
                    &worker_c_proc,
                    &mut || Ok(Some((delayed_store.borrow().clone(), 4))),
                    &mut |json, _, _| {
                        *delayed_store.borrow_mut() = json.to_string();
                        Ok(true)
                    },
                )
                .unwrap()
                .unwrap();
            assert_eq!(
                wc_out,
                StatusUpdateOutcome::Applied,
                "authoritative worker Processing must supersede edge claim C ({variant_label})"
            );
            assert_eq!(after_wc.transcript_dispatch_claim_id, None);
            assert_eq!(after_wc.transcript_retry_after, None);
            assert_eq!(after_wc.transcript_generation, Some(2001));
        }

        // 4. Tracked job B STILL reconciles through the preserved-blob refund path.
        let parsed_lock_failed = super::ParsedTranscriptStatusWebhook {
            sha256: hash.clone(),
            status: TranscriptStatus::Failed,
            job_id: Some("sub_job_b".to_string()),
            dispatch_token: Some("tok-b".to_string()),
            dispatch_claim_id: None,
            language: None,
            duration_ms: None,
            cue_count: None,
            error_code: Some("lock_failed".to_string()),
            error_message: Some("transient GCS lock read failure".to_string()),
            retry_after_epoch_secs: Some(now_secs + 6),
            terminal: false,
            generation: Some(1052),
            malformed_generation: false,
        };
        assert!(super::should_reconcile_tracked_non_authoritative_on_preserved_blob(
            lf_outcome,
            &parsed_lock_failed,
        ));
        let mut job_b = SubtitleJob {
            job_id: "sub_job_b".to_string(),
            video_sha256: hash.clone(),
            status: SubtitleJobStatus::Processing,
            text_track_url: None,
            sha256: hash.clone(),
            language: None,
            duration_ms: None,
            cue_count: None,
            error_code: None,
            error_message: None,
            attempt_count: 1,
            max_attempts: 3,
            next_retry_at_unix: None,
            dispatch_token: Some("tok-b".to_string()),
            last_webhook_generation: None,
            created_at: now_ts.clone(),
            updated_at: now_ts.clone(),
        };
        let mut seen = false;
        let reconciled = super::apply_transcript_webhook_to_subtitle_job_cas(
            &mut job_b,
            &hash,
            &parsed_lock_failed,
            &mut seen,
        );
        assert!(reconciled.is_some());
        assert_eq!(job_b.status, SubtitleJobStatus::Failed);
        assert_eq!(job_b.attempt_count, 0, "non-authoritative lock_failed must refund attempt");
        assert_eq!(job_b.next_retry_at_unix, Some(now_secs + 6));

        // 5. Worker A's eventual Complete (gen 1002 > 1001, < 1052) still applies cleanly.
        let complete_a = TranscriptMetadataUpdate {
            last_attempt_at: Some(now_ts.clone()),
            generation: Some(1002),
            require_generation_after_versioned: true,
            now_epoch_secs: Some(now_secs + 10),
            ..TranscriptMetadataUpdate::default()
        };
        let (done_outcome, after_done) =
            crate::metadata::update_transcript_status_with_io_and_observed(
                TranscriptStatus::Complete,
                &complete_a,
                &mut || Ok(Some((stored_blob.borrow().clone(), 1))),
                &mut |json, _, _| {
                    *stored_blob.borrow_mut() = json.to_string();
                    Ok(true)
                },
            )
            .unwrap()
            .unwrap();
        assert_eq!(done_outcome, StatusUpdateOutcome::Applied);
        assert_eq!(after_done.transcript_status, Some(TranscriptStatus::Complete));
        assert_eq!(after_done.transcript_generation, Some(1002));
    }

    #[test]
    fn pre_publication_capacity_and_lock_failures_do_not_purge_cdn_caches() {
        use crate::blossom::TranscriptStatus;
        use crate::metadata::StatusUpdateOutcome;

        for pre_pub_code in [
            "transcription_queue_full",
            "already_processing",
            "lock_failed",
            "cooling_down",
        ] {
            assert!(
                !super::should_purge_transcript_caches_for_webhook(
                    StatusUpdateOutcome::Applied,
                    TranscriptStatus::Failed,
                    Some(pre_pub_code),
                    false,
                ),
                "pre-publication failure {pre_pub_code} must not trigger CDN content/hash purges"
            );
        }

        // Completions and failures where publication/lease work may have
        // occurred still invalidate caches.
        assert!(super::should_purge_transcript_caches_for_webhook(
            StatusUpdateOutcome::Applied,
            TranscriptStatus::Complete,
            None,
            false,
        ));
        assert!(super::should_purge_transcript_caches_for_webhook(
            StatusUpdateOutcome::DuplicateGeneration {
                incoming: Some(5),
                stored: Some(5),
            },
            TranscriptStatus::Complete,
            None,
            true,
        ));
        for post_lock_code in [Some("lock_lease_expired"), Some("provider_failed"), None] {
            assert!(
                super::should_purge_transcript_caches_for_webhook(
                    StatusUpdateOutcome::Applied,
                    TranscriptStatus::Failed,
                    post_lock_code,
                    false,
                ),
                "post-lock failure {post_lock_code:?} should still invalidate caches"
            );
        }
    }

    #[test]
    fn eager_upload_dispatch_claims_conditionally_recovers_on_rejection_and_fences_races() {
        use crate::blossom::{BlobMetadata, BlobStatus, TranscriptStatus};
        use crate::metadata::{
            PlaybackTranscriptAdmissionMode, StatusUpdateOutcome, TranscriptMetadataUpdate,
        };

        let hash = "e".repeat(64);
        let now_ts = super::current_timestamp();
        let now = super::transcript_attempt_epoch_secs(&now_ts).unwrap();

        let make_blob = |status: Option<TranscriptStatus>, gen: Option<u64>| BlobMetadata {
            archive_storage: None,
            verified_gcs_generation: None,
            video_encoding_allowed: true,
            sha256: hash.clone(),
            size: 4096,
            mime_type: "video/mp4".to_string(),
            uploaded: "2026-01-01T00:00:00Z".to_string(),
            owner: "owner_pk".to_string(),
            status: BlobStatus::Active,
            owner_private: false,
            quarantine_hold_ids: Vec::new(),
            thumbnail: None,
            moderation: None,
            transcode_status: None,
            transcode_error_code: None,
            transcode_error_message: None,
            transcode_last_attempt_at: None,
            transcode_retry_after: None,
            transcode_attempt_count: 0,
            transcode_terminal: false,
            transcode_generation: None,
            dim: None,
            transcript_status: status,
            transcript_error_code: None,
            transcript_error_message: None,
            transcript_last_attempt_at: status.map(|_| now_ts.clone()),
            transcript_retry_after: None,
            transcript_attempt_count: 0,
            transcript_terminal: false,
            transcript_generation: gen,
            transcript_dispatch_claim_id: None,
            transcript_compensated_claim_id: None,
            transcript_last_non_authoritative_generation: None,
        };

        // 1. Eager upload on idle blob claims Processing WITH dispatch_claim_id
        //    before dispatch; subsequent `transcription_queue_full` AND
        //    `lock_failed` both apply cleanly (no 900s strand).
        for rejection_code in ["transcription_queue_full", "lock_failed"] {
            let stored = std::cell::RefCell::new(serde_json::to_string(&make_blob(None, None)).unwrap());
            let claim_id = format!("eager-claim-{rejection_code}");
            let mut dispatched = 0usize;
            let outcome = super::eagerly_trigger_transcription_with_io(
                "video/mp4",
                None,
                false,
                || true,
                || {
                    let mut upd = super::edge_transcript_metadata_update_now(TranscriptStatus::Processing);
                    upd.now_epoch_secs = Some(now);
                    upd.playback_admission = Some(PlaybackTranscriptAdmissionMode::EagerUpload);
                    upd.dispatch_claim_id = Some(claim_id.clone());
                    let (res, obs) = crate::metadata::update_transcript_status_with_io_and_observed(
                        TranscriptStatus::Processing,
                        &upd,
                        &mut || Ok(Some((stored.borrow().clone(), 1))),
                        &mut |json, _, _| {
                            *stored.borrow_mut() = json.to_string();
                            Ok(true)
                        },
                    )
                    .unwrap()
                    .unwrap();
                    Ok((res, obs.transcript_dispatch_claim_id))
                },
                || {
                    dispatched += 1;
                    Ok(())
                },
                |_| panic!("dispatch succeeded"),
                || panic!("dispatch succeeded"),
            );
            assert_eq!(outcome, super::EagerTranscriptionOutcome::Dispatched);
            assert_eq!(dispatched, 1);

            let blob_after_claim: BlobMetadata = serde_json::from_str(&stored.borrow()).unwrap();
            assert_eq!(blob_after_claim.transcript_status, Some(TranscriptStatus::Processing));
            assert_eq!(
                blob_after_claim.transcript_dispatch_claim_id.as_deref(),
                Some(claim_id.as_str())
            );

            // Worker rejects with queue_full / lock_failed: MUST transition blob
            // out of Processing to retryable Failed with a >= 5s playback cooldown
            // even if a legacy/older worker omits retry_after_secs (and when the
            // worker supplies retry_after_secs = 5).
            let supplied_retry_after = if rejection_code == "lock_failed" {
                None
            } else {
                Some(now + 6)
            };
            let reject_upd = TranscriptMetadataUpdate {
                error_code: Some(rejection_code.to_string()),
                error_message: Some("rejected".to_string()),
                last_attempt_at: Some(now_ts.clone()),
                retry_after: supplied_retry_after,
                terminal: Some(false),
                increment_attempt_count: false,
                generation: Some(200),
                now_epoch_secs: Some(now + 1),
                webhook_claim_id: Some(claim_id.clone()),
                ..TranscriptMetadataUpdate::default()
            };
            let (rej_outcome, after_rej) =
                crate::metadata::update_transcript_status_with_io_and_observed(
                    TranscriptStatus::Failed,
                    &reject_upd,
                    &mut || Ok(Some((stored.borrow().clone(), 2))),
                    &mut |json, _, _| {
                        *stored.borrow_mut() = json.to_string();
                        Ok(true)
                    },
                )
                .unwrap()
                .unwrap();
            assert_eq!(
                rej_outcome,
                StatusUpdateOutcome::Applied,
                "eager upload claim must allow {rejection_code} recovery without 900s stall"
            );
            assert_eq!(after_rej.transcript_status, Some(TranscriptStatus::Failed));
            assert_eq!(
                after_rej.transcript_retry_after,
                Some(now + 6),
                "{rejection_code} must enforce at least a 5s cooldown from now_epoch_secs"
            );
            assert_eq!(after_rej.transcript_dispatch_claim_id, None);
            // Playback immediately after lock_failed / queue_full MUST see
            // CoolingDown instead of dispatching in a tight retry loop.
            assert_eq!(
                super::decide_transcript_fetch_action(
                    after_rej.transcript_status,
                    after_rej.transcript_last_attempt_at.as_deref(),
                    after_rej.transcript_retry_after,
                    after_rej.transcript_attempt_count,
                    after_rej.transcript_terminal,
                    now + 2,
                ),
                super::TranscriptFetchAction::Accepted {
                    state: super::TranscriptPendingState::CoolingDown,
                    retry_after_secs: 4,
                }
            );
        }

        // Absolute retry_after_epoch_secs from worker webhooks parses to the
        // exact same deadline across redeliveries at T0, T0+10, and T0+20
        // (never extending a cooldown on retry), while legacy relative-only
        // payloads fall back to now + retry_after.
        let abs_payload = serde_json::json!({
            "retry_after": 15,
            "retry_after_epoch_secs": now + 15
        });
        assert_eq!(super::parse_optional_retry_after_epoch(&abs_payload, now), Some(now + 15));
        assert_eq!(super::parse_optional_retry_after_epoch(&abs_payload, now + 10), Some(now + 15));
        assert_eq!(super::parse_optional_retry_after_epoch(&abs_payload, now + 20), Some(now + 15));
        let rel_payload = serde_json::json!({ "retry_after": 15 });
        assert_eq!(super::parse_optional_retry_after_epoch(&rel_payload, now), Some(now + 15));

        // 2. Concurrent worker / Complete state is preserved untouched by EagerUpload.
        for existing in [
            make_blob(Some(TranscriptStatus::Processing), Some(500)),
            make_blob(Some(TranscriptStatus::Complete), Some(501)),
        ] {
            let stored = std::cell::RefCell::new(serde_json::to_string(&existing).unwrap());
            let mut dispatched = 0usize;
            let outcome = super::eagerly_trigger_transcription_with_io(
                "video/mp4",
                None,
                false,
                || true,
                || {
                    let mut upd = super::edge_transcript_metadata_update_now(TranscriptStatus::Processing);
                    upd.now_epoch_secs = Some(now);
                    upd.playback_admission = Some(PlaybackTranscriptAdmissionMode::EagerUpload);
                    upd.dispatch_claim_id = Some("eager-late-claim".to_string());
                    let (res, obs) = crate::metadata::update_transcript_status_with_io_and_observed(
                        TranscriptStatus::Processing,
                        &upd,
                        &mut || Ok(Some((stored.borrow().clone(), 1))),
                        &mut |_, _, _| panic!("must not overwrite existing worker or complete blob"),
                    )
                    .unwrap()
                    .unwrap();
                    Ok((res, obs.transcript_dispatch_claim_id))
                },
                || {
                    dispatched += 1;
                    Ok(())
                },
                |_| panic!("should not compensate when claim was skipped"),
                || panic!("should not mark wanted when already claimed/complete"),
            );
            assert_eq!(
                outcome,
                super::EagerTranscriptionOutcome::SkippedAlreadyClaimedOrTerminal
            );
            assert_eq!(dispatched, 0);
        }

        // 3. Synchronous dispatch failure compensates ONLY our own claim; if a
        //    fast worker callback already superseded the claim (e.g. Complete),
        //    compensation is ignored and Complete stays intact.
        let stored_fail = std::cell::RefCell::new(serde_json::to_string(&make_blob(None, None)).unwrap());
        let mut wanted_recorded = 0usize;
        let fail_outcome = super::eagerly_trigger_transcription_with_io(
            "video/mp4",
            None,
            false,
            || true,
            || {
                let mut upd = super::edge_transcript_metadata_update_now(TranscriptStatus::Processing);
                upd.now_epoch_secs = Some(now);
                upd.playback_admission = Some(PlaybackTranscriptAdmissionMode::EagerUpload);
                upd.dispatch_claim_id = Some("eager-fail-claim".to_string());
                let (res, obs) = crate::metadata::update_transcript_status_with_io_and_observed(
                    TranscriptStatus::Processing,
                    &upd,
                    &mut || Ok(Some((stored_fail.borrow().clone(), 1))),
                    &mut |json, _, _| {
                        *stored_fail.borrow_mut() = json.to_string();
                        Ok(true)
                    },
                )
                .unwrap()
                .unwrap();
                Ok((res, obs.transcript_dispatch_claim_id))
            },
            || Err(crate::error::BlossomError::Internal("backend unavailable".into())),
            |claimed| {
                let _ = crate::metadata::update_transcript_status_with_io_and_observed(
                    TranscriptStatus::Pending,
                    &super::eager_dispatch_failed_restore_update(now, claimed.to_string()),
                    &mut || Ok(Some((stored_fail.borrow().clone(), 2))),
                    &mut |json, _, _| {
                        *stored_fail.borrow_mut() = json.to_string();
                        Ok(true)
                    },
                )
                .unwrap();
            },
            || wanted_recorded += 1,
        );
        assert_eq!(
            fail_outcome,
            super::EagerTranscriptionOutcome::DispatchFailedCompensated
        );
        assert_eq!(wanted_recorded, 1);
        let blob_after_fail: BlobMetadata = serde_json::from_str(&stored_fail.borrow()).unwrap();
        assert_eq!(blob_after_fail.transcript_status, Some(TranscriptStatus::Pending));
        assert_eq!(blob_after_fail.transcript_dispatch_claim_id, None);

        // Racing worker Complete between claim and dispatch failure compensation:
        let stored_race = std::cell::RefCell::new(serde_json::to_string(&make_blob(None, None)).unwrap());
        let race_outcome = super::eagerly_trigger_transcription_with_io(
            "video/mp4",
            None,
            false,
            || true,
            || {
                let mut upd = super::edge_transcript_metadata_update_now(TranscriptStatus::Processing);
                upd.now_epoch_secs = Some(now);
                upd.playback_admission = Some(PlaybackTranscriptAdmissionMode::EagerUpload);
                upd.dispatch_claim_id = Some("eager-race-claim".to_string());
                let (res, obs) = crate::metadata::update_transcript_status_with_io_and_observed(
                    TranscriptStatus::Processing,
                    &upd,
                    &mut || Ok(Some((stored_race.borrow().clone(), 1))),
                    &mut |json, _, _| {
                        *stored_race.borrow_mut() = json.to_string();
                        Ok(true)
                    },
                )
                .unwrap()
                .unwrap();
                Ok((res, obs.transcript_dispatch_claim_id))
            },
            || {
                // Simulate a racing worker finishing before dispatch returns Err.
                let done_upd = TranscriptMetadataUpdate {
                    last_attempt_at: Some(now_ts.clone()),
                    generation: Some(900),
                    now_epoch_secs: Some(now),
                    ..TranscriptMetadataUpdate::default()
                };
                let _ = crate::metadata::update_transcript_status_with_io_and_observed(
                    TranscriptStatus::Complete,
                    &done_upd,
                    &mut || Ok(Some((stored_race.borrow().clone(), 2))),
                    &mut |json, _, _| {
                        *stored_race.borrow_mut() = json.to_string();
                        Ok(true)
                    },
                )
                .unwrap();
                Err(crate::error::BlossomError::Internal("socket closed".into()))
            },
            |claimed| {
                let _ = crate::metadata::update_transcript_status_with_io_and_observed(
                    TranscriptStatus::Pending,
                    &super::eager_dispatch_failed_restore_update(now, claimed.to_string()),
                    &mut || Ok(Some((stored_race.borrow().clone(), 3))),
                    &mut |_, _, _| panic!("fenced compensation must not overwrite racing Complete"),
                )
                .unwrap();
            },
            || {},
        );
        assert_eq!(
            race_outcome,
            super::EagerTranscriptionOutcome::DispatchFailedCompensated
        );
        let blob_after_race: BlobMetadata = serde_json::from_str(&stored_race.borrow()).unwrap();
        assert_eq!(blob_after_race.transcript_status, Some(TranscriptStatus::Complete));
        assert_eq!(blob_after_race.transcript_generation, Some(900));

        // 4. Jobless playback claim encountering `cooling_down` clears the edge
        //    claim with the real cooldown fence (no 900s strand) and becomes
        //    eligible again immediately after cooldown expires; meanwhile a
        //    genuine worker-owned Processing (dispatch_claim_id = None) is
        //    preserved against delayed `cooling_down`.
        let edge_claimed = BlobMetadata {
            transcript_status: Some(TranscriptStatus::Processing),
            transcript_last_attempt_at: Some(now_ts.clone()),
            transcript_dispatch_claim_id: Some("playback-cooldown-claim".to_string()),
            transcript_last_non_authoritative_generation: None,
            transcript_attempt_count: 1,
            ..make_blob(None, Some(300))
        };
        let stored_cd = std::cell::RefCell::new(serde_json::to_string(&edge_claimed).unwrap());
        let cd_update = TranscriptMetadataUpdate {
            error_code: Some("cooling_down".to_string()),
            error_message: Some("Transcript cooldown active after previous failure".to_string()),
            last_attempt_at: Some(now_ts.clone()),
            retry_after: Some(now + 14),
            terminal: Some(false),
            increment_attempt_count: false,
            generation: Some(305),
            require_generation_after_versioned: true,
            now_epoch_secs: Some(now + 1),
            webhook_claim_id: Some("playback-cooldown-claim".to_string()),
            ..TranscriptMetadataUpdate::default()
        };
        let (cd_outcome, after_cd) =
            crate::metadata::update_transcript_status_with_io_and_observed(
                TranscriptStatus::Failed,
                &cd_update,
                &mut || Ok(Some((stored_cd.borrow().clone(), 1))),
                &mut |json, _, _| {
                    *stored_cd.borrow_mut() = json.to_string();
                    Ok(true)
                },
            )
            .unwrap()
            .unwrap();
        assert_eq!(cd_outcome, StatusUpdateOutcome::Applied);
        assert_eq!(after_cd.transcript_status, Some(TranscriptStatus::Failed));
        assert_eq!(after_cd.transcript_retry_after, Some(now + 14));
        assert_eq!(after_cd.transcript_attempt_count, 1);
        assert_eq!(after_cd.transcript_generation, Some(300));
        assert_eq!(
            super::decide_transcript_fetch_action(
                after_cd.transcript_status,
                after_cd.transcript_last_attempt_at.as_deref(),
                after_cd.transcript_retry_after,
                after_cd.transcript_attempt_count,
                after_cd.transcript_terminal,
                now + 10,
            ),
            super::TranscriptFetchAction::Accepted {
                state: super::TranscriptPendingState::CoolingDown,
                retry_after_secs: 4,
            }
        );
        assert!(matches!(
            super::decide_transcript_fetch_action(
                after_cd.transcript_status,
                after_cd.transcript_last_attempt_at.as_deref(),
                after_cd.transcript_retry_after,
                after_cd.transcript_attempt_count,
                after_cd.transcript_terminal,
                now + 15,
            ),
            super::TranscriptFetchAction::Trigger { .. }
        ));

        // Genuine worker-owned Processing preserves against delayed cooling_down
        // even when the cooling_down webhook carries a newer pre-lock generation.
        let worker_owned = make_blob(Some(TranscriptStatus::Processing), Some(400));
        let stored_wo = std::cell::RefCell::new(serde_json::to_string(&worker_owned).unwrap());
        let mut cd_update_newer = cd_update.clone();
        cd_update_newer.generation = Some(405);
        let (wo_outcome, after_wo) =
            crate::metadata::update_transcript_status_with_io_and_observed(
                TranscriptStatus::Failed,
                &cd_update_newer,
                &mut || Ok(Some((stored_wo.borrow().clone(), 1))),
                &mut |json, _, _| {
                    *stored_wo.borrow_mut() = json.to_string();
                    Ok(true)
                },
            )
            .unwrap()
            .unwrap();
        assert!(matches!(
            wo_outcome,
            StatusUpdateOutcome::IgnoredNonAuthoritative { .. }
        ));
        assert_eq!(after_wo.transcript_status, Some(TranscriptStatus::Processing));
        assert_eq!(after_wo.transcript_generation, Some(400));
        assert_eq!(
            after_wo.transcript_last_non_authoritative_generation,
            Some(405)
        );

        // 5. Tracked ordinary & forced dispatches preserve an existing terminal
        //    Failed blob (including when terminal failure arrives between the
        //    initial read and a CAS retry), so neither dispatch failure
        //    compensation nor queue rejection can clear `transcript_terminal`.
        for mode in ["ordinary", "forced"] {
            let mut terminal_blob = make_blob(Some(TranscriptStatus::Failed), Some(600));
            terminal_blob.transcript_terminal = true;
            terminal_blob.transcript_error_code = Some("no_audio".to_string());
            terminal_blob.transcript_error_message = Some("No audio stream".to_string());
            terminal_blob.transcript_attempt_count = 1;
            let stored_term =
                std::cell::RefCell::new(serde_json::to_string(&terminal_blob).unwrap());
            let mut tracked_upd =
                super::edge_transcript_metadata_update_now(TranscriptStatus::Processing);
            tracked_upd.now_epoch_secs = Some(now + 10);
            tracked_upd.preserve_completed_status = true;
            tracked_upd.preserve_active_processing = true;
            tracked_upd.preserve_terminal_failed = true;
            let claim_id = format!("tracked-term-{mode}");
            tracked_upd.dispatch_claim_id = Some(claim_id.clone());

            let (adm_outcome, adm_obs) =
                crate::metadata::update_transcript_status_with_io_and_observed(
                    TranscriptStatus::Processing,
                    &tracked_upd,
                    &mut || Ok(Some((stored_term.borrow().clone(), 1))),
                    &mut |_, _, _| {
                        panic!("tracked {mode} admission must not mutate terminal Failed blob")
                    },
                )
                .unwrap()
                .unwrap();
            assert_eq!(adm_outcome, StatusUpdateOutcome::Applied);
            assert_eq!(adm_obs.transcript_status, Some(TranscriptStatus::Failed));
            assert!(adm_obs.transcript_terminal);
            assert_eq!(adm_obs.transcript_dispatch_claim_id, None);
            assert_eq!(adm_obs.transcript_error_code.as_deref(), Some("no_audio"));

            // Dispatch-failure compensation fenced to `claim_id` is a no-op
            // (and in production isn't even called because claimed_blob_id is None).
            let (comp_outcome, comp_obs) =
                crate::metadata::update_transcript_status_with_io_and_observed(
                    TranscriptStatus::Failed,
                    &super::playback_dispatch_failed_restore_update(now + 10, claim_id),
                    &mut || Ok(Some((stored_term.borrow().clone(), 1))),
                    &mut |_, _, _| {
                        panic!("compensation must not overwrite preserved terminal Failed blob")
                    },
                )
                .unwrap()
                .unwrap();
            assert!(matches!(
                comp_outcome,
                StatusUpdateOutcome::IgnoredNonAuthoritative { .. }
            ));
            assert!(comp_obs.transcript_terminal);
            assert_eq!(comp_obs.transcript_error_code.as_deref(), Some("no_audio"));

            // Queue rejection also leaves the terminal Failed blob intact.
            let qf_upd = TranscriptMetadataUpdate {
                error_code: Some("transcription_queue_full".to_string()),
                error_message: Some("queue full".to_string()),
                retry_after: Some(now + 15),
                terminal: Some(false),
                generation: Some(605),
                now_epoch_secs: Some(now + 10),
                ..TranscriptMetadataUpdate::default()
            };
            let (qf_outcome, qf_obs) =
                crate::metadata::update_transcript_status_with_io_and_observed(
                    TranscriptStatus::Failed,
                    &qf_upd,
                    &mut || Ok(Some((stored_term.borrow().clone(), 1))),
                    &mut |json, _, _| {
                        *stored_term.borrow_mut() = json.to_string();
                        Ok(true)
                    },
                )
                .unwrap()
                .unwrap();
            assert!(matches!(
                qf_outcome,
                StatusUpdateOutcome::IgnoredNonAuthoritative { .. }
            ));
            assert!(qf_obs.transcript_terminal);
            assert_eq!(qf_obs.transcript_generation, Some(600));
            assert_eq!(
                qf_obs.transcript_last_non_authoritative_generation,
                Some(605)
            );
        }

        // 6. Admin backfill revalidates eligibility inside KV CAS and only
        //    dispatches when our exact claim_id commits. Concurrent Complete,
        //    Processing, active cooldown, and CAS errors never downgrade or
        //    dispatch; explicit force/reset overrides still work.
        let run_backfill = |live_blob: &BlobMetadata, force: bool, reset_proc: bool| {
            let stored = std::cell::RefCell::new(serde_json::to_string(live_blob).unwrap());
            let claim_id = "admin-bf-claim";
            let mut dispatched = 0usize;
            let outcome = super::admin_backfill_claim_and_dispatch_with_io(
                claim_id,
                || true,
                |_| {
                    let mut upd =
                        super::edge_transcript_metadata_update_now(TranscriptStatus::Processing);
                    upd.now_epoch_secs = Some(now + 10);
                    upd.playback_admission = Some(PlaybackTranscriptAdmissionMode::AdminBackfill {
                        force_retranscribe: force,
                        reset_processing: reset_proc,
                    });
                    upd.dispatch_claim_id = Some(claim_id.to_string());
                    Ok(
                        crate::metadata::update_transcript_status_with_io_and_observed(
                            TranscriptStatus::Processing,
                            &upd,
                            &mut || Ok(Some((stored.borrow().clone(), 1))),
                            &mut |json, _, _| {
                                *stored.borrow_mut() = json.to_string();
                                Ok(true)
                            },
                        )
                        .unwrap()
                        .unwrap(),
                    )
                },
                || {
                    dispatched += 1;
                    Ok(())
                },
                |_, _| panic!("dispatch succeeded"),
            );
            let final_blob: BlobMetadata = serde_json::from_str(&stored.borrow()).unwrap();
            (outcome, dispatched, final_blob)
        };

        let (out_complete, disp_complete, blob_complete) =
            run_backfill(&make_blob(Some(TranscriptStatus::Complete), Some(700)), false, false);
        assert_eq!(out_complete, super::AdminBackfillDispatchOutcome::SkippedComplete);
        assert_eq!(disp_complete, 0);
        assert_eq!(blob_complete.transcript_status, Some(TranscriptStatus::Complete));

        let (out_proc, disp_proc, blob_proc) =
            run_backfill(&make_blob(Some(TranscriptStatus::Processing), Some(701)), false, false);
        assert_eq!(out_proc, super::AdminBackfillDispatchOutcome::SkippedProcessing);
        assert_eq!(disp_proc, 0);
        assert_eq!(blob_proc.transcript_status, Some(TranscriptStatus::Processing));

        let mut cd_blob = make_blob(Some(TranscriptStatus::Failed), Some(702));
        cd_blob.transcript_retry_after = Some(now + 60);
        let (out_cd, disp_cd, blob_cd) = run_backfill(&cd_blob, false, false);
        assert_eq!(out_cd, super::AdminBackfillDispatchOutcome::SkippedCooldown);
        assert_eq!(disp_cd, 0);
        assert_eq!(blob_cd.transcript_retry_after, Some(now + 60));

        // Explicit force_retranscribe overrides both Complete and cooldown,
        // and queue rejection (`transcription_queue_full` emitted via
        // `verify_existing_vtt = true` even when primary VTT already exists)
        // recovers the admin edge claim cleanly without a 900s strand, while a
        // concurrent worker-owned Processing (dispatch_claim_id = None) stays
        // protected against delayed queue_full.
        let (out_force, disp_force, blob_force) = run_backfill(&cd_blob, true, false);
        assert_eq!(out_force, super::AdminBackfillDispatchOutcome::Triggered);
        assert_eq!(disp_force, 1);
        assert_eq!(blob_force.transcript_status, Some(TranscriptStatus::Processing));
        assert_eq!(
            blob_force.transcript_dispatch_claim_id.as_deref(),
            Some("admin-bf-claim")
        );
        let stored_force = std::cell::RefCell::new(serde_json::to_string(&blob_force).unwrap());
        let qf_admin = TranscriptMetadataUpdate {
            error_code: Some("transcription_queue_full".to_string()),
            error_message: Some("queue full".to_string()),
            last_attempt_at: Some(now_ts.clone()),
            retry_after: Some(now + 15),
            terminal: Some(false),
            generation: Some(710),
            now_epoch_secs: Some(now + 10),
            webhook_claim_id: Some("admin-bf-claim".to_string()),
            ..TranscriptMetadataUpdate::default()
        };
        let (qf_admin_out, after_qf_admin) =
            crate::metadata::update_transcript_status_with_io_and_observed(
                TranscriptStatus::Failed,
                &qf_admin,
                &mut || Ok(Some((stored_force.borrow().clone(), 2))),
                &mut |json, _, _| {
                    *stored_force.borrow_mut() = json.to_string();
                    Ok(true)
                },
            )
            .unwrap()
            .unwrap();
        assert_eq!(qf_admin_out, StatusUpdateOutcome::Applied);
        assert_eq!(after_qf_admin.transcript_status, Some(TranscriptStatus::Failed));
        assert_eq!(after_qf_admin.transcript_retry_after, Some(now + 15));

        // Preflight failure never claims or dispatches.
        let out_preflight = super::admin_backfill_claim_and_dispatch_with_io(
            "admin-bf-preflight",
            || false,
            |_| panic!("must not claim Processing when preflight fails"),
            || panic!("must not dispatch when preflight fails"),
            |_, _| panic!("must not compensate when preflight fails"),
        );
        assert_eq!(out_preflight, super::AdminBackfillDispatchOutcome::Error);

        // Definite claim failure (not an uncertain KV store error) never
        // dispatches or compensates.
        let mut cas_err_dispatched = 0usize;
        let out_err = super::admin_backfill_claim_and_dispatch_with_io(
            "admin-bf-err",
            || true,
            |_| Err(crate::error::BlossomError::MetadataError("kv error".into())),
            || {
                cas_err_dispatched += 1;
                Ok(())
            },
            |_, _| panic!("should not compensate on definite non-write claim failure"),
        );
        assert_eq!(out_err, super::AdminBackfillDispatchOutcome::Error);
        assert_eq!(cas_err_dispatched, 0);

        // 7. Eager upload preflight failure skips claiming Processing (lifting
        //    compiler exemption via record_wanted instead of stranding an
        //    unrecoverable claim), and production upload clean-reset permission
        //    only authorizes reset when observed_status == Some(Failed).
        let mut wanted_on_preflight = 0usize;
        let preflight_out = super::eagerly_trigger_transcription_with_io(
            "video/mp4",
            None,
            false,
            || false,
            || panic!("must not claim Processing when eager preflight fails"),
            || panic!("must not dispatch when eager preflight fails"),
            |_| panic!("must not compensate when eager preflight fails"),
            || wanted_on_preflight += 1,
        );
        assert_eq!(preflight_out, super::EagerTranscriptionOutcome::SkippedPreflight);
        assert_eq!(wanted_on_preflight, 1);

        assert!(!super::upload_clean_transcript_reset_permission(None, true));
        assert!(!super::upload_clean_transcript_reset_permission(
            Some(TranscriptStatus::Pending),
            true
        ));
        assert!(!super::upload_clean_transcript_reset_permission(
            Some(TranscriptStatus::Failed),
            false
        ));
        assert!(super::upload_clean_transcript_reset_permission(
            Some(TranscriptStatus::Failed),
            true
        ));
    }

    #[test]
    fn resolve_transcoder_origin_switches_only_on_exact_true() {
        assert_eq!(
            resolve_transcoder_origin(Some("true")),
            (
                HETZNER_TRANSCODE_ADMISSION_HOST,
                HETZNER_TRANSCODE_ADMISSION_BACKEND,
            )
        );
        assert_eq!(
            resolve_transcoder_origin(Some(" true ")),
            (
                HETZNER_TRANSCODE_ADMISSION_HOST,
                HETZNER_TRANSCODE_ADMISSION_BACKEND,
            )
        );
        for fallback in [None, Some(""), Some("false"), Some("1"), Some("TRUE")] {
            assert_eq!(
                resolve_transcoder_origin(fallback),
                (CLOUD_RUN_TRANSCODER_HOST, TRANSCODER_BACKEND),
                "unexpected origin for {fallback:?}"
            );
        }
    }

    #[test]
    fn admin_session_regeneration_and_backfill_backend_budget_are_enforced() {
        // 1. Dashboard regeneration must call `/admin/api/subtitles/jobs` so
        //    `/admin`-scoped OAuth session cookies authorize forced regeneration
        //    without widening cookie scope, while anonymous public force
        //    requests on `/v1/subtitles/jobs` remain rejected with 403.
        let dashboard_src = include_str!("admin.rs");
        assert!(
            dashboard_src.contains("fetch('/admin/api/subtitles/jobs'"),
            "admin dashboard Regenerate Transcript must target /admin/api/subtitles/jobs"
        );
        let blob = crate::blossom::BlobMetadata {
            archive_storage: None,
            verified_gcs_generation: None,
            video_encoding_allowed: true,
            sha256: "f".repeat(64),
            size: 1024,
            mime_type: "video/mp4".to_string(),
            dim: None,
            uploaded: "2027-01-15T08:00:00Z".to_string(),
            owner: "a".repeat(64),
            status: crate::blossom::BlobStatus::Active,
            owner_private: false,
            quarantine_hold_ids: Vec::new(),
            thumbnail: None,
            moderation: None,
            transcode_status: None,
            transcode_error_code: None,
            transcode_error_message: None,
            transcode_last_attempt_at: None,
            transcode_retry_after: None,
            transcode_attempt_count: 0,
            transcode_terminal: false,
            transcode_generation: None,
            transcript_status: Some(TranscriptStatus::Complete),
            transcript_error_code: None,
            transcript_error_message: None,
            transcript_last_attempt_at: None,
            transcript_retry_after: None,
            transcript_attempt_count: 0,
            transcript_terminal: false,
            transcript_generation: Some(10),
            transcript_dispatch_claim_id: None,
            transcript_compensated_claim_id: None,
            transcript_last_non_authoritative_generation: None,
        };
        // Verified session-authenticated admin (`is_admin = true`, no Bearer /
        // Nostr Authorization header) is authorized for forced regeneration.
        assert!(
            super::authorize_create_subtitle_job_request(
                &blob,
                None,
                None,
                true,
                true,
                1_800_000_000,
            )
            .is_ok(),
            "session-authenticated admin must be authorized for forced regeneration without Authorization header"
        );
        // Anonymous public force request (`is_admin = false`, no header) fails closed with 403.
        let anon_err = super::authorize_create_subtitle_job_request(
            &blob,
            None,
            None,
            false,
            true,
            1_800_000_000,
        )
        .expect_err("anonymous public force request must be rejected");
        assert!(
            matches!(anon_err, crate::error::BlossomError::Forbidden(_)),
            "anonymous public force request must return Forbidden (403), got {anon_err:?}"
        );

        // 2. Admin backfill combined backend-request budget (32 total ceiling,
        //    3 reserved per candidate = 1 origin read + 1 dispatch + 1
        //    compensation origin read):
        //    Case A: Origin-enabled batch of 20 eligible candidates (`max_triggers = 20`)
        //    must stop BEFORE exceeding 32 backend requests (at 15 triggered = 30
        //    backend requests, leaving 2 reserved), advance recent-scope cursor
        //    to Some(15) for guaranteed forward progress even with
        //    reset_processing + force_retranscribe, and keep users-scope cursor
        //    at Some(0) while recently-dispatched (< 60s) Processing items are
        //    skipped on retry.
        let mut origin_used = 0usize;
        let mut dispatch_used = 0usize;
        let mut triggered = 0u32;
        let mut hit_limit = false;
        let mut stopped_idx = 0usize;
        let total_candidates = 20usize;
        for idx in 0..total_candidates {
            let Some(_claim_cap) = super::admin_backfill_claim_origin_cap(
                triggered,
                20,
                origin_used,
                dispatch_used,
            ) else {
                hit_limit = true;
                stopped_idx = idx;
                break;
            };
            // Each candidate uses 1 origin read + 1 dispatch request.
            origin_used += 1;
            dispatch_used += 1;
            triggered += 1;
        }
        assert!(hit_limit, "20-candidate origin-enabled batch must hit backend budget limit");
        assert_eq!(triggered, 15);
        assert_eq!(stopped_idx, 15);
        assert!(
            origin_used + dispatch_used <= super::ADMIN_BACKFILL_MAX_BACKEND_REQUESTS - 2,
            "must leave >= 2 backend requests reserved, used {}",
            origin_used + dispatch_used
        );
        // Recent-scope cursor advances strictly to 15 (no re-processing 0..15).
        let (has_more_recent, next_offset_recent) =
            super::backfill_batch_cursor_at(stopped_idx, total_candidates, total_candidates, hit_limit);
        assert!(has_more_recent);
        assert_eq!(next_offset_recent, Some(15));
        // Users-scope cursor preserves 0 when stopping mid-first-user, AND
        // recently-dispatched Processing (< 60s) is skipped even under
        // reset_processing + force_retranscribe so the resumed user makes
        // forward progress without re-admitting 0..15!
        let (has_more_users, next_offset_users) =
            super::backfill_batch_cursor_at(0, 1, 1, hit_limit);
        assert!(has_more_users);
        assert_eq!(next_offset_users, Some(0));
        let mut just_dispatched = blob.clone();
        just_dispatched.transcript_status = Some(TranscriptStatus::Processing);
        just_dispatched.transcript_last_attempt_at = Some("2027-01-15T08:00:00Z".to_string());
        just_dispatched.transcript_dispatch_claim_id = Some("bf-prev-batch".to_string());
        assert!(crate::metadata::is_recently_dispatched_processing(
            &just_dispatched,
            1_800_000_005,
        ));
        assert!(!crate::metadata::is_recently_dispatched_processing(
            &just_dispatched,
            1_800_000_065,
        ));
        let jd_json = serde_json::to_string(&Some(just_dispatched.clone())).unwrap();
        let mut reset_and_force_upd =
            super::edge_transcript_metadata_update_now(TranscriptStatus::Processing);
        reset_and_force_upd.now_epoch_secs = Some(1_800_000_005);
        reset_and_force_upd.playback_admission =
            Some(crate::metadata::PlaybackTranscriptAdmissionMode::AdminBackfill {
                force_retranscribe: true,
                reset_processing: true,
            });
        reset_and_force_upd.dispatch_claim_id = Some("bf-resumed-batch".to_string());
        let (jd_out, _) = crate::metadata::update_transcript_status_with_io_and_observed(
            TranscriptStatus::Processing,
            &reset_and_force_upd,
            &mut || Ok(Some((jd_json.clone(), 1))),
            &mut |_, _, _| {
                panic!("recently dispatched (<60s) Processing must not be re-admitted by reset_processing")
            },
        )
        .unwrap()
        .unwrap();
        assert!(matches!(
            jd_out,
            crate::metadata::StatusUpdateOutcome::IgnoredNonAuthoritative { .. }
        ));
        // Once >= 60s old (genuinely stuck), reset_processing DOES re-admit it.
        reset_and_force_upd.now_epoch_secs = Some(1_800_000_065);
        let (stuck_out, _) = crate::metadata::update_transcript_status_with_io_and_observed(
            TranscriptStatus::Processing,
            &reset_and_force_upd,
            &mut || Ok(Some((jd_json.clone(), 1))),
            &mut |_, _, _| Ok(true),
        )
        .unwrap()
        .unwrap();
        assert_eq!(stuck_out, crate::metadata::StatusUpdateOutcome::Applied);

        //    Case B: Real multi-batch users-scope forced backfill where an
        //    earlier dispatched hash transitions back to `Complete` between
        //    batches (simulating fast worker completion on a cached VTT). The
        //    intra-user `hash_offset` cursor resumes at the first undispatched
        //    hash instead of looping on hash 0 indefinitely.
        let users = vec!["pubkey-user-0".to_string()];
        let h0 = "a".repeat(64);
        let h1 = "b".repeat(64);
        let h2 = "c".repeat(64);
        let user_hashes = vec![h0.clone(), h1.clone(), h2.clone()];
        let make_complete_blob = |sha: &str, gen: u64| {
            let mut b = blob.clone();
            b.sha256 = sha.to_string();
            b.transcript_status = Some(TranscriptStatus::Complete);
            b.transcript_generation = Some(gen);
            b
        };
        let user_blobs = std::cell::RefCell::new(std::collections::HashMap::from([
            (h0.clone(), make_complete_blob(&h0, 100)),
            (h1.clone(), make_complete_blob(&h1, 200)),
            (h2.clone(), make_complete_blob(&h2, 300)),
        ]));
        let mut dispatched_order = Vec::<String>::new();
        let mut cur_offset = 0usize;
        let mut cur_hash_offset = 0usize;
        for batch_num in 0..3usize {
            let mut batch_triggered = 0u32;
            let (has_more, next_offset, next_hash_offset, batch_hit_limit) =
                super::run_admin_backfill_users_batch(
                    &users[cur_offset..],
                    cur_offset,
                    cur_hash_offset,
                    users.len(),
                    users.len(),
                    |_| user_hashes.clone(),
                    |hash| {
                        if batch_triggered >= 1 {
                            return true;
                        }
                        let current = user_blobs.borrow().get(hash).unwrap().clone();
                        let claim_id = format!("users-batch-{batch_num}-{hash}");
                        let mut upd = super::edge_transcript_metadata_update_now(
                            TranscriptStatus::Processing,
                        );
                        upd.now_epoch_secs = Some(1_800_000_010 + batch_num as u64);
                        upd.playback_admission =
                            Some(crate::metadata::PlaybackTranscriptAdmissionMode::AdminBackfill {
                                force_retranscribe: true,
                                reset_processing: true,
                            });
                        upd.dispatch_claim_id = Some(claim_id.clone());
                        let stored =
                            std::cell::RefCell::new(serde_json::to_string(&current).unwrap());
                        let out = super::admin_backfill_claim_and_dispatch_with_io(
                            &claim_id,
                            || true,
                            |_| {
                                Ok(
                                    crate::metadata::update_transcript_status_with_io_and_observed(
                                        TranscriptStatus::Processing,
                                        &upd,
                                        &mut || Ok(Some((stored.borrow().clone(), 1))),
                                        &mut |json, _, _| {
                                            *stored.borrow_mut() = json.to_string();
                                            Ok(true)
                                        },
                                    )
                                    .unwrap()
                                    .unwrap(),
                                )
                            },
                            || {
                                dispatched_order.push(hash.to_string());
                                Ok(())
                            },
                            |_, _| panic!("dispatch succeeded"),
                        );
                        assert_eq!(out, super::AdminBackfillDispatchOutcome::Triggered);
                        // Simulate worker finding cached VTT and returning the
                        // blob to `Complete` BEFORE the next batch runs.
                        let mut completed: crate::blossom::BlobMetadata =
                            serde_json::from_str(&stored.borrow()).unwrap();
                        completed.transcript_status = Some(TranscriptStatus::Complete);
                        completed.transcript_dispatch_claim_id = None;
                        completed.transcript_generation = Some(500 + batch_num as u64);
                        user_blobs.borrow_mut().insert(hash.to_string(), completed);
                        batch_triggered += 1;
                        false
                    },
                );
            match batch_num {
                0 => {
                    assert!(batch_hit_limit);
                    assert!(has_more);
                    assert_eq!(next_offset, Some(0));
                    assert_eq!(next_hash_offset, Some(1));
                }
                1 => {
                    assert!(batch_hit_limit);
                    assert!(has_more);
                    assert_eq!(next_offset, Some(0));
                    assert_eq!(next_hash_offset, Some(2));
                }
                2 => {
                    assert!(!batch_hit_limit);
                    assert!(!has_more);
                    assert_eq!(next_offset, None);
                    assert_eq!(next_hash_offset, None);
                }
                _ => unreachable!(),
            }
            if let Some(next_u) = next_offset {
                cur_offset = next_u;
                cur_hash_offset = next_hash_offset.unwrap_or(0);
            }
        }
        assert_eq!(
            dispatched_order,
            vec![h0.clone(), h1.clone(), h2.clone()],
            "forced users-scope backfill must dispatch each hash once without repeating fast-completing earlier hashes"
        );

        //    Case C: Real CAS conflicts during compensation hitting the scoped
        //    origin cap (32-backend-request ceiling):
        //    1. Batch 1 reaches 28/32 backend requests (14 prior candidates),
        //       claims candidate 15 (29/32), fails dispatch synchronously
        //       (30/32), and runs compensation capped by
        //       `admin_backfill_compensation_origin_cap` (2 origin reads left).
        //    2. Two concurrent unrelated metadata updates cause CAS conflicts
        //       on both remaining origin reads; the 3rd lookup is refused by
        //       `kv_origin::scope_request_cap(2)` so total backend requests
        //       stay strictly <= 32.
        //    3. `admin_backfill_claim_and_dispatch_with_io` returns
        //       `ErrorNeedsCompensationRecovery { claim_id }` while the
        //       undispatched `Processing(claim_id)` claim remains in KV.
        //    4. Batch 2 starts with a fresh 32-request budget, runs
        //       `admin_backfill_recover_pending_claim_with_io` using exact
        //       `claim_id`, relinquishes `Processing(claim_id)` -> `Pending`
        //       (clearing `transcript_dispatch_claim_id` without imposing a 5s
        //       cooldown), and allows immediate re-claim & dispatch on that
        //       exact hash.
        //    5. If a concurrent worker already completed the blob before Batch
        //       2 runs startup recovery, exact-claim-ID recovery is a safe
        //       zero-write no-op that preserves `Complete`.
        crate::kv_origin::reset_request_count();
        let target_hash = "d".repeat(64);
        let mut target_blob = blob.clone();
        target_blob.sha256 = target_hash.clone();
        target_blob.transcript_status = Some(TranscriptStatus::Pending);
        let kv_state = std::rc::Rc::new(std::cell::RefCell::new((
            serde_json::to_string(&target_blob).unwrap(),
            10u64,
        )));
        let dispatch_used = std::cell::Cell::new(0usize);

        // Simulate 14 earlier clean candidates (14 origin reads + 14 dispatches = 28).
        crate::kv_origin::test_origin::with_lookup(
            Box::new(|_| {
                Ok(Some(blossom_core::kv_origin::OriginEntry {
                    body: b"{}".to_vec(),
                    generation: 1,
                }))
            }),
            || {
                for _ in 0..14 {
                    crate::kv_origin::lookup("blob:prior").unwrap();
                    dispatch_used.set(dispatch_used.get() + 1);
                }
            },
        );
        assert_eq!(crate::kv_origin::request_count() + dispatch_used.get(), 28);

        let claim_cap = super::admin_backfill_claim_origin_cap(
            14,
            20,
            crate::kv_origin::request_count(),
            dispatch_used.get(),
        )
        .expect("4 remaining backend requests must admit candidate 15");
        assert_eq!(claim_cap, 1);

        let stranded_claim_id = "disp_1800000200000_0_15_0000000000000015";
        let now_case_c = 1_800_000_200u64;
        let comp_conflicts_left = std::cell::Cell::new(2usize);
        let kv_state_ref = std::rc::Rc::clone(&kv_state);
        let outcome_batch1 = crate::kv_origin::test_origin::with_lookup(
            Box::new(move |_| {
                let (body, gen) = kv_state_ref.borrow().clone();
                Ok(Some(blossom_core::kv_origin::OriginEntry {
                    body: body.into_bytes(),
                    generation: gen,
                }))
            }),
            || {
                super::admin_backfill_claim_and_dispatch_with_io(
                    stranded_claim_id,
                    || true,
                    |_| {
                        let _cap = crate::kv_origin::scope_request_cap(claim_cap);
                        let mut upd = super::edge_transcript_metadata_update_now(
                            TranscriptStatus::Processing,
                        );
                        upd.now_epoch_secs = Some(now_case_c);
                        upd.playback_admission = Some(
                            crate::metadata::PlaybackTranscriptAdmissionMode::AdminBackfill {
                                force_retranscribe: false,
                                reset_processing: false,
                            },
                        );
                        upd.dispatch_claim_id = Some(stranded_claim_id.to_string());
                        let (outcome, observed) =
                            crate::metadata::update_transcript_status_with_io_and_observed(
                                TranscriptStatus::Processing,
                                &upd,
                                &mut || {
                                    let entry = crate::kv_origin::lookup(&target_hash)
                                        .map_err(|e| e.to_string())?
                                        .flatten()
                                        .unwrap();
                                    Ok(Some((
                                        String::from_utf8(entry.body).unwrap(),
                                        entry.generation,
                                    )))
                                },
                                &mut |json, expected_gen, _| {
                                    let mut state = kv_state.borrow_mut();
                                    if expected_gen != Some(state.1) {
                                        return Ok(false);
                                    }
                                    state.0 = json;
                                    state.1 += 1;
                                    Ok(true)
                                },
                            )
                            .map_err(crate::error::BlossomError::MetadataError)?
                            .unwrap();
                        Ok((outcome, observed))
                    },
                    || {
                        dispatch_used.set(dispatch_used.get() + 1);
                        Err(crate::error::BlossomError::Internal(
                            "simulated synchronous dispatch failure".into(),
                        ))
                    },
                    |claimed, uncertain_claim_write| {
                        let comp_cap = super::admin_backfill_compensation_origin_cap(
                            crate::kv_origin::request_count(),
                            dispatch_used.get(),
                        );
                        assert_eq!(comp_cap, 2);
                        let _comp_cap = crate::kv_origin::scope_request_cap(comp_cap);
                        let restore = super::playback_dispatch_failed_restore_update(
                            now_case_c,
                            claimed.to_string(),
                        );
                        let pre_claim_fp =
                            crate::metadata::PreClaimRecoveryFingerprint::from_metadata(&target_blob);
                        crate::metadata::recover_transcript_claim_with_io(
                            TranscriptStatus::Failed,
                            &restore,
                            Some(&pre_claim_fp),
                            uncertain_claim_write,
                            || {
                                let entry = crate::kv_origin::lookup(&target_hash)
                                    .map_err(|e| e.to_string())?
                                    .flatten()
                                    .unwrap();
                                Ok((
                                    crate::metadata::RecoveryReadSource::Origin,
                                    Some((
                                        String::from_utf8(entry.body).unwrap(),
                                        entry.generation,
                                    )),
                                ))
                            },
                            |json, expected_gen, _| {
                                let mut state = kv_state.borrow_mut();
                                if comp_conflicts_left.get() > 0 {
                                    // Unrelated concurrent metadata write
                                    // bumps generation without clearing our
                                    // Processing claim.
                                    comp_conflicts_left.set(comp_conflicts_left.get() - 1);
                                    state.1 += 1;
                                    return Ok(false);
                                }
                                if expected_gen != Some(state.1) {
                                    return Ok(false);
                                }
                                state.0 = json;
                                state.1 += 1;
                                Ok(true)
                            },
                            |_| {},
                        )
                        .map_err(crate::error::BlossomError::MetadataError)
                    },
                )
            },
        );
        assert_eq!(
            outcome_batch1,
            super::AdminBackfillDispatchOutcome::ErrorNeedsCompensationRecovery {
                claim_id: stranded_claim_id.to_string(),
            }
        );
        assert_eq!(
            crate::kv_origin::request_count() + dispatch_used.get(),
            super::ADMIN_BACKFILL_MAX_BACKEND_REQUESTS,
            "budget-exhausted compensation must never exceed 32 backend requests"
        );
        assert_eq!(crate::kv_origin::budget_exhaustion_count(), 1);
        let stranded_blob: crate::blossom::BlobMetadata =
            serde_json::from_str(&kv_state.borrow().0).unwrap();
        assert_eq!(stranded_blob.transcript_status, Some(TranscriptStatus::Processing));
        assert_eq!(
            stranded_blob.transcript_dispatch_claim_id.as_deref(),
            Some(stranded_claim_id)
        );

        // Batch 2a: If KV origin returns HTTP 404 (read-after-write lag) and
        // edge KV still returns a stale pre-claim `Pending` snapshot, startup
        // recovery MUST return `StillPending` (preserving the recovery token
        // rather than discarding it).
        crate::kv_origin::reset_request_count();
        let stale_pending_json = serde_json::to_string(&target_blob).unwrap();
        let stale_origin_404_recovery = super::admin_backfill_recover_pending_claim_with_io(|| {
            let restore = super::admin_backfill_startup_recovery_restore_update(
                now_case_c + 1,
                stranded_claim_id.to_string(),
            );
            crate::metadata::recover_transcript_claim_with_io(
                TranscriptStatus::Pending,
                &restore,
                None,
                None,
                || {
                    Ok((
                        crate::metadata::RecoveryReadSource::EdgeAfterOriginNotFound,
                        Some((stale_pending_json.clone(), 10)),
                    ))
                },
                |_, _, _| panic!("stale pre-claim Pending must not trigger write"),
                |_| {},
            )
            .map_err(crate::error::BlossomError::MetadataError)
        });
        assert!(
            matches!(
                stale_origin_404_recovery,
                super::AdminBackfillRecoveryOutcome::StillPending
            ),
            "origin 404 + stale pre-claim edge snapshot must remain StillPending"
        );

        // Origin 404 + missing edge key (no explicit `"null"` erasure fence)
        // must ALSO stay `StillPending` rather than assuming erasure.
        let inconclusive_missing_recovery =
            super::admin_backfill_recover_pending_claim_with_io(|| {
                let restore = super::admin_backfill_startup_recovery_restore_update(
                    now_case_c + 1,
                    stranded_claim_id.to_string(),
                );
                crate::metadata::recover_transcript_claim_with_io(
                    TranscriptStatus::Pending,
                    &restore,
                    None,
                    None,
                    || {
                        Ok((
                            crate::metadata::RecoveryReadSource::EdgeAfterOriginNotFound,
                            None,
                        ))
                    },
                    |_, _, _| panic!("missing key must not trigger write"),
                    |_| {},
                )
                .map_err(crate::error::BlossomError::MetadataError)
            });
        assert!(
            matches!(
                inconclusive_missing_recovery,
                super::AdminBackfillRecoveryOutcome::StillPending
            ),
            "origin 404 without explicit null erasure fence must stay StillPending"
        );

        // Batch 2b: Once the live `Processing(claim_id)` claim becomes visible,
        // startup recovery relinquishes it to `Pending` via generation-checked
        // CAS (clearing `transcript_dispatch_claim_id` without a 5s cooldown).
        crate::kv_origin::reset_request_count();
        let recovery_out = super::admin_backfill_recover_pending_claim_with_io(|| {
            let restore = super::admin_backfill_startup_recovery_restore_update(
                now_case_c + 2,
                stranded_claim_id.to_string(),
            );
            crate::metadata::recover_transcript_claim_with_io(
                TranscriptStatus::Pending,
                &restore,
                None,
                None,
                || {
                    let s = kv_state.borrow();
                    Ok((
                        crate::metadata::RecoveryReadSource::Origin,
                        Some((s.0.clone(), s.1)),
                    ))
                },
                |json, expected_gen, _| {
                    let mut state = kv_state.borrow_mut();
                    if expected_gen != Some(state.1) {
                        return Ok(false);
                    }
                    state.0 = json;
                    state.1 += 1;
                    Ok(true)
                },
                |_| {},
            )
            .map_err(crate::error::BlossomError::MetadataError)
        });
        let recovered_meta = match recovery_out {
            super::AdminBackfillRecoveryOutcome::Recovered(meta) => meta,
            other => {
                panic!(
                    "startup recovery with fresh budget must relinquish stranded claim, got {other:?}"
                )
            }
        };
        assert_eq!(recovered_meta.transcript_status, Some(TranscriptStatus::Pending));
        assert_eq!(recovered_meta.transcript_dispatch_claim_id, None);
        assert_eq!(recovered_meta.transcript_retry_after, None);

        // Explicit JSON `"null"` erasure fence clears recovery cleanly without
        // recreating metadata so erased targets never cause an infinite loop.
        let mut erase_writes = 0usize;
        let erased_recovery = super::admin_backfill_recover_pending_claim_with_io(|| {
            let restore = super::admin_backfill_startup_recovery_restore_update(
                now_case_c + 2,
                stranded_claim_id.to_string(),
            );
            crate::metadata::recover_transcript_claim_with_io(
                TranscriptStatus::Pending,
                &restore,
                None,
                None,
                || {
                    Ok((
                        crate::metadata::RecoveryReadSource::Origin,
                        Some(("null".to_string(), 99)),
                    ))
                },
                |_, _, _| {
                    erase_writes += 1;
                    Ok(true)
                },
                |_| {},
            )
            .map_err(crate::error::BlossomError::MetadataError)
        });
        assert!(
            matches!(erased_recovery, super::AdminBackfillRecoveryOutcome::Erased),
            "authoritative JSON null erasure fence must clear recovery as Erased"
        );
        assert_eq!(erase_writes, 0, "erased target must never recreate metadata");

        // If startup recovery itself errors transiently, it returns StillPending
        // so the caller retains (recover_hash, recover_claim_id) and cursor.
        let failed_recovery = super::admin_backfill_recover_pending_claim_with_io(|| {
            Err(crate::error::BlossomError::MetadataError("transient".into()))
        });
        assert!(matches!(
            failed_recovery,
            super::AdminBackfillRecoveryOutcome::StillPending
        ));

        // If a concurrent worker already completed the blob before Batch 2 ran
        // startup recovery, authoritative origin proves supersession with zero
        // writes and preserves `Complete`.
        let mut concurrent_complete = recovered_meta.clone();
        concurrent_complete.transcript_status = Some(TranscriptStatus::Complete);
        let post_claim_gen = ((now_case_c + 3) * 1000) * 10 + 1;
        concurrent_complete.transcript_generation = Some(post_claim_gen);
        let complete_json = serde_json::to_string(&concurrent_complete).unwrap();
        let noop_recovery = super::admin_backfill_recover_pending_claim_with_io(|| {
            let restore = super::admin_backfill_startup_recovery_restore_update(
                now_case_c + 3,
                stranded_claim_id.to_string(),
            );
            crate::metadata::recover_transcript_claim_with_io(
                TranscriptStatus::Pending,
                &restore,
                None,
                None,
                || {
                    Ok((
                        crate::metadata::RecoveryReadSource::Origin,
                        Some((complete_json.clone(), 50)),
                    ))
                },
                |_, _, _| panic!("exact-claim-ID recovery must never overwrite Complete"),
                |_| {},
            )
            .map_err(crate::error::BlossomError::MetadataError)
        });
        match noop_recovery {
            super::AdminBackfillRecoveryOutcome::Recovered(obs) => {
                assert_eq!(obs.transcript_status, Some(TranscriptStatus::Complete));
                assert_eq!(obs.transcript_generation, Some(post_claim_gen));
            }
            other => {
                panic!("completed blob must clear recovery as Recovered, got {other:?}")
            }
        }

        // Case D: Immediate compensation AND startup recovery on an expired
        // `Processing(old-claim)` reclaimed via `reset_processing=true`:
        // returning a stale pre-claim snapshot with a production-encoded older
        // generation (`timestamp_ms * 10 + seq`, e.g. `18000000000000`) OR a
        // same-second pre-claim attempt (`last_attempt_at == claim_secs`) MUST
        // preserve the recovery token across ALL three read sources (origin
        // 404 edge fallback, stale successful origin read, and persistent
        // edge-only lag).
        let mut stale_expired_processing = target_blob.clone();
        stale_expired_processing.transcript_status = Some(TranscriptStatus::Processing);
        stale_expired_processing.transcript_generation = Some(18_000_000_000_000);
        stale_expired_processing.transcript_last_attempt_at =
            Some("2027-01-15T08:00:00Z".to_string());
        stale_expired_processing.transcript_dispatch_claim_id =
            Some("disp_1800000000000_0_1_0000000000000001".to_string());
        let stale_old_proc_json = serde_json::to_string(&stale_expired_processing).unwrap();
        let stale_old_proc_fp =
            crate::metadata::PreClaimRecoveryFingerprint::from_metadata(&stale_expired_processing);

        let mut same_second_pre_claim = target_blob.clone();
        same_second_pre_claim.transcript_status = Some(TranscriptStatus::Failed);
        same_second_pre_claim.transcript_generation = Some(18_000_002_001_001);
        same_second_pre_claim.transcript_last_attempt_at =
            Some(crate::admin_sweep::format_unix_seconds_iso(now_case_c));
        same_second_pre_claim.transcript_dispatch_claim_id = None;
        let same_second_pre_claim_json = serde_json::to_string(&same_second_pre_claim).unwrap();

        let new_reclaim_id = "disp_1800000200500_0_2_0000000000000002";
        for source in [
            crate::metadata::RecoveryReadSource::EdgeAfterOriginNotFound,
            crate::metadata::RecoveryReadSource::Origin,
            crate::metadata::RecoveryReadSource::EdgeOnly,
        ] {
            let reclaimed_store = std::cell::RefCell::new(stale_old_proc_json.clone());
            let reclaim_out = super::admin_backfill_claim_and_dispatch_with_io(
                new_reclaim_id,
                || true,
                |_| {
                    let mut upd =
                        super::edge_transcript_metadata_update_now(TranscriptStatus::Processing);
                    upd.now_epoch_secs = Some(now_case_c); // > 60s past 1_800_000_000
                    upd.playback_admission = Some(
                        crate::metadata::PlaybackTranscriptAdmissionMode::AdminBackfill {
                            force_retranscribe: false,
                            reset_processing: true,
                        },
                    );
                    upd.dispatch_claim_id = Some(new_reclaim_id.to_string());
                    Ok(
                        crate::metadata::update_transcript_status_with_io_and_observed(
                            TranscriptStatus::Processing,
                            &upd,
                            &mut || Ok(Some((reclaimed_store.borrow().clone(), 20))),
                            &mut |json, _, _| {
                                *reclaimed_store.borrow_mut() = json;
                                Ok(true)
                            },
                        )
                        .unwrap()
                        .unwrap(),
                    )
                },
                || {
                    Err(crate::error::BlossomError::Internal(
                        "simulated dispatch error after reset_processing reclaim".into(),
                    ))
                },
                |claimed, uncertain_claim_write| {
                    let restore = super::playback_dispatch_failed_restore_update(
                        now_case_c,
                        claimed.to_string(),
                    );
                    crate::metadata::recover_transcript_claim_with_io(
                        TranscriptStatus::Failed,
                        &restore,
                        Some(&stale_old_proc_fp),
                        uncertain_claim_write,
                        || Ok((source, Some((stale_old_proc_json.clone(), 20)))),
                        |_, _, _| panic!("stale old Processing snapshot must not write"),
                        |_| {},
                    )
                    .map_err(crate::error::BlossomError::MetadataError)
                },
            );
            assert_eq!(
                reclaim_out,
                super::AdminBackfillDispatchOutcome::ErrorNeedsCompensationRecovery {
                    claim_id: new_reclaim_id.to_string(),
                },
                "stale pre-claim Processing from {source:?} must preserve recovery token"
            );

            // Startup recovery (without pre-claim fingerprint in memory) MUST
            // ALSO keep the recovery token when origin/edge returns an older
            // production-encoded generation (18000000000000) OR a same-second
            // pre-claim attempt predating `new_reclaim_id` (1800000200500ms).
            for (label, stale_json) in [
                ("old production generation", &stale_old_proc_json),
                ("same-second pre-claim attempt", &same_second_pre_claim_json),
            ] {
                let startup_stale = super::admin_backfill_recover_pending_claim_with_io(|| {
                    let restore = super::admin_backfill_startup_recovery_restore_update(
                        now_case_c + 2,
                        new_reclaim_id.to_string(),
                    );
                    crate::metadata::recover_transcript_claim_with_io(
                        TranscriptStatus::Pending,
                        &restore,
                        None,
                        None,
                        || Ok((source, Some((stale_json.clone(), 20)))),
                        |_, _, _| panic!("stale snapshot must not write on startup"),
                        |_| {},
                    )
                    .map_err(crate::error::BlossomError::MetadataError)
                });
            assert!(
                matches!(
                    startup_stale,
                    super::AdminBackfillRecoveryOutcome::StillPending
                ),
                "startup recovery reading {label} from {source:?} must stay StillPending"
            );
            }
        }

        // Case E: `EdgeOnly` missing key (`ItemNotFound`) vs explicit JSON
        // `"null"` erasure fence:
        // 1. Transient edge-only miss on attempt 1 followed by visible matching
        //    `Processing(claim_id)` on attempt 2 must retry and relinquish.
        let mut live_edge_claim = target_blob.clone();
        live_edge_claim.transcript_status = Some(TranscriptStatus::Processing);
        live_edge_claim.transcript_dispatch_claim_id = Some(new_reclaim_id.to_string());
        let live_edge_json = serde_json::to_string(&live_edge_claim).unwrap();
        let edge_state = std::cell::RefCell::new((live_edge_json, 30u64));
        let transient_miss_reads = std::cell::Cell::new(0usize);
        let transient_miss_sleeps = std::cell::Cell::new(0usize);
        let transient_miss_out = super::admin_backfill_recover_pending_claim_with_io(|| {
            let restore = super::admin_backfill_startup_recovery_restore_update(
                now_case_c + 2,
                new_reclaim_id.to_string(),
            );
            crate::metadata::recover_transcript_claim_with_io(
                TranscriptStatus::Pending,
                &restore,
                None,
                None,
                || {
                    let read_idx = transient_miss_reads.get();
                    transient_miss_reads.set(read_idx + 1);
                    if read_idx == 0 {
                        Ok((crate::metadata::RecoveryReadSource::EdgeOnly, None))
                    } else {
                        let s = edge_state.borrow();
                        Ok((
                            crate::metadata::RecoveryReadSource::EdgeOnly,
                            Some((s.0.clone(), s.1)),
                        ))
                    }
                },
                |json, expected_gen, _| {
                    let mut s = edge_state.borrow_mut();
                    if expected_gen != Some(s.1) {
                        return Ok(false);
                    }
                    s.0 = json;
                    s.1 += 1;
                    Ok(true)
                },
                |_| transient_miss_sleeps.set(transient_miss_sleeps.get() + 1),
            )
            .map_err(crate::error::BlossomError::MetadataError)
        });
        match transient_miss_out {
            super::AdminBackfillRecoveryOutcome::Recovered(obs) => {
                assert_eq!(obs.transcript_status, Some(TranscriptStatus::Pending));
                assert_eq!(obs.transcript_dispatch_claim_id, None);
            }
            other => panic!(
                "transient EdgeOnly miss followed by matching claim must relinquish, got {other:?}"
            ),
        }
        assert_eq!(transient_miss_reads.get(), 2);
        assert_eq!(transient_miss_sleeps.get(), 1);

        // 2. Persistent `EdgeOnly` misses (without an explicit JSON `"null"`
        //    erasure fence) must remain `StillPending` with zero writes.
        let persistent_miss_reads = std::cell::Cell::new(0usize);
        let persistent_miss_out = super::admin_backfill_recover_pending_claim_with_io(|| {
            let restore = super::admin_backfill_startup_recovery_restore_update(
                now_case_c + 2,
                new_reclaim_id.to_string(),
            );
            crate::metadata::recover_transcript_claim_with_io(
                TranscriptStatus::Pending,
                &restore,
                None,
                None,
                || {
                    persistent_miss_reads.set(persistent_miss_reads.get() + 1);
                    Ok((crate::metadata::RecoveryReadSource::EdgeOnly, None))
                },
                |_, _, _| panic!("persistent EdgeOnly miss must not write"),
                |_| {},
            )
            .map_err(crate::error::BlossomError::MetadataError)
        });
        assert!(
            matches!(
                persistent_miss_out,
                super::AdminBackfillRecoveryOutcome::StillPending
            ),
            "persistent EdgeOnly miss without explicit null fence must stay StillPending"
        );
        assert_eq!(persistent_miss_reads.get(), 3);

        // 3. Explicit JSON `"null"` erasure fence on `EdgeOnly` clears recovery
        //    as `Erased` on the first read with zero writes.
        let edge_erased_out = super::admin_backfill_recover_pending_claim_with_io(|| {
            let restore = super::admin_backfill_startup_recovery_restore_update(
                now_case_c + 2,
                new_reclaim_id.to_string(),
            );
            crate::metadata::recover_transcript_claim_with_io(
                TranscriptStatus::Pending,
                &restore,
                None,
                None,
                || {
                    Ok((
                        crate::metadata::RecoveryReadSource::EdgeOnly,
                        Some(("null".to_string(), 31)),
                    ))
                },
                |_, _, _| panic!("explicit null erasure fence on EdgeOnly must not write"),
                |_| panic!("explicit null erasure fence should not sleep/retry"),
            )
            .map_err(crate::error::BlossomError::MetadataError)
        });
        assert!(
            matches!(edge_erased_out, super::AdminBackfillRecoveryOutcome::Erased),
            "explicit JSON null erasure fence on EdgeOnly must clear recovery as Erased"
        );

        // Case F: Committed-but-unacknowledged compensation writes (both
        // immediate `Failed(dispatch_failed)` with no `last_attempt_at`/gen and
        // same-second startup `Pending`) persist
        // `transcript_compensated_claim_id = Some(claim_id)` atomically so
        // subsequent recovery reads clear cleanly across both `Origin` and
        // `EdgeOnly` without weakening stale-read protections.
        for (case_label, comp_status, use_same_second_startup) in [
            ("immediate Failed(dispatch_failed) lost ack", TranscriptStatus::Failed, false),
            ("same-second startup Pending lost ack", TranscriptStatus::Pending, true),
        ] {
            let lost_ack_claim = "disp_1800000200500_0_99_abcdef0123456789";
            let mut claimed_record = target_blob.clone();
            claimed_record.transcript_status = Some(TranscriptStatus::Processing);
            claimed_record.transcript_last_attempt_at =
                Some(crate::admin_sweep::format_unix_seconds_iso(now_case_c));
            claimed_record.transcript_dispatch_claim_id = Some(lost_ack_claim.to_string());
            let lost_ack_kv = std::cell::RefCell::new((
                serde_json::to_string(&claimed_record).unwrap(),
                40u64,
            ));
            let comp_update = if use_same_second_startup {
                super::admin_backfill_startup_recovery_restore_update(
                    now_case_c, // exact same second as claim_secs (1_800_000_200)
                    lost_ack_claim.to_string(),
                )
            } else {
                super::playback_dispatch_failed_restore_update(
                    now_case_c,
                    lost_ack_claim.to_string(),
                )
            };
            // Simulate KV committing the compensation write then losing the ack.
            let lost_ack_res = crate::metadata::recover_transcript_claim_with_io(
                comp_status,
                &comp_update,
                None,
                None,
                || {
                    let s = lost_ack_kv.borrow();
                    Ok((
                        crate::metadata::RecoveryReadSource::Origin,
                        Some((s.0.clone(), s.1)),
                    ))
                },
                |json, expected_gen, _| {
                    let mut s = lost_ack_kv.borrow_mut();
                    assert_eq!(expected_gen, Some(s.1));
                    s.0 = json;
                    s.1 += 1;
                    Err("simulated KV transport error after commit".to_string())
                },
                |_| {},
            );
            assert!(
                lost_ack_res.is_err(),
                "{case_label}: lost ack must propagate error so caller retains token"
            );
            let committed_after_lost_ack: crate::blossom::BlobMetadata =
                serde_json::from_str(&lost_ack_kv.borrow().0).unwrap();
            assert_eq!(committed_after_lost_ack.transcript_status, Some(comp_status));
            assert_eq!(committed_after_lost_ack.transcript_dispatch_claim_id, None);
            assert_eq!(
                committed_after_lost_ack.transcript_compensated_claim_id.as_deref(),
                Some(lost_ack_claim)
            );

            // Subsequent startup recovery recognizes the committed compensation
            // claim ID on BOTH `Origin` and `EdgeOnly` (even 1,000s later) with
            // zero writes!
            for retry_source in [
                crate::metadata::RecoveryReadSource::Origin,
                crate::metadata::RecoveryReadSource::EdgeOnly,
            ] {
                let retry_out = super::admin_backfill_recover_pending_claim_with_io(|| {
                    let restore = super::admin_backfill_startup_recovery_restore_update(
                        now_case_c + 1000,
                        lost_ack_claim.to_string(),
                    );
                    crate::metadata::recover_transcript_claim_with_io(
                        TranscriptStatus::Pending,
                        &restore,
                        None,
                        None,
                        || {
                            let s = lost_ack_kv.borrow();
                            Ok((retry_source, Some((s.0.clone(), s.1))))
                        },
                        |_, _, _| panic!("{case_label}: already-compensated claim must not rewrite"),
                        |_| {},
                    )
                    .map_err(crate::error::BlossomError::MetadataError)
                });
                match retry_out {
                    super::AdminBackfillRecoveryOutcome::Recovered(obs) => {
                        assert_eq!(obs.transcript_status, Some(comp_status));
                        assert_eq!(
                            obs.transcript_compensated_claim_id.as_deref(),
                            Some(lost_ack_claim)
                        );
                    }
                    other => panic!(
                        "{case_label} on {retry_source:?} must clear as Recovered, got {other:?}"
                    ),
                }
            }
        }

        // Case G: Uncertain initial backfill claim write (`Failed to store ...`
        // without rate-limit refusal):
        // 1. Committed ambiguous claim (KV wrote Processing(claim_id) then lost
        //    ack): NEVER dispatches, relinquishes Processing(claim_id) via
        //    exact-claim-ID recovery; and if immediate recovery fails, emits
        //    `ErrorNeedsCompensationRecovery { claim_id }` so cursor & token
        //    are preserved for the next batch.
        // 2. Uncommitted ambiguous claim (KV stayed at pre-claim Pending at
        //    G_pre): NEVER dispatches, fences G_pre atomically via
        //    `if_generation_match` stamping `transcript_compensated_claim_id`
        //    while keeping `Pending` intact.
        // 3. Concurrent superseding worker (Complete at post-claim generation):
        //    NEVER dispatches and performs zero writes, preserving Complete.
        let pre_claim_g = target_blob.clone();
        let pre_claim_g_fp =
            crate::metadata::PreClaimRecoveryFingerprint::from_metadata(&pre_claim_g);
        let pre_claim_g_json = serde_json::to_string(&pre_claim_g).unwrap();

        // G1a: Committed ambiguous claim, immediate recovery succeeds.
        let g1_claim = "disp_1800000200600_0_101_1111111111111111";
        let g1_kv = std::cell::RefCell::new((pre_claim_g_json.clone(), 60u64));
        let g1_out = super::admin_backfill_claim_and_dispatch_with_io(
            g1_claim,
            || true,
            |attempted_gen| {
                let mut upd =
                    super::edge_transcript_metadata_update_now(TranscriptStatus::Processing);
                upd.now_epoch_secs = Some(now_case_c);
                upd.playback_admission = Some(
                    crate::metadata::PlaybackTranscriptAdmissionMode::AdminBackfill {
                        force_retranscribe: false,
                        reset_processing: false,
                    },
                );
                upd.dispatch_claim_id = Some(g1_claim.to_string());
                let res = crate::metadata::update_transcript_status_with_io_and_observed(
                    TranscriptStatus::Processing,
                    &upd,
                    &mut || {
                        let s = g1_kv.borrow();
                        Ok(Some((s.0.clone(), s.1)))
                    },
                    &mut |json, expected_gen, _| {
                        attempted_gen.set(expected_gen);
                        let mut s = g1_kv.borrow_mut();
                        assert_eq!(expected_gen, Some(s.1));
                        s.0 = json;
                        s.1 += 1;
                        Err("Failed to store blob metadata: transport reset after commit".into())
                    },
                );
                Err(crate::error::BlossomError::MetadataError(res.unwrap_err()))
            },
            || panic!("uncertain initial claim must NEVER dispatch"),
            |claimed, fence_kv_gen| {
                assert_eq!(fence_kv_gen, Some(60));
                let restore = super::playback_dispatch_failed_restore_update(
                    now_case_c,
                    claimed.to_string(),
                );
                crate::metadata::recover_transcript_claim_with_io(
                    TranscriptStatus::Failed,
                    &restore,
                    Some(&pre_claim_g_fp),
                    fence_kv_gen,
                    || {
                        let s = g1_kv.borrow();
                        Ok((
                            crate::metadata::RecoveryReadSource::Origin,
                            Some((s.0.clone(), s.1)),
                        ))
                    },
                    |json, expected_gen, _| {
                        let mut s = g1_kv.borrow_mut();
                        if expected_gen != Some(s.1) {
                            return Ok(false);
                        }
                        s.0 = json;
                        s.1 += 1;
                        Ok(true)
                    },
                    |_| {},
                )
                .map_err(crate::error::BlossomError::MetadataError)
            },
        );
        assert_eq!(g1_out, super::AdminBackfillDispatchOutcome::Error);
        let g1_final: crate::blossom::BlobMetadata =
            serde_json::from_str(&g1_kv.borrow().0).unwrap();
        assert_eq!(g1_final.transcript_status, Some(TranscriptStatus::Failed));
        assert_eq!(g1_final.transcript_dispatch_claim_id, None);
        assert_eq!(
            g1_final.transcript_compensated_claim_id.as_deref(),
            Some(g1_claim)
        );

        // G1b: Committed ambiguous claim where immediate recovery fails ->
        // emits `ErrorNeedsCompensationRecovery` preserving cursor & `.g{gen}` token.
        let g1b_claim = "disp_1800000200601_0_102_2222222222222222";
        let g1b_out = super::admin_backfill_claim_and_dispatch_with_io(
            g1b_claim,
            || true,
            |attempted_gen| {
                attempted_gen.set(Some(65));
                Err(crate::error::BlossomError::MetadataError(
                    "Failed to store blob metadata: timeout after commit".into(),
                ))
            },
            || panic!("uncertain initial claim must NEVER dispatch"),
            |_, fence_kv_gen| {
                assert_eq!(fence_kv_gen, Some(65));
                Err(crate::error::BlossomError::MetadataError(
                    "KV origin backend request budget exhausted".into(),
                ))
            },
        );
        assert_eq!(
            g1b_out,
            super::AdminBackfillDispatchOutcome::ErrorNeedsCompensationRecovery {
                claim_id: format!("{g1b_claim}.g65"),
            }
        );

        // G2a: Uncommitted ambiguous claim (KV still at pre-claim Pending at
        // gen 70) -> never dispatches, fences gen 70 atomically stamping
        // `transcript_compensated_claim_id` while keeping `Pending`.
        let g2_claim = "disp_1800000200602_0_103_3333333333333333";
        let g2_kv = std::cell::RefCell::new((pre_claim_g_json.clone(), 70u64));
        let g2_out = super::admin_backfill_claim_and_dispatch_with_io(
            g2_claim,
            || true,
            |attempted_gen| {
                attempted_gen.set(Some(70));
                Err(crate::error::BlossomError::MetadataError(
                    "Failed to store blob metadata: connection closed before commit".into(),
                ))
            },
            || panic!("uncommitted ambiguous claim must NEVER dispatch"),
            |claimed, fence_kv_gen| {
                assert_eq!(fence_kv_gen, Some(70));
                let restore = super::playback_dispatch_failed_restore_update(
                    now_case_c,
                    claimed.to_string(),
                );
                crate::metadata::recover_transcript_claim_with_io(
                    TranscriptStatus::Failed,
                    &restore,
                    Some(&pre_claim_g_fp),
                    fence_kv_gen,
                    || {
                        let s = g2_kv.borrow();
                        Ok((
                            crate::metadata::RecoveryReadSource::Origin,
                            Some((s.0.clone(), s.1)),
                        ))
                    },
                    |json, expected_gen, _| {
                        let mut s = g2_kv.borrow_mut();
                        if expected_gen != Some(s.1) {
                            return Ok(false);
                        }
                        s.0 = json;
                        s.1 += 1;
                        Ok(true)
                    },
                    |_| {},
                )
                .map_err(crate::error::BlossomError::MetadataError)
            },
        );
        assert_eq!(g2_out, super::AdminBackfillDispatchOutcome::Error);
        let g2_final: crate::blossom::BlobMetadata =
            serde_json::from_str(&g2_kv.borrow().0).unwrap();
        assert_eq!(g2_final.transcript_status, Some(TranscriptStatus::Pending));
        assert_eq!(g2_final.transcript_dispatch_claim_id, None);
        assert_eq!(
            g2_final.transcript_compensated_claim_id.as_deref(),
            Some(g2_claim)
        );
        assert_eq!(g2_kv.borrow().1, 71, "pre-claim generation must advance to fence delayed writes");

        // G2b: Uncommitted ambiguous claim at gen 70 whose immediate fence fails
        // transiently (rate limit) -> emits `{claim_id}.g70` -> next batch's
        // startup recovery parses `(claim_id, Some(70))` and fences gen 70
        // cleanly without stalling permanently!
        let g2b_claim = "disp_1800000200604_0_105_5555555555555555";
        let g2b_kv = std::cell::RefCell::new((pre_claim_g_json.clone(), 70u64));
        let g2b_out = super::admin_backfill_claim_and_dispatch_with_io(
            g2b_claim,
            || true,
            |attempted_gen| {
                attempted_gen.set(Some(70));
                Err(crate::error::BlossomError::MetadataError(
                    "Failed to store blob metadata: ambiguous error before commit".into(),
                ))
            },
            || panic!("uncommitted ambiguous claim must NEVER dispatch"),
            |_, fence_kv_gen| {
                assert_eq!(fence_kv_gen, Some(70));
                Err(crate::error::BlossomError::MetadataError(
                    "Rate limited storing blob metadata: TooManyRequests".into(),
                ))
            },
        );
        let g2b_token = match g2b_out {
            super::AdminBackfillDispatchOutcome::ErrorNeedsCompensationRecovery { claim_id } => {
                claim_id
            }
            other => panic!("expected ErrorNeedsCompensationRecovery, got {other:?}"),
        };
        assert_eq!(g2b_token, format!("{g2b_claim}.g70"));
        let (parsed_id, parsed_gen) =
            super::parse_admin_backfill_recovery_token(&g2b_token).expect("valid recovery token");
        assert_eq!(parsed_id, g2b_claim);
        assert_eq!(parsed_gen, Some(70));
        let g2b_startup = super::admin_backfill_recover_pending_claim_with_io(|| {
            let restore = super::admin_backfill_startup_recovery_restore_update(
                now_case_c + 5,
                parsed_id.to_string(),
            );
            crate::metadata::recover_transcript_claim_with_io(
                TranscriptStatus::Pending,
                &restore,
                None,
                parsed_gen,
                || {
                    let s = g2b_kv.borrow();
                    Ok((
                        crate::metadata::RecoveryReadSource::Origin,
                        Some((s.0.clone(), s.1)),
                    ))
                },
                |json, expected_gen, _| {
                    let mut s = g2b_kv.borrow_mut();
                    if expected_gen != Some(s.1) {
                        return Ok(false);
                    }
                    s.0 = json;
                    s.1 += 1;
                    Ok(true)
                },
                |_| {},
            )
            .map_err(crate::error::BlossomError::MetadataError)
        });
        match g2b_startup {
            super::AdminBackfillRecoveryOutcome::Recovered(obs) => {
                assert_eq!(obs.transcript_status, Some(TranscriptStatus::Pending));
                assert_eq!(
                    obs.transcript_compensated_claim_id.as_deref(),
                    Some(g2b_claim)
                );
            }
            other => panic!("startup recovery must fence uncommitted gen 70, got {other:?}"),
        }
        assert_eq!(g2b_kv.borrow().1, 71);

        // G2c: Differing preliminary snapshot (`Pending`) vs CAS input snapshot
        // (older retryable `Failed` at gen 75): immediate recovery fences the
        // actual attempted CAS gen 75 rather than relying on the stale
        // preliminary Pending fingerprint.
        let g2c_claim = "disp_1800000200605_0_106_6666666666666666";
        let mut g2c_origin_failed = pre_claim_g.clone();
        g2c_origin_failed.transcript_status = Some(TranscriptStatus::Failed);
        g2c_origin_failed.transcript_generation = Some(18_000_000_000_001);
        g2c_origin_failed.transcript_error_code = Some("provider_503".to_string());
        let g2c_kv = std::cell::RefCell::new((
            serde_json::to_string(&g2c_origin_failed).unwrap(),
            75u64,
        ));
        let g2c_out = super::admin_backfill_claim_and_dispatch_with_io(
            g2c_claim,
            || true,
            |attempted_gen| {
                // Claim CAS independently reloaded Failed@gen=75 and attempted
                // CAS against gen 75 before returning an uncertain error.
                attempted_gen.set(Some(75));
                Err(crate::error::BlossomError::MetadataError(
                    "Failed to store blob metadata: ambiguous error".into(),
                ))
            },
            || panic!("uncommitted ambiguous claim must NEVER dispatch"),
            |claimed, fence_kv_gen| {
                assert_eq!(fence_kv_gen, Some(75));
                let restore = super::playback_dispatch_failed_restore_update(
                    now_case_c,
                    claimed.to_string(),
                );
                crate::metadata::recover_transcript_claim_with_io(
                    TranscriptStatus::Failed,
                    &restore,
                    // Deliberately pass the differing preliminary Pending fingerprint!
                    Some(&pre_claim_g_fp),
                    fence_kv_gen,
                    || {
                        let s = g2c_kv.borrow();
                        Ok((
                            crate::metadata::RecoveryReadSource::Origin,
                            Some((s.0.clone(), s.1)),
                        ))
                    },
                    |json, expected_gen, _| {
                        let mut s = g2c_kv.borrow_mut();
                        if expected_gen != Some(s.1) {
                            return Ok(false);
                        }
                        s.0 = json;
                        s.1 += 1;
                        Ok(true)
                    },
                    |_| {},
                )
                .map_err(crate::error::BlossomError::MetadataError)
            },
        );
        assert_eq!(g2c_out, super::AdminBackfillDispatchOutcome::Error);
        let g2c_final: crate::blossom::BlobMetadata =
            serde_json::from_str(&g2c_kv.borrow().0).unwrap();
        assert_eq!(g2c_final.transcript_status, Some(TranscriptStatus::Failed));
        assert_eq!(
            g2c_final.transcript_compensated_claim_id.as_deref(),
            Some(g2c_claim)
        );
        assert_eq!(g2c_kv.borrow().1, 76);

        // G2d: Uncommitted ambiguous claim at gen 70 -> immediate fence fails
        // transiently (`.g70` token) -> an UNRELATED metadata update (e.g.
        // `dim` enrichment) advances KV 70 -> 71 while preserving `Pending` ->
        // startup recovery encounters a CAS conflict on attempt 1 (unrelated
        // update 71 -> 72), reloads gen 72 preserving the live metadata, and
        // succeeds via `if_generation_match(72)` without stalling!
        // Also verify that if the ambiguous claim ACTUALLY committed (gen 71
        // has `Processing(claim)` while attempt 1 read stale gen 70), the
        // conflicting confirmation write reloads gen 71 and relinquishes
        // `Processing(claim)` cleanly.
        let g2d_claim = "disp_1800000200606_0_107_7777777777777777";
        let mut g2d_enriched = pre_claim_g.clone();
        g2d_enriched.dim = Some("1080x1920".to_string());
        let g2d_kv = std::cell::RefCell::new((
            serde_json::to_string(&g2d_enriched).unwrap(),
            71u64,
        ));
        let g2d_conflict_once = std::cell::Cell::new(true);
        let g2d_token = format!("{g2d_claim}.g70");
        let (g2d_id, g2d_gen) =
            super::parse_admin_backfill_recovery_token(&g2d_token).expect("valid token");
        assert_eq!(g2d_id, g2d_claim);
        assert_eq!(g2d_gen, Some(70));
        let g2d_startup = super::admin_backfill_recover_pending_claim_with_io(|| {
            let restore = super::admin_backfill_startup_recovery_restore_update(
                now_case_c + 1000,
                g2d_id.to_string(),
            );
            crate::metadata::recover_transcript_claim_with_io(
                TranscriptStatus::Pending,
                &restore,
                None,
                g2d_gen,
                || {
                    let s = g2d_kv.borrow();
                    Ok((
                        crate::metadata::RecoveryReadSource::Origin,
                        Some((s.0.clone(), s.1)),
                    ))
                },
                |json, expected_gen, _| {
                    let mut s = g2d_kv.borrow_mut();
                    if g2d_conflict_once.replace(false) {
                        // Another unrelated metadata update races during
                        // confirmation, bumping 71 -> 72 with updated `dim`.
                        let mut live: crate::blossom::BlobMetadata =
                            serde_json::from_str(&s.0).unwrap();
                        live.dim = Some("1920x1080".to_string());
                        s.0 = serde_json::to_string(&live).unwrap();
                        s.1 += 1;
                        return Ok(false);
                    }
                    if expected_gen != Some(s.1) {
                        return Ok(false);
                    }
                    s.0 = json;
                    s.1 += 1;
                    Ok(true)
                },
                |_| {},
            )
            .map_err(crate::error::BlossomError::MetadataError)
        });
        match g2d_startup {
            super::AdminBackfillRecoveryOutcome::Recovered(obs) => {
                assert_eq!(obs.transcript_status, Some(TranscriptStatus::Pending));
                assert_eq!(obs.dim.as_deref(), Some("1920x1080"));
                assert_eq!(
                    obs.transcript_compensated_claim_id.as_deref(),
                    Some(g2d_claim)
                );
            }
            other => panic!(
                "unrelated KV update + conflict during startup recovery must confirm and preserve live metadata, got {other:?}"
            ),
        }
        assert_eq!(g2d_kv.borrow().1, 73);

        // Stale gen-70 read when the ambiguous claim ACTUALLY committed at
        // gen 71: confirmation `if_generation_match(70)` conflicts, loop
        // reloads gen 71 (`Processing(g2e_claim)`), and exact-owner
        // relinquishment transitions it to `Pending`!
        let g2e_claim = "disp_1800000200607_0_108_8888888888888888";
        let mut g2e_committed = pre_claim_g.clone();
        g2e_committed.transcript_status = Some(TranscriptStatus::Processing);
        g2e_committed.transcript_last_attempt_at =
            Some(crate::admin_sweep::format_unix_seconds_iso(now_case_c));
        g2e_committed.transcript_dispatch_claim_id = Some(g2e_claim.to_string());
        let g2e_kv = std::cell::RefCell::new((
            serde_json::to_string(&g2e_committed).unwrap(),
            71u64,
        ));
        let g2e_reads = std::cell::Cell::new(0usize);
        let g2e_startup = super::admin_backfill_recover_pending_claim_with_io(|| {
            let restore = super::admin_backfill_startup_recovery_restore_update(
                now_case_c + 10,
                g2e_claim.to_string(),
            );
            crate::metadata::recover_transcript_claim_with_io(
                TranscriptStatus::Pending,
                &restore,
                None,
                Some(70),
                || {
                    let idx = g2e_reads.get();
                    g2e_reads.set(idx + 1);
                    if idx == 0 {
                        // First read returns stale pre-claim gen 70.
                        Ok((
                            crate::metadata::RecoveryReadSource::Origin,
                            Some((pre_claim_g_json.clone(), 70)),
                        ))
                    } else {
                        let s = g2e_kv.borrow();
                        Ok((
                            crate::metadata::RecoveryReadSource::Origin,
                            Some((s.0.clone(), s.1)),
                        ))
                    }
                },
                |json, expected_gen, _| {
                    let mut s = g2e_kv.borrow_mut();
                    if expected_gen != Some(s.1) {
                        return Ok(false);
                    }
                    s.0 = json;
                    s.1 += 1;
                    Ok(true)
                },
                |_| {},
            )
            .map_err(crate::error::BlossomError::MetadataError)
        });
        match g2e_startup {
            super::AdminBackfillRecoveryOutcome::Recovered(obs) => {
                assert_eq!(obs.transcript_status, Some(TranscriptStatus::Pending));
                assert_eq!(obs.transcript_dispatch_claim_id, None);
                assert_eq!(
                    obs.transcript_compensated_claim_id.as_deref(),
                    Some(g2e_claim)
                );
            }
            other => panic!(
                "stale gen-70 read on committed claim must conflict and relinquish gen 71, got {other:?}"
            ),
        }
        assert_eq!(g2e_reads.get(), 2);
        assert_eq!(g2e_kv.borrow().1, 72);

        // G2f: Worker publishes retryable `Failed` at gen 75 with transcript
        // generation 10ms NEWER than `claim_id` (generated before the claim
        // CAS read gen 75); admin claim commits `Processing` at gen 76 then
        // loses its ack; recovery reads stale gen 75 -> exact attempted-gen
        // match forces confirmation CAS `if_generation_match(75)` -> conflicts
        // against gen 76 -> reloads gen 76 -> relinquishes `Processing(claim)`!
        let g2f_claim = "disp_1800000200600_0_109_9999999999999999";
        let mut g2f_failed_75 = pre_claim_g.clone();
        g2f_failed_75.transcript_status = Some(TranscriptStatus::Failed);
        // 10ms newer than g2f_claim (1_800_000_200_600 -> 1_800_000_200_610)
        g2f_failed_75.transcript_generation = Some(18_000_002_006_101);
        g2f_failed_75.transcript_error_code = Some("provider_503".to_string());
        let g2f_failed_75_json = serde_json::to_string(&g2f_failed_75).unwrap();
        let mut g2f_committed_76 = g2f_failed_75.clone();
        g2f_committed_76.transcript_status = Some(TranscriptStatus::Processing);
        g2f_committed_76.transcript_last_attempt_at =
            Some(crate::admin_sweep::format_unix_seconds_iso(now_case_c));
        g2f_committed_76.transcript_dispatch_claim_id = Some(g2f_claim.to_string());
        let g2f_kv = std::cell::RefCell::new((
            serde_json::to_string(&g2f_committed_76).unwrap(),
            76u64,
        ));
        let g2f_reads = std::cell::Cell::new(0usize);
        let g2f_out = super::admin_backfill_recover_pending_claim_with_io(|| {
            let restore = super::admin_backfill_startup_recovery_restore_update(
                now_case_c + 5,
                g2f_claim.to_string(),
            );
            crate::metadata::recover_transcript_claim_with_io(
                TranscriptStatus::Pending,
                &restore,
                None,
                Some(75),
                || {
                    let idx = g2f_reads.get();
                    g2f_reads.set(idx + 1);
                    if idx == 0 {
                        // Stale read of exact attempted gen 75 (with newer transcript_generation).
                        Ok((
                            crate::metadata::RecoveryReadSource::Origin,
                            Some((g2f_failed_75_json.clone(), 75)),
                        ))
                    } else {
                        let s = g2f_kv.borrow();
                        Ok((
                            crate::metadata::RecoveryReadSource::Origin,
                            Some((s.0.clone(), s.1)),
                        ))
                    }
                },
                |json, expected_gen, _| {
                    let mut s = g2f_kv.borrow_mut();
                    if expected_gen != Some(s.1) {
                        return Ok(false);
                    }
                    s.0 = json;
                    s.1 += 1;
                    Ok(true)
                },
                |_| {},
            )
            .map_err(crate::error::BlossomError::MetadataError)
        });
        match g2f_out {
            super::AdminBackfillRecoveryOutcome::Recovered(obs) => {
                assert_eq!(obs.transcript_status, Some(TranscriptStatus::Pending));
                assert_eq!(obs.transcript_dispatch_claim_id, None);
                assert_eq!(
                    obs.transcript_compensated_claim_id.as_deref(),
                    Some(g2f_claim)
                );
            }
            other => panic!(
                "stale read at attempted gen 75 with newer worker timestamp must conflict and relinquish gen 76, got {other:?}"
            ),
        }
        assert_eq!(g2f_reads.get(), 2);
        assert_eq!(g2f_kv.borrow().1, 77);

        // G2g: Acknowledged claim (`Ok(Applied)` bumping gen 75 -> 76 over a
        // worker-written Failed@gen=75 whose timestamp is 10ms newer than
        // `claim_id`) followed by synchronous dispatch failure:
        // 1. Immediate recovery receives `attempted_kv_gen = Some(75)`, reads
        //    stale gen 75, conflicts `if_generation_match(75)` against live
        //    gen 76, reloads gen 76 (`Processing(claim)`), and relinquishes it!
        // 2. If immediate recovery fails transiently (e.g. budget exhaustion),
        //    the emitted continuation token preserves `.g75` so cross-batch
        //    startup recovery ALSO forces confirmation CAS on stale gen 75 and
        //    relinquishes gen 76!
        let g2g_claim = "disp_1800000200600_0_110_aaaaaaaaaaaaaaaa";
        let g2g_kv = std::cell::RefCell::new((g2f_failed_75_json.clone(), 75u64));
        let g2g_comp_reads = std::cell::Cell::new(0usize);
        let g2g_out = super::admin_backfill_claim_and_dispatch_with_io(
            g2g_claim,
            || true,
            |attempted_gen| {
                let mut upd =
                    super::edge_transcript_metadata_update_now(TranscriptStatus::Processing);
                upd.now_epoch_secs = Some(now_case_c);
                upd.playback_admission = Some(
                    crate::metadata::PlaybackTranscriptAdmissionMode::AdminBackfill {
                        force_retranscribe: false,
                        reset_processing: false,
                    },
                );
                upd.dispatch_claim_id = Some(g2g_claim.to_string());
                Ok(
                    crate::metadata::update_transcript_status_with_io_and_observed(
                        TranscriptStatus::Processing,
                        &upd,
                        &mut || {
                            let s = g2g_kv.borrow();
                            Ok(Some((s.0.clone(), s.1)))
                        },
                        &mut |json, expected_gen, _| {
                            attempted_gen.set(expected_gen);
                            let mut s = g2g_kv.borrow_mut();
                            assert_eq!(expected_gen, Some(s.1));
                            s.0 = json;
                            s.1 += 1;
                            Ok(true)
                        },
                    )
                    .unwrap()
                    .unwrap(),
                )
            },
            || {
                Err(crate::error::BlossomError::Internal(
                    "simulated synchronous dispatch failure after acknowledged claim".into(),
                ))
            },
            |claimed, fence_kv_gen| {
                assert_eq!(fence_kv_gen, Some(75));
                let restore = super::playback_dispatch_failed_restore_update(
                    now_case_c,
                    claimed.to_string(),
                );
                crate::metadata::recover_transcript_claim_with_io(
                    TranscriptStatus::Failed,
                    &restore,
                    Some(&pre_claim_g_fp),
                    fence_kv_gen,
                    || {
                        let idx = g2g_comp_reads.get();
                        g2g_comp_reads.set(idx + 1);
                        if idx == 0 {
                            Ok((
                                crate::metadata::RecoveryReadSource::Origin,
                                Some((g2f_failed_75_json.clone(), 75)),
                            ))
                        } else {
                            let s = g2g_kv.borrow();
                            Ok((
                                crate::metadata::RecoveryReadSource::Origin,
                                Some((s.0.clone(), s.1)),
                            ))
                        }
                    },
                    |json, expected_gen, _| {
                        let mut s = g2g_kv.borrow_mut();
                        if expected_gen != Some(s.1) {
                            return Ok(false);
                        }
                        s.0 = json;
                        s.1 += 1;
                        Ok(true)
                    },
                    |_| {},
                )
                .map_err(crate::error::BlossomError::MetadataError)
            },
        );
        assert_eq!(g2g_out, super::AdminBackfillDispatchOutcome::Error);
        assert_eq!(g2g_comp_reads.get(), 2);
        let g2g_final: crate::blossom::BlobMetadata =
            serde_json::from_str(&g2g_kv.borrow().0).unwrap();
        assert_eq!(g2g_final.transcript_status, Some(TranscriptStatus::Failed));
        assert_eq!(g2g_final.transcript_dispatch_claim_id, None);
        assert_eq!(
            g2g_final.transcript_compensated_claim_id.as_deref(),
            Some(g2g_claim)
        );
        assert_eq!(g2g_kv.borrow().1, 77);

        // Cross-batch continuation after acknowledged claim + failed dispatch +
        // failed immediate recovery preserves `.g75` in the token!
        let g2g_cross_claim = "disp_1800000200600_0_111_bbbbbbbbbbbbbbbb";
        let g2g_cross_kv = std::cell::RefCell::new((g2f_failed_75_json.clone(), 75u64));
        let g2g_cross_out = super::admin_backfill_claim_and_dispatch_with_io(
            g2g_cross_claim,
            || true,
            |attempted_gen| {
                let mut upd =
                    super::edge_transcript_metadata_update_now(TranscriptStatus::Processing);
                upd.now_epoch_secs = Some(now_case_c);
                upd.playback_admission = Some(
                    crate::metadata::PlaybackTranscriptAdmissionMode::AdminBackfill {
                        force_retranscribe: false,
                        reset_processing: false,
                    },
                );
                upd.dispatch_claim_id = Some(g2g_cross_claim.to_string());
                Ok(
                    crate::metadata::update_transcript_status_with_io_and_observed(
                        TranscriptStatus::Processing,
                        &upd,
                        &mut || {
                            let s = g2g_cross_kv.borrow();
                            Ok(Some((s.0.clone(), s.1)))
                        },
                        &mut |json, expected_gen, _| {
                            attempted_gen.set(expected_gen);
                            let mut s = g2g_cross_kv.borrow_mut();
                            s.0 = json;
                            s.1 += 1;
                            Ok(true)
                        },
                    )
                    .unwrap()
                    .unwrap(),
                )
            },
            || Err(crate::error::BlossomError::Internal("dispatch failed".into())),
            |_, fence_kv_gen| {
                assert_eq!(fence_kv_gen, Some(75));
                Err(crate::error::BlossomError::MetadataError(
                    "KV origin backend request budget exhausted".into(),
                ))
            },
        );
        let g2g_token = match g2g_cross_out {
            super::AdminBackfillDispatchOutcome::ErrorNeedsCompensationRecovery { claim_id } => {
                claim_id
            }
            other => panic!("expected ErrorNeedsCompensationRecovery, got {other:?}"),
        };
        assert_eq!(g2g_token, format!("{g2g_cross_claim}.g75"));
        let (parsed_g2g_id, parsed_g2g_gen) =
            super::parse_admin_backfill_recovery_token(&g2g_token).expect("valid token");
        assert_eq!(parsed_g2g_id, g2g_cross_claim);
        assert_eq!(parsed_g2g_gen, Some(75));
        let g2g_startup_reads = std::cell::Cell::new(0usize);
        let g2g_startup = super::admin_backfill_recover_pending_claim_with_io(|| {
            let restore = super::admin_backfill_startup_recovery_restore_update(
                now_case_c + 5,
                parsed_g2g_id.to_string(),
            );
            crate::metadata::recover_transcript_claim_with_io(
                TranscriptStatus::Pending,
                &restore,
                None,
                parsed_g2g_gen,
                || {
                    let idx = g2g_startup_reads.get();
                    g2g_startup_reads.set(idx + 1);
                    if idx == 0 {
                        Ok((
                            crate::metadata::RecoveryReadSource::Origin,
                            Some((g2f_failed_75_json.clone(), 75)),
                        ))
                    } else {
                        let s = g2g_cross_kv.borrow();
                        Ok((
                            crate::metadata::RecoveryReadSource::Origin,
                            Some((s.0.clone(), s.1)),
                        ))
                    }
                },
                |json, expected_gen, _| {
                    let mut s = g2g_cross_kv.borrow_mut();
                    if expected_gen != Some(s.1) {
                        return Ok(false);
                    }
                    s.0 = json;
                    s.1 += 1;
                    Ok(true)
                },
                |_| {},
            )
            .map_err(crate::error::BlossomError::MetadataError)
        });
        match g2g_startup {
            super::AdminBackfillRecoveryOutcome::Recovered(obs) => {
                assert_eq!(obs.transcript_status, Some(TranscriptStatus::Pending));
                assert_eq!(obs.transcript_dispatch_claim_id, None);
                assert_eq!(
                    obs.transcript_compensated_claim_id.as_deref(),
                    Some(g2g_cross_claim)
                );
            }
            other => panic!(
                "cross-batch startup recovery after acknowledged claim must relinquish gen 76, got {other:?}"
            ),
        }
        assert_eq!(g2g_startup_reads.get(), 2);
        assert_eq!(g2g_cross_kv.borrow().1, 77);

        // G3: Ambiguous claim where a concurrent worker already completed the
        // blob at a post-claim generation (gen 80 != attempted gen 79) -> never
        // dispatches, zero writes, preserves Complete.
        let g3_claim = "disp_1800000200603_0_104_4444444444444444";
        let mut g3_complete = pre_claim_g.clone();
        g3_complete.transcript_status = Some(TranscriptStatus::Complete);
        g3_complete.transcript_generation = Some(18_000_002_010_001);
        let g3_complete_json = serde_json::to_string(&g3_complete).unwrap();
        let g3_out = super::admin_backfill_claim_and_dispatch_with_io(
            g3_claim,
            || true,
            |attempted_gen| {
                attempted_gen.set(Some(79));
                Err(crate::error::BlossomError::MetadataError(
                    "Failed to store blob metadata: ambiguous timeout".into(),
                ))
            },
            || panic!("ambiguous claim must NEVER dispatch"),
            |claimed, fence_kv_gen| {
                assert_eq!(fence_kv_gen, Some(79));
                let restore = super::playback_dispatch_failed_restore_update(
                    now_case_c,
                    claimed.to_string(),
                );
                crate::metadata::recover_transcript_claim_with_io(
                    TranscriptStatus::Failed,
                    &restore,
                    Some(&pre_claim_g_fp),
                    fence_kv_gen,
                    || {
                        Ok((
                            crate::metadata::RecoveryReadSource::Origin,
                            Some((g3_complete_json.clone(), 80)),
                        ))
                    },
                    |_, _, _| panic!("concurrent worker completion must never be overwritten"),
                    |_| {},
                )
                .map_err(crate::error::BlossomError::MetadataError)
            },
        );
        assert_eq!(g3_out, super::AdminBackfillDispatchOutcome::Error);

        // Backfill callers (admin dashboard + all backfill scripts) must carry
        // the full continuation and recovery state (`hash_offset`,
        // `next_hash_offset`, `recover_hash`, `recover_claim_id`) and preserve
        // numeric `next_offset = 0`.
        let backfill_script = include_str!("../scripts/backfill_missing_transcripts.sh");
        assert!(
            backfill_script.contains("\"\" if next_offset is None else str(next_offset)"),
            "backfill_missing_transcripts.sh must preserve numeric next_offset=0"
        );
        assert!(
            backfill_script.contains("\"0\" if next_hash_offset is None else str(next_hash_offset)"),
            "backfill_missing_transcripts.sh must propagate intra-user next_hash_offset"
        );
        assert!(
            backfill_script.contains("recover_hash") && backfill_script.contains("recover_claim_id"),
            "backfill_missing_transcripts.sh must forward recover_hash and recover_claim_id across batches"
        );
        let admin_dashboard_src = include_str!("admin.rs");
        assert!(
            admin_dashboard_src.contains("hash_offset")
                && admin_dashboard_src.contains("next_hash_offset")
                && admin_dashboard_src.contains("recover_hash")
                && admin_dashboard_src.contains("recover_claim_id"),
            "admin dashboard backfillTranscripts() must propagate hash_offset, next_hash_offset, recover_hash, and recover_claim_id"
        );
        for (name, script) in [
            ("backfill-vtt.sh", include_str!("../cloud-run-transcoder/backfill-vtt.sh")),
            ("backfill-vtt-direct.sh", include_str!("../cloud-run-transcoder/backfill-vtt-direct.sh")),
            ("backfill-vtt-force.sh", include_str!("../cloud-run-transcoder/backfill-vtt-force.sh")),
        ] {
            assert!(
                script.contains("hash_offset")
                    && script.contains("next_hash_offset")
                    && script.contains("recover_hash")
                    && script.contains("recover_claim_id"),
                "{name} must propagate hash_offset, next_hash_offset, recover_hash, and recover_claim_id"
            );
        }
    }
}

#[cfg(test)]
#[path = "media_processing_policy_tests.rs"]
mod media_processing_policy_tests;

#[cfg(test)]
#[path = "media_status_tests.rs"]
mod media_status_tests;

#[cfg(test)]
#[path = "public_policy_tests.rs"]
mod public_policy_tests;

#[cfg(test)]
#[path = "bunny_edge_purge_tests.rs"]
mod bunny_edge_purge_tests;

#[cfg(test)]
#[path = "compiler_output_tests.rs"]
mod compiler_output_tests;
