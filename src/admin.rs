// ABOUTME: Admin dashboard for Divine Blossom server
// ABOUTME: Provides stats, recent uploads, user lists, OAuth login, and moderation controls

use crate::blossom::{BlobMetadata, BlobStatus, GlobalStats, RecentIndex};
use crate::delete_policy::{
    build_creator_delete_response, build_status_conflict_response,
    handle_creator_delete_conditional, map_admin_api_action, parse_expected_statuses,
    parse_restore_status, restore_soft_deleted_blob, restore_soft_deleted_blob_conditional,
    validate_sha256_format, ConditionalCreatorDeleteOutcome,
};
use crate::error::{BlossomError, Result};
use crate::metadata::{
    get_blob_metadata, get_blob_metadata_uncached, get_global_stats, get_quarantine_holds,
    get_recent_index, get_user_blobs, get_user_index, replace_global_stats, replace_recent_index,
    update_blob_status, update_blob_status_conditional, update_quarantine_holds,
    update_stats_on_status_change, ConditionalStatusUpdate,
};
use crate::storage::{download_blob_with_fallback, write_audit_log};
use blossom_core::quarantine::{validate_hold_id, validate_hold_version, QuarantineAction};
use blossom_core::user_blobs_page::{
    parse_user_blobs_page_query, slice_user_blobs_page, UserBlobsPageQuery,
};
use fastly::http::{header, Method, StatusCode};
use fastly::kv_store::KVStore;
use fastly::{Request, Response};
use serde::{Deserialize, Serialize};
use std::io::Read;

/// KV store name for sessions
const SESSION_KV_STORE: &str = "blossom_metadata";

/// Session key prefix
const SESSION_PREFIX: &str = "session:";

/// Session TTL in seconds (24 hours)
const SESSION_TTL_SECS: u64 = 24 * 60 * 60;

/// Session data stored in KV
#[derive(Serialize, Deserialize)]
struct SessionData {
    provider: String,
    identity: String,
    created_at: String,
    expires_at: u64,
}

/// Validate admin authentication using Bearer token or session cookie
pub fn validate_admin_auth(req: &Request) -> Result<()> {
    // Try Bearer token first
    if validate_bearer_token(req).is_ok() {
        return Ok(());
    }

    // Try session cookie
    if validate_session(req).is_ok() {
        return Ok(());
    }

    Err(BlossomError::AuthRequired(
        "Admin authentication required".into(),
    ))
}

/// Validate admin authentication on routes that subsequently require `webhook_secret`,
/// checking `webhook_secret` before `admin_token` so webhook callers do not consume
/// an extra Compute secret slot on `admin_token`.
pub fn validate_admin_auth_prefer_webhook(req: &Request) -> Result<()> {
    if let Some(provided) = extract_bearer_token(req) {
        if validate_bearer_token_against_secret_keys(&provided, &["webhook_secret", "admin_token"])
            .is_ok()
        {
            return Ok(());
        }
    }

    if validate_session(req).is_ok() {
        return Ok(());
    }

    Err(BlossomError::AuthRequired(
        "Admin authentication required".into(),
    ))
}

/// The recurring eviction worker has authority only on the bounded drain route.
/// Never add this secret to the general admin/webhook credential list.
pub(crate) fn validate_b2_cdn_purge_drain_auth(req: &Request) -> Result<()> {
    if let Some(provided) = extract_bearer_token(req) {
        if validate_bearer_token_against_secret_keys(&provided, &["b2_cdn_purge_drain_token"])
            .is_ok()
        {
            return Ok(());
        }
    }
    validate_admin_auth(req)
}

/// Validate Bearer token from Authorization header.
/// Accepts either admin_token or webhook_secret from the Fastly Secret Store.
/// Both are checked independently — webhook_secret is used by divine-moderation-service.
pub fn validate_bearer_token(req: &Request) -> Result<()> {
    let provided = extract_bearer_token(req)
        .ok_or_else(|| BlossomError::AuthRequired("Admin authentication required".into()))?;

    validate_bearer_token_against_secret_keys(&provided, &["admin_token", "webhook_secret"])
        .map_err(|_| BlossomError::Forbidden("Invalid admin token".into()))
}

pub fn extract_bearer_token(req: &Request) -> Option<String> {
    req.get_header(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(|s| s.trim().to_string())
}

pub fn validate_bearer_token_against_secret_keys(provided: &str, keys: &[&str]) -> Result<()> {
    for key in keys {
        let token = crate::request_bindings::secret(key)
            .map_err(|_| BlossomError::Forbidden("Secret store not available".into()))?;
        if token
            .as_deref()
            .map(str::trim)
            .is_some_and(|token| !token.is_empty() && provided == token)
        {
            return Ok(());
        }
    }

    Err(BlossomError::Forbidden("Invalid bearer token".into()))
}

/// Correct the descriptor of an original an operator has verified as MP4.
pub(crate) fn handle_repair_mp4_type(mut req: Request) -> Result<Response> {
    let token = extract_bearer_token(&req)
        .ok_or_else(|| BlossomError::AuthRequired("Admin authentication required".into()))?;
    validate_bearer_token_against_secret_keys(&token, &["admin_token"])?;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Repair {
        sha256: String,
        size: u64,
    }

    let mut body = Vec::new();
    req.take_body()
        .take(513)
        .read_to_end(&mut body)
        .map_err(|_| BlossomError::BadRequest("Invalid repair request".into()))?;
    if body.len() > 512 {
        return Err(BlossomError::BadRequest(
            "Repair request exceeds 512 bytes".into(),
        ));
    }
    let repair: Repair = serde_json::from_slice(&body)
        .map_err(|_| BlossomError::BadRequest("Expected sha256 and size".into()))?;
    validate_sha256_format(&repair.sha256)?;
    if repair.size == 0 {
        return Err(BlossomError::BadRequest("Size must be positive".into()));
    }

    let hash = repair.sha256.to_ascii_lowercase();
    let changed = crate::metadata::repair_mp4_type(&hash, repair.size)?;
    // Retry the purge even when an earlier request already changed the record.
    crate::storage::purge_blob_delivery_headers(&hash)?;
    let mut response = json_response(
        StatusCode::OK,
        &serde_json::json!({
            "sha256": hash,
            "type": "video/mp4",
            "changed": changed,
            "cache_invalidation": "acknowledged"
        }),
    )?;
    crate::add_no_cache_headers(&mut response);
    Ok(response)
}

/// Extract session token from Cookie header
fn get_session_cookie(req: &Request) -> Option<String> {
    req.get_header(header::COOKIE)
        .and_then(|h| h.to_str().ok())
        .and_then(|cookies| {
            for cookie in cookies.split(';') {
                let cookie = cookie.trim();
                if let Some(value) = cookie.strip_prefix("admin_session=") {
                    return Some(value.to_string());
                }
            }
            None
        })
}

#[cfg(test)]
mod tests {
    use super::{
        collect_user_blob_metadata, collect_user_blob_metadata_page, extract_bearer_token,
        get_session_cookie, set_admin_blob_response_headers, ConditionalStatusUpdate,
    };
    use crate::blossom::{BlobMetadata, BlobStatus};
    use crate::error::BlossomError;
    use fastly::http::header;
    use fastly::http::StatusCode;
    use fastly::{Request, Response};

    #[test]
    fn mp4_type_repair_requires_admin_bearer() {
        let request = Request::post("https://media.divine.video/admin/api/repair-mp4-type");
        assert!(matches!(
            crate::handle_request(request),
            Err(crate::error::BlossomError::AuthRequired(_))
        ));
    }

    #[test]
    fn extracts_admin_session_cookie_from_cookie_header() {
        let mut req = Request::get("https://media.divine.video/admin");
        req.set_header(header::COOKIE, "foo=bar; admin_session=abc123; theme=dark");

        assert_eq!(get_session_cookie(&req).as_deref(), Some("abc123"));
    }

    #[test]
    fn ignores_legacy_session_cookie_name() {
        let mut req = Request::get("https://media.divine.video/admin");
        req.set_header(header::COOKIE, "session=abc123");

        assert_eq!(get_session_cookie(&req), None);
    }

    #[test]
    fn extracts_trimmed_bearer_token() {
        let mut req = Request::get("https://media.divine.video/admin");
        req.set_header(header::AUTHORIZATION, "Bearer  s3cret  ");

        assert_eq!(extract_bearer_token(&req).as_deref(), Some("s3cret"));
    }

    #[test]
    fn bearer_token_requires_bearer_scheme() {
        let mut req = Request::get("https://media.divine.video/admin");
        req.set_header(header::AUTHORIZATION, "Basic s3cret");

        assert_eq!(extract_bearer_token(&req), None);
    }

    #[test]
    fn admin_blob_headers_allow_storage_backfill_without_metadata() {
        let hash = "a".repeat(64);
        let mut resp = Response::from_status(StatusCode::OK);
        resp.set_header("Content-Type", "video/mp4");
        resp.set_header("x-goog-stored-content-length", "75492");

        set_admin_blob_response_headers(&mut resp, None, &hash);

        assert_eq!(resp.get_header_str("Content-Type"), Some("video/mp4"));
        assert_eq!(resp.get_header_str("Content-Length"), Some("75492"));
        assert_eq!(resp.get_header_str("X-Sha256"), Some(hash.as_str()));
        assert_eq!(
            resp.get_header_str("Cache-Control"),
            Some("private, no-store")
        );
        assert_eq!(resp.get_header_str("Surrogate-Control"), Some("no-store"));
        assert_eq!(resp.get_header_str("Surrogate-Key"), Some(hash.as_str()));
        assert_eq!(resp.get_header_str("Accept-Ranges"), Some("bytes"));
    }

    #[test]
    fn admin_blob_headers_expose_moderation_status_when_metadata_exists() {
        let hash = "b".repeat(64);
        let metadata = BlobMetadata {
            archive_storage: None,
            verified_gcs_generation: None,
            video_encoding_allowed: false,
            sha256: hash.clone(),
            size: 1234,
            mime_type: "video/mp4".to_string(),
            uploaded: "2026-04-14T00:00:00Z".to_string(),
            owner: "c".repeat(64),
            status: BlobStatus::AgeRestricted,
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
        let mut resp = Response::from_status(StatusCode::OK);

        set_admin_blob_response_headers(&mut resp, Some(&metadata), &hash);

        assert_eq!(resp.get_header_str("Content-Type"), Some("video/mp4"));
        assert_eq!(resp.get_header_str("Content-Length"), Some("1234"));
        assert_eq!(
            resp.get_header_str("X-Moderation-Status"),
            Some("AgeRestricted")
        );
    }

    fn sample_metadata(sha256: &str) -> BlobMetadata {
        serde_json::from_value(serde_json::json!({
            "sha256": sha256,
            "size": 123,
            "type": "video/mp4",
            "uploaded": "2026-12-29T00:00:00Z",
            "owner": "a".repeat(64),
            "status": "active"
        }))
        .expect("valid sample BlobMetadata JSON")
    }

    #[test]
    fn collect_user_blob_metadata_returns_present_rows_and_skips_missing() {
        let hashes = vec!["h1".to_string(), "missing".to_string(), "h2".to_string()];
        let blobs = collect_user_blob_metadata(&hashes, |hash| match hash {
            "h1" => Ok(Some(sample_metadata("h1"))),
            "missing" => Ok(None),
            "h2" => Ok(Some(sample_metadata("h2"))),
            other => panic!("unexpected hash {other}"),
        })
        .expect("missing metadata should not fail collection");

        let collected: Vec<&str> = blobs.iter().map(|b| b.sha256.as_str()).collect();
        assert_eq!(collected, vec!["h1", "h2"]);
    }

    #[test]
    fn collect_user_blob_metadata_propagates_kv_lookup_error_as_5xx() {
        let hashes = vec!["h1".to_string(), "h2".to_string(), "h3".to_string()];
        let err = collect_user_blob_metadata(&hashes, |hash| match hash {
            "h1" => Ok(Some(sample_metadata("h1"))),
            "h2" => Err(BlossomError::MetadataError("transient kv failure".into())),
            other => panic!("should stop after error, got {other}"),
        })
        .expect_err("transient KV lookup error must not be swallowed");

        assert_eq!(err.status_code(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(err.message().contains("transient kv failure"));
    }

    #[test]
    fn collect_user_blob_metadata_preserves_service_unavailable_503() {
        let hashes = vec!["h1".to_string()];
        let err = collect_user_blob_metadata(&hashes, |_| {
            Err(BlossomError::ServiceUnavailable {
                message: "kv rate limited".into(),
                retry_after: Some("2".into()),
            })
        })
        .expect_err("503 KV error must propagate");

        assert_eq!(err.status_code(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[test]
    fn collect_user_blob_metadata_page_fetches_only_slice_and_advances_past_missing_tail() {
        let h1 = "1".repeat(64);
        let h2 = "2".repeat(64);
        let h3 = "3".repeat(64);
        let hashes = vec![h3.clone(), h1.clone(), h2.clone()];

        let mut fetched = Vec::new();
        let page1 = collect_user_blob_metadata_page(
            &hashes,
            &blossom_core::user_blobs_page::UserBlobsPageQuery {
                after: None,
                limit: 2,
            },
            |hash| {
                fetched.push(hash.to_string());
                match hash {
                    h if h == h1 => Ok(Some(sample_metadata(&h1))),
                    // Simulate a dangling index entry on the last hash of page 1.
                    h if h == h2 => Ok(None),
                    other => panic!("must not fetch out-of-page hash {other}"),
                }
            },
        )
        .expect("page 1 should succeed");

        assert_eq!(fetched, vec![h1.clone(), h2.clone()]);
        assert_eq!(page1.items.len(), 1);
        assert_eq!(page1.items[0].sha256, h1);
        assert!(page1.pagination.has_more);
        assert_eq!(page1.pagination.total, 3);
        assert_eq!(page1.pagination.limit, 2);
        // Cursor advances to h2 (last hash in slice), not h1, so h2 is never re-read.
        assert_eq!(page1.pagination.next_after.as_deref(), Some(h2.as_str()));

        fetched.clear();
        let page2 = collect_user_blob_metadata_page(
            &hashes,
            &blossom_core::user_blobs_page::UserBlobsPageQuery {
                after: page1.pagination.next_after.clone(),
                limit: 2,
            },
            |hash| {
                fetched.push(hash.to_string());
                Ok(Some(sample_metadata(hash)))
            },
        )
        .expect("page 2 should succeed");

        assert_eq!(fetched, vec![h3.clone()]);
        assert_eq!(page2.items.len(), 1);
        assert_eq!(page2.items[0].sha256, h3);
        assert!(!page2.pagination.has_more);
        assert_eq!(page2.pagination.next_after, None);
    }

    #[test]
    fn conditional_status_update_refuses_mismatch_and_applies_match_via_cas() {
        let hash = "f".repeat(64);
        let mut initial = sample_metadata(&hash);
        initial.status = BlobStatus::Banned;
        let state = std::cell::RefCell::new((initial, 1u64));
        let writes = std::cell::Cell::new(0usize);

        let lookup_state = || {
            let (ref stored, generation) = *state.borrow();
            Ok(Some((
                serde_json::to_string(&Some(stored)).unwrap(),
                generation,
            )))
        };
        let write_state = |body: String, expected_gen: Option<u64>, _| {
            let mut guard = state.borrow_mut();
            assert_eq!(expected_gen, Some(guard.1));
            writes.set(writes.get() + 1);
            guard.0 = serde_json::from_str::<Option<BlobMetadata>>(&body)
                .unwrap()
                .unwrap();
            guard.1 += 1;
            Ok(true)
        };

        // Caller expects active/pending: must conflict without writing.
        let outcome = crate::metadata::update_blob_status_conditional_with_io(
            BlobStatus::AgeRestricted,
            Some(&[BlobStatus::Active, BlobStatus::Pending]),
            &mut || lookup_state(),
            &mut |body, expected_gen, ttl| write_state(body, expected_gen, ttl),
        )
        .expect("CAS loop should succeed")
        .expect("conditional update should return Conflict outcome");
        assert_eq!(
            outcome,
            ConditionalStatusUpdate::Conflict {
                current_status: BlobStatus::Banned,
            }
        );
        assert_eq!(writes.get(), 0);
        assert_eq!(state.borrow().0.status, BlobStatus::Banned);

        // Matching expected_status applies the transition.
        let outcome = crate::metadata::update_blob_status_conditional_with_io(
            BlobStatus::AgeRestricted,
            Some(&[BlobStatus::Banned]),
            &mut || lookup_state(),
            &mut |body, expected_gen, ttl| write_state(body, expected_gen, ttl),
        )
        .expect("CAS loop should succeed")
        .expect("matching conditional update should succeed");
        assert_eq!(
            outcome,
            ConditionalStatusUpdate::Updated {
                old_status: BlobStatus::Banned,
            }
        );
        assert_eq!(writes.get(), 1);
        assert_eq!(state.borrow().0.status, BlobStatus::AgeRestricted);

        // Omitting expected_status keeps unconditional behavior.
        let outcome = crate::metadata::update_blob_status_conditional_with_io(
            BlobStatus::Active,
            None,
            &mut || lookup_state(),
            &mut |body, expected_gen, ttl| write_state(body, expected_gen, ttl),
        )
        .expect("CAS loop should succeed")
        .expect("unconditional update should succeed");
        assert_eq!(
            outcome,
            ConditionalStatusUpdate::Updated {
                old_status: BlobStatus::AgeRestricted,
            }
        );
        assert_eq!(writes.get(), 2);
        assert_eq!(state.borrow().0.status, BlobStatus::Active);

        // Concurrent moderation race: first lookup sees Active (matches), write
        // loses CAS because another writer committed Banned, retry sees Banned
        // and refuses with Conflict without overwriting Banned.
        let attempt = std::cell::Cell::new(0usize);
        let race_writes = std::cell::Cell::new(0usize);
        let outcome = crate::metadata::update_blob_status_conditional_with_io(
            BlobStatus::AgeRestricted,
            Some(&[BlobStatus::Active, BlobStatus::Pending]),
            &mut || {
                attempt.set(attempt.get() + 1);
                lookup_state()
            },
            &mut |_body, expected_gen, _| {
                let mut guard = state.borrow_mut();
                assert_eq!(expected_gen, Some(guard.1));
                race_writes.set(race_writes.get() + 1);
                // Simulate concurrent BAN winning before our write landed.
                guard.0.status = BlobStatus::Banned;
                guard.1 += 1;
                Ok(false)
            },
        )
        .expect("CAS loop should succeed")
        .expect("raced conditional update should return Conflict");
        assert_eq!(attempt.get(), 2);
        assert_eq!(race_writes.get(), 1);
        assert_eq!(
            outcome,
            ConditionalStatusUpdate::Conflict {
                current_status: BlobStatus::Banned,
            }
        );
        assert_eq!(state.borrow().0.status, BlobStatus::Banned);

        // Missing blob and JSON null erasure fence both return NotFound without writing.
        let current_gen = state.borrow().1;
        for missing_body in [None, Some(("null".to_string(), current_gen))] {
            let err = crate::metadata::update_blob_status_conditional_with_io(
                BlobStatus::Banned,
                Some(&[BlobStatus::Active]),
                &mut || Ok(missing_body.clone()),
                &mut |_, _, _| {
                    writes.set(writes.get() + 1);
                    Ok(true)
                },
            )
            .expect("CAS loop should succeed")
            .expect_err("missing or erased blob must return NotFound");
            assert_eq!(err.status_code(), StatusCode::NOT_FOUND);
        }
        assert_eq!(writes.get(), 2);
    }
}

/// Validate session cookie against KV store
fn validate_session(req: &Request) -> Result<()> {
    let token = get_session_cookie(req)
        .ok_or_else(|| BlossomError::AuthRequired("No session cookie".into()))?;

    // Validate token format (64 hex chars)
    if token.len() != 64 || !token.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(BlossomError::AuthRequired("Invalid session token".into()));
    }

    let store = KVStore::open(SESSION_KV_STORE)
        .map_err(|e| BlossomError::Internal(format!("KV store error: {}", e)))?
        .ok_or_else(|| BlossomError::Internal("KV store not found".into()))?;

    let key = format!("{}{}", SESSION_PREFIX, token);

    match store.lookup(&key) {
        Ok(mut result) => {
            let body = result.take_body().into_string();
            let session: SessionData = serde_json::from_str(&body)
                .map_err(|_| BlossomError::AuthRequired("Invalid session data".into()))?;

            // Check expiry using current epoch
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();

            if now > session.expires_at {
                // Expired - clean up
                let _ = store.delete(&key);
                return Err(BlossomError::AuthRequired("Session expired".into()));
            }

            Ok(())
        }
        Err(_) => Err(BlossomError::AuthRequired("Session not found".into())),
    }
}

/// Generate a cryptographically random session token (32 bytes = 64 hex chars)
fn generate_session_token() -> String {
    use sha2::{Digest, Sha256};
    // Use multiple entropy sources since we don't have a CSPRNG in Fastly Compute
    let mut hasher = Sha256::new();

    // Use current time in nanoseconds
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    hasher.update(now.as_nanos().to_le_bytes());

    // Use the request processing counter (unique per request)
    hasher.update(b"session-token-entropy");

    // Add some additional entropy from memory addresses
    let stack_var = 0u64;
    hasher.update(format!("{:p}", &stack_var).as_bytes());

    // Add timestamp again with different precision for more entropy
    hasher.update(now.as_micros().to_le_bytes());

    hex::encode(hasher.finalize())
}

/// Create a session in KV store and return Set-Cookie header value
fn create_session(provider: &str, identity: &str) -> Result<String> {
    let token = generate_session_token();

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let session = SessionData {
        provider: provider.to_string(),
        identity: identity.to_string(),
        created_at: crate::storage::current_timestamp(),
        expires_at: now + SESSION_TTL_SECS,
    };

    let json = serde_json::to_string(&session)
        .map_err(|e| BlossomError::Internal(format!("Failed to serialize session: {}", e)))?;

    let store = KVStore::open(SESSION_KV_STORE)
        .map_err(|e| BlossomError::Internal(format!("KV store error: {}", e)))?
        .ok_or_else(|| BlossomError::Internal("KV store not found".into()))?;

    let key = format!("{}{}", SESSION_PREFIX, token);
    store
        .insert(&key, json)
        .map_err(|e| BlossomError::Internal(format!("Failed to store session: {}", e)))?;

    Ok(token)
}

/// Get config value from Fastly config store
pub(crate) fn get_config(key: &str) -> Option<String> {
    crate::storage::optional_config(key).ok().flatten()
}

/// Get secret value from Fastly secret store
fn get_secret(key: &str) -> Option<String> {
    fastly::secret_store::SecretStore::open("blossom_secrets")
        .ok()
        .and_then(|store| store.get(key))
        .map(|secret| {
            String::from_utf8(secret.plaintext().to_vec())
                .unwrap_or_default()
                .trim()
                .to_string()
        })
        .filter(|s| !s.is_empty())
}

/// POST /admin/auth/google - Validate Google ID token and create session
pub fn handle_google_auth(mut req: Request) -> Result<Response> {
    let body = req.take_body().into_string();

    // Parse the ID token from the request body
    let payload: serde_json::Value = serde_json::from_str(&body)
        .map_err(|e| BlossomError::BadRequest(format!("Invalid JSON: {}", e)))?;

    let id_token = payload["id_token"]
        .as_str()
        .ok_or_else(|| BlossomError::BadRequest("Missing 'id_token' field".into()))?;

    // Validate via Google's tokeninfo endpoint
    let tokeninfo_url = format!(
        "https://oauth2.googleapis.com/tokeninfo?id_token={}",
        id_token
    );

    let mut google_req = Request::new(Method::GET, &tokeninfo_url);
    google_req.set_stale_if_error(0);
    google_req.set_header("Host", "oauth2.googleapis.com");

    let mut google_resp = google_req
        .send("google_oauth")
        .map_err(|e| BlossomError::Internal(format!("Google token validation failed: {}", e)))?;

    if !google_resp.get_status().is_success() {
        return Err(BlossomError::Forbidden("Invalid Google ID token".into()));
    }

    let token_body = google_resp.take_body().into_string();
    let token_info: serde_json::Value = serde_json::from_str(&token_body)
        .map_err(|e| BlossomError::Internal(format!("Invalid tokeninfo response: {}", e)))?;

    // Check the hosted domain claim
    let allowed_domain =
        get_config("google_allowed_domain").unwrap_or_else(|| "divine.video".to_string());
    let hd = token_info["hd"].as_str().unwrap_or("");

    if hd != allowed_domain {
        eprintln!(
            "[AUTH] Google login rejected: domain '{}' not allowed (expected '{}')",
            hd, allowed_domain
        );
        return Err(BlossomError::Forbidden(format!(
            "Only @{} accounts are allowed",
            allowed_domain
        )));
    }

    // Verify the audience matches our client ID
    if let Some(expected_client_id) = get_config("google_client_id") {
        let aud = token_info["aud"].as_str().unwrap_or("");
        if aud != expected_client_id {
            return Err(BlossomError::Forbidden("Token audience mismatch".into()));
        }
    }

    let email = token_info["email"].as_str().unwrap_or("unknown");
    eprintln!("[AUTH] Google login success: {}", email);

    // Create session
    let token = create_session("google", email)?;

    let mut resp = Response::from_status(StatusCode::OK);
    resp.set_header(header::CONTENT_TYPE, "application/json");
    resp.set_header(
        "Set-Cookie",
        format!(
            "admin_session={}; HttpOnly; Secure; SameSite=Strict; Path=/admin; Max-Age={}",
            token, SESSION_TTL_SECS
        ),
    );
    resp.set_body(r#"{"success":true}"#);

    Ok(resp)
}

/// GET /admin/auth/github - Redirect to GitHub OAuth
pub fn handle_github_auth_redirect(_req: Request) -> Result<Response> {
    let client_id = get_secret("github_client_id")
        .ok_or_else(|| BlossomError::Internal("GitHub client ID not configured".into()))?;

    // Generate state for CSRF protection
    let state = generate_session_token();

    // Store state in KV with short TTL for CSRF validation
    let store = KVStore::open(SESSION_KV_STORE)
        .map_err(|e| BlossomError::Internal(format!("KV store error: {}", e)))?
        .ok_or_else(|| BlossomError::Internal("KV store not found".into()))?;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let state_data = serde_json::json!({
        "created_at": now,
        "expires_at": now + 600, // 10 minutes
    });

    let state_key = format!("oauth_state:{}", state);
    store
        .insert(&state_key, state_data.to_string())
        .map_err(|e| BlossomError::Internal(format!("Failed to store state: {}", e)))?;

    let redirect_url = format!(
        "https://github.com/login/oauth/authorize?client_id={}&state={}&scope=read:org",
        client_id, state
    );

    let mut resp = Response::from_status(StatusCode::FOUND);
    resp.set_header("Location", &redirect_url);

    Ok(resp)
}

/// GET /admin/auth/github/callback - Handle GitHub OAuth callback
pub fn handle_github_callback(req: Request) -> Result<Response> {
    let url = req.get_url();
    let query_pairs: std::collections::HashMap<_, _> = url
        .query_pairs()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();

    let code = query_pairs
        .get("code")
        .ok_or_else(|| BlossomError::BadRequest("Missing 'code' parameter".into()))?;

    let state = query_pairs
        .get("state")
        .ok_or_else(|| BlossomError::BadRequest("Missing 'state' parameter".into()))?;

    // Validate CSRF state
    let store = KVStore::open(SESSION_KV_STORE)
        .map_err(|e| BlossomError::Internal(format!("KV store error: {}", e)))?
        .ok_or_else(|| BlossomError::Internal("KV store not found".into()))?;

    let state_key = format!("oauth_state:{}", state);
    match store.lookup(&state_key) {
        Ok(mut result) => {
            let body = result.take_body().into_string();
            let state_data: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();

            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();

            let expires_at = state_data["expires_at"].as_u64().unwrap_or(0);
            if now > expires_at {
                return Err(BlossomError::Forbidden("OAuth state expired".into()));
            }

            // Delete used state
            let _ = store.delete(&state_key);
        }
        Err(_) => {
            return Err(BlossomError::Forbidden("Invalid OAuth state".into()));
        }
    }

    // Exchange code for access token
    let client_id = get_secret("github_client_id")
        .ok_or_else(|| BlossomError::Internal("GitHub client ID not configured".into()))?;
    let client_secret = get_secret("github_client_secret")
        .ok_or_else(|| BlossomError::Internal("GitHub client secret not configured".into()))?;

    let token_body = format!(
        "client_id={}&client_secret={}&code={}",
        client_id, client_secret, code
    );

    let mut token_req = Request::new(Method::POST, "https://github.com/login/oauth/access_token");
    token_req.set_header("Host", "github.com");
    token_req.set_header("Accept", "application/json");
    token_req.set_header("Content-Type", "application/x-www-form-urlencoded");
    token_req.set_body(token_body);

    let mut token_resp = token_req
        .send("github_oauth")
        .map_err(|e| BlossomError::Internal(format!("GitHub token exchange failed: {}", e)))?;

    if !token_resp.get_status().is_success() {
        return Err(BlossomError::Internal(
            "GitHub token exchange failed".into(),
        ));
    }

    let token_resp_body = token_resp.take_body().into_string();
    let token_data: serde_json::Value = serde_json::from_str(&token_resp_body)
        .map_err(|e| BlossomError::Internal(format!("Invalid GitHub token response: {}", e)))?;

    let access_token = token_data["access_token"].as_str().ok_or_else(|| {
        let error = token_data["error"].as_str().unwrap_or("unknown");
        BlossomError::Forbidden(format!("GitHub OAuth error: {}", error))
    })?;

    // Get user info
    let mut user_req = Request::new(Method::GET, "https://api.github.com/user");
    user_req.set_stale_if_error(0);
    user_req.set_header("Host", "api.github.com");
    user_req.set_header("Authorization", &format!("Bearer {}", access_token));
    user_req.set_header("User-Agent", "Divine-Blossom-Admin");
    user_req.set_header("Accept", "application/json");

    let mut user_resp = user_req
        .send("github_api")
        .map_err(|e| BlossomError::Internal(format!("GitHub user API failed: {}", e)))?;

    if !user_resp.get_status().is_success() {
        return Err(BlossomError::Internal(
            "Failed to get GitHub user info".into(),
        ));
    }

    let user_body = user_resp.take_body().into_string();
    let user_data: serde_json::Value = serde_json::from_str(&user_body)
        .map_err(|e| BlossomError::Internal(format!("Invalid GitHub user response: {}", e)))?;

    let username = user_data["login"].as_str().unwrap_or("unknown");

    // Check org membership
    let allowed_org = get_config("github_allowed_org");
    if let Some(ref org) = allowed_org {
        let mut orgs_req = Request::new(Method::GET, "https://api.github.com/user/orgs");
        orgs_req.set_stale_if_error(0);
        orgs_req.set_header("Host", "api.github.com");
        orgs_req.set_header("Authorization", &format!("Bearer {}", access_token));
        orgs_req.set_header("User-Agent", "Divine-Blossom-Admin");
        orgs_req.set_header("Accept", "application/json");

        let mut orgs_resp = orgs_req
            .send("github_api")
            .map_err(|e| BlossomError::Internal(format!("GitHub orgs API failed: {}", e)))?;

        if !orgs_resp.get_status().is_success() {
            return Err(BlossomError::Internal("Failed to get GitHub orgs".into()));
        }

        let orgs_body = orgs_resp.take_body().into_string();
        let orgs: Vec<serde_json::Value> = serde_json::from_str(&orgs_body)
            .map_err(|e| BlossomError::Internal(format!("Invalid GitHub orgs response: {}", e)))?;

        let is_member = orgs
            .iter()
            .any(|o| o["login"].as_str().unwrap_or("") == org.as_str());

        if !is_member {
            eprintln!(
                "[AUTH] GitHub login rejected: user '{}' not in org '{}'",
                username, org
            );
            return Err(BlossomError::Forbidden(format!(
                "User '{}' is not a member of the '{}' organization",
                username, org
            )));
        }
    }

    eprintln!("[AUTH] GitHub login success: {}", username);

    // Create session
    let session_token = create_session("github", username)?;

    // Redirect to admin dashboard with session cookie
    let mut resp = Response::from_status(StatusCode::FOUND);
    resp.set_header("Location", "/admin");
    resp.set_header(
        "Set-Cookie",
        format!(
            "admin_session={}; HttpOnly; Secure; SameSite=Strict; Path=/admin; Max-Age={}",
            session_token, SESSION_TTL_SECS
        ),
    );

    Ok(resp)
}

/// POST /admin/logout - Destroy session
pub fn handle_logout(req: Request) -> Result<Response> {
    if let Some(token) = get_session_cookie(&req) {
        // Delete session from KV store
        if let Ok(Some(store)) = KVStore::open(SESSION_KV_STORE) {
            let key = format!("{}{}", SESSION_PREFIX, token);
            let _ = store.delete(&key);
        }
    }

    let mut resp = Response::from_status(StatusCode::OK);
    resp.set_header(header::CONTENT_TYPE, "application/json");
    // Clear the cookie
    resp.set_header(
        "Set-Cookie",
        "admin_session=; HttpOnly; Secure; SameSite=Strict; Path=/admin; Max-Age=0",
    );
    resp.set_body(r#"{"success":true}"#);

    Ok(resp)
}

/// GET /admin - Serve HTML dashboard (login page or dashboard based on auth)
pub fn handle_admin_dashboard(req: Request) -> Result<Response> {
    let is_authenticated = validate_admin_auth(&req).is_ok();

    let html = if is_authenticated {
        ADMIN_HTML
    } else {
        ADMIN_LOGIN_HTML
    };

    let mut resp = Response::from_status(StatusCode::OK);
    resp.set_header(header::CONTENT_TYPE, "text/html; charset=utf-8");
    resp.set_body(html);
    Ok(resp)
}

/// GET /admin/api/stats - Global statistics
pub fn handle_admin_stats(req: Request) -> Result<Response> {
    validate_admin_auth(&req)?;

    let stats = get_global_stats()?;
    json_response(StatusCode::OK, &stats)
}

/// GET /admin/api/recent - Recent uploads with metadata
/// Query params: ?offset=N&limit=M (default limit=50)
pub fn handle_admin_recent(req: Request) -> Result<Response> {
    validate_admin_auth(&req)?;

    // Parse pagination params
    let url = req.get_url();
    let query_pairs: std::collections::HashMap<_, _> = url
        .query_pairs()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    let offset: usize = query_pairs
        .get("offset")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let limit: usize = query_pairs
        .get("limit")
        .and_then(|v| v.parse().ok())
        .unwrap_or(50);

    let recent = get_recent_index()?;
    let total = recent.hashes.len();

    // Apply pagination
    let end = std::cmp::min(offset + limit, total);
    let page_hashes = if offset < total {
        &recent.hashes[offset..end]
    } else {
        &[] as &[String]
    };

    // Fetch metadata for page
    let mut blobs: Vec<BlobMetadata> = Vec::new();
    for hash in page_hashes {
        if let Ok(Some(metadata)) = get_blob_metadata(hash) {
            blobs.push(metadata);
        }
    }

    let response = serde_json::json!({
        "items": blobs,
        "pagination": {
            "offset": offset,
            "limit": limit,
            "total": total,
            "has_more": end < total
        }
    });

    json_response(StatusCode::OK, &response)
}

/// GET /admin/api/users - List of uploaders with counts
/// Query params: ?offset=N&limit=M (default limit=50)
pub fn handle_admin_users(req: Request) -> Result<Response> {
    validate_admin_auth(&req)?;

    // Parse pagination params
    let url = req.get_url();
    let query_pairs: std::collections::HashMap<_, _> = url
        .query_pairs()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    let offset: usize = query_pairs
        .get("offset")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let limit: usize = query_pairs
        .get("limit")
        .and_then(|v| v.parse().ok())
        .unwrap_or(50);

    let user_index = get_user_index()?;
    let total = user_index.pubkeys.len();

    // Apply pagination first (before expensive blob count lookups)
    let end = std::cmp::min(offset + limit, total);
    let page_pubkeys = if offset < total {
        &user_index.pubkeys[offset..end]
    } else {
        &[] as &[String]
    };

    // Get blob count only for paginated users
    let mut users: Vec<UserSummary> = Vec::new();
    for pubkey in page_pubkeys {
        let blobs = get_user_blobs(pubkey).unwrap_or_default();
        users.push(UserSummary {
            pubkey: pubkey.clone(),
            blob_count: blobs.len() as u64,
        });
    }

    // Sort by blob count descending (within this page)
    users.sort_by(|a, b| b.blob_count.cmp(&a.blob_count));

    let response = serde_json::json!({
        "items": users,
        "pagination": {
            "offset": offset,
            "limit": limit,
            "total": total,
            "has_more": end < total
        }
    });

    json_response(StatusCode::OK, &response)
}

#[derive(Serialize)]
struct UserSummary {
    pubkey: String,
    blob_count: u64,
}

#[derive(Serialize)]
struct UserBlobsPagination {
    after: Option<String>,
    next_after: Option<String>,
    limit: usize,
    total: usize,
    has_more: bool,
}

#[derive(Serialize)]
struct UserBlobsPageResponse {
    items: Vec<BlobMetadata>,
    pagination: UserBlobsPagination,
}

/// GET /admin/api/user/{pubkey} - User's blobs
///
/// Supports optional keyset pagination with `?limit=N` and/or `?after=<sha256>`
/// (sorted in ascending `sha256` order), returning `{ items, pagination }` and
/// fetching metadata only for the requested page. Callers that omit both
/// parameters receive the legacy full JSON array response.
pub fn handle_admin_user_blobs(req: Request, pubkey: &str) -> Result<Response> {
    validate_admin_auth(&req)?;

    let url = req.get_url();
    let query_pairs: Vec<(String, String)> = url
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    let page_query =
        parse_user_blobs_page_query(query_pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())))
            .map_err(BlossomError::BadRequest)?;

    let hashes = get_user_blobs(pubkey)?;
    if let Some(query) = page_query {
        let response = collect_user_blob_metadata_page(&hashes, &query, get_blob_metadata)?;
        return json_response(StatusCode::OK, &response);
    }

    let blobs = collect_user_blob_metadata(&hashes, get_blob_metadata)?;
    json_response(StatusCode::OK, &blobs)
}

fn collect_user_blob_metadata_page<F>(
    hashes: &[String],
    query: &UserBlobsPageQuery,
    fetch_metadata: F,
) -> Result<UserBlobsPageResponse>
where
    F: FnMut(&str) -> Result<Option<BlobMetadata>>,
{
    let hash_page = slice_user_blobs_page(hashes, query);
    let items = collect_user_blob_metadata(&hash_page.hashes, fetch_metadata)?;
    Ok(UserBlobsPageResponse {
        items,
        pagination: UserBlobsPagination {
            after: hash_page.after,
            next_after: hash_page.next_after,
            limit: hash_page.limit,
            total: hash_page.total,
            has_more: hash_page.has_more,
        },
    })
}

fn collect_user_blob_metadata<F>(
    hashes: &[String],
    mut fetch_metadata: F,
) -> Result<Vec<BlobMetadata>>
where
    F: FnMut(&str) -> Result<Option<BlobMetadata>>,
{
    let mut blobs = Vec::with_capacity(hashes.len());
    for hash in hashes {
        // Propagate transient KV/storage lookup errors (5xx) rather than
        // returning a silently incomplete 200 list to bulk-action callers.
        if let Some(metadata) = fetch_metadata(hash)? {
            blobs.push(metadata);
        }
    }
    Ok(blobs)
}

/// GET /admin/api/blob/{hash} - Single blob detail
pub fn handle_admin_blob_detail(req: Request, hash: &str) -> Result<Response> {
    validate_admin_auth(&req)?;

    let metadata =
        get_blob_metadata(hash)?.ok_or_else(|| BlossomError::NotFound("Blob not found".into()))?;

    json_response(StatusCode::OK, &metadata)
}

fn set_admin_blob_response_headers(
    resp: &mut Response,
    metadata: Option<&BlobMetadata>,
    hash: &str,
) {
    let is_partial = resp.get_status() == StatusCode::PARTIAL_CONTENT;

    if let Some(metadata) = metadata {
        resp.set_header("Content-Type", &metadata.mime_type);
        resp.set_header("X-Sha256", &metadata.sha256);
        resp.set_header("X-Moderation-Status", &format!("{:?}", metadata.status));
        if !is_partial {
            resp.set_header("Content-Length", metadata.size.to_string());
        }
    } else {
        if !is_partial {
            let content_length = resp
                .get_header_str("content-length")
                .map(|s| s.to_string())
                .or_else(|| {
                    resp.get_header_str("x-goog-stored-content-length")
                        .map(|s| s.to_string())
                });
            if let Some(content_length) = content_length {
                resp.set_header("Content-Length", &content_length);
            }
        }
        resp.set_header("X-Sha256", hash);
    }

    crate::add_private_cache_headers(resp, hash);
    resp.set_header("Accept-Ranges", "bytes");

    // Inline CORS headers (add_cors_headers is private to main.rs)
    resp.set_header("Access-Control-Allow-Origin", "*");
    resp.set_header("Access-Control-Allow-Methods", "GET, HEAD, OPTIONS");
    resp.set_header(
        "Access-Control-Allow-Headers",
        "Authorization, Content-Type, Range, X-Request-Id",
    );
}

/// GET /admin/api/blob/{hash}/content - Serve blob content regardless of moderation status
/// Used by divine-moderation-service admin proxy for moderator review of flagged content
pub fn handle_admin_blob_content(req: Request, hash: &str) -> Result<Response> {
    validate_admin_auth(&req)?;

    // Metadata is preferred for headers/status, but storage remains the source of truth
    // for older blobs that were preserved in GCS without a surviving KV row.
    let metadata = get_blob_metadata(hash)?;

    // Get Range header for partial content support
    let range = req
        .get_header(header::RANGE)
        .and_then(|h| h.to_str().ok())
        .map(|s| s.to_string());

    // Download from storage (GCS with CDN fallback) — no moderation gating
    let result =
        download_blob_with_fallback(hash, range.as_deref(), metadata.as_ref().map(|m| m.size))?;
    let mut resp = result.response;
    set_admin_blob_response_headers(&mut resp, metadata.as_ref(), hash);

    Ok(resp)
}

/// POST /admin/api/moderate - Change blob status
#[derive(Deserialize)]
struct ModerateRequest {
    sha256: String,
    action: String,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    expected_status: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct RestoreRequest {
    sha256: String,
    #[serde(default)]
    status: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct QuarantineRequest {
    sha256: String,
    hold_id: String,
    version: u64,
    action: QuarantineAction,
}

fn quarantine_status_response(hash: &str) -> Result<Response> {
    let metadata = get_blob_metadata_uncached(hash)?;
    let holds = get_quarantine_holds(hash)?;
    let hold_ids = holds.active_ids();
    let quarantined = !hold_ids.is_empty();
    let base_status = metadata.map(|metadata| metadata.status.as_api_str());
    let entries: Vec<_> = holds
        .holds
        .iter()
        .map(|(id, hold)| {
            serde_json::json!({
                "hold_id": id, "version": hold.version, "active": hold.active,
            })
        })
        .collect();
    let body = serde_json::json!({
        "sha256": hash,
        "base_status": base_status,
        "effective_status": if quarantined { "quarantined" } else { base_status.unwrap_or("not_found") },
        "quarantined": quarantined,
        "hold_ids": hold_ids,
        "holds": entries,
    });
    let mut response = json_response(StatusCode::OK, &body)?;
    crate::add_private_cache_headers(&mut response, hash);
    Ok(response)
}

/// Add/release only the named versioned review hold; base policy is untouched.
pub fn handle_admin_quarantine_action(mut req: Request) -> Result<Response> {
    validate_admin_auth(&req)?;
    let payload: QuarantineRequest = serde_json::from_str(&req.take_body().into_string())
        .map_err(|error| BlossomError::BadRequest(format!("Invalid JSON: {error}")))?;
    validate_sha256_format(&payload.sha256)?;
    validate_hold_id(&payload.hold_id).map_err(BlossomError::BadRequest)?;
    validate_hold_version(payload.version).map_err(BlossomError::BadRequest)?;
    let hash = payload.sha256.to_lowercase();
    update_quarantine_holds(&hash, &payload.hold_id, payload.version, payload.action)?;
    // Retry this targeted purge even after idempotent or stale mutations.
    crate::storage::purge_policy_cache(&hash)?;
    quarantine_status_response(&hash)
}

pub fn handle_admin_quarantine_status(req: Request, hash: &str) -> Result<Response> {
    validate_admin_auth(&req)?;
    validate_sha256_format(hash)?;
    quarantine_status_response(&hash.to_lowercase())
}

pub fn handle_admin_moderate_action(mut req: Request) -> Result<Response> {
    let req_id = crate::req_id::for_request(&req);

    validate_admin_auth(&req)?;

    let body = req.take_body().into_string();
    let moderate_req: ModerateRequest = serde_json::from_str(&body)
        .map_err(|e| BlossomError::BadRequest(format!("Invalid JSON: {}", e)))?;

    validate_sha256_format(&moderate_req.sha256)?;
    let expected_statuses = parse_expected_statuses(moderate_req.expected_status.as_ref())?;

    // Read uncached metadata so conditional status checks cannot be defeated by
    // POP-local metadata cache staleness, without spending a kv_origin secret slot.
    let metadata = get_blob_metadata_uncached(&moderate_req.sha256)?
        .ok_or_else(|| BlossomError::NotFound("Blob not found".into()))?;
    let mut old_status = metadata.status;

    if let Some(ref allowed) = expected_statuses {
        if !allowed.contains(&old_status) {
            let response =
                build_status_conflict_response(&moderate_req.sha256, old_status, allowed);
            return json_response(StatusCode::CONFLICT, &response);
        }
    }

    // Creator-delete: thin adapter over handle_creator_delete so /admin/moderate
    // and /admin/api/moderate produce the same response contract.
    //
    // Audit strategy: write `creator_delete_attempt` before the helper call and
    // `creator_delete` after success. A failure path leaves an attempt entry
    // without a paired success, which operators can query for directly. This
    // closes the audit gap that would otherwise exist if a soft-delete
    // succeeded but the physical byte delete failed (soft-delete is durable
    // even though we propagate the error to the caller).
    if moderate_req.action.eq_ignore_ascii_case("DELETE") {
        let reason = moderate_req
            .reason
            .as_deref()
            .unwrap_or("Creator-initiated deletion via kind 5");

        let physical_delete_enabled =
            get_config("ENABLE_PHYSICAL_DELETE").as_deref() == Some("true");

        let meta_json = serde_json::to_string(&metadata).ok();

        write_audit_log(
            &moderate_req.sha256,
            "creator_delete_attempt",
            &metadata.owner,
            None,
            meta_json.as_deref(),
            Some(reason),
        );

        let outcome = match handle_creator_delete_conditional(
            &moderate_req.sha256,
            &metadata,
            reason,
            physical_delete_enabled,
            &req_id,
            expected_statuses.as_deref(),
        )
        .map_err(|e| {
            eprintln!(
                "[req={}] [CREATOR-DELETE] handle_creator_delete failed for {}: {}",
                req_id, moderate_req.sha256, e
            );
            e
        })? {
            ConditionalCreatorDeleteOutcome::Deleted(outcome) => outcome,
            ConditionalCreatorDeleteOutcome::Conflict { current_status } => {
                let response = build_status_conflict_response(
                    &moderate_req.sha256,
                    current_status,
                    expected_statuses.as_deref().unwrap_or(&[]),
                );
                return json_response(StatusCode::CONFLICT, &response);
            }
        };

        write_audit_log(
            &moderate_req.sha256,
            "creator_delete",
            &metadata.owner,
            None,
            meta_json.as_deref(),
            Some(reason),
        );

        let response = build_creator_delete_response(&moderate_req.sha256, &outcome);
        return json_response(StatusCode::OK, &response);
    }

    let new_status = map_admin_api_action(&moderate_req.action)?;

    if old_status != new_status {
        if old_status == BlobStatus::Deleted {
            match restore_soft_deleted_blob_conditional(
                &moderate_req.sha256,
                &metadata,
                new_status,
                expected_statuses.as_deref(),
            )? {
                ConditionalStatusUpdate::Updated {
                    old_status: actual_old_status,
                } => {
                    old_status = actual_old_status;
                }
                ConditionalStatusUpdate::Conflict { current_status } => {
                    let response = build_status_conflict_response(
                        &moderate_req.sha256,
                        current_status,
                        expected_statuses.as_deref().unwrap_or(&[]),
                    );
                    return json_response(StatusCode::CONFLICT, &response);
                }
            }
        } else {
            match update_blob_status_conditional(
                &moderate_req.sha256,
                new_status,
                expected_statuses.as_deref(),
            )? {
                ConditionalStatusUpdate::Updated {
                    old_status: actual_old_status,
                } => {
                    old_status = actual_old_status;
                    let _ = update_stats_on_status_change(old_status, new_status);
                }
                ConditionalStatusUpdate::Conflict { current_status } => {
                    let response = build_status_conflict_response(
                        &moderate_req.sha256,
                        current_status,
                        expected_statuses.as_deref().unwrap_or(&[]),
                    );
                    return json_response(StatusCode::CONFLICT, &response);
                }
            }
        }
    }
    // Repeat eviction even when a prior attempt already committed the status
    // but failed to receive both CDN purge acknowledgements.
    if !(old_status == BlobStatus::Deleted && old_status != new_status) {
        crate::storage::purge_policy_cache(&moderate_req.sha256)?;
    }

    let response = serde_json::json!({
        "success": true,
        "sha256": moderate_req.sha256,
        "old_status": old_status.as_api_str(),
        "new_status": new_status.as_api_str()
    });

    json_response(StatusCode::OK, &response)
}

/// POST /admin/api/restore - Restore a previously soft-deleted blob
pub fn handle_admin_restore_action(mut req: Request) -> Result<Response> {
    validate_admin_auth(&req)?;

    let body = req.take_body().into_string();
    let restore_req: RestoreRequest = serde_json::from_str(&body)
        .map_err(|e| BlossomError::BadRequest(format!("Invalid JSON: {}", e)))?;

    validate_sha256_format(&restore_req.sha256)?;

    let metadata = get_blob_metadata(&restore_req.sha256)?
        .ok_or_else(|| BlossomError::NotFound("Blob not found".into()))?;
    let old_status = metadata.status;

    let new_status = parse_restore_status(restore_req.status.as_deref())?;
    let cdn_retry = crate::b2_cdn_purge::configured() && old_status == new_status;
    if old_status != BlobStatus::Deleted && !cdn_retry {
        return Err(BlossomError::BadRequest("Blob is not soft-deleted".into()));
    }
    if old_status == BlobStatus::Deleted {
        restore_soft_deleted_blob(&restore_req.sha256, &metadata, new_status)?;
    } else {
        // A prior restore may have committed metadata before purge failed.
        crate::storage::purge_policy_cache(&restore_req.sha256)?;
    }

    let response = serde_json::json!({
        "success": true,
        "restored": true,
        "sha256": restore_req.sha256,
        "old_status": old_status.as_api_str(),
        "new_status": new_status.as_api_str()
    });

    json_response(StatusCode::OK, &response)
}

/// POST /admin/api/bulk-approve - Approve all banned/restricted blobs in a batch
/// Body: {"hashes": ["hash1", "hash2", ...]} or {"approve_all_flagged": true}
/// When approve_all_flagged is true, hashes is used as the list to scan
pub fn handle_admin_bulk_approve(mut req: Request) -> Result<Response> {
    validate_admin_auth(&req)?;

    let body = req.take_body().into_string();
    let payload: serde_json::Value = serde_json::from_str(&body)
        .map_err(|e| BlossomError::BadRequest(format!("Invalid JSON: {}", e)))?;

    let hashes: Vec<String> = payload["hashes"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_lowercase()))
                .collect()
        })
        .unwrap_or_default();

    // skip_purge=true skips per-blob VCL purge (caller then purges each hash
    // by Surrogate-Key; never `purge --all` for routine moderation)
    let skip_purge = payload["skip_purge"].as_bool().unwrap_or(false);
    let queued_cdn_invalidation = crate::b2_cdn_purge::configured();

    if hashes.is_empty() {
        return Err(BlossomError::BadRequest("No hashes provided".into()));
    }

    let mut approved = 0u32;
    let mut already_ok = 0u32;
    let mut not_found = 0u32;
    let mut errors = 0u32;
    let mut approved_hashes: Vec<String> = Vec::new();

    for hash in &hashes {
        if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
            errors += 1;
            continue;
        }

        match get_blob_metadata(hash) {
            Ok(Some(meta)) => {
                if matches!(
                    meta.status,
                    BlobStatus::Banned | BlobStatus::Restricted | BlobStatus::AgeRestricted
                ) {
                    match update_blob_status(hash, BlobStatus::Active) {
                        Ok(()) => {
                            if !skip_purge {
                                let _ =
                                    update_stats_on_status_change(meta.status, BlobStatus::Active);
                            }
                            approved += 1;
                            approved_hashes.push(hash.clone());
                        }
                        Err(_) => errors += 1,
                    }
                } else {
                    already_ok += 1;
                }
            }
            Ok(None) => not_found += 1,
            Err(_) => errors += 1,
        }
    }

    if !skip_purge && !queued_cdn_invalidation && !approved_hashes.is_empty() {
        crate::purge_edge_cache_batch(&approved_hashes);
    }

    eprintln!(
        "[ADMIN] Bulk approve: {} approved, {} already_ok, {} not_found, {} errors (of {} hashes)",
        approved,
        already_ok,
        not_found,
        errors,
        hashes.len()
    );

    let response = serde_json::json!({
        "success": true,
        "total": hashes.len(),
        "approved": approved,
        "already_ok": already_ok,
        "not_found": not_found,
        "errors": errors,
        "approved_hashes": approved_hashes,
        "cdn_purge_pending_hashes": if queued_cdn_invalidation { approved_hashes.clone() } else { Vec::<String>::new() },
    });

    json_response(StatusCode::OK, &response)
}

/// POST /admin/api/scan-flagged - Scan a batch of hashes and return banned/restricted ones
/// Body: {"hashes": ["hash1", "hash2", ...]}
/// Returns which ones are banned/restricted without changing them
pub fn handle_admin_scan_flagged(mut req: Request) -> Result<Response> {
    validate_admin_auth(&req)?;

    let body = req.take_body().into_string();
    let payload: serde_json::Value = serde_json::from_str(&body)
        .map_err(|e| BlossomError::BadRequest(format!("Invalid JSON: {}", e)))?;

    let hashes: Vec<String> = payload["hashes"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_lowercase()))
                .collect()
        })
        .unwrap_or_default();

    let mut banned: Vec<String> = Vec::new();
    let mut restricted: Vec<String> = Vec::new();
    let mut age_restricted: Vec<String> = Vec::new();
    let mut active = 0u32;
    let mut pending = 0u32;
    let mut not_found = 0u32;

    for hash in &hashes {
        if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
            continue;
        }
        match get_blob_metadata(hash) {
            Ok(Some(meta)) => match meta.status {
                BlobStatus::Banned => banned.push(hash.clone()),
                BlobStatus::Restricted => restricted.push(hash.clone()),
                BlobStatus::AgeRestricted => age_restricted.push(hash.clone()),
                BlobStatus::Active => active += 1,
                BlobStatus::Pending => pending += 1,
                BlobStatus::Deleted => not_found += 1,
            },
            Ok(None) => not_found += 1,
            Err(_) => not_found += 1,
        }
    }

    let response = serde_json::json!({
        "total_scanned": hashes.len(),
        "banned": banned,
        "restricted": restricted,
        "age_restricted": age_restricted,
        "active": active,
        "pending": pending,
        "not_found": not_found,
    });

    json_response(StatusCode::OK, &response)
}

/// POST /admin/api/backfill - Initialize stats from existing data
/// Query params: ?offset=N&limit=M&reset=true
/// - offset: start at user index N (default 0)
/// - limit: process M users (default 50)
/// - reset: if true, reset stats before backfill (default false)
pub fn handle_admin_backfill(req: Request) -> Result<Response> {
    validate_admin_auth(&req)?;

    // Parse query parameters
    let url = req.get_url();
    let query_pairs: std::collections::HashMap<_, _> = url
        .query_pairs()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();

    let offset: usize = query_pairs
        .get("offset")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let limit: usize = query_pairs
        .get("limit")
        .and_then(|v| v.parse().ok())
        .unwrap_or(50);
    let reset: bool = query_pairs
        .get("reset")
        .map(|v| v == "true")
        .unwrap_or(false);

    // Get all users from the user index
    let user_index = get_user_index()?;
    let total_users = user_index.pubkeys.len();

    // Load existing stats or create new ones
    let mut stats = if reset {
        GlobalStats::new()
    } else {
        get_global_stats()?
    };

    // Get subset of users to process
    let end = std::cmp::min(offset + limit, total_users);
    let pubkeys_to_process: Vec<_> = user_index.pubkeys[offset..end].to_vec();

    eprintln!(
        "[BACKFILL] Processing users {}-{} of {} (batch size {})",
        offset,
        end,
        total_users,
        pubkeys_to_process.len()
    );

    // Collect all blobs with their metadata for sorting
    let mut all_blobs: Vec<(String, BlobMetadata)> = Vec::new();

    let mut blobs_processed = 0;
    for pubkey in &pubkeys_to_process {
        let hashes = get_user_blobs(pubkey).unwrap_or_default();

        for hash in hashes {
            if let Ok(Some(metadata)) = get_blob_metadata(&hash) {
                // Add to stats
                stats.add_blob(&metadata);
                blobs_processed += 1;

                // Collect for recent index (will sort by timestamp)
                all_blobs.push((hash, metadata));
            }
        }
    }

    // Sort all blobs by upload timestamp (newest first) for recent index
    all_blobs.sort_by(|a, b| b.1.uploaded.cmp(&a.1.uploaded));

    // Build recent index from sorted blobs
    // Get existing recent index and merge with new blobs, keeping newest 200
    let mut recent = if reset {
        RecentIndex::new()
    } else {
        get_recent_index()?
    };

    // Add sorted blobs to recent index (newest first)
    // Since RecentIndex.add() inserts at front, we need to add in reverse order
    // Or better: just rebuild with sorted hashes
    let mut all_hashes_with_time: Vec<(String, String)> = all_blobs
        .iter()
        .map(|(hash, meta)| (hash.clone(), meta.uploaded.clone()))
        .collect();

    // Also include existing recent hashes with their timestamps
    for hash in &recent.hashes {
        if !all_hashes_with_time.iter().any(|(h, _)| h == hash) {
            if let Ok(Some(meta)) = get_blob_metadata(hash) {
                all_hashes_with_time.push((hash.clone(), meta.uploaded.clone()));
            }
        }
    }

    // Sort by timestamp (newest first) and take top 200
    all_hashes_with_time.sort_by(|a, b| b.1.cmp(&a.1));
    all_hashes_with_time.truncate(RecentIndex::MAX_RECENT);

    // Rebuild recent index with properly sorted hashes
    recent.hashes = all_hashes_with_time.into_iter().map(|(h, _)| h).collect();

    // Set unique uploaders count
    stats.unique_uploaders = total_users as u64;

    eprintln!(
        "[BACKFILL] Processed {} blobs from {} users (batch {}-{})",
        blobs_processed,
        pubkeys_to_process.len(),
        offset,
        end
    );

    // Save the computed indices
    replace_global_stats(&stats)?;
    replace_recent_index(&recent)?;

    let has_more = end < total_users;
    let response = serde_json::json!({
        "success": true,
        "batch": {
            "offset": offset,
            "limit": limit,
            "processed_users": pubkeys_to_process.len(),
            "processed_blobs": blobs_processed,
            "next_offset": if has_more { Some(end) } else { None },
            "has_more": has_more
        },
        "totals": {
            "total_blobs": stats.total_blobs,
            "total_size_bytes": stats.total_size_bytes,
            "unique_uploaders": stats.unique_uploaders,
            "recent_count": recent.hashes.len()
        }
    });

    json_response(StatusCode::OK, &response)
}

/// `POST /admin/api/reset-stuck-transcodes`
///
/// Sweeps `BlobMetadata` records with `transcode_status = Processing` that have
/// been in that state for longer than `older_than_secs`. A readable HLS master
/// triggers verified worker reconciliation, otherwise the next client request
/// can retrigger a record reset to `Pending`.
///
/// Enumerates blobs via `get_user_index() -> for each pubkey: get_user_blobs`.
/// There is no KV-native list, so user-index iteration is the only full-coverage
/// enumeration available. Callers should shard via `hex_prefix` and paginate
/// via `user_offset` / `user_limit` for large deployments.
///
/// Request body (all fields optional):
/// ```json
/// {
///   "older_than_secs": 3600,
///   "dry_run": true,
///   "user_offset": 0,
///   "user_limit": 100,
///   "hex_prefix": "a"
/// }
/// ```
///
/// Response:
/// ```json
/// {
///   "dry_run": true,
///   "users_scanned": N,
///   "blobs_scanned": N,
///   "candidates": N,
///   "marked_complete": 0,
///   "verification_requested": N,
///   "verification_failed": N,
///   "reset_pending": N,
///   "reset_failed": N,
///   "skipped_not_stuck": N,
///   "skipped_too_recent": N,
///   "budget_exhausted": false,
///   "next_user_offset": N | null,
///   "next_blob_offset": N | null
/// }
/// ```
pub fn handle_admin_reset_stuck_transcodes(mut req: Request) -> Result<Response> {
    use crate::admin_sweep::{
        classify_stuck_record, finalize_sweep_cursor, iso_timestamp_seconds_ago, StuckAction,
        SweepBudget, DRY_RUN_CANDIDATE_RESERVE,
    };

    validate_admin_auth(&req)?;

    let body = req.take_body().into_string();
    let payload: serde_json::Value = if body.trim().is_empty() {
        serde_json::json!({})
    } else {
        serde_json::from_str(&body)
            .map_err(|e| BlossomError::BadRequest(format!("Invalid JSON: {}", e)))?
    };

    let older_than_secs = payload
        .get("older_than_secs")
        .and_then(|v| v.as_u64())
        .unwrap_or(3600);
    let dry_run = payload
        .get("dry_run")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let user_offset = payload
        .get("user_offset")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as usize;
    let blob_offset = payload
        .get("blob_offset")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as usize;
    let user_limit = payload
        .get("user_limit")
        .and_then(|v| v.as_u64())
        .unwrap_or(100) as usize;
    let hex_prefix = payload
        .get("hex_prefix")
        .and_then(|v| v.as_str())
        .map(|s| s.to_lowercase());

    let threshold_iso = iso_timestamp_seconds_ago(older_than_secs);
    eprintln!(
        "[UNSTICK] sweep start dry_run={dry_run} older_than_secs={older_than_secs} threshold={threshold_iso} user_offset={user_offset} blob_offset={blob_offset} user_limit={user_limit} hex_prefix={hex_prefix:?}"
    );

    let user_index = get_user_index()?;
    let total_users = user_index.pubkeys.len();
    let end = std::cmp::min(user_offset + user_limit, total_users);
    let pubkeys_to_process: &[String] = if user_offset < total_users {
        &user_index.pubkeys[user_offset..end]
    } else {
        &[]
    };

    let mut users_scanned: usize = 0;
    let mut blobs_scanned: u64 = 0;
    let mut candidates: u64 = 0;
    let mut verification_requested: u64 = 0;
    let mut verification_failed: u64 = 0;
    let mut reset_pending: u64 = 0;
    let mut reset_failed: u64 = 0;
    let mut skipped_not_stuck: u64 = 0;
    let mut skipped_too_recent: u64 = 0;
    let mut budget = SweepBudget::new(dry_run);
    let mut paused_at: Option<(usize, usize)> = None;

    'users: for (rel_user_idx, pubkey) in pubkeys_to_process.iter().enumerate() {
        let abs_user_idx = user_offset + rel_user_idx;
        let hashes = match get_user_blobs(pubkey) {
            Ok(h) => h,
            Err(e) => {
                eprintln!("[UNSTICK] get_user_blobs failed for {}: {}", pubkey, e);
                users_scanned += 1;
                continue;
            }
        };
        let start_blob_idx = if rel_user_idx == 0 { blob_offset } else { 0 };
        for (blob_idx, hash) in hashes.into_iter().enumerate().skip(start_blob_idx) {
            if let Some(prefix) = &hex_prefix {
                if !hash.to_lowercase().starts_with(prefix.as_str()) {
                    continue;
                }
            }
            blobs_scanned += 1;

            let meta = match get_blob_metadata(&hash) {
                Ok(Some(m)) => m,
                Ok(None) => continue,
                Err(e) => {
                    eprintln!("[UNSTICK] get_blob_metadata failed for {}: {}", hash, e);
                    continue;
                }
            };

            // Pre-filter cheaply before probing GCS.
            if meta.transcode_status != Some(crate::blossom::TranscodeStatus::Processing) {
                skipped_not_stuck += 1;
                continue;
            }
            if meta.uploaded.as_str() >= threshold_iso.as_str() {
                skipped_too_recent += 1;
                continue;
            }
            if !budget.can_start_candidate() {
                paused_at = Some((abs_user_idx, blob_idx));
                break 'users;
            }
            candidates += 1;

            // Probe GCS for {hash}/hls/master.m3u8. Treat any error other than
            // an explicit 200 as "not present" — we'd rather reset a record to
            // Pending and re-trigger than incorrectly mark it Complete.
            let hls_path = format!("{}/hls/master.m3u8", hash);
            let hls_present = crate::storage::download_hls_from_gcs(&hls_path, Some("bytes=0-0"))
                .map(|resp| {
                    let status = resp.get_status().as_u16();
                    status == 200 || status == 206
                })
                .unwrap_or(false);
            // Conservatively charge up to 2 backend requests for a B2-to-GCS fallback probe.
            budget.record(DRY_RUN_CANDIDATE_RESERVE);

            let is_processing =
                meta.transcode_status == Some(crate::blossom::TranscodeStatus::Processing);
            let action =
                classify_stuck_record(is_processing, &meta.uploaded, &threshold_iso, hls_present);
            eprintln!(
                "[UNSTICK] hash={} uploaded={} hls_present={} action={:?} dry_run={}",
                hash, meta.uploaded, hls_present, action, dry_run
            );

            match action {
                StuckAction::VerifyOutputs => {
                    if dry_run {
                        verification_requested += 1;
                    } else {
                        let origin_before = crate::kv_origin::request_count();
                        match crate::queue_transcode(&hash, &meta.owner) {
                            Ok(true) => verification_requested += 1,
                            result => {
                                verification_failed += 1;
                                eprintln!("[UNSTICK] HLS verification was not admitted for {hash}: {result:?}");
                            }
                        }
                        budget.record(
                            1 + crate::kv_origin::request_count().saturating_sub(origin_before),
                        );
                    }
                }
                StuckAction::ResetPending => {
                    if dry_run {
                        reset_pending += 1;
                    } else {
                        let origin_before = crate::kv_origin::request_count();
                        match crate::metadata::reset_stuck_transcode_to_pending(&hash) {
                            Ok(true) => reset_pending += 1,
                            Ok(false) => skipped_not_stuck += 1,
                            Err(e) => {
                                reset_failed += 1;
                                eprintln!(
                                    "[UNSTICK] reset_stuck_transcode_to_pending failed for {hash}: {e}"
                                );
                            }
                        }
                        budget.record(
                            crate::kv_origin::request_count().saturating_sub(origin_before),
                        );
                    }
                }
                // Already filtered above — unreachable but handled for completeness.
                StuckAction::SkipNotStuck => skipped_not_stuck += 1,
                StuckAction::SkipTooRecent => skipped_too_recent += 1,
            }
        }
        users_scanned += 1;
    }

    let cursor = finalize_sweep_cursor(paused_at, end, total_users);
    let response = serde_json::json!({
        "dry_run": dry_run,
        "older_than_secs": older_than_secs,
        "threshold": threshold_iso,
        "hex_prefix": hex_prefix,
        "users_scanned": users_scanned,
        "blobs_scanned": blobs_scanned,
        "candidates": candidates,
        "marked_complete": 0,
        "verification_requested": verification_requested,
        "verification_failed": verification_failed,
        "reset_pending": reset_pending,
        "reset_failed": reset_failed,
        "skipped_not_stuck": skipped_not_stuck,
        "skipped_too_recent": skipped_too_recent,
        "budget_exhausted": cursor.budget_exhausted,
        "next_user_offset": cursor.next_user_offset,
        "next_blob_offset": cursor.next_blob_offset,
        "total_users": total_users,
    });
    eprintln!("[UNSTICK] sweep done: {}", response);
    json_response(StatusCode::OK, &response)
}

// Tests for the sweep's pure classifier and timestamp helpers live in
// `src/admin_sweep.rs` so they can run via `cargo test --lib` without
// linking the binary (which requires Fastly SDK host symbols).

/// Create JSON response
fn json_response<T: serde::Serialize>(status: StatusCode, body: &T) -> Result<Response> {
    let json = serde_json::to_string(body)
        .map_err(|e| BlossomError::Internal(format!("JSON serialization error: {}", e)))?;
    let mut resp = Response::from_status(status);
    resp.set_header(header::CONTENT_TYPE, "application/json");
    resp.set_header("Access-Control-Allow-Origin", "*");
    resp.set_header(
        "Access-Control-Allow-Headers",
        "Authorization, Content-Type, X-Request-Id",
    );
    resp.set_body(json);
    Ok(resp)
}

/// Embedded admin dashboard HTML
const ADMIN_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Divine Blossom Admin</title>
    <style>
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            background: #1a1a2e;
            color: #eee;
            line-height: 1.6;
        }
        .container { max-width: 1200px; margin: 0 auto; padding: 1rem; }
        header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 1rem 0;
            border-bottom: 1px solid #333;
            margin-bottom: 1.5rem;
        }
        h1 { font-size: 1.5rem; color: #fff; }
        .auth-status { font-size: 0.875rem; color: #888; }
        .auth-status.authenticated { color: #4ade80; }

        /* Stats Grid */
        .stats-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 1rem;
            margin-bottom: 2rem;
        }
        .stat-card {
            background: #16213e;
            border-radius: 8px;
            padding: 1.25rem;
            border: 1px solid #0f3460;
        }
        .stat-label { color: #888; font-size: 0.875rem; margin-bottom: 0.25rem; }
        .stat-value { font-size: 1.75rem; font-weight: 600; color: #fff; }
        .stat-sub { font-size: 0.75rem; color: #666; margin-top: 0.25rem; }

        /* Tabs */
        .tabs {
            display: flex;
            gap: 0.5rem;
            margin-bottom: 1rem;
            border-bottom: 1px solid #333;
            padding-bottom: 0.5rem;
        }
        .tab {
            padding: 0.5rem 1rem;
            background: transparent;
            border: none;
            color: #888;
            cursor: pointer;
            border-radius: 4px;
            transition: all 0.2s;
        }
        .tab:hover { background: #16213e; color: #fff; }
        .tab.active { background: #0f3460; color: #fff; }

        /* Table */
        .table-container {
            background: #16213e;
            border-radius: 8px;
            overflow: hidden;
            border: 1px solid #0f3460;
        }
        table { width: 100%; border-collapse: collapse; }
        th, td { padding: 0.75rem 1rem; text-align: left; }
        th { background: #0f3460; color: #888; font-weight: 500; font-size: 0.875rem; }
        tr:hover { background: #1a2747; }
        td { border-top: 1px solid #0f3460; font-size: 0.875rem; }

        .hash { font-family: monospace; font-size: 0.75rem; color: #60a5fa; }
        .hash:hover { text-decoration: underline; cursor: pointer; }
        .pubkey { font-family: monospace; font-size: 0.75rem; color: #a78bfa; }
        .pubkey:hover { text-decoration: underline; cursor: pointer; }

        .status {
            display: inline-block;
            padding: 0.125rem 0.5rem;
            border-radius: 9999px;
            font-size: 0.75rem;
            font-weight: 500;
        }
        .status-active { background: #064e3b; color: #34d399; }
        .status-pending { background: #78350f; color: #fbbf24; }
        .status-restricted { background: #7c2d12; color: #fb923c; }
        .status-banned { background: #7f1d1d; color: #f87171; }

        .mime-type { color: #888; font-size: 0.75rem; }
        .size { color: #888; }
        .date { color: #666; font-size: 0.75rem; }

        /* Thumbnail */
        .thumb {
            width: 120px;
            height: 80px;
            object-fit: cover;
            border-radius: 4px;
            background: #0f3460;
        }

        /* Actions */
        .actions { display: flex; gap: 0.25rem; }
        .btn {
            padding: 0.25rem 0.5rem;
            border: none;
            border-radius: 4px;
            font-size: 0.75rem;
            cursor: pointer;
            transition: opacity 0.2s;
        }
        .btn:hover { opacity: 0.8; }
        .btn-approve { background: #064e3b; color: #34d399; }
        .btn-restrict { background: #78350f; color: #fbbf24; }
        .btn-ban { background: #7f1d1d; color: #f87171; }

        /* Login Modal */
        .modal {
            position: fixed;
            top: 0;
            left: 0;
            right: 0;
            bottom: 0;
            background: rgba(0,0,0,0.8);
            display: flex;
            align-items: center;
            justify-content: center;
            z-index: 1000;
        }
        .modal.hidden { display: none; }
        .modal-content {
            background: #16213e;
            padding: 2rem;
            border-radius: 12px;
            width: 100%;
            max-width: 400px;
            border: 1px solid #0f3460;
        }
        .modal h2 { margin-bottom: 1rem; }
        .input {
            width: 100%;
            padding: 0.75rem;
            border: 1px solid #0f3460;
            border-radius: 6px;
            background: #1a1a2e;
            color: #fff;
            margin-bottom: 1rem;
        }
        .input:focus { outline: none; border-color: #60a5fa; }
        .btn-primary {
            width: 100%;
            padding: 0.75rem;
            background: #3b82f6;
            color: #fff;
            border: none;
            border-radius: 6px;
            cursor: pointer;
            font-size: 1rem;
        }
        .btn-primary:hover { background: #2563eb; }

        /* Loading */
        .loading { text-align: center; padding: 2rem; color: #888; }
        .error { color: #f87171; padding: 1rem; background: #7f1d1d33; border-radius: 8px; margin-bottom: 1rem; }

        /* Detail Panel */
        .detail-panel {
            position: fixed;
            top: 0;
            right: 0;
            width: 400px;
            height: 100%;
            background: #16213e;
            border-left: 1px solid #0f3460;
            padding: 1.5rem;
            overflow-y: auto;
            transform: translateX(100%);
            transition: transform 0.3s;
            z-index: 100;
        }
        .detail-panel.open { transform: translateX(0); }
        .detail-close {
            position: absolute;
            top: 1rem;
            right: 1rem;
            background: none;
            border: none;
            color: #888;
            cursor: pointer;
            font-size: 1.5rem;
        }
        .detail-section { margin-bottom: 1.5rem; }
        .detail-label { color: #888; font-size: 0.75rem; margin-bottom: 0.25rem; }
        .detail-value { color: #fff; word-break: break-all; }
        .detail-preview {
            width: 100%;
            max-height: 300px;
            object-fit: contain;
            border-radius: 8px;
            background: #0f3460;
            margin-bottom: 1rem;
        }
    </style>
</head>
<body>
    <div class="container">
        <header>
            <h1>Divine Blossom Admin</h1>
            <div style="display:flex;align-items:center;gap:1rem">
                <span id="authStatus" class="auth-status">Authenticated</span>
                <button onclick="logout()" class="btn btn-ban" style="font-size:0.8rem">Logout</button>
            </div>
        </header>

        <div id="error" class="error" style="display:none"></div>

        <div id="stats" class="stats-grid">
            <div class="stat-card">
                <div class="stat-label">Total Blobs</div>
                <div class="stat-value" id="totalBlobs">-</div>
            </div>
            <div class="stat-card">
                <div class="stat-label">Total Size</div>
                <div class="stat-value" id="totalSize">-</div>
            </div>
            <div class="stat-card">
                <div class="stat-label">Unique Uploaders</div>
                <div class="stat-value" id="uniqueUploaders">-</div>
            </div>
            <div class="stat-card">
                <div class="stat-label">Status</div>
                <div id="statusBreakdown" class="stat-sub"></div>
            </div>
        </div>

        <div style="display:flex;align-items:center;gap:0.75rem;margin:1rem 0;flex-wrap:wrap">
            <button id="backfillTranscriptsBtn" class="btn btn-approve" onclick="backfillPendingTranscripts()">
                Backfill Pending Transcripts
            </button>
            <span id="backfillTranscriptsStatus" style="color:#888;font-size:0.9rem"></span>
        </div>

        <div class="tabs">
            <button class="tab active" data-tab="recent">Recent Uploads</button>
            <button class="tab" data-tab="users">Users</button>
        </div>

        <div id="content">
            <div class="loading">Loading...</div>
        </div>
    </div>

    <!-- Login Modal -->
    <div id="loginModal" class="modal">
        <div class="modal-content">
            <h2>Admin Login</h2>
            <input type="password" id="tokenInput" class="input" placeholder="Enter admin token">
            <button id="loginBtn" class="btn-primary">Login</button>
        </div>
    </div>

    <!-- Detail Panel -->
    <div id="detailPanel" class="detail-panel">
        <button class="detail-close" onclick="closeDetail()">&times;</button>
        <div id="detailContent"></div>
    </div>

    <script>
        let token = localStorage.getItem('admin_token');
        let useSession = !token; // If no Bearer token, we're using session cookie auth
        let currentTab = 'recent';
        let currentOffset = 0;
        const PAGE_SIZE = 50;

        // Build headers for API calls - use Bearer token if available, otherwise rely on session cookie
        function authHeaders() {
            if (token) {
                return { 'Authorization': 'Bearer ' + token };
            }
            return {};
        }

        // If authenticated via session cookie (page was served), load data immediately
        if (useSession) {
            document.getElementById('loginModal').classList.add('hidden');
            document.getElementById('authStatus').textContent = 'Authenticated';
            document.getElementById('authStatus').classList.add('authenticated');
            loadData();
        }

        // Also support Bearer token login for backward compat
        if (token) {
            document.getElementById('loginModal').classList.add('hidden');
            document.getElementById('authStatus').textContent = 'Authenticated';
            document.getElementById('authStatus').classList.add('authenticated');
            loadData();
        }

        // Login with token (fallback)
        document.getElementById('loginBtn').onclick = async () => {
            token = document.getElementById('tokenInput').value;
            try {
                const resp = await fetch('/admin/api/stats', {
                    headers: authHeaders()
                });
                if (resp.ok) {
                    localStorage.setItem('admin_token', token);
                    document.getElementById('loginModal').classList.add('hidden');
                    document.getElementById('authStatus').textContent = 'Authenticated';
                    document.getElementById('authStatus').classList.add('authenticated');
                    loadData();
                } else {
                    showError('Invalid token');
                }
            } catch (e) {
                showError('Connection error');
            }
        };

        async function logout() {
            try {
                await fetch('/admin/logout', { method: 'POST' });
            } catch (e) {}
            localStorage.removeItem('admin_token');
            token = null;
            window.location.href = '/admin';
        }

        // Tab switching
        document.querySelectorAll('.tab').forEach(tab => {
            tab.onclick = () => {
                document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
                tab.classList.add('active');
                currentTab = tab.dataset.tab;
                currentOffset = 0;
                loadTabContent();
            };
        });

        async function loadData() {
            await loadStats();
            await loadTabContent();
        }

        async function loadStats() {
            try {
                const resp = await fetch('/admin/api/stats', {
                    headers: authHeaders()
                });
                if (!resp.ok) throw new Error('Failed to load stats');
                const stats = await resp.json();

                document.getElementById('totalBlobs').textContent = stats.total_blobs.toLocaleString();
                document.getElementById('totalSize').textContent = formatBytes(stats.total_size_bytes);
                document.getElementById('uniqueUploaders').textContent = stats.unique_uploaders.toLocaleString();

                const statusHtml = Object.entries(stats.status_counts || {})
                    .map(([k,v]) => `<span class="status status-${k}">${k}: ${v}</span>`)
                    .join(' ');
                document.getElementById('statusBreakdown').innerHTML = statusHtml;
            } catch (e) {
                showError(e.message);
            }
        }

        function setTranscriptBackfillStatus(message, isError = false) {
            const status = document.getElementById('backfillTranscriptsStatus');
            status.textContent = message || '';
            status.style.color = isError ? '#ff8a80' : '#888';
        }

        let transcriptBackfillCursor = null;

        async function backfillPendingTranscripts() {
            const resuming = transcriptBackfillCursor !== null;
            const confirmMsg = resuming
                ? `Resume transcript backfill from offset ${transcriptBackfillCursor.offset} (hash ${transcriptBackfillCursor.hashOffset})?`
                : 'Queue transcript generation for pending media across all users?';
            if (!confirm(confirmMsg)) {
                return;
            }

            const button = document.getElementById('backfillTranscriptsBtn');
            const originalLabel = button.textContent;
            const totals = {
                triggered: 0,
                already_processing: 0,
                already_complete: 0,
                cooling_down: 0,
                errors: 0
            };
            let offset = resuming ? transcriptBackfillCursor.offset : 0;
            let hashOffset = resuming ? transcriptBackfillCursor.hashOffset : 0;
            let recoverHash = resuming ? transcriptBackfillCursor.recoverHash : '';
            let recoverClaimId = resuming ? transcriptBackfillCursor.recoverClaimId : '';
            let batchCount = 0;
            let stalledRecoveryCount = 0;

            button.disabled = true;
            button.style.opacity = '0.6';
            button.textContent = 'Backfilling...';

            try {
                while (batchCount < 250) {
                    setTranscriptBackfillStatus(`Scanning transcript backlog... batch ${batchCount + 1}`);

                    const params = new URLSearchParams({
                        offset: String(offset),
                        hash_offset: String(hashOffset),
                        limit: '50',
                        scope: 'users',
                        max_triggers: '10',
                    });
                    if (recoverHash && recoverClaimId) {
                        params.set('recover_hash', recoverHash);
                        params.set('recover_claim_id', recoverClaimId);
                    }
                    const resp = await fetch(`/admin/api/backfill-vtt?${params.toString()}`, {
                        method: 'POST',
                        headers: authHeaders()
                    });
                    if (!resp.ok) {
                        const errData = await resp.json().catch(() => ({}));
                        throw new Error(errData.error || `Failed to backfill transcripts (HTTP ${resp.status})`);
                    }
                    const data = await resp.json();
                    if (
                        !data ||
                        typeof data !== 'object' ||
                        data.success !== true ||
                        !data.batch ||
                        typeof data.batch !== 'object' ||
                        typeof data.batch.has_more !== 'boolean' ||
                        !data.results ||
                        typeof data.results !== 'object'
                    ) {
                        throw new Error('Malformed backfill response');
                    }

                    const results = data.results;
                    const batch = data.batch;
                    const hasRecHash = typeof batch.recover_hash === 'string' && batch.recover_hash.length > 0;
                    const hasRecClaim = typeof batch.recover_claim_id === 'string' && batch.recover_claim_id.length > 0;
                    if (hasRecHash !== hasRecClaim) {
                        throw new Error('Incomplete recovery continuation in backfill response');
                    }
                    if (
                        batch.has_more &&
                        (batch.next_offset === null ||
                            batch.next_offset === undefined ||
                            !Number.isInteger(batch.next_offset) ||
                            batch.next_offset < 0)
                    ) {
                        throw new Error('Missing or invalid next_offset in backfill response');
                    }
                    if (
                        batch.next_hash_offset !== null &&
                        batch.next_hash_offset !== undefined &&
                        (!Number.isInteger(batch.next_hash_offset) || batch.next_hash_offset < 0)
                    ) {
                        throw new Error('Invalid next_hash_offset in backfill response');
                    }

                    totals.triggered += results.triggered || 0;
                    totals.already_processing += results.already_processing || 0;
                    totals.already_complete += results.already_complete || 0;
                    totals.cooling_down += results.cooling_down || 0;
                    totals.errors += results.errors || 0;
                    batchCount += 1;

                    setTranscriptBackfillStatus(
                        `Queued ${totals.triggered}, processing ${totals.already_processing}, complete ${totals.already_complete}, cooldown ${totals.cooling_down}, errors ${totals.errors}`
                    );

                    if (!batch.has_more) {
                        transcriptBackfillCursor = null;
                        break;
                    }

                    const nextOffset = batch.next_offset;
                    const nextHashOffset =
                        batch.next_hash_offset === null || batch.next_hash_offset === undefined
                            ? 0
                            : batch.next_hash_offset;
                    const nextRecoverHash = hasRecHash ? batch.recover_hash : '';
                    const nextRecoverClaimId = hasRecClaim ? batch.recover_claim_id : '';
                    const stalledRecovery =
                        Boolean(nextRecoverHash) &&
                        nextRecoverHash === recoverHash &&
                        nextRecoverClaimId === recoverClaimId &&
                        nextOffset === offset &&
                        nextHashOffset === hashOffset;
                    offset = nextOffset;
                    hashOffset = nextHashOffset;
                    recoverHash = nextRecoverHash;
                    recoverClaimId = nextRecoverClaimId;
                    transcriptBackfillCursor = {
                        offset,
                        hashOffset,
                        recoverHash,
                        recoverClaimId,
                    };
                    if (stalledRecovery) {
                        stalledRecoveryCount += 1;
                        if (stalledRecoveryCount >= 3) {
                            throw new Error(
                                `Recovery did not complete after ${stalledRecoveryCount} attempts at offset ${offset} (hash ${hashOffset}). Retry to resume.`
                            );
                        }
                    } else {
                        stalledRecoveryCount = 0;
                    }
                    await new Promise(resolve => setTimeout(resolve, 250));
                }

                if (batchCount >= 250 && transcriptBackfillCursor !== null) {
                    setTranscriptBackfillStatus(
                        `Transcript backfill paused after 250 batches at offset ${transcriptBackfillCursor.offset} (hash ${transcriptBackfillCursor.hashOffset}). Run it again to continue.`,
                        true
                    );
                } else {
                    transcriptBackfillCursor = null;
                    setTranscriptBackfillStatus(
                        `Transcript backfill queued ${totals.triggered} blobs. Processing ${totals.already_processing}, complete ${totals.already_complete}, cooldown ${totals.cooling_down}, errors ${totals.errors}.`
                    );
                }
            } catch (e) {
                transcriptBackfillCursor = {
                    offset,
                    hashOffset,
                    recoverHash,
                    recoverClaimId,
                };
                setTranscriptBackfillStatus('', false);
                showError(e.message);
            } finally {
                button.disabled = false;
                button.style.opacity = '';
                button.textContent = originalLabel;
            }
        }

        async function loadTabContent(offset = currentOffset) {
            const content = document.getElementById('content');
            content.innerHTML = '<div class="loading">Loading...</div>';
            currentOffset = offset;

            try {
                if (currentTab === 'recent') {
                    const resp = await fetch(`/admin/api/recent?offset=${offset}&limit=${PAGE_SIZE}`, {
                        headers: authHeaders()
                    });
                    if (!resp.ok) throw new Error('Failed to load recent');
                    const data = await resp.json();
                    content.innerHTML = renderBlobsTable(data.items, data.pagination);
                } else if (currentTab === 'users') {
                    const resp = await fetch(`/admin/api/users?offset=${offset}&limit=${PAGE_SIZE}`, {
                        headers: authHeaders()
                    });
                    if (!resp.ok) throw new Error('Failed to load users');
                    const data = await resp.json();
                    content.innerHTML = renderUsersTable(data.items, data.pagination);
                }
            } catch (e) {
                content.innerHTML = `<div class="error">${e.message}</div>`;
            }
        }

        function renderPagination(pagination) {
            const { offset, limit, total, has_more } = pagination;
            const page = Math.floor(offset / limit) + 1;
            const totalPages = Math.ceil(total / limit);
            return `
                <div style="display:flex;justify-content:space-between;align-items:center;padding:1rem;background:#0f3460;border-radius:0 0 8px 8px;">
                    <span style="color:#888">Showing ${offset + 1}-${Math.min(offset + limit, total)} of ${total}</span>
                    <div style="display:flex;gap:0.5rem">
                        <button class="btn btn-approve" onclick="loadTabContent(0)" ${offset === 0 ? 'disabled style="opacity:0.5"' : ''}>First</button>
                        <button class="btn btn-approve" onclick="loadTabContent(${offset - limit})" ${offset === 0 ? 'disabled style="opacity:0.5"' : ''}>Prev</button>
                        <span style="color:#fff;padding:0.25rem 0.5rem">Page ${page}/${totalPages}</span>
                        <button class="btn btn-approve" onclick="loadTabContent(${offset + limit})" ${!has_more ? 'disabled style="opacity:0.5"' : ''}>Next</button>
                        <button class="btn btn-approve" onclick="loadTabContent(${(totalPages-1)*limit})" ${!has_more ? 'disabled style="opacity:0.5"' : ''}>Last</button>
                    </div>
                </div>
            `;
        }

        function renderBlobsTable(blobs, pagination) {
            if (!blobs.length) return '<div class="loading">No blobs found</div>';
            // Sort by uploaded date descending (newest first)
            const sorted = [...blobs].sort((a, b) => new Date(b.uploaded) - new Date(a.uploaded));
            return `
                <div class="table-container" style="border-radius:8px 8px 0 0">
                    <table>
                        <thead>
                            <tr>
                                <th>Preview</th>
                                <th>Hash</th>
                                <th>Type</th>
                                <th>Size</th>
                                <th>Status</th>
                                <th>Owner</th>
                                <th>Uploaded</th>
                                <th>Actions</th>
                            </tr>
                        </thead>
                        <tbody>
                            ${sorted.map(b => `
                                <tr>
                                    <td onclick="showBlobDetail('${b.sha256}')" style="cursor:pointer">${getThumbHtml(b)}</td>
                                    <td><span class="hash" onclick="showBlobDetail('${b.sha256}')">${b.sha256.substring(0,12)}...</span></td>
                                    <td><span class="mime-type">${b.type || 'unknown'}</span></td>
                                    <td><span class="size">${formatBytes(b.size)}</span></td>
                                    <td><span class="status status-${b.status}">${b.status}</span></td>
                                    <td><span class="pubkey" onclick="showUserBlobs('${b.owner}')">${b.owner.substring(0,12)}...</span></td>
                                    <td><span class="date">${new Date(b.uploaded).toLocaleDateString()}</span></td>
                                    <td class="actions">
                                        <button class="btn btn-approve" onclick="moderate('${b.sha256}','approve')">OK</button>
                                        <button class="btn btn-restrict" onclick="moderate('${b.sha256}','restrict')">R</button>
                                        <button class="btn btn-ban" onclick="moderate('${b.sha256}','ban')">X</button>
                                    </td>
                                </tr>
                            `).join('')}
                        </tbody>
                    </table>
                </div>
                ${pagination ? renderPagination(pagination) : ''}
            `;
        }

        function renderUsersTable(users, pagination) {
            if (!users.length) return '<div class="loading">No users found</div>';
            return `
                <div class="table-container" style="border-radius:8px 8px 0 0">
                    <table>
                        <thead>
                            <tr>
                                <th>Pubkey</th>
                                <th>Blob Count</th>
                                <th>Actions</th>
                            </tr>
                        </thead>
                        <tbody>
                            ${users.map(u => `
                                <tr>
                                    <td><span class="pubkey" onclick="showUserBlobs('${u.pubkey}')">${u.pubkey}</span></td>
                                    <td>${u.blob_count}</td>
                                    <td><button class="btn btn-approve" onclick="showUserBlobs('${u.pubkey}')">View</button></td>
                                </tr>
                            `).join('')}
                        </tbody>
                    </table>
                </div>
                ${pagination ? renderPagination(pagination) : ''}
                </div>
            `;
        }

        async function moderate(sha256, action) {
            try {
                const resp = await fetch('/admin/api/moderate', {
                    method: 'POST',
                    headers: { ...authHeaders(), 'Content-Type': 'application/json' },
                    body: JSON.stringify({ sha256, action })
                });
                if (!resp.ok) throw new Error('Moderation failed');
                const result = await resp.json();
                // Update status badge in-place without full reload
                const newStatus = result.new_status;
                const statusBadges = document.querySelectorAll(`[data-sha256="${sha256}"] .status, tr:has(.hash[onclick*="${sha256}"]) .status`);
                // Also find by looking at the row containing this hash
                const rows = document.querySelectorAll('tr');
                rows.forEach(row => {
                    const hashSpan = row.querySelector('.hash');
                    if (hashSpan && hashSpan.getAttribute('onclick')?.includes(sha256)) {
                        const statusSpan = row.querySelector('.status');
                        if (statusSpan) {
                            statusSpan.className = 'status status-' + newStatus;
                            statusSpan.textContent = newStatus;
                        }
                    }
                });
                // Refresh stats in background
                loadStats();
            } catch (e) {
                showError(e.message);
            }
        }

        async function showBlobDetail(hash) {
            const panel = document.getElementById('detailPanel');
            const content = document.getElementById('detailContent');

            try {
                const resp = await fetch('/admin/api/blob/' + hash, {
                    headers: authHeaders()
                });
                if (!resp.ok) throw new Error('Failed to load blob');
                const blob = await resp.json();

                const isVideo = blob.type?.startsWith('video');
                const isAudio = blob.type?.startsWith('audio');
                const isImage = blob.type?.startsWith('image');
                const isTranscribable = isVideo || isAudio;
                const thumbUrl = blob.thumbnail || (isVideo ? '/' + blob.sha256 + '.jpg' : null);
                const previewUrl = isImage ? '/' + blob.sha256 : thumbUrl;
                const transcriptStatus = blob.transcript_status || 'missing';
                const transcriptRetryAfter = blob.transcript_retry_after
                    ? new Date(blob.transcript_retry_after * 1000).toLocaleString()
                    : null;

                content.innerHTML = `
                    ${isVideo ? `<video src="/${blob.sha256}" class="detail-preview" controls poster="${thumbUrl}" style="max-width:100%"></video>` : ''}
                    ${isAudio ? `<audio src="/${blob.sha256}" class="detail-preview" controls style="width:100%"></audio>` : ''}
                    ${!isVideo && !isAudio && previewUrl ? `<img src="${previewUrl}" class="detail-preview">` : ''}
                    <div class="detail-section">
                        <div class="detail-label">SHA256</div>
                        <div class="detail-value hash">${blob.sha256}</div>
                    </div>
                    <div class="detail-section">
                        <div class="detail-label">Type</div>
                        <div class="detail-value">${blob.type}</div>
                    </div>
                    <div class="detail-section">
                        <div class="detail-label">Size</div>
                        <div class="detail-value">${formatBytes(blob.size)}</div>
                    </div>
                    <div class="detail-section">
                        <div class="detail-label">Status</div>
                        <div class="detail-value"><span class="status status-${blob.status}">${blob.status}</span></div>
                    </div>
                    <div class="detail-section">
                        <div class="detail-label">Owner</div>
                        <div class="detail-value pubkey">${blob.owner}</div>
                    </div>
                    <div class="detail-section">
                        <div class="detail-label">Uploaded</div>
                        <div class="detail-value">${new Date(blob.uploaded).toLocaleString()}</div>
                    </div>
                    ${blob.transcode_status ? `
                    <div class="detail-section">
                        <div class="detail-label">Transcode</div>
                        <div class="detail-value">${blob.transcode_status}</div>
                    </div>
                    ` : ''}
                    ${isTranscribable ? `
                    <div class="detail-section">
                        <div class="detail-label">Transcript</div>
                        <div class="detail-value">${transcriptStatus}${blob.transcript_terminal ? ' (terminal)' : ''}</div>
                    </div>
                    ` : ''}
                    ${isTranscribable && blob.transcript_error_code ? `
                    <div class="detail-section">
                        <div class="detail-label">Transcript Error</div>
                        <div class="detail-value">${blob.transcript_error_code}${blob.transcript_error_message ? `: ${blob.transcript_error_message}` : ''}</div>
                    </div>
                    ` : ''}
                    ${isTranscribable && transcriptRetryAfter ? `
                    <div class="detail-section">
                        <div class="detail-label">Retry After</div>
                        <div class="detail-value">${transcriptRetryAfter}</div>
                    </div>
                    ` : ''}
                    <div class="actions" style="margin-top:1rem">
                        <button class="btn btn-approve" onclick="moderate('${blob.sha256}','approve');closeDetail()">Approve</button>
                        <button class="btn btn-restrict" onclick="moderate('${blob.sha256}','restrict');closeDetail()">Restrict</button>
                        <button class="btn btn-ban" onclick="moderate('${blob.sha256}','ban');closeDetail()">Ban</button>
                        ${isTranscribable ? `<button class="btn btn-approve" onclick="retriggerTranscript('${blob.sha256}')">Regenerate Transcript</button>` : ''}
                    </div>
                    <div style="margin-top:1rem">
                        <a href="/${blob.sha256}" target="_blank" class="btn btn-approve">View File</a>
                    </div>
                `;
                panel.classList.add('open');
            } catch (e) {
                content.innerHTML = `<div class="error">${e.message}</div>`;
                panel.classList.add('open');
            }
        }

        async function retriggerTranscript(hash) {
            try {
                const resp = await fetch('/admin/api/subtitles/jobs', {
                    method: 'POST',
                    headers: { ...authHeaders(), 'Content-Type': 'application/json' },
                    body: JSON.stringify({ video_sha256: hash, force: true })
                });
                const data = await resp.json().catch(() => ({}));
                if (!resp.ok) throw new Error(data.error || data.message || 'Failed to regenerate transcript');

                if (resp.status === 202) {
                    setTranscriptBackfillStatus(`Queued transcript regeneration for ${hash.substring(0, 12)}...`);
                } else {
                    const statusLabel = data.status || 'deferred';
                    const retryEpoch = data.next_retry_at_unix;
                    const retrySuffix = retryEpoch
                        ? ` (retry after ${new Date(retryEpoch * 1000).toLocaleString()})`
                        : '';
                    setTranscriptBackfillStatus(
                        `Transcript regeneration deferred for ${hash.substring(0, 12)}...: status=${statusLabel}${retrySuffix}`
                    );
                }
                await showBlobDetail(hash);
            } catch (e) {
                showError(e.message);
            }
        }

        async function showUserBlobs(pubkey) {
            const content = document.getElementById('content');
            content.innerHTML = '<div class="loading">Loading...</div>';

            try {
                const resp = await fetch('/admin/api/user/' + pubkey, {
                    headers: authHeaders()
                });
                if (!resp.ok) throw new Error('Failed to load user blobs');
                const blobs = await resp.json();
                content.innerHTML = `
                    <div style="margin-bottom:1rem">
                        <span class="pubkey">${pubkey}</span>
                        <button class="btn btn-approve" onclick="loadTabContent()" style="margin-left:1rem">Back</button>
                    </div>
                    ${renderBlobsTable(blobs)}
                `;
            } catch (e) {
                content.innerHTML = `<div class="error">${e.message}</div>`;
            }
        }

        function closeDetail() {
            document.getElementById('detailPanel').classList.remove('open');
        }

        function showError(msg) {
            const el = document.getElementById('error');
            el.textContent = msg;
            el.style.display = 'block';
            setTimeout(() => el.style.display = 'none', 5000);
        }

        function formatBytes(bytes) {
            if (!bytes) return '0 B';
            const k = 1024;
            const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
            const i = Math.floor(Math.log(bytes) / Math.log(k));
            return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
        }

        function getThumbHtml(b) {
            const isVideo = b.type?.startsWith('video');
            const isImage = b.type?.startsWith('image');
            // For videos, use stored thumbnail or try the /{hash}.jpg pattern
            if (isVideo) {
                const thumbUrl = b.thumbnail || '/' + b.sha256 + '.jpg';
                return '<img src="' + thumbUrl + '" class="thumb" onerror="this.outerHTML=\'<div class=thumb style=display:flex;align-items:center;justify-content:center;font-size:24px>▶</div>\'">';
            }
            if (isImage) {
                return '<img src="/' + b.sha256 + '" class="thumb">';
            }
            return '<div class="thumb"></div>';
        }
    </script>
</body>
</html>"#;

/// Login page HTML - shown when not authenticated
const ADMIN_LOGIN_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Divine Blossom Admin - Login</title>
    <script src="https://accounts.google.com/gsi/client" async defer></script>
    <style>
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            background: #1a1a2e;
            color: #eee;
            display: flex;
            align-items: center;
            justify-content: center;
            min-height: 100vh;
        }
        .login-container {
            background: #16213e;
            padding: 2.5rem;
            border-radius: 12px;
            width: 100%;
            max-width: 420px;
            border: 1px solid #0f3460;
            text-align: center;
        }
        h1 { font-size: 1.5rem; color: #fff; margin-bottom: 0.5rem; }
        .subtitle { color: #888; font-size: 0.9rem; margin-bottom: 2rem; }
        .divider {
            display: flex;
            align-items: center;
            gap: 1rem;
            margin: 1.5rem 0;
            color: #666;
            font-size: 0.8rem;
        }
        .divider::before, .divider::after {
            content: '';
            flex: 1;
            border-bottom: 1px solid #333;
        }
        .oauth-buttons {
            display: flex;
            flex-direction: column;
            gap: 0.75rem;
            margin-bottom: 1rem;
        }
        .oauth-btn {
            display: flex;
            align-items: center;
            justify-content: center;
            gap: 0.75rem;
            width: 100%;
            padding: 0.75rem 1rem;
            border: 1px solid #333;
            border-radius: 8px;
            background: #1a1a2e;
            color: #fff;
            font-size: 0.95rem;
            cursor: pointer;
            transition: all 0.2s;
            text-decoration: none;
        }
        .oauth-btn:hover { background: #0f3460; border-color: #60a5fa; }
        .oauth-btn svg { width: 20px; height: 20px; flex-shrink: 0; }
        .input {
            width: 100%;
            padding: 0.75rem;
            border: 1px solid #0f3460;
            border-radius: 6px;
            background: #1a1a2e;
            color: #fff;
            margin-bottom: 0.75rem;
        }
        .input:focus { outline: none; border-color: #60a5fa; }
        .btn-primary {
            width: 100%;
            padding: 0.75rem;
            background: #3b82f6;
            color: #fff;
            border: none;
            border-radius: 6px;
            cursor: pointer;
            font-size: 0.95rem;
        }
        .btn-primary:hover { background: #2563eb; }
        .error {
            color: #f87171;
            padding: 0.75rem;
            background: #7f1d1d33;
            border-radius: 8px;
            margin-bottom: 1rem;
            display: none;
            font-size: 0.875rem;
        }
        #googleButtonContainer {
            display: flex;
            justify-content: center;
        }
    </style>
</head>
<body>
    <div class="login-container">
        <h1>Divine Blossom Admin</h1>
        <p class="subtitle">Sign in to access the admin dashboard</p>

        <div id="error" class="error"></div>

        <div class="oauth-buttons">
            <div id="googleButtonContainer"></div>

            <a href="/admin/auth/github" class="oauth-btn">
                <svg viewBox="0 0 24 24" fill="currentColor"><path d="M12 0C5.37 0 0 5.37 0 12c0 5.31 3.435 9.795 8.205 11.385.6.105.825-.255.825-.57 0-.285-.015-1.23-.015-2.235-3.015.555-3.795-.735-4.035-1.41-.135-.345-.72-1.41-1.23-1.695-.42-.225-1.02-.78-.015-.795.945-.015 1.62.87 1.845 1.23 1.08 1.815 2.805 1.305 3.495.99.105-.78.42-1.305.765-1.605-2.67-.3-5.46-1.335-5.46-5.925 0-1.305.465-2.385 1.23-3.225-.12-.3-.54-1.53.12-3.18 0 0 1.005-.315 3.3 1.23.96-.27 1.98-.405 3-.405s2.04.135 3 .405c2.295-1.56 3.3-1.23 3.3-1.23.66 1.65.24 2.88.12 3.18.765.84 1.23 1.905 1.23 3.225 0 4.605-2.805 5.625-5.475 5.925.435.375.81 1.095.81 2.22 0 1.605-.015 2.895-.015 3.3 0 .315.225.69.825.57A12.02 12.02 0 0024 12c0-6.63-5.37-12-12-12z"/></svg>
                Sign in with GitHub
            </a>
        </div>

        <div class="divider">or use admin token</div>

        <input type="password" id="tokenInput" class="input" placeholder="Enter admin token">
        <button id="loginBtn" class="btn-primary">Login with Token</button>
    </div>

    <script>
        // Google Sign-In callback
        function handleGoogleCredentialResponse(response) {
            fetch('/admin/auth/google', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ id_token: response.credential })
            }).then(resp => {
                if (resp.ok) {
                    window.location.href = '/admin';
                } else {
                    return resp.json().then(data => {
                        showError(data.error || 'Google login failed');
                    });
                }
            }).catch(() => showError('Connection error'));
        }

        // Initialize Google Sign-In when GIS library loads
        window.onload = function() {
            if (typeof google !== 'undefined' && google.accounts) {
                // Try to get client ID from a meta tag or use default
                const clientId = document.querySelector('meta[name="google-signin-client_id"]')?.content;
                if (clientId) {
                    google.accounts.id.initialize({
                        client_id: clientId,
                        callback: handleGoogleCredentialResponse
                    });
                    google.accounts.id.renderButton(
                        document.getElementById('googleButtonContainer'),
                        { theme: 'filled_black', size: 'large', width: 370, text: 'signin_with' }
                    );
                }
            }
        };

        // Token login (fallback)
        document.getElementById('loginBtn').onclick = async () => {
            const token = document.getElementById('tokenInput').value;
            try {
                const resp = await fetch('/admin/api/stats', {
                    headers: { 'Authorization': 'Bearer ' + token }
                });
                if (resp.ok) {
                    localStorage.setItem('admin_token', token);
                    window.location.href = '/admin';
                } else {
                    showError('Invalid token');
                }
            } catch (e) {
                showError('Connection error');
            }
        };

        document.getElementById('tokenInput').addEventListener('keypress', (e) => {
            if (e.key === 'Enter') document.getElementById('loginBtn').click();
        });

        function showError(msg) {
            const el = document.getElementById('error');
            el.textContent = msg;
            el.style.display = 'block';
            setTimeout(() => el.style.display = 'none', 5000);
        }
    </script>
</body>
</html>"#;
