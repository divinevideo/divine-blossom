// ABOUTME: Pure Nostr HTTP auth validation for Blossom media viewers
// ABOUTME: Supports Divine Blossom auth (kind 24242) and NIP-98 (kind 27235)

use crate::blossom::{AuthAction, BlossomAuthEvent};
use crate::error::{BlossomError, Result};
use base64::{
    engine::general_purpose::{STANDARD as BASE64, URL_SAFE_NO_PAD},
    Engine,
};
use blossom_core::transcribe;
use k256::schnorr::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

/// Divine Blossom auth event kind.
pub const BLOSSOM_AUTH_KIND: u32 = 24242;
/// NIP-98 HTTP auth event kind.
pub const NIP98_AUTH_KIND: u32 = 27235;
/// Suggested freshness window from NIP-98.
pub const NIP98_MAX_AGE_SECS: u64 = 60;
/// Public hostname clients use for media viewer requests.
pub const PUBLIC_MEDIA_HOST: &str = "media.divine.video";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewerAuthState {
    Missing,
    InvalidScheme,
    ParseFailed,
    RequestUrlInvalid,
    ValidationFailed,
    Valid,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewerAuthDiagnostics {
    pub method: String,
    pub path: String,
    pub host: Option<String>,
    pub auth_present: bool,
    pub auth_state: ViewerAuthState,
    pub normalized_request_url: Option<String>,
    pub viewer_pubkey: Option<String>,
    pub auth_error: Option<String>,
}

pub fn parse_auth_header(auth_header: &str) -> Result<BlossomAuthEvent> {
    // Postel's law: accept any case for the scheme name (e.g. `Nostr `,
    // `nostr `, `NOSTR `). RFC 7235 says auth-scheme is case-insensitive,
    // and some clients have shipped lowercase variants.
    let trimmed = auth_header.trim_start();
    let scheme_end = trimmed.find(' ').ok_or_else(|| {
        BlossomError::AuthInvalid("Authorization must start with 'Nostr '".into())
    })?;
    let (scheme, rest) = trimmed.split_at(scheme_end);
    if !scheme.eq_ignore_ascii_case("Nostr") {
        return Err(BlossomError::AuthInvalid(
            "Authorization must start with 'Nostr '".into(),
        ));
    }
    let base64_event = rest.trim_start();

    let event_json = URL_SAFE_NO_PAD
        .decode(base64_event)
        .or_else(|_| BASE64.decode(base64_event))
        .map_err(|_| BlossomError::AuthInvalid("Invalid base64 in authorization".into()))?;

    serde_json::from_slice(&event_json)
        .map_err(|e| BlossomError::AuthInvalid(format!("Invalid event JSON: {}", e)))
}

/// Verifies a parsed auth event authorizes *this* transcription request — the
/// exact contract the upload service enforces on `/transcribe`: kind 24242, an
/// exact `t=media` action tag, a required unexpired `expiration` tag, any
/// present `server` tag scoped to a Divine host, and a valid id + signature.
///
/// The edge uses this to bind a per-pubkey rate-limit charge to the pubkey that
/// actually authorized transcription. Authenticity alone is not enough:
/// `parse_auth_header` decodes attacker-controlled JSON, and a *replayed*
/// authentic event signed for some other action (a captured `t=get` blob-view
/// token, say) would pass a signature-only check and burn the victim's hourly
/// transcription budget before the upload service rejects it. Matching the
/// upload service's contract exactly — down to case-sensitive `media` and the
/// `server`-tag allow-list — means any request it would reject charges no quota
/// here either, so no uppercase-`MEDIA` or foreign-`server` token can spend a
/// signer's budget on a request that is doomed downstream.
pub fn validate_transcribe_event(event: &BlossomAuthEvent, now: u64) -> Result<()> {
    if event.kind != BLOSSOM_AUTH_KIND {
        return Err(BlossomError::AuthInvalid(format!(
            "Invalid event kind: expected {}, got {}",
            BLOSSOM_AUTH_KIND, event.kind
        )));
    }

    let action = get_tag_value(event, "t")
        .ok_or_else(|| BlossomError::AuthInvalid("Missing action tag".into()))?;
    if !transcribe::action_allowed(action) {
        return Err(BlossomError::AuthInvalid(format!(
            "Action mismatch: expected {}, got {}",
            transcribe::TRANSCRIBE_ACTION, action
        )));
    }

    let expiration = event
        .get_expiration()
        .ok_or_else(|| BlossomError::AuthInvalid("Missing expiration tag".into()))?;
    if now > expiration {
        return Err(BlossomError::AuthInvalid("Authorization expired".into()));
    }

    // BUD-11 `server` scope: a token explicitly bound to another host is being
    // replayed here. The upload service rejects it, so the edge must too or it
    // charges quota for a request doomed downstream. Absent tag = unscoped = ok.
    if let Some(server) = get_tag_value(event, "server") {
        if !transcribe::server_tag_allowed(server) {
            return Err(BlossomError::AuthInvalid(
                "Authorization server tag does not match this host".into(),
            ));
        }
    }

    validate_event_integrity(event)
}

/// Verifies a mutation-specific Nostr authorization event for owner-initiated
/// forced subtitle regeneration (`POST /v1/subtitles/jobs` with `force: true`).
///
/// Requires kind 24242, exact `t=media` action (rejecting read-only `list` and
/// `get` viewer tokens), mandatory unexpired `expiration`, optional allowed
/// `server` scope, valid signature/ID, AND an `x` tag bound to `expected_hash`.
pub fn validate_subtitle_force_event(
    event: &BlossomAuthEvent,
    expected_hash: &str,
    now: u64,
) -> Result<()> {
    validate_transcribe_event(event, now)?;
    let has_matching_x = event.tags.iter().any(|tag| {
        tag.len() >= 2 && tag[0] == "x" && tag[1].eq_ignore_ascii_case(expected_hash)
    });
    if !has_matching_x {
        return Err(BlossomError::AuthInvalid(
            "Missing or mismatched x tag for forced subtitle regeneration".into(),
        ));
    }
    Ok(())
}

/// If `auth_header` carries a valid, hash-bound mutation event (`t=media`,
/// matching `x`, unexpired `expiration`, valid signature), returns its
/// canonical lowercase signer pubkey so `POST /v1/subtitles/jobs` with
/// `force: true` can evaluate `BlobAccess` (e.g. `Restricted` / `AgeRestricted`
/// media owned by the signer) without requiring a separate read-only `t=list`
/// token, while still preserving `Banned`, `Deleted`, and quarantine gates.
pub fn verified_subtitle_force_signer(
    auth_header: Option<&str>,
    expected_hash: &str,
    now: u64,
) -> Option<String> {
    let header = auth_header?;
    let event = parse_auth_header(header).ok()?;
    validate_subtitle_force_event(&event, expected_hash, now).ok()?;
    Some(event.pubkey.to_lowercase())
}

/// Authorizes owner-initiated `force: true` subtitle creation from the raw
/// `Authorization` header (admin Bearer tokens are checked separately by the
/// caller). Rejects missing, read-only (`list`/`get`), expired, wrong-hash,
/// or non-owner credentials with `403 Forbidden`.
pub fn validate_subtitle_force_auth_header(
    auth_header: Option<&str>,
    expected_hash: &str,
    owner_pubkey: &str,
    now: u64,
) -> Result<()> {
    let header = auth_header.ok_or_else(|| {
        BlossomError::Forbidden(
            "Forced subtitle regeneration requires media owner mutation auth or admin authorization"
                .into(),
        )
    })?;
    let event = parse_auth_header(header).map_err(|_| {
        BlossomError::Forbidden(
            "Forced subtitle regeneration requires a valid signed Nostr mutation credential".into(),
        )
    })?;
    validate_subtitle_force_event(&event, expected_hash, now).map_err(|e| {
        BlossomError::Forbidden(format!(
            "Forced subtitle regeneration credential rejected: {}",
            e.message()
        ))
    })?;
    if !event.pubkey.eq_ignore_ascii_case(owner_pubkey) {
        return Err(BlossomError::Forbidden(
            "Forced subtitle regeneration requires media owner or admin authorization".into(),
        ));
    }
    Ok(())
}

/// The pubkey a transcription request should be charged against, or `None` when
/// the auth header fails the transcription contract ([`validate_transcribe_event`]).
///
/// Returning `None` means no per-pubkey quota is spent on a request the upload
/// service will reject. The pubkey is lowercased so rate-limit counter keys are
/// canonical. `parse_auth_header` decodes attacker-controlled JSON, so the
/// pubkey is untrusted until the contract (including the signature) validates.
pub fn transcribe_charge_pubkey(auth_header: &str, now: u64) -> Option<String> {
    let event = parse_auth_header(auth_header).ok()?;
    validate_transcribe_event(&event, now).ok()?;
    Some(event.pubkey.to_lowercase())
}

pub fn validate_blossom_event(
    event: &BlossomAuthEvent,
    required_action: AuthAction,
    now: u64,
) -> Result<()> {
    if event.kind != BLOSSOM_AUTH_KIND {
        return Err(BlossomError::AuthInvalid(format!(
            "Invalid event kind: expected {}, got {}",
            BLOSSOM_AUTH_KIND, event.kind
        )));
    }

    let action = event
        .get_action()
        .ok_or_else(|| BlossomError::AuthInvalid("Missing action tag".into()))?;
    if action != required_action {
        return Err(BlossomError::AuthInvalid(format!(
            "Action mismatch: expected {:?}, got {:?}",
            required_action, action
        )));
    }

    if let Some(expiration) = event.get_expiration() {
        if now > expiration {
            return Err(BlossomError::AuthInvalid("Authorization expired".into()));
        }
    }

    validate_event_integrity(event)
}

pub fn validate_blossom_get_event(
    event: &BlossomAuthEvent,
    expected_hash: &str,
    now: u64,
) -> Result<()> {
    validate_blossom_event(event, AuthAction::Get, now)?;

    // Postel's law: BUD-01 allows authorizing multiple blobs in one event by
    // including multiple `x` tags. Previously this only checked the first x
    // tag, rejecting otherwise-valid multi-blob auth events. Iterate every
    // x tag and accept if any matches the requested hash.
    let mut saw_any_x = false;
    let mut last_seen_hash: Option<&str> = None;
    for tag in &event.tags {
        if tag.len() >= 2 && tag[0] == "x" {
            saw_any_x = true;
            let candidate = tag[1].as_str();
            if candidate.eq_ignore_ascii_case(expected_hash) {
                return Ok(());
            }
            last_seen_hash = Some(candidate);
        }
    }
    if !saw_any_x {
        return Err(BlossomError::AuthInvalid("Missing x tag".into()));
    }
    Err(BlossomError::AuthInvalid(format!(
        "Hash mismatch: expected {}, got {}",
        expected_hash,
        last_seen_hash.unwrap_or("")
    )))
}

pub fn validate_nip98_event(
    event: &BlossomAuthEvent,
    request_method: &str,
    request_url: &str,
    now: u64,
) -> Result<()> {
    if event.kind != NIP98_AUTH_KIND {
        return Err(BlossomError::AuthInvalid(format!(
            "Invalid event kind: expected {}, got {}",
            NIP98_AUTH_KIND, event.kind
        )));
    }

    let oldest_allowed = now.saturating_sub(NIP98_MAX_AGE_SECS);
    let newest_allowed = now.saturating_add(NIP98_MAX_AGE_SECS);
    if event.created_at < oldest_allowed || event.created_at > newest_allowed {
        return Err(BlossomError::AuthInvalid(
            "Authorization timestamp outside allowed NIP-98 window".into(),
        ));
    }

    let event_url = get_tag_value(event, "u")
        .ok_or_else(|| BlossomError::AuthInvalid("Missing u tag".into()))?;
    if event_url != request_url {
        return Err(BlossomError::AuthInvalid(format!(
            "URL mismatch: expected {}, got {}",
            request_url, event_url
        )));
    }

    let event_method = get_tag_value(event, "method")
        .ok_or_else(|| BlossomError::AuthInvalid("Missing method tag".into()))?;
    if event_method != request_method {
        return Err(BlossomError::AuthInvalid(format!(
            "Method mismatch: expected {}, got {}",
            request_method, event_method
        )));
    }

    validate_event_integrity(event)
}

pub fn validate_viewer_event(
    event: &BlossomAuthEvent,
    request_method: &str,
    request_url: &str,
    now: u64,
) -> Result<()> {
    match event.kind {
        BLOSSOM_AUTH_KIND => validate_blossom_event(event, AuthAction::List, now),
        NIP98_AUTH_KIND => validate_nip98_event(event, request_method, request_url, now),
        kind => Err(BlossomError::AuthInvalid(format!(
            "Invalid event kind: expected {} or {}, got {}",
            BLOSSOM_AUTH_KIND, NIP98_AUTH_KIND, kind
        ))),
    }
}

pub fn validate_blob_viewer_event(
    event: &BlossomAuthEvent,
    request_method: &str,
    request_url: &str,
    expected_hash: &str,
    now: u64,
) -> Result<()> {
    match event.kind {
        BLOSSOM_AUTH_KIND => validate_blossom_get_event(event, expected_hash, now),
        NIP98_AUTH_KIND => validate_nip98_event(event, request_method, request_url, now),
        kind => Err(BlossomError::AuthInvalid(format!(
            "Invalid event kind: expected {} or {}, got {}",
            BLOSSOM_AUTH_KIND, NIP98_AUTH_KIND, kind
        ))),
    }
}

pub fn authenticate_generic_viewer(
    auth_headers: &[&str],
    request_method: &str,
    request_url: &str,
    now: u64,
) -> Result<BlossomAuthEvent> {
    authenticate_viewer(auth_headers, |event| {
        validate_viewer_event(event, request_method, request_url, now)
    })
}

pub fn authenticate_blob_viewer(
    auth_headers: &[&str],
    request_method: &str,
    request_url: &str,
    expected_hash: &str,
    now: u64,
) -> Result<BlossomAuthEvent> {
    authenticate_viewer(auth_headers, |event| {
        validate_blob_viewer_event(event, request_method, request_url, expected_hash, now)
    })
}

pub fn public_request_url(request_url: &str, host_override: Option<&str>) -> Result<String> {
    let scheme_end = request_url
        .find("://")
        .ok_or_else(|| BlossomError::AuthInvalid("Invalid request URL: missing scheme".into()))?;
    let authority_start = scheme_end + 3;
    let path_start = request_url[authority_start..]
        .find(['/', '?', '#'])
        .map(|offset| authority_start + offset)
        .unwrap_or(request_url.len());

    let scheme = &request_url[..authority_start];
    let authority = &request_url[authority_start..path_start];
    let suffix = &request_url[path_start..];
    let host_override = host_override.map(str::trim).filter(|host| !host.is_empty());

    let effective_authority = match host_override {
        Some(host) if !is_internal_edge_host(host) => host,
        _ if is_internal_edge_host(authority) => PUBLIC_MEDIA_HOST,
        _ => authority,
    };

    Ok(format!("{}{}{}", scheme, effective_authority, suffix))
}

pub fn diagnose_viewer_auth_request(
    method: &str,
    path: &str,
    host: Option<&str>,
    request_url: &str,
    auth_header: Option<&str>,
    now: u64,
) -> ViewerAuthDiagnostics {
    let host = host.map(|s| s.to_string());
    let mut diagnostics = ViewerAuthDiagnostics {
        method: method.to_string(),
        path: path.to_string(),
        host: host.clone(),
        auth_present: auth_header.is_some(),
        auth_state: ViewerAuthState::Missing,
        normalized_request_url: None,
        viewer_pubkey: None,
        auth_error: None,
    };

    let Some(auth_header) = auth_header else {
        return diagnostics;
    };

    let event = match parse_auth_header(auth_header) {
        Ok(event) => event,
        Err(err) => {
            diagnostics.auth_state = classify_parse_error(err.message());
            diagnostics.auth_error = Some(err.message().to_string());
            return diagnostics;
        }
    };

    let request_url = match public_request_url(request_url, host.as_deref()) {
        Ok(url) => {
            diagnostics.normalized_request_url = Some(url.clone());
            url
        }
        Err(err) => {
            diagnostics.auth_state = ViewerAuthState::RequestUrlInvalid;
            diagnostics.auth_error = Some(err.message().to_string());
            return diagnostics;
        }
    };

    let validation = match blob_hash_from_path(path) {
        Some(hash) => validate_blob_viewer_event(&event, method, &request_url, &hash, now),
        None => validate_viewer_event(&event, method, &request_url, now),
    };
    match validation {
        Ok(()) => {
            diagnostics.auth_state = ViewerAuthState::Valid;
            diagnostics.viewer_pubkey = Some(event.pubkey);
        }
        Err(err) => {
            diagnostics.auth_state = ViewerAuthState::ValidationFailed;
            diagnostics.auth_error = Some(err.message().to_string());
        }
    }

    diagnostics
}

fn is_internal_edge_host(authority: &str) -> bool {
    authority.ends_with(".edgecompute.app")
}

fn classify_parse_error(error_message: &str) -> ViewerAuthState {
    if error_message == "Authorization must start with 'Nostr '" {
        ViewerAuthState::InvalidScheme
    } else {
        ViewerAuthState::ParseFailed
    }
}

pub(crate) fn blob_hash_from_path(path: &str) -> Option<String> {
    let first_segment = path.trim_start_matches('/').split('/').next()?;
    let candidate = first_segment.split('.').next().unwrap_or(first_segment);

    if candidate.len() == 64 && candidate.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(candidate.to_lowercase())
    } else {
        None
    }
}

fn get_tag_value<'a>(event: &'a BlossomAuthEvent, tag_name: &str) -> Option<&'a str> {
    event.tags.iter().find_map(|tag| {
        if tag.len() >= 2 && tag[0] == tag_name {
            Some(tag[1].as_str())
        } else {
            None
        }
    })
}

fn authenticate_viewer<F>(auth_headers: &[&str], validator: F) -> Result<BlossomAuthEvent>
where
    F: Fn(&BlossomAuthEvent) -> Result<()>,
{
    let mut parsed_events = Vec::new();
    let mut first_error: Option<BlossomError> = None;

    for auth_header in auth_headers {
        match parse_auth_header(auth_header) {
            Ok(event) => parsed_events.push(event),
            Err(err) if first_error.is_none() => first_error = Some(err),
            Err(_) => {}
        }
    }

    for preferred_kind in [NIP98_AUTH_KIND, BLOSSOM_AUTH_KIND] {
        for event in parsed_events
            .iter()
            .filter(|event| event.kind == preferred_kind)
        {
            match validator(event) {
                Ok(()) => return Ok(event.clone()),
                Err(err) if first_error.is_none() => first_error = Some(err),
                Err(_) => {}
            }
        }
    }

    Err(first_error
        .unwrap_or_else(|| BlossomError::AuthInvalid("Authorization header required".into())))
}

fn validate_event_integrity(event: &BlossomAuthEvent) -> Result<()> {
    let computed_id = compute_event_id(event)?;
    if computed_id != event.id {
        return Err(BlossomError::AuthInvalid("Invalid event ID".into()));
    }

    verify_signature(event)?;
    Ok(())
}

fn compute_event_id(event: &BlossomAuthEvent) -> Result<String> {
    let serialized = serde_json::to_string(&(
        0u8,
        &event.pubkey,
        event.created_at,
        event.kind,
        &event.tags,
        &event.content,
    ))
    .map_err(|e| BlossomError::Internal(format!("Failed to serialize event: {}", e)))?;

    let mut hasher = Sha256::new();
    hasher.update(serialized.as_bytes());
    let hash = hasher.finalize();

    Ok(hex::encode(hash))
}

fn verify_signature(event: &BlossomAuthEvent) -> Result<()> {
    let pubkey_bytes = hex::decode(&event.pubkey)
        .map_err(|_| BlossomError::AuthInvalid("Invalid public key hex".into()))?;
    if pubkey_bytes.len() != 32 {
        return Err(BlossomError::AuthInvalid(format!(
            "Invalid public key length: expected 32, got {}",
            pubkey_bytes.len()
        )));
    }

    let verifying_key = VerifyingKey::from_bytes(&pubkey_bytes)
        .map_err(|_| BlossomError::AuthInvalid("Invalid public key".into()))?;

    let sig_bytes = hex::decode(&event.sig)
        .map_err(|_| BlossomError::AuthInvalid("Invalid signature hex".into()))?;
    if sig_bytes.len() != 64 {
        return Err(BlossomError::AuthInvalid(format!(
            "Invalid signature length: expected 64, got {}",
            sig_bytes.len()
        )));
    }

    let signature = Signature::try_from(sig_bytes.as_slice())
        .map_err(|_| BlossomError::AuthInvalid("Invalid signature format".into()))?;

    let msg_bytes = hex::decode(&event.id)
        .map_err(|_| BlossomError::AuthInvalid("Invalid event ID hex".into()))?;

    use k256::schnorr::signature::hazmat::PrehashVerifier;
    verifying_key
        .verify_prehash(&msg_bytes, &signature)
        .map_err(|_| BlossomError::AuthInvalid("Invalid signature".into()))?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use k256::schnorr::{signature::hazmat::PrehashSigner, SigningKey};

    const TEST_URL: &str =
        "https://media.divine.video/4a31d696c2275e60dbfe2359e6ff006f78a30f5df11c7290233a7860c4e8c31e";

    #[test]
    fn blossom_list_auth_is_valid_for_viewer_requests() {
        let event = signed_event(
            BLOSSOM_AUTH_KIND,
            vec![
                vec!["t".into(), "list".into()],
                vec!["expiration".into(), "1300".into()],
            ],
            1_000,
        );

        assert!(validate_viewer_event(&event, "GET", TEST_URL, 1_100).is_ok());
    }

    #[test]
    fn blossom_get_auth_is_valid_for_blob_viewer_requests() {
        let event = signed_event(
            BLOSSOM_AUTH_KIND,
            vec![
                vec!["t".into(), "get".into()],
                vec![
                    "x".into(),
                    "4a31d696c2275e60dbfe2359e6ff006f78a30f5df11c7290233a7860c4e8c31e".into(),
                ],
                vec!["expiration".into(), "1300".into()],
            ],
            1_000,
        );

        assert!(validate_blob_viewer_event(
            &event,
            "GET",
            TEST_URL,
            "4a31d696c2275e60dbfe2359e6ff006f78a30f5df11c7290233a7860c4e8c31e",
            1_100,
        )
        .is_ok());
    }

    #[test]
    fn blossom_get_auth_rejects_missing_hash() {
        let event = signed_event(
            BLOSSOM_AUTH_KIND,
            vec![
                vec!["t".into(), "get".into()],
                vec!["expiration".into(), "1300".into()],
            ],
            1_000,
        );

        let error = validate_blob_viewer_event(
            &event,
            "GET",
            TEST_URL,
            "4a31d696c2275e60dbfe2359e6ff006f78a30f5df11c7290233a7860c4e8c31e",
            1_100,
        )
        .expect_err("missing x tag should fail");
        assert_eq!(error.message(), "Missing x tag");
    }

    #[test]
    fn blossom_get_auth_rejects_hash_mismatch() {
        let event = signed_event(
            BLOSSOM_AUTH_KIND,
            vec![
                vec!["t".into(), "get".into()],
                vec![
                    "x".into(),
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
                ],
                vec!["expiration".into(), "1300".into()],
            ],
            1_000,
        );

        let error = validate_blob_viewer_event(
            &event,
            "GET",
            TEST_URL,
            "4a31d696c2275e60dbfe2359e6ff006f78a30f5df11c7290233a7860c4e8c31e",
            1_100,
        )
        .expect_err("hash mismatch should fail");
        assert_eq!(
            error.message(),
            "Hash mismatch: expected 4a31d696c2275e60dbfe2359e6ff006f78a30f5df11c7290233a7860c4e8c31e, got aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        );
    }

    #[test]
    fn blossom_get_auth_rejects_wrong_action() {
        let event = signed_event(
            BLOSSOM_AUTH_KIND,
            vec![
                vec!["t".into(), "list".into()],
                vec![
                    "x".into(),
                    "4a31d696c2275e60dbfe2359e6ff006f78a30f5df11c7290233a7860c4e8c31e".into(),
                ],
                vec!["expiration".into(), "1300".into()],
            ],
            1_000,
        );

        let error = validate_blob_viewer_event(
            &event,
            "GET",
            TEST_URL,
            "4a31d696c2275e60dbfe2359e6ff006f78a30f5df11c7290233a7860c4e8c31e",
            1_100,
        )
        .expect_err("wrong action should fail");
        assert_eq!(error.message(), "Action mismatch: expected Get, got List");
    }

    #[test]
    fn blob_viewer_auth_accepts_valid_nip98_only() {
        let header = encoded_event(signed_event(
            NIP98_AUTH_KIND,
            vec![
                vec!["u".into(), TEST_URL.into()],
                vec!["method".into(), "GET".into()],
            ],
            1_000,
        ));

        let event = authenticate_blob_viewer(
            &[header.as_str()],
            "GET",
            TEST_URL,
            "4a31d696c2275e60dbfe2359e6ff006f78a30f5df11c7290233a7860c4e8c31e",
            1_000,
        )
        .expect("NIP-98 auth should succeed");

        assert_eq!(event.kind, NIP98_AUTH_KIND);
    }

    #[test]
    fn blob_viewer_auth_accepts_valid_bud01_only() {
        let header = encoded_event(signed_event(
            BLOSSOM_AUTH_KIND,
            vec![
                vec!["t".into(), "get".into()],
                vec![
                    "x".into(),
                    "4a31d696c2275e60dbfe2359e6ff006f78a30f5df11c7290233a7860c4e8c31e".into(),
                ],
                vec!["expiration".into(), "1300".into()],
            ],
            1_000,
        ));

        let event = authenticate_blob_viewer(
            &[header.as_str()],
            "GET",
            TEST_URL,
            "4a31d696c2275e60dbfe2359e6ff006f78a30f5df11c7290233a7860c4e8c31e",
            1_100,
        )
        .expect("BUD-01 auth should succeed");

        assert_eq!(event.kind, BLOSSOM_AUTH_KIND);
    }

    #[test]
    fn blob_viewer_auth_accepts_second_header_when_first_is_invalid() {
        let bud01 = encoded_event(signed_event(
            BLOSSOM_AUTH_KIND,
            vec![
                vec!["t".into(), "get".into()],
                vec![
                    "x".into(),
                    "4a31d696c2275e60dbfe2359e6ff006f78a30f5df11c7290233a7860c4e8c31e".into(),
                ],
                vec!["expiration".into(), "1300".into()],
            ],
            1_000,
        ));

        let event = authenticate_blob_viewer(
            &["Nostr definitely-not-base64", bud01.as_str()],
            "GET",
            TEST_URL,
            "4a31d696c2275e60dbfe2359e6ff006f78a30f5df11c7290233a7860c4e8c31e",
            1_100,
        )
        .expect("later valid header should succeed");

        assert_eq!(event.kind, BLOSSOM_AUTH_KIND);
    }

    #[test]
    fn blob_viewer_auth_prefers_valid_nip98_over_invalid_bud01() {
        let invalid_bud01 = encoded_event(signed_event(
            BLOSSOM_AUTH_KIND,
            vec![
                vec!["t".into(), "get".into()],
                vec![
                    "x".into(),
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
                ],
                vec!["expiration".into(), "1300".into()],
            ],
            1_000,
        ));
        let nip98 = encoded_event(signed_event(
            NIP98_AUTH_KIND,
            vec![
                vec!["u".into(), TEST_URL.into()],
                vec!["method".into(), "GET".into()],
            ],
            1_000,
        ));

        let event = authenticate_blob_viewer(
            &[invalid_bud01.as_str(), nip98.as_str()],
            "GET",
            TEST_URL,
            "4a31d696c2275e60dbfe2359e6ff006f78a30f5df11c7290233a7860c4e8c31e",
            1_000,
        )
        .expect("valid NIP-98 should win");

        assert_eq!(event.kind, NIP98_AUTH_KIND);
    }

    #[test]
    fn blob_viewer_auth_rejects_when_all_headers_fail() {
        let invalid_bud01 = encoded_event(signed_event(
            BLOSSOM_AUTH_KIND,
            vec![
                vec!["t".into(), "get".into()],
                vec![
                    "x".into(),
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
                ],
                vec!["expiration".into(), "1300".into()],
            ],
            1_000,
        ));

        let error = authenticate_blob_viewer(
            &[invalid_bud01.as_str()],
            "GET",
            TEST_URL,
            "4a31d696c2275e60dbfe2359e6ff006f78a30f5df11c7290233a7860c4e8c31e",
            1_100,
        )
        .expect_err("invalid auth should fail");

        assert_eq!(
            error.message(),
            "Hash mismatch: expected 4a31d696c2275e60dbfe2359e6ff006f78a30f5df11c7290233a7860c4e8c31e, got aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        );
    }

    #[test]
    fn nip98_auth_is_valid_for_matching_request() {
        let event = signed_event(
            NIP98_AUTH_KIND,
            vec![
                vec!["u".into(), TEST_URL.into()],
                vec!["method".into(), "GET".into()],
            ],
            1_000,
        );

        assert!(validate_viewer_event(&event, "GET", TEST_URL, 1_000).is_ok());
    }

    #[test]
    fn nip98_auth_rejects_url_mismatch() {
        let event = signed_event(
            NIP98_AUTH_KIND,
            vec![
                vec!["u".into(), "https://media.divine.video/different".into()],
                vec!["method".into(), "GET".into()],
            ],
            1_000,
        );

        let error = validate_viewer_event(&event, "GET", TEST_URL, 1_000)
            .expect_err("url mismatch should fail");
        assert_eq!(
            error.message(),
            "URL mismatch: expected https://media.divine.video/4a31d696c2275e60dbfe2359e6ff006f78a30f5df11c7290233a7860c4e8c31e, got https://media.divine.video/different"
        );
    }

    #[test]
    fn nip98_auth_rejects_method_mismatch() {
        let event = signed_event(
            NIP98_AUTH_KIND,
            vec![
                vec!["u".into(), TEST_URL.into()],
                vec!["method".into(), "HEAD".into()],
            ],
            1_000,
        );

        let error = validate_viewer_event(&event, "GET", TEST_URL, 1_000)
            .expect_err("method mismatch should fail");
        assert_eq!(error.message(), "Method mismatch: expected GET, got HEAD");
    }

    #[test]
    fn nip98_auth_rejects_stale_timestamp() {
        let event = signed_event(
            NIP98_AUTH_KIND,
            vec![
                vec!["u".into(), TEST_URL.into()],
                vec!["method".into(), "GET".into()],
            ],
            900,
        );

        let error = validate_viewer_event(&event, "GET", TEST_URL, 1_000)
            .expect_err("stale timestamp should fail");
        assert_eq!(
            error.message(),
            "Authorization timestamp outside allowed NIP-98 window"
        );
    }

    #[test]
    fn blossom_only_validation_rejects_nip98() {
        let event = signed_event(
            NIP98_AUTH_KIND,
            vec![
                vec!["u".into(), TEST_URL.into()],
                vec!["method".into(), "DELETE".into()],
            ],
            1_000,
        );

        let error = validate_blossom_event(&event, AuthAction::Delete, 1_000)
            .expect_err("delete routes should still require Blossom auth");
        assert_eq!(
            error.message(),
            "Invalid event kind: expected 24242, got 27235"
        );
    }

    #[test]
    fn parse_auth_header_rejects_wrong_scheme() {
        let error = parse_auth_header("Bearer nope").expect_err("wrong scheme should fail");
        assert_eq!(error.message(), "Authorization must start with 'Nostr '");
    }

    #[test]
    fn public_request_url_rewrites_internal_edge_host_to_public_host() {
        let internal =
            "https://separately-robust-roughy.edgecompute.app/4a31d696c2275e60dbfe2359e6ff006f78a30f5df11c7290233a7860c4e8c31e";
        let public =
            public_request_url(internal, None).expect("public host rewrite should succeed");

        assert_eq!(public, TEST_URL);
    }

    #[test]
    fn public_request_url_preserves_query_and_port_override() {
        let internal = "https://edgecompute.app/path/to/blob?foo=bar";
        let public = public_request_url(internal, Some("media.divine.video:8443"))
            .expect("public host rewrite should succeed");

        assert_eq!(
            public,
            "https://media.divine.video:8443/path/to/blob?foo=bar"
        );
    }

    #[test]
    fn public_request_url_ignores_edge_host_override() {
        let internal =
            "https://separately-robust-roughy.edgecompute.app/4a31d696c2275e60dbfe2359e6ff006f78a30f5df11c7290233a7860c4e8c31e";
        let public = public_request_url(internal, Some("separately-robust-roughy.edgecompute.app"))
            .expect("edge host override should fall back to public media host");

        assert_eq!(public, TEST_URL);
    }

    #[test]
    fn viewer_auth_diagnostics_reports_missing_authorization() {
        let diagnostics = diagnose_viewer_auth_request(
            "GET",
            "/blob",
            Some("media.divine.video"),
            TEST_URL,
            None,
            1_000,
        );

        assert!(!diagnostics.auth_present);
        assert_eq!(diagnostics.auth_state, ViewerAuthState::Missing);
        assert_eq!(diagnostics.viewer_pubkey.as_deref(), None);
    }

    #[test]
    fn viewer_auth_diagnostics_reports_invalid_scheme() {
        let diagnostics = diagnose_viewer_auth_request(
            "GET",
            "/blob",
            Some("media.divine.video"),
            TEST_URL,
            Some("Bearer nope"),
            1_000,
        );

        assert!(diagnostics.auth_present);
        assert_eq!(diagnostics.auth_state, ViewerAuthState::InvalidScheme);
        assert_eq!(
            diagnostics.auth_error.as_deref(),
            Some("Authorization must start with 'Nostr '")
        );
    }

    #[test]
    fn viewer_auth_diagnostics_reports_valid_nip98_request() {
        let event = signed_event(
            NIP98_AUTH_KIND,
            vec![
                vec!["u".into(), TEST_URL.into()],
                vec!["method".into(), "GET".into()],
            ],
            1_000,
        );
        let auth_header = format!(
            "Nostr {}",
            BASE64.encode(serde_json::to_vec(&event).expect("serialize auth event"))
        );

        let diagnostics = diagnose_viewer_auth_request(
            "GET",
            "/blob",
            Some("media.divine.video"),
            TEST_URL,
            Some(&auth_header),
            1_000,
        );

        assert!(diagnostics.auth_present);
        assert_eq!(diagnostics.auth_state, ViewerAuthState::Valid);
        assert!(diagnostics.viewer_pubkey.is_some());
        assert_eq!(
            diagnostics.normalized_request_url.as_deref(),
            Some(TEST_URL)
        );
    }

    #[test]
    fn viewer_auth_diagnostics_reports_validation_failure() {
        let event = signed_event(
            NIP98_AUTH_KIND,
            vec![
                vec!["u".into(), TEST_URL.into()],
                vec!["method".into(), "HEAD".into()],
            ],
            1_000,
        );
        let auth_header = format!(
            "Nostr {}",
            BASE64.encode(serde_json::to_vec(&event).expect("serialize auth event"))
        );

        let diagnostics = diagnose_viewer_auth_request(
            "GET",
            "/blob",
            Some("media.divine.video"),
            TEST_URL,
            Some(&auth_header),
            1_000,
        );

        assert!(diagnostics.auth_present);
        assert_eq!(diagnostics.auth_state, ViewerAuthState::ValidationFailed);
        assert_eq!(
            diagnostics.auth_error.as_deref(),
            Some("Method mismatch: expected GET, got HEAD")
        );
    }

    #[test]
    fn viewer_auth_diagnostics_accepts_bud01_get_on_blob_path() {
        let hash = "4a31d696c2275e60dbfe2359e6ff006f78a30f5df11c7290233a7860c4e8c31e";
        let event = signed_event(
            BLOSSOM_AUTH_KIND,
            vec![
                vec!["t".into(), "get".into()],
                vec!["x".into(), hash.into()],
                vec!["expiration".into(), "1300".into()],
            ],
            1_000,
        );
        let auth_header = encoded_event(event);
        let path = format!("/{}.mp4", hash);

        let diagnostics = diagnose_viewer_auth_request(
            "GET",
            &path,
            Some("media.divine.video"),
            TEST_URL,
            Some(&auth_header),
            1_100,
        );

        assert_eq!(diagnostics.auth_state, ViewerAuthState::Valid);
        assert!(diagnostics.viewer_pubkey.is_some());
    }

    #[test]
    fn viewer_auth_diagnostics_rejects_bud01_list_on_blob_path() {
        let hash = "4a31d696c2275e60dbfe2359e6ff006f78a30f5df11c7290233a7860c4e8c31e";
        let event = signed_event(
            BLOSSOM_AUTH_KIND,
            vec![
                vec!["t".into(), "list".into()],
                vec!["expiration".into(), "1300".into()],
            ],
            1_000,
        );
        let auth_header = encoded_event(event);
        let path = format!("/{}.mp4", hash);

        let diagnostics = diagnose_viewer_auth_request(
            "GET",
            &path,
            Some("media.divine.video"),
            TEST_URL,
            Some(&auth_header),
            1_100,
        );

        assert_eq!(diagnostics.auth_state, ViewerAuthState::ValidationFailed);
        assert!(diagnostics.auth_error.is_some());
    }

    // ---- Postel's law relaxations ----

    const TEST_HASH: &str =
        "4a31d696c2275e60dbfe2359e6ff006f78a30f5df11c7290233a7860c4e8c31e";

    #[test]
    fn parse_auth_header_accepts_lowercase_nostr_scheme() {
        // RFC 7235 says auth-scheme is case-insensitive. Some clients have
        // shipped lowercase `nostr `; we should accept any case.
        let event = signed_event(
            BLOSSOM_AUTH_KIND,
            vec![vec!["t".into(), "get".into()]],
            1_000,
        );
        let json = serde_json::to_string(&event).expect("event serialises");
        let b64 = BASE64.encode(json.as_bytes());
        for scheme in ["Nostr ", "nostr ", "NOSTR ", "NoStR "] {
            let header = format!("{scheme}{b64}");
            parse_auth_header(&header).unwrap_or_else(|e| {
                panic!("scheme {scheme:?} should parse, got {}", e.message())
            });
        }
    }

    #[test]
    fn parse_auth_header_accepts_unpadded_base64url() {
        let event = signed_event(
            BLOSSOM_AUTH_KIND,
            vec![vec!["t".into(), "upload".into()]],
            1_000,
        );
        let mut json = serde_json::to_vec(&event).unwrap();
        if json.len() % 3 == 0 {
            json.push(b' ');
        }
        let wire = URL_SAFE_NO_PAD.encode(&json);
        assert_eq!(
            parse_auth_header(&format!("Nostr {wire}")).unwrap().id,
            event.id
        );
    }

    #[test]
    fn blossom_get_event_accepts_uppercase_action_tag() {
        // Same kindness for the `t` tag value — some clients ship `Get` /
        // `GET` rather than the spec's lowercase `get`.
        for action in ["get", "Get", "GET", "gEt"] {
            let event = signed_event(
                BLOSSOM_AUTH_KIND,
                vec![
                    vec!["t".into(), action.into()],
                    vec!["x".into(), TEST_HASH.into()],
                ],
                1_000,
            );
            validate_blossom_get_event(&event, TEST_HASH, 1_000)
                .unwrap_or_else(|e| panic!("action `{action}` should be valid, got {}", e.message()));
        }
    }

    #[test]
    fn blossom_get_event_accepts_multiple_x_tags_when_one_matches() {
        // BUD-01 allows authorising several blobs in a single event by
        // attaching multiple `x` tags. Accept if any one matches.
        let other_hash = "0000000000000000000000000000000000000000000000000000000000000000";
        let event = signed_event(
            BLOSSOM_AUTH_KIND,
            vec![
                vec!["t".into(), "get".into()],
                vec!["x".into(), other_hash.into()],
                vec!["x".into(), TEST_HASH.into()],
            ],
            1_000,
        );
        validate_blossom_get_event(&event, TEST_HASH, 1_000)
            .expect("multi-x event should accept request for any listed hash");
    }

    #[test]
    fn blossom_get_event_still_rejects_when_no_x_tag_matches() {
        let other_hash = "0000000000000000000000000000000000000000000000000000000000000000";
        let event = signed_event(
            BLOSSOM_AUTH_KIND,
            vec![
                vec!["t".into(), "get".into()],
                vec!["x".into(), other_hash.into()],
            ],
            1_000,
        );
        let err = validate_blossom_get_event(&event, TEST_HASH, 1_000)
            .expect_err("non-matching x tag must still be rejected");
        assert!(err.message().contains("Hash mismatch"), "got: {}", err.message());
    }

    #[test]
    fn blossom_get_event_still_requires_some_x_tag() {
        // Postel relaxation: if no x tag at all, that's still wrong per
        // spec — keep the explicit "Missing x tag" rejection so clients
        // get a clear diagnostic.
        let event = signed_event(
            BLOSSOM_AUTH_KIND,
            vec![vec!["t".into(), "get".into()]],
            1_000,
        );
        let err = validate_blossom_get_event(&event, TEST_HASH, 1_000)
            .expect_err("no x tag should still error");
        assert_eq!(err.message(), "Missing x tag");
    }

    // ---- Transcription authorization contract (edge rate-limit gate) ----

    fn media_event(created_at: u64, expiration: u64) -> BlossomAuthEvent {
        signed_event(
            BLOSSOM_AUTH_KIND,
            vec![
                vec!["t".into(), "media".into()],
                vec!["expiration".into(), expiration.to_string()],
            ],
            created_at,
        )
    }

    #[test]
    fn validate_transcribe_event_accepts_valid_media_token() {
        let event = media_event(1_000, 1_300);
        validate_transcribe_event(&event, 1_100)
            .expect("a signed t=media token with a future expiration should validate");
    }

    #[test]
    fn validate_transcribe_event_rejects_uppercase_action() {
        // The upload service matches `t` exactly (`== "media"`), so the edge
        // must too. Accepting `MEDIA` here would charge the signer's quota for a
        // request the upload service then rejects.
        let event = signed_event(
            BLOSSOM_AUTH_KIND,
            vec![
                vec!["t".into(), "MEDIA".into()],
                vec!["expiration".into(), "1300".into()],
            ],
            1_000,
        );
        let err = validate_transcribe_event(&event, 1_100)
            .expect_err("uppercase MEDIA must be rejected to match the upload contract");
        assert_eq!(err.message(), "Action mismatch: expected media, got MEDIA");
    }

    #[test]
    fn validate_transcribe_event_accepts_divine_server_tag() {
        let event = signed_event(
            BLOSSOM_AUTH_KIND,
            vec![
                vec!["t".into(), "media".into()],
                vec!["expiration".into(), "1300".into()],
                vec!["server".into(), "https://media.divine.video".into()],
            ],
            1_000,
        );
        validate_transcribe_event(&event, 1_100)
            .expect("a Divine-scoped server tag should validate");
    }

    #[test]
    fn validate_transcribe_event_rejects_foreign_server_tag() {
        // A token scoped to another host is a replay from elsewhere; it must not
        // charge quota here even though it is authentic.
        let event = signed_event(
            BLOSSOM_AUTH_KIND,
            vec![
                vec!["t".into(), "media".into()],
                vec!["expiration".into(), "1300".into()],
                vec!["server".into(), "https://evil.example".into()],
            ],
            1_000,
        );
        let err = validate_transcribe_event(&event, 1_100)
            .expect_err("a foreign server scope must be rejected");
        assert_eq!(
            err.message(),
            "Authorization server tag does not match this host"
        );
    }

    #[test]
    fn rejected_transcribe_tokens_never_charge_pubkey_quota() {
        // Counter-level regression: an uppercase-action or foreign-server token
        // — both rejected downstream — must not increment the pubkey counter,
        // while a valid token does and is limited after its budget.
        use blossom_core::rate_limit::{
            bucket_for, counter_key, enforce, CasResult, CounterStore, RateLimit,
        };
        use std::cell::RefCell;
        use std::collections::HashMap;
        use std::time::Duration;

        struct FakeCounter {
            map: RefCell<HashMap<String, (u32, u64)>>,
        }
        impl FakeCounter {
            fn new() -> Self {
                Self {
                    map: RefCell::new(HashMap::new()),
                }
            }
            fn count(&self, key: &str) -> u32 {
                self.map.borrow().get(key).map(|&(c, _)| c).unwrap_or(0)
            }
        }
        impl CounterStore for FakeCounter {
            fn read(&self, key: &str) -> Option<(u32, u64)> {
                self.map.borrow().get(key).copied()
            }
            fn create(&self, key: &str, value: u32, _ttl: Duration) -> CasResult {
                let mut map = self.map.borrow_mut();
                if map.contains_key(key) {
                    return CasResult::Conflict;
                }
                map.insert(key.to_string(), (value, 1));
                CasResult::Committed
            }
            fn update(
                &self,
                key: &str,
                value: u32,
                _ttl: Duration,
                expected: u64,
            ) -> CasResult {
                let mut map = self.map.borrow_mut();
                match map.get(key) {
                    Some(&(_, generation)) if generation == expected => {
                        map.insert(key.to_string(), (value, generation + 1));
                        CasResult::Committed
                    }
                    _ => CasResult::Conflict,
                }
            }
        }

        let store = FakeCounter::new();
        let cfg = RateLimit::new(2, 60);
        let now = 1_100;
        let pubkey = media_event(1_000, 1_300).pubkey;
        let key = counter_key("pk", &pubkey, bucket_for(now, cfg.window_secs));

        // Mirror the edge charge path: charge iff the contract passes.
        let charge = |header: &str| {
            transcribe_charge_pubkey(header, now)
                .and_then(|pk| enforce(&store, "pk", &pk, cfg, now))
        };

        let uppercase = encoded_event(signed_event(
            BLOSSOM_AUTH_KIND,
            vec![
                vec!["t".into(), "MEDIA".into()],
                vec!["expiration".into(), "1300".into()],
            ],
            1_000,
        ));
        let foreign_server = encoded_event(signed_event(
            BLOSSOM_AUTH_KIND,
            vec![
                vec!["t".into(), "media".into()],
                vec!["expiration".into(), "1300".into()],
                vec!["server".into(), "https://evil.example".into()],
            ],
            1_000,
        ));
        // A non-numeric port is unparseable to the upload proxy; the edge must
        // not truncate it to the allowed host and charge quota.
        let malformed_server = encoded_event(signed_event(
            BLOSSOM_AUTH_KIND,
            vec![
                vec!["t".into(), "media".into()],
                vec!["expiration".into(), "1300".into()],
                vec!["server".into(), "https://media.divine.video:abc".into()],
            ],
            1_000,
        ));

        // Rejected tokens: no charge, and the counter is never written.
        assert_eq!(charge(&uppercase), None);
        assert_eq!(charge(&foreign_server), None);
        assert_eq!(charge(&malformed_server), None);
        assert_eq!(store.count(&key), 0);

        // A valid media token charges; the third within the window is limited.
        let valid = encoded_event(media_event(1_000, 1_300));
        assert_eq!(charge(&valid), None);
        assert_eq!(charge(&valid), None);
        assert!(charge(&valid).is_some());
        assert_eq!(store.count(&key), 2);
    }

    #[test]
    fn validate_transcribe_event_rejects_other_action() {
        // The replay vector: a captured, authentic `t=get` token must not
        // charge the victim's transcription quota at the edge.
        let event = signed_event(
            BLOSSOM_AUTH_KIND,
            vec![
                vec!["t".into(), "get".into()],
                vec!["expiration".into(), "1300".into()],
            ],
            1_000,
        );
        let err = validate_transcribe_event(&event, 1_100)
            .expect_err("a non-media action must be rejected");
        assert_eq!(err.message(), "Action mismatch: expected media, got get");
    }

    #[test]
    fn validate_transcribe_event_rejects_missing_action_tag() {
        let event = signed_event(
            BLOSSOM_AUTH_KIND,
            vec![vec!["expiration".into(), "1300".into()]],
            1_000,
        );
        let err = validate_transcribe_event(&event, 1_100)
            .expect_err("a token with no action tag must be rejected");
        assert_eq!(err.message(), "Missing action tag");
    }

    #[test]
    fn validate_transcribe_event_requires_expiration_tag() {
        // The upload service rejects a media token without an expiration; the
        // edge must too, or a never-expiring replay would burn quota
        // indefinitely before the upload service rejects it.
        let event = signed_event(
            BLOSSOM_AUTH_KIND,
            vec![vec!["t".into(), "media".into()]],
            1_000,
        );
        let err = validate_transcribe_event(&event, 1_100)
            .expect_err("a media token without an expiration must be rejected");
        assert_eq!(err.message(), "Missing expiration tag");
    }

    #[test]
    fn validate_transcribe_event_rejects_expired_token() {
        let event = media_event(1_000, 1_200);
        let err = validate_transcribe_event(&event, 1_300)
            .expect_err("an expired media token must be rejected");
        assert_eq!(err.message(), "Authorization expired");
    }

    #[test]
    fn validate_transcribe_event_rejects_wrong_kind() {
        // A NIP-98 (27235) token is not a Blossom transcription authorization.
        let event = signed_event(
            NIP98_AUTH_KIND,
            vec![
                vec!["t".into(), "media".into()],
                vec!["expiration".into(), "1300".into()],
            ],
            1_000,
        );
        let err = validate_transcribe_event(&event, 1_100)
            .expect_err("a non-24242 kind must be rejected");
        assert_eq!(err.message(), "Invalid event kind: expected 24242, got 27235");
    }

    #[test]
    fn validate_transcribe_event_rejects_forged_pubkey() {
        // The forge vector: swap in a victim's pubkey without re-signing. The
        // id no longer matches the contents, so integrity validation fails and
        // no quota is charged to the victim.
        let mut event = media_event(1_000, 1_300);
        event.pubkey =
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into();
        let err = validate_transcribe_event(&event, 1_100)
            .expect_err("a forged pubkey must fail integrity validation");
        assert_eq!(err.message(), "Invalid event ID");
    }

    fn signed_event(kind: u32, tags: Vec<Vec<String>>, created_at: u64) -> BlossomAuthEvent {
        let signing_key = SigningKey::from_bytes(&[7u8; 32]).expect("test key should be valid");
        let mut event = BlossomAuthEvent {
            id: String::new(),
            pubkey: hex::encode(signing_key.verifying_key().to_bytes()),
            created_at,
            kind,
            tags,
            content: String::new(),
            sig: String::new(),
        };

        event.id = compute_event_id(&event).expect("event id should compute");
        let id_bytes = hex::decode(&event.id).expect("event id should be valid hex");
        let signature: Signature = signing_key
            .sign_prehash(&id_bytes)
            .expect("event id prehash should sign");
        event.sig = hex::encode(signature.to_bytes());
        event
    }

    fn encoded_event(event: BlossomAuthEvent) -> String {
        let json = serde_json::to_vec(&event).expect("event should serialize");
        format!("Nostr {}", BASE64.encode(json))
    }

    #[test]
    fn subtitle_force_auth_requires_owner_signed_media_event_bound_to_hash() {
        let now = 1_100u64;
        let target_hash = "a".repeat(64);
        let other_hash = "b".repeat(64);

        let valid_owner_event = signed_event(
            BLOSSOM_AUTH_KIND,
            vec![
                vec!["t".into(), "media".into()],
                vec!["x".into(), target_hash.clone()],
                vec!["expiration".into(), "1300".into()],
            ],
            1_000,
        );
        let owner_pk = valid_owner_event.pubkey.clone();
        let valid_header = encoded_event(valid_owner_event);

        // 1. Valid owner-signed t=media + matching x + future expiration succeeds.
        assert!(validate_subtitle_force_auth_header(
            Some(&valid_header),
            &target_hash,
            &owner_pk,
            now
        )
        .is_ok());

        // 2. Read-only owner t=list credential MUST be rejected (403 Forbidden).
        let list_header = encoded_event(signed_event(
            BLOSSOM_AUTH_KIND,
            vec![
                vec!["t".into(), "list".into()],
                vec!["x".into(), target_hash.clone()],
                vec!["expiration".into(), "1300".into()],
            ],
            1_000,
        ));
        assert!(matches!(
            validate_subtitle_force_auth_header(Some(&list_header), &target_hash, &owner_pk, now),
            Err(BlossomError::Forbidden(_))
        ));

        // 3. Read-only owner t=get credential MUST be rejected.
        let get_header = encoded_event(signed_event(
            BLOSSOM_AUTH_KIND,
            vec![
                vec!["t".into(), "get".into()],
                vec!["x".into(), target_hash.clone()],
                vec!["expiration".into(), "1300".into()],
            ],
            1_000,
        ));
        assert!(matches!(
            validate_subtitle_force_auth_header(Some(&get_header), &target_hash, &owner_pk, now),
            Err(BlossomError::Forbidden(_))
        ));

        // 4. Wrong x tag, missing x tag, missing expiration, expired, or non-owner -> 403.
        let wrong_hash_header = encoded_event(signed_event(
            BLOSSOM_AUTH_KIND,
            vec![
                vec!["t".into(), "media".into()],
                vec!["x".into(), other_hash],
                vec!["expiration".into(), "1300".into()],
            ],
            1_000,
        ));
        assert!(matches!(
            validate_subtitle_force_auth_header(
                Some(&wrong_hash_header),
                &target_hash,
                &owner_pk,
                now
            ),
            Err(BlossomError::Forbidden(_))
        ));

        let no_exp_header = encoded_event(signed_event(
            BLOSSOM_AUTH_KIND,
            vec![
                vec!["t".into(), "media".into()],
                vec!["x".into(), target_hash.clone()],
            ],
            1_000,
        ));
        assert!(matches!(
            validate_subtitle_force_auth_header(
                Some(&no_exp_header),
                &target_hash,
                &owner_pk,
                now
            ),
            Err(BlossomError::Forbidden(_))
        ));

        assert!(matches!(
            validate_subtitle_force_auth_header(
                Some(&valid_header),
                &target_hash,
                &"f".repeat(64),
                now
            ),
            Err(BlossomError::Forbidden(_))
        ));
        assert!(matches!(
            validate_subtitle_force_auth_header(None, &target_hash, &owner_pk, now),
            Err(BlossomError::Forbidden(_))
        ));
    }
}
