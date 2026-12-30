//! Loopback-only upload routing integration (no provider credentials).
use super::*;
use base64::Engine;
use k256::schnorr::{signature::hazmat::PrehashSigner, Signature, SigningKey};

/// Secret key that signs `upload_request(true)`.
const UPLOAD_REQUEST_KEY: [u8; 32] = [7u8; 32];

/// Pubkey that signs `upload_request(true)`.
pub(super) fn upload_request_pubkey() -> String {
    pubkey_of(&UPLOAD_REQUEST_KEY)
}

/// Pubkey of a synthetic secret key.
pub(super) fn pubkey_of(secret: &[u8; 32]) -> String {
    hex::encode(
        SigningKey::from_bytes(secret)
            .unwrap()
            .verifying_key()
            .to_bytes(),
    )
}

pub(super) fn upload_request(authenticated: bool) -> Request {
    let body = b"synthetic image";
    let mut request = Request::put("https://media.divine.video/upload");
    request.set_header("Content-Type", "image/jpeg");
    request.set_header("Content-Length", body.len().to_string());
    request.set_body(body.as_slice());
    if authenticated {
        request.set_header("Authorization", upload_authorization(None));
    }
    request
}

/// Signed `Nostr` upload authorization, optionally carrying an `x` hash tag.
pub(super) fn upload_authorization(hash: Option<&str>) -> String {
    signed_authorization("upload", hash)
}

/// Signed `Nostr` authorization for `action` by `upload_request_pubkey()`.
pub(super) fn signed_authorization(action: &str, hash: Option<&str>) -> String {
    signed_authorization_by(&UPLOAD_REQUEST_KEY, action, hash)
}

/// Signed `Nostr` authorization for `action` by a chosen synthetic secret key.
pub(super) fn signed_authorization_by(
    secret: &[u8; 32],
    action: &str,
    hash: Option<&str>,
) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let key = SigningKey::from_bytes(secret).unwrap();
    let mut tags: Vec<Vec<String>> = vec![
        vec!["t".into(), action.into()],
        vec!["expiration".into(), (now + 300).to_string()],
    ];
    if let Some(hash) = hash {
        tags.push(vec!["x".into(), hash.into()]);
    }
    let mut event = blossom::BlossomAuthEvent {
        id: String::new(),
        pubkey: hex::encode(key.verifying_key().to_bytes()),
        created_at: now,
        kind: 24242,
        tags,
        content: String::new(),
        sig: String::new(),
    };
    let serialized = serde_json::to_vec(&serde_json::json!([
        0,
        event.pubkey,
        now,
        24242,
        event.tags,
        ""
    ]))
    .unwrap();
    event.id = hex::encode(Sha256::digest(serialized));
    let signature: Signature = key.sign_prehash(&hex::decode(&event.id).unwrap()).unwrap();
    event.sig = hex::encode(signature.to_bytes());
    let encoded =
        base64::engine::general_purpose::STANDARD.encode(serde_json::to_vec(&event).unwrap());
    format!("Nostr {encoded}")
}

#[test]
#[ignore = "loopback config/backend fixtures; scripts/run-upload-routing-tests.py"]
fn canonical_upload_routing_contract() {
    let settings = fastly::config_store::ConfigStore::open("routing_test");
    let case = settings.get("test_case").unwrap();
    if case == "default" || case == "disabled" {
        assert!(!should_proxy_direct_upload(15, "image/jpeg").unwrap());
        assert!(should_proxy_direct_upload(512_001, "image/jpeg").unwrap());
        assert!(should_proxy_direct_upload(15, "video/mp4").unwrap());
        return;
    }
    if case == "missing_store" {
        assert!(should_proxy_direct_upload(15, "image/jpeg").is_err());
        return;
    }
    if case == "inline_dedupe" {
        let hash = hex::encode(Sha256::digest(b"synthetic image"));
        let metadata = serde_json::json!({
            "sha256": hash, "size": 15, "type": "image/jpeg",
            "uploaded": "2026-01-01T00:00:00Z", "owner": "b".repeat(64), "status": "active"
        });
        crate::metadata::open_store()
            .unwrap()
            .insert(&format!("blob:{hash}"), metadata.to_string())
            .unwrap();
        let request = upload_request(true).with_header("Origin", "https://client.example");
        let mut record = UploadLogRecord::new(UploadRoute::DirectPut, "synthetic-routing".into(), 0);
        let resp = handle_upload(request, &mut record).unwrap();
        assert_eq!(resp.get_status(), StatusCode::OK);
        assert_eq!(
            resp.get_header_str("Access-Control-Allow-Origin"),
            Some("*")
        );
        return;
    }
    if case == "inline_existing_record_gcs_missing" || case == "inline_existing_record_gcs_error" {
        // The stored record, not what GCS reports, says these bytes are held.
        let hash = hex::encode(Sha256::digest(b"synthetic image"));
        let store = crate::metadata::open_store().unwrap();
        let key = format!("blob:{hash}");
        let refs_key = format!("refs:{hash}");
        let uploader = upload_request_pubkey();
        let list_key = format!("list:{uploader}");
        let other_owner = "b".repeat(64);
        for (owner, status, mime_type, allowed) in [
            (other_owner.as_str(), "banned", "image/jpeg", false),
            (other_owner.as_str(), "deleted", "image/jpeg", false),
            (other_owner.as_str(), "restricted", "image/jpeg", false),
            (other_owner.as_str(), "active", "image/jpeg", true),
            (other_owner.as_str(), "pending", "image/jpeg", true),
            (other_owner.as_str(), "age_restricted", "image/jpeg", true),
            (uploader.as_str(), "restricted", "image/jpeg", true),
            // No transcoder backend is configured. Dispatch failure must
            // leave a legacy audio record eligible for a later retry.
            (other_owner.as_str(), "active", "audio/mpeg", true),
        ] {
            let value = serde_json::json!({
                "sha256": hash, "size": 15, "type": mime_type,
                "uploaded": "2026-01-01T00:00:00Z", "owner": owner, "status": status
            })
            .to_string();
            store.insert(&key, value.as_str()).unwrap();
            let generation = store.lookup(&key).unwrap().current_generation();
            let mut record =
                UploadLogRecord::new(UploadRoute::DirectPut, "synthetic-routing".into(), 0);
            let request = upload_request(true).with_set_header("Content-Type", mime_type);
            let result = handle_upload(request, &mut record);
            let mut after = store.lookup(&key).unwrap();
            assert_eq!(
                after.current_generation(),
                generation,
                "{status} {mime_type} record owned by {owner} must not be rewritten"
            );
            assert_eq!(after.take_body().into_string(), value);
            let refs = crate::metadata::get_blob_refs(&hash).unwrap();
            let listed = crate::metadata::get_user_blobs(&uploader)
                .unwrap()
                .contains(&hash);
            if allowed {
                let mut resp = result.unwrap();
                assert_eq!(resp.get_status(), StatusCode::OK, "{status} reupload");
                let descriptor: blossom::BlobDescriptor =
                    serde_json::from_str(&resp.take_body().into_string()).unwrap();
                assert_eq!(descriptor.sha256, hash);
                assert_eq!(descriptor.uploaded, Some(1_767_225_600));
                assert!(refs.contains(&uploader), "{status} reupload adds a ref");
                assert!(listed, "{status} reupload lists the blob for the uploader");
                // The next case must observe writes from its own upload.
                store.delete(&refs_key).unwrap();
                store.delete(&list_key).unwrap();
            } else {
                let error = result.expect_err("hidden or deleted media must refuse reupload");
                assert_eq!(error.status_code(), StatusCode::FORBIDDEN, "{status}");
                assert!(refs.is_empty(), "{status} refusal adds no ref");
                assert!(!listed, "{status} refusal does not list the blob");
            }
        }
        return;
    }
    if case == "inline_new_blob" {
        let hash = hex::encode(Sha256::digest(b"synthetic image"));
        let mut record =
            UploadLogRecord::new(UploadRoute::DirectPut, "synthetic-routing".into(), 0);
        let resp = handle_upload(upload_request(true), &mut record).unwrap();
        assert_eq!(resp.get_status(), StatusCode::CREATED);
        let stored = crate::metadata::get_blob_metadata(&hash).unwrap().unwrap();
        assert_eq!(stored.owner, upload_request_pubkey());
        assert_eq!(stored.status, BlobStatus::Pending);
        return;
    }
    if case == "inline_new_blob_competing_record" {
        // Another upload records the same bytes after this one's eligibility
        // check. Its record is kept and judged as a re-upload's would be.
        let hash = hex::encode(Sha256::digest(b"synthetic image"));
        let key = format!("blob:{hash}");
        let uploader = upload_request_pubkey();
        let other_owner = "b".repeat(64);
        for (status, allowed) in [("banned", false), ("active", true)] {
            let value = serde_json::json!({
                "sha256": hash, "size": 15, "type": "image/jpeg",
                "uploaded": "2026-01-01T00:00:00Z", "owner": other_owner, "status": status
            })
            .to_string();
            let (hook_key, hook_value) = (key.clone(), value.clone());
            crate::metadata::on_next_blob_create_for_test(move || {
                crate::metadata::open_store()
                    .unwrap()
                    .insert(&hook_key, hook_value.as_str())
                    .unwrap();
            });
            let mut record =
                UploadLogRecord::new(UploadRoute::DirectPut, "synthetic-routing".into(), 0);
            let result = handle_upload(upload_request(true), &mut record);
            let store = crate::metadata::open_store().unwrap();
            let mut after = store.lookup(&key).unwrap();
            assert_eq!(
                after.take_body().into_string(),
                value,
                "competing {status} record must be kept"
            );
            let refs = crate::metadata::get_blob_refs(&hash).unwrap();
            let listed = crate::metadata::get_user_blobs(&uploader)
                .unwrap()
                .contains(&hash);
            if allowed {
                let mut resp = result.unwrap();
                assert_eq!(
                    resp.get_status(),
                    StatusCode::OK,
                    "{status} competing record"
                );
                let descriptor: blossom::BlobDescriptor =
                    serde_json::from_str(&resp.take_body().into_string()).unwrap();
                assert_eq!(descriptor.uploaded, Some(1_767_225_600));
                assert!(
                    refs.contains(&uploader),
                    "{status} competing record adds a ref"
                );
                assert!(listed, "{status} competing record lists the blob");
            } else {
                let error = result.expect_err("a refused competing record must refuse the upload");
                assert_eq!(error.status_code(), StatusCode::FORBIDDEN, "{status}");
                assert!(refs.is_empty(), "{status} refusal adds no ref");
                assert!(!listed, "{status} refusal does not list the blob");
                // The next row starts again from no record.
                store.delete(&key).unwrap();
            }
        }
        // When this edge cannot read the published record yet, that record's
        // own state decides.
        crate::metadata::open_store().unwrap().delete(&key).unwrap();
        for (status, allowed) in [
            ("banned", false),
            ("deleted", false),
            ("restricted", false),
            ("active", true),
        ] {
            let published: BlobMetadata = serde_json::from_value(serde_json::json!({
                "sha256": hash, "size": 15, "type": "image/jpeg",
                "uploaded": "2026-01-01T00:00:00Z", "owner": other_owner, "status": status
            }))
            .unwrap();
            let result = require_published_record_eligible(&hash, &uploader, published);
            if allowed {
                assert_eq!(
                    result.unwrap().owner,
                    other_owner,
                    "{status} published record"
                );
            } else {
                let error = result.expect_err("a refused published record must refuse the upload");
                assert_eq!(error.status_code(), StatusCode::FORBIDDEN, "{status}");
            }
        }
        let record = |status: &str| {
            serde_json::json!({
                "sha256": hash, "size": 15, "type": "image/jpeg",
                "uploaded": "2026-01-01T00:00:00Z", "owner": other_owner, "status": status
            })
        };
        // Publication can read a newer record than this edge holds. A refusal
        // in the published record wins over an older allowed copy here.
        let store = crate::metadata::open_store().unwrap();
        store
            .insert(&key, record("active").to_string().as_str())
            .unwrap();
        let banned: BlobMetadata = serde_json::from_value(record("banned")).unwrap();
        let error = require_published_record_eligible(&hash, &uploader, banned)
            .expect_err("a banned published record must refuse over an active edge copy");
        assert_eq!(error.status_code(), StatusCode::FORBIDDEN);
        // An erasure fence in place of the record refuses reuse of the copy
        // that publication read before the erasure.
        store.insert(&key, "null").unwrap();
        let active: BlobMetadata = serde_json::from_value(record("active")).unwrap();
        let error = require_published_record_eligible(&hash, &uploader, active)
            .expect_err("an erased record must refuse the upload");
        assert_eq!(error.status_code(), StatusCode::FORBIDDEN);
        // With no copy at this edge, a record banned at the KV origin since
        // publication read it refuses as well.
        store.delete(&key).unwrap();
        let banned_at_origin = record("banned").to_string();
        let origin_key = key.clone();
        let active: BlobMetadata = serde_json::from_value(record("active")).unwrap();
        let error = crate::kv_origin::test_origin::with_lookup(
            Box::new(move |lookup_key| {
                Ok(
                    (lookup_key == origin_key).then(|| blossom_core::kv_origin::OriginEntry {
                        body: banned_at_origin.clone().into_bytes(),
                        generation: 1,
                    }),
                )
            }),
            || require_published_record_eligible(&hash, &uploader, active),
        )
        .expect_err("a record banned at the origin must refuse the upload");
        assert_eq!(error.status_code(), StatusCode::FORBIDDEN);
        // A copy-only re-upload reads the record again to restrict video
        // processing. A refusal seen there stops it before anything is written
        // or attached, and an allowed record is restricted and reused.
        let refs_key = format!("refs:{hash}");
        let list_key = format!("list:{uploader}");
        let encodable = |status: &str| {
            let mut value = record(status);
            value["video_encoding_allowed"] = serde_json::json!(true);
            value
        };
        for (stored_status, allowed) in [("banned", false), ("active", true)] {
            let stored = encodable(stored_status);
            store.insert(&key, stored.to_string().as_str()).unwrap();
            let _ = store.delete(&refs_key);
            let _ = store.delete(&list_key);
            let snapshot: BlobMetadata = serde_json::from_value(encodable("active")).unwrap();
            let result = reuse_inline_upload_record(
                snapshot,
                &hash,
                &uploader,
                false,
                "https://media.divine.video",
            );
            let after: serde_json::Value =
                serde_json::from_str(&store.lookup(&key).unwrap().take_body().into_string())
                    .unwrap();
            let refs = crate::metadata::get_blob_refs(&hash).unwrap();
            let listed = crate::metadata::get_user_blobs(&uploader)
                .unwrap()
                .contains(&hash);
            if allowed {
                assert_eq!(result.unwrap().get_status(), StatusCode::OK);
                assert_eq!(after["video_encoding_allowed"], false, "restricted");
                assert!(refs.contains(&uploader), "copy-only re-upload adds a ref");
                assert!(listed, "copy-only re-upload lists the blob");
            } else {
                let error = result.expect_err("a record banned since the snapshot must refuse");
                assert_eq!(error.status_code(), StatusCode::FORBIDDEN);
                assert_eq!(after, stored, "a refused record is left unchanged");
                assert!(refs.is_empty(), "refusal adds no ref");
                assert!(!listed, "refusal does not list the blob");
            }
        }
        return;
    }
    if case == "dedupe" {
        let hash = hex::encode(Sha256::digest(b"synthetic image"));
        let store = crate::metadata::open_store().unwrap();
        let auth = validate_auth(&upload_request(true), AuthAction::Upload).unwrap();
        let other_owner = "b".repeat(64);
        for (owner, status, expected_message) in [
            (
                other_owner.as_str(),
                "banned",
                Some("This content can't be uploaded"),
            ),
            (
                other_owner.as_str(),
                "restricted",
                Some("This content can't be uploaded"),
            ),
            (
                other_owner.as_str(),
                "deleted",
                Some("This was deleted and can't be re-uploaded"),
            ),
            (other_owner.as_str(), "active", None),
            (other_owner.as_str(), "pending", None),
            (other_owner.as_str(), "age_restricted", None),
            (auth.pubkey.as_str(), "restricted", None),
        ] {
            let value = serde_json::json!({
                "sha256": hash, "size": 15, "type": "image/jpeg",
                "uploaded": "2026-01-01T00:00:00Z", "owner": owner, "status": status
            })
            .to_string();
            let key = format!("blob:{hash}");
            store.insert(&key, value.as_str()).unwrap();
            let generation = store.lookup(&key).unwrap().current_generation();
            let upload = UploadServicePublishedUpload {
                sha256: hash.clone(),
                size: 15,
                content_type: "image/jpeg".into(),
                thumbnail_url: Some("https://media.divine.video/synthetic.jpg".into()),
                dim: Some("40x30".into()),
                storage_generation: None,
                transcode_observation: DerivativeObservation::Unavailable,
                transcode_error_code: None,
                transcode_error_message: None,
                transcode_terminal: false,
                transcript_observation: DerivativeObservation::Unavailable,
                transcript_error_code: None,
                transcript_error_message: None,
                transcript_terminal: false,
            };
            let result = publish_upload_service_upload_with_policy(
                auth.clone(),
                "https://media.divine.video".into(),
                upload,
                UploadServiceRoute::DirectPut {
                    preserve_inline_dedupe: true,
                },
                true,
            );
            if let Some(message) = expected_message {
                let error = result.expect_err("hidden or deleted media must refuse attach");
                assert_eq!(error.status_code(), StatusCode::FORBIDDEN);
                assert_eq!(error.message(), message);
                assert!(crate::metadata::get_blob_refs(&hash).unwrap().is_empty());
                assert!(!crate::metadata::get_user_blobs(&auth.pubkey)
                    .unwrap()
                    .iter()
                    .any(|listed| listed == &hash));
            } else {
                let response = result.unwrap();
                assert_eq!(response.get_status(), StatusCode::OK);
            }
            let mut after = store.lookup(&key).unwrap();
            assert_eq!(
                after.current_generation(),
                generation,
                "image dedupe must not rewrite stale policy"
            );
            assert_eq!(after.take_body().into_string(), value);
        }
        return;
    }
    let mut request = upload_request(case != "invalid_auth");
    if case == "bad_size" {
        request.set_body(vec![0u8; 512_002]);
        request.set_header("Content-Length", "15");
    }
    if case == "too_large_direct" {
        request.set_header("Content-Type", "video/mp4");
        request.set_header("Content-Length", (DIRECT_UPLOAD_MAX_BYTES + 1).to_string());
    }
    let is_complete = case.starts_with("complete_");
    let route = if is_complete {
        UploadRoute::ResumableComplete
    } else {
        UploadRoute::DirectPut
    };
    let mut record = UploadLogRecord::new(route, "synthetic-routing".into(), 0);
    let result = if is_complete {
        let mut completion = Request::post("https://media.divine.video/upload/synthetic/complete");
        completion.set_header(
            header::AUTHORIZATION,
            request.get_header(header::AUTHORIZATION).unwrap(),
        );
        completion.set_body(serde_json::json!({"sha256": "a".repeat(64)}).to_string());
        handle_upload_complete(completion, "/upload/synthetic/complete", &mut record)
    } else {
        handle_upload(request, &mut record)
    };
    let error = result.expect_err("fixture backend fails; never fall back to GCS");
    match case.as_str() {
        "enabled"
        | "busy_retry_date"
        | "busy_rfc850_date"
        | "busy_malformed_date"
        | "busy_non_utf8"
        | "busy_invalid_retry_after"
        | "busy_without_retry_after"
        | "complete_busy" => {
            assert_eq!(record.proxied_body, !is_complete);
            assert_eq!(record.origin_status, Some(503));
            record_failure(&mut record, &error);
            assert_eq!(record.response_status, 503);
            assert_eq!(record.error_kind, Some("service_unavailable"));

            let expected_retry = match case.as_str() {
                "enabled" | "busy_non_utf8" | "complete_busy" => Some("5"),
                "busy_retry_date" => Some("Wed, 11 Nov 2026 00:00:00 GMT"),
                "busy_rfc850_date" => Some("Sunday, 06-Nov-94 08:49:37 GMT"),
                _ => None,
            };
            let mut response = error_response(&error);
            assert_eq!(response.get_status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(response.get_header_str("Retry-After"), expected_retry);
            assert_eq!(response.get_header_str("Cache-Control"), Some("no-store"));
            assert_eq!(
                response.get_header_str("Content-Type"),
                Some("application/json")
            );
            assert_eq!(
                response.get_header_str("Access-Control-Allow-Origin"),
                Some("*")
            );
            assert!(response
                .get_header_str("Access-Control-Expose-Headers")
                .unwrap()
                .split(", ")
                .any(|name| name == "Retry-After"));
            let body: serde_json::Value =
                serde_json::from_str(&response.take_body().into_string()).unwrap();
            let expected_error = if matches!(
                case.as_str(),
                "busy_without_retry_after" | "busy_non_utf8"
            ) {
                "Upload service unavailable"
            } else {
                "fixture busy"
            };
            assert_eq!(body, serde_json::json!({ "error": expected_error }));
        }
        "origin_error" | "complete_origin_error" => {
            assert_eq!(record.proxied_body, !is_complete);
            assert_eq!(record.origin_status, Some(500));
            assert_eq!(error.status_code(), StatusCode::INTERNAL_SERVER_ERROR);
            assert_eq!(error_response(&error).get_header_str("Retry-After"), None);
        }
        "invalid" => {
            assert!(!record.proxied_body);
            assert_eq!(record.origin_status, None);
            assert_eq!(error.status_code(), StatusCode::INTERNAL_SERVER_ERROR);
        }
        "tombstone" => {
            assert!(
                !record.proxied_body,
                "tombstoned bytes must not reach storage"
            );
            assert_eq!(record.origin_status, None);
            assert_eq!(error.status_code(), StatusCode::FORBIDDEN);
        }
        "missing_policy" => {
            assert!(!record.proxied_body);
            assert_eq!(record.origin_status, None);
            assert_eq!(error.status_code(), StatusCode::INTERNAL_SERVER_ERROR);
        }
        "bad_size" => {
            assert!(!record.proxied_body);
            assert_eq!(record.origin_status, None);
            assert_eq!(error.status_code(), StatusCode::BAD_REQUEST);
        }
        "too_large_direct" => {
            assert!(!record.proxied_body);
            assert_eq!(record.origin_status, None);
            assert_eq!(error.status_code(), StatusCode::PAYLOAD_TOO_LARGE);
            assert_eq!(error.kind(), "payload_too_large");
            assert!(error.message().contains("POST /upload/init"));
        }
        "hash_mismatch" => {
            assert!(record.proxied_body);
            assert_eq!(record.origin_status, Some(200));
            assert!(error.message().contains("different content hash"));
        }
        "invalid_auth" => {
            assert!(!record.proxied_body);
            assert_eq!(record.origin_status, None);
            assert_eq!(error.status_code(), StatusCode::UNAUTHORIZED);
        }
        _ => panic!("unknown synthetic routing case"),
    }
}
