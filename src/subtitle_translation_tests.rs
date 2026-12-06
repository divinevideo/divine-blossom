// ABOUTME: Exercises the actual VTT GET routes under Viceroy with loopback storage.
// ABOUTME: Run by scripts/run-subtitle-translation-tests.py, never against live services.

use super::*;

thread_local! {
    static CLIENT_REQUEST: Request = Request::from_client();
}

fn client_request(url: &str) -> Request {
    CLIENT_REQUEST.with(|client| {
        let mut request = client.clone_without_body();
        request.set_url(url);
        request
    })
}

fn seed(marker: char, status: &str, terminal: bool) -> String {
    let hash = marker.to_string().repeat(64);
    let metadata: BlobMetadata = serde_json::from_value(serde_json::json!({
        "sha256": hash, "size": 1, "type": "video/mp4", "uploaded": "2026-01-01T00:00:00Z",
        "owner": "f".repeat(64), "status": "active", "transcript_status": status,
        "transcript_terminal": terminal, "transcript_error_code": if terminal { Some("no_speech") } else { None },
    })).unwrap();
    put_blob_metadata(&metadata).unwrap();
    hash
}

fn translated_get(hash: &str, alias: bool) -> Result<Response> {
    translated_get_with_bearer(hash, alias, None)
}

fn translated_get_with_bearer(hash: &str, alias: bool, bearer: Option<&str>) -> Result<Response> {
    let path = if alias {
        format!("/{hash}/VTT")
    } else {
        format!("/{hash}.vtt")
    };
    let mut request = client_request(&format!("https://media.divine.video{path}?lang=pt-BR"));
    if let Some(token) = bearer {
        request.set_header("Authorization", format!("Bearer {token}"));
    }
    if alias {
        handle_get_transcript(request, &path)
    } else {
        handle_get_transcript_file(request, &path)
    }
}

#[test]
#[ignore = "requires loopback storage configured by run-subtitle-translation-tests.py"]
fn subtitle_translation_routes_use_source_lifecycle_and_versioned_artifacts() {
    let hash = seed('a', "pending", false);
    let mut response = translated_get(&hash, false).unwrap();
    assert_eq!(response.get_status(), StatusCode::ACCEPTED);
    assert!(response.take_body_str().contains("processing"));

    let hash = seed('b', "failed", true);
    let mut response = translated_get(&hash, true).unwrap();
    assert_ne!(response.get_status(), StatusCode::ACCEPTED);
    assert!(response.take_body_str().contains("no_speech"));

    let hash = seed('c', "processing", false);
    let mut response = translated_get(&hash, false).unwrap();
    assert_eq!(response.get_status(), StatusCode::OK);
    assert_eq!(
        response.get_header_str("X-Divine-Machine-Translated"),
        Some("true")
    );
    assert_eq!(response.get_header_str("Content-Language"), Some("pt-BR"));
    assert!(response
        .get_header_str("Access-Control-Expose-Headers")
        .unwrap()
        .contains("X-Divine-Machine-Translated"));
    assert!(response.take_body_str().contains("Original translation"));
    assert_eq!(
        get_blob_metadata(&hash).unwrap().unwrap().transcript_status,
        Some(TranscriptStatus::Processing)
    );
    // The source changes between requests, including within one POP cache lifetime.
    let mut repaired = translated_get(&hash, true).unwrap();
    assert!(repaired.take_body_str().contains("Repaired translation"));

    let hash = seed('d', "complete", false);
    let mut response = translated_get(&hash, false).unwrap();
    assert_eq!(response.get_status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(response.take_body_str().contains("translation_rejected"));

    let hash = seed('e', "complete", false);
    assert_eq!(
        translated_get(&hash, true).unwrap().get_status(),
        StatusCode::ACCEPTED
    );

    let hash = seed('f', "complete", false);
    assert!(matches!(
        translated_get(&hash, false),
        Err(BlossomError::StorageError(_))
    ));

    let hash = seed('1', "complete", false);
    assert_eq!(
        translated_get(&hash, true).unwrap().get_status(),
        StatusCode::ACCEPTED
    );
    finish_subtitle_translation();
    let hash = seed('2', "complete", false);
    assert_eq!(
        translated_get(&hash, false).unwrap().get_status(),
        StatusCode::ACCEPTED
    );
    finish_subtitle_translation();
    let mut rejected = translated_get(&hash, false).unwrap();
    assert_eq!(rejected.get_status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(rejected.take_body_str().contains("dispatch_unavailable"));

    // Only the two worker deliveries above should have consumed the IP budget.
    let ip = CLIENT_REQUEST.with(|client| client.get_client_ip_addr().unwrap().to_string());
    let store = KVStore::open("blossom_metadata").unwrap().unwrap();
    let key = rate_limit::counter_key(
        "ip",
        &ip,
        rate_limit::bucket_for(unix_timestamp_secs(), rate_limit::IP_WINDOW_SECS),
    );
    let mut count = store.lookup(&key).unwrap();
    assert_eq!(count.take_body().into_string(), "2");

    // Exhaust the same connection budget used by transcription. Cache hits still work.
    let limiter_request = client_request("https://media.divine.video/");
    assert!(limiter_request.get_client_ip_addr().is_some());
    for _ in 0..rate_limit::IP_LIMIT {
        enforce_transcribe_rate_limit(&limiter_request, "");
    }
    let hash = seed('5', "complete", false);
    assert_eq!(
        translated_get(&hash, false).unwrap().get_status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    let hash = seed('c', "complete", false);
    assert_eq!(
        translated_get(&hash, true).unwrap().get_status(),
        StatusCode::OK
    );

    let hash = seed('3', "complete", false);
    let mut metadata = get_blob_metadata(&hash).unwrap().unwrap();
    metadata.status = BlobStatus::Banned;
    put_blob_metadata(&metadata).unwrap();
    assert!(matches!(
        translated_get(&hash, true),
        Err(BlossomError::NotFound(_))
    ));
}

#[test]
#[ignore = "requires loopback storage configured by run-subtitle-translation-tests.py"]
fn subtitle_translation_b2_visible_output_retries_failed_backup() {
    let hash_verifying = seed('8', "complete", false);
    let mut verifying = translated_get(&hash_verifying, false).unwrap();
    assert_eq!(verifying.get_status(), StatusCode::ACCEPTED);
    assert_eq!(verifying.get_header_str("Cache-Control"), Some("no-store"));
    assert!(verifying.take_body_str().contains("translating"));

    let hash = seed('7', "complete", false);
    let mut cooling_down = translated_get(&hash, false).unwrap();
    assert_eq!(cooling_down.get_status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(cooling_down.get_header_str("Cache-Control"), Some("no-store"));
    assert!(cooling_down.get_header_str("Retry-After").is_some());
    assert!(cooling_down.take_body_str().contains("translation_unavailable"));

    let hash_repaired = seed('6', "complete", false);
    let mut pending = translated_get(&hash_repaired, true).unwrap();
    assert_eq!(pending.get_status(), StatusCode::ACCEPTED);
    assert_eq!(pending.get_header_str("Cache-Control"), Some("no-store"));
    assert!(pending.take_body_str().contains("translating"));
    finish_subtitle_translation();

    let mut repaired = translated_get(&hash_repaired, false).unwrap();
    assert_eq!(repaired.get_status(), StatusCode::OK);
    assert_eq!(
        repaired.get_header_str("X-Divine-Machine-Translated"),
        Some("true"),
    );
    assert!(repaired.take_body_str().contains("B2 translation"));

    let hash = seed('9', "complete", false);
    let mut control_unavailable = translated_get(&hash, false).unwrap();
    assert_eq!(control_unavailable.get_status(), StatusCode::OK);
    assert_eq!(
        control_unavailable.get_header_str("Cache-Control"),
        Some("private, no-store"),
    );
    assert_eq!(
        control_unavailable.get_header_str("Surrogate-Control"),
        Some("no-store"),
    );
    assert!(control_unavailable.take_body_str().contains("B2 translation"));

    // Public blobs ignore stray Bearer headers so Compute stays within its 5-secret limit.
    let mut stray_bearer = {
        let _scope = crate::request_bindings::begin();
        translated_get_with_bearer(&hash_repaired, false, Some("bogus-token")).unwrap()
    };
    let [_, secrets, plaintext] = crate::request_bindings::last_reads();
    assert!(
        secrets <= 5 && plaintext <= 5,
        "stray bearer exceeded 5-secret budget: secrets={secrets} plaintext={plaintext}"
    );
    assert_eq!(stray_bearer.get_status(), StatusCode::OK);
    assert!(stray_bearer.take_body_str().contains("B2 translation"));

    // Admin preview of a banned blob via admin_token stays within 5 secrets (admin + B2 + GCS).
    let mut banned = get_blob_metadata(&hash_repaired).unwrap().unwrap();
    banned.status = BlobStatus::Banned;
    put_blob_metadata(&banned).unwrap();
    let mut admin_ok = {
        let _scope = crate::request_bindings::begin();
        translated_get_with_bearer(&hash_repaired, false, Some("synthetic-admin-token")).unwrap()
    };
    let [_, secrets, plaintext] = crate::request_bindings::last_reads();
    assert!(
        secrets <= 5 && plaintext <= 5,
        "admin preview exceeded 5-secret budget: secrets={secrets} plaintext={plaintext}"
    );
    assert_eq!(admin_ok.get_status(), StatusCode::OK);
    assert_eq!(
        admin_ok.get_header_str("Cache-Control"),
        Some("private, no-store"),
    );
    assert!(admin_ok.take_body_str().contains("B2 translation"));

    // When webhook_secret admin auth leaves <2 secret slots for GCS job verification,
    // fail closed instead of overflowing 5 secrets or serving an unverified B2 output.
    let mut banned_verifying = get_blob_metadata(&hash_verifying).unwrap().unwrap();
    banned_verifying.status = BlobStatus::Banned;
    put_blob_metadata(&banned_verifying).unwrap();
    let mut webhook_budget_refused = {
        let _scope = crate::request_bindings::begin();
        translated_get_with_bearer(&hash_verifying, false, Some("synthetic-webhook-secret"))
            .unwrap()
    };
    let [_, secrets, plaintext] = crate::request_bindings::last_reads();
    assert!(
        secrets <= 5 && plaintext <= 5,
        "webhook admin preview exceeded 5-secret budget: secrets={secrets} plaintext={plaintext}"
    );
    assert_eq!(
        webhook_budget_refused.get_status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert!(webhook_budget_refused
        .take_body_str()
        .contains("translation_unavailable"));
}

#[test]
#[ignore = "requires loopback storage configured by run-subtitle-translation-tests.py"]
fn subtitle_translation_disabled_returns_contract_without_storage() {
    let hash = seed('4', "complete", false);
    for alias in [false, true] {
        let mut response = translated_get(&hash, alias).unwrap();
        assert_eq!(response.get_status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.get_header_str("Cache-Control"), Some("no-store"));
        assert!(response.take_body_str().contains("translation_unavailable"));
    }
}
