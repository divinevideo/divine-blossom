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

fn translated_request_with_bearer(
    hash: &str,
    alias: bool,
    bearer: Option<&str>,
) -> Result<Response> {
    let path = if alias {
        format!("/{hash}/VTT")
    } else {
        format!("/{hash}.vtt")
    };
    let mut request = client_request(&format!("https://media.divine.video{path}?lang=pt-BR"));
    if let Some(token) = bearer {
        request.set_header("Authorization", format!("Bearer {token}"));
    }
    handle_request(request)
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

    let hash_outage = seed('9', "complete", false);
    let mut control_unavailable = translated_get(&hash_outage, false).unwrap();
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

    // Public control-store outage (private, no-store) with a stray Bearer header
    // must stay within Compute's 5-secret limit through with_quarantine_response_guard.
    let mut stray_outage = {
        let _scope = crate::request_bindings::begin();
        translated_request_with_bearer(&hash_outage, false, Some("bogus-token")).unwrap()
    };
    let [_, secrets, plaintext] = crate::request_bindings::last_reads();
    assert!(
        secrets <= 5 && plaintext <= 5,
        "stray bearer outage exceeded 5-secret budget: secrets={secrets} plaintext={plaintext}"
    );
    assert_eq!(stray_outage.get_status(), StatusCode::OK);
    assert_eq!(
        stray_outage.get_header_str("Cache-Control"),
        Some("private, no-store"),
    );
    assert!(stray_outage.take_body_str().contains("B2 translation"));

    // Admin bypass on a banned blob in B2-primary mode checks the rollback switch
    // and fails closed rather than exceeding 5 secrets for GCS job verification.
    let mut banned = get_blob_metadata(&hash_repaired).unwrap().unwrap();
    banned.status = BlobStatus::Banned;
    put_blob_metadata(&banned).unwrap();
    let mut admin_budget_refused = {
        let _scope = crate::request_bindings::begin();
        translated_request_with_bearer(&hash_repaired, false, Some("synthetic-admin-token"))
            .unwrap()
    };
    let [_, secrets, plaintext] = crate::request_bindings::last_reads();
    assert!(
        secrets <= 5 && plaintext <= 5,
        "admin preview exceeded 5-secret budget: secrets={secrets} plaintext={plaintext}"
    );
    assert_eq!(
        admin_budget_refused.get_status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert!(admin_budget_refused
        .take_body_str()
        .contains("translation_unavailable"));

    // Webhook-secret admin on a banned blob with a B2 miss must skip GCS fallback
    // instead of exceeding 5 secrets.
    let hash_missing = seed('b', "failed", true);
    let mut banned_missing = get_blob_metadata(&hash_missing).unwrap().unwrap();
    banned_missing.status = BlobStatus::Banned;
    put_blob_metadata(&banned_missing).unwrap();
    let mut missing_result = {
        let _scope = crate::request_bindings::begin();
        translated_request_with_bearer(&hash_missing, false, Some("synthetic-webhook-secret"))
            .unwrap()
    };
    let [_, secrets, plaintext] = crate::request_bindings::last_reads();
    assert!(
        secrets <= 5 && plaintext <= 5,
        "webhook B2 miss exceeded 5-secret budget: secrets={secrets} plaintext={plaintext}"
    );
    assert_eq!(missing_result.get_status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(missing_result.take_body_str().contains("no_speech"));

    // Missing source VTT on a Pending video with B2 primary + GCS fallback +
    // KV origin configured + translation enabled already spends 5 secrets
    // (`translate_shared_secret`, B2 key/secret, GCS key/secret). Playback
    // admission MUST stay within the 5-secret budget, initiate transcription
    // exactly once on the first request, and respect the Processing claim on
    // subsequent translated retries.
    let hash_missing_pending = seed('0', "pending", false);
    let mut first_missing = {
        let _scope = crate::request_bindings::begin();
        translated_request_with_bearer(&hash_missing_pending, false, None).unwrap()
    };
    let [_, secrets, plaintext] = crate::request_bindings::last_reads();
    assert!(
        secrets <= 5 && plaintext <= 5,
        "translated missing-VTT initiation exceeded 5-secret budget: secrets={secrets} plaintext={plaintext}"
    );
    assert_eq!(first_missing.get_status(), StatusCode::ACCEPTED);
    let first_body = first_missing.take_body_str();
    assert!(
        first_body.contains("\"processing\""),
        "expected first translated missing-VTT request to initiate transcription, got: {first_body}"
    );
    let claimed = get_blob_metadata(&hash_missing_pending).unwrap().unwrap();
    assert_eq!(claimed.transcript_status, Some(TranscriptStatus::Processing));
    assert!(claimed.transcript_dispatch_claim_id.is_some());

    let mut second_missing = {
        let _scope = crate::request_bindings::begin();
        translated_request_with_bearer(&hash_missing_pending, false, None).unwrap()
    };
    let [_, secrets, plaintext] = crate::request_bindings::last_reads();
    assert!(
        secrets <= 5 && plaintext <= 5,
        "translated missing-VTT retry exceeded 5-secret budget: secrets={secrets} plaintext={plaintext}"
    );
    assert_eq!(second_missing.get_status(), StatusCode::ACCEPTED);
    let second_body = second_missing.take_body_str();
    assert!(
        second_body.contains("\"in_progress\""),
        "expected second translated missing-VTT request to respect Processing claim, got: {second_body}"
    );

    // Webhook-secret admin on an unverified B2 output fails closed within 5 secrets.
    let mut banned_verifying = get_blob_metadata(&hash_verifying).unwrap().unwrap();
    banned_verifying.status = BlobStatus::Banned;
    put_blob_metadata(&banned_verifying).unwrap();
    let mut webhook_budget_refused = {
        let _scope = crate::request_bindings::begin();
        translated_request_with_bearer(&hash_verifying, false, Some("synthetic-webhook-secret"))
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

    // Rollback disabled mode also applies to admin requests on moderated blobs.
    let mut banned = get_blob_metadata(&hash).unwrap().unwrap();
    banned.status = BlobStatus::Banned;
    put_blob_metadata(&banned).unwrap();
    let mut admin_disabled = {
        let _scope = crate::request_bindings::begin();
        translated_request_with_bearer(&hash, false, Some("synthetic-admin-token")).unwrap()
    };
    assert_eq!(admin_disabled.get_status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        admin_disabled.get_header_str("Cache-Control"),
        Some("no-store")
    );
    assert!(admin_disabled.take_body_str().contains("translation_disabled"));
}
