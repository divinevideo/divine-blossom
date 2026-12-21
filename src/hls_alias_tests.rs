use super::*;

fn response(request: Request) -> Response {
    handle_request(request).unwrap_or_else(|error| error_response(&error))
}

fn metadata(hash: &str, status: &str, transcode: &str) {
    let value: BlobMetadata = serde_json::from_value(serde_json::json!({
        "sha256": hash, "size": 10, "type": "video/mp4",
        "uploaded": "2026-01-01T00:00:00Z", "owner": "b".repeat(64),
        "status": status, "transcode_status": transcode
    }))
    .unwrap();
    put_blob_metadata(&value).unwrap();
}

#[test]
#[ignore = "requires local synthetic metadata and media origin"]
fn hls_alias_mp4_type_repair_restores_original_and_quality_fallback() {
    crate::storage::with_uncached_storage_for_test(|| {
        let hash = "1".repeat(64);
        let blob: BlobMetadata = serde_json::from_value(serde_json::json!({
            "sha256": hash, "size": 14, "type": "application/octet-stream",
            "uploaded": "2026-01-01T00:00:00Z", "owner": "b".repeat(64),
            "status": "active", "transcode_status": "failed"
        }))
        .unwrap();
        put_blob_metadata(&blob).unwrap();

        let original = format!("https://media.example.test/{hash}.bin");
        let range = |url: &str| {
            let mut request = Request::get(url);
            request.set_header("Range", "bytes=0-3");
            response(request)
        };
        assert_eq!(
            response(Request::head(&original)).get_header_str("Content-Type"),
            Some("application/octet-stream")
        );
        let mut before = range(&original);
        assert_eq!(before.get_status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            before.get_header_str("Content-Type"),
            Some("application/octet-stream")
        );
        assert_eq!(before.get_header_str("Surrogate-Control"), Some("no-store"));
        assert_eq!(before.take_body_bytes(), b"orig");

        let repair = || {
            let mut request = Request::post("https://media.example.test/admin/api/repair-mp4-type");
            request.set_header("Authorization", "Bearer synthetic-admin-token");
            request.set_body(serde_json::json!({"sha256": hash, "size": 14}).to_string());
            response(request)
        };
        // The test origin fails one CDN purge. Metadata and its cache are
        // already updated, but repair must not report completion until a retry.
        let failed_purge = repair();
        assert!(failed_purge.get_status().is_server_error());
        let head = response(Request::head(&original));
        assert_eq!(head.get_status(), StatusCode::OK);
        assert_eq!(head.get_header_str("Content-Type"), Some("video/mp4"));
        let mut after = range(&original);
        assert_eq!(after.get_status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(after.get_header_str("Content-Type"), Some("video/mp4"));
        assert_eq!(after.get_header_str("Content-Range"), Some("bytes 0-3/14"));
        assert_eq!(after.take_body_bytes(), b"orig");

        let variant = format!("https://media.example.test/{hash}/720p.mp4");
        let mut fallback = range(&variant);
        assert_eq!(fallback.get_status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(fallback.get_header_str("Content-Type"), Some("video/mp4"));
        assert_eq!(fallback.take_body_bytes(), b"orig");
        let mut retried = repair();
        let status = retried.get_status();
        let body = retried.take_body_str();
        assert_eq!(status, StatusCode::OK, "{body}");
        let body: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(body["changed"], false);
        assert_eq!(body["cache_invalidation"], "acknowledged");
    });
}

#[test]
#[ignore = "requires local synthetic metadata and HLS origin"]
fn hls_alias_relative_playlist_http_contract() {
    let hash = "a".repeat(64);
    metadata(&hash, "active", "processing");
    let alias = format!("https://media.example.test/{hash}.hls");
    let initial = response(Request::get(&alias));
    assert_eq!(response(Request::head(&alias)).get_status(), StatusCode::OK);
    assert_eq!(
        get_blob_metadata(&hash).unwrap().unwrap().transcode_status,
        Some(TranscodeStatus::Processing)
    );
    let status = initial.get_status();
    assert_eq!(
        initial.get_header_str("Access-Control-Allow-Origin"),
        Some("*")
    );
    assert!(initial
        .get_header_str("Cache-Control")
        .unwrap()
        .contains("public"));
    assert_eq!(status, StatusCode::OK);
    assert!(initial.get_header_str("Location").is_none());
    assert!(initial.get_header_str("ETag").is_none());
    let base = Request::get(&alias).get_url().clone();
    let mut master = initial;
    assert_eq!(master.get_status(), StatusCode::OK);
    let body = master.take_body_str();
    assert!(body.starts_with("#EXTM3U"));
    let variant = body
        .lines()
        .find(|line| !line.starts_with('#') && !line.is_empty())
        .unwrap();
    // Exercise standard URL resolution against the actual handler response.
    let variant = base.join(variant).unwrap();
    assert!(
        variant.path().starts_with(&format!("/{hash}/hls/")),
        "playlist escaped its video directory: {variant}"
    );
    assert_eq!(status, StatusCode::OK);
    let mut playlist = response(Request::get(variant.as_str()));
    assert_eq!(playlist.get_status(), StatusCode::OK);
    let body = playlist.take_body_str();
    let segment = body
        .lines()
        .find(|line| !line.starts_with('#') && !line.is_empty())
        .unwrap();
    let segment = variant.join(segment).unwrap();
    assert!(segment.path().starts_with(&format!("/{hash}/hls/")));
    let mut segment = response(Request::get(segment.as_str()));
    assert_eq!(segment.get_status(), StatusCode::OK);
    assert_eq!(segment.take_body_bytes(), b"segment-bytes");
    let mut request = Request::get(format!("https://media.example.test/{hash}/480p.mp4"));
    request.set_header("Range", "bytes=0-3");
    let mut segment = response(request);
    assert_eq!(segment.get_status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        segment.get_header_str("Content-Range"),
        Some("bytes 0-3/13")
    );
    assert_eq!(segment.take_body_bytes(), b"segm");

    let mut canonical = response(Request::get(format!(
        "https://media.example.test/{hash}/hls/master.m3u8"
    )));
    assert_eq!(canonical.get_status(), StatusCode::OK);
    assert!(canonical.take_body_str().contains("\nstream_480p.m3u8\n"));

    // Rewriting is not an access grant; denied requests never reach the origin.
    metadata(&hash, "banned", "complete");
    assert_eq!(
        response(Request::get(&alias)).get_status(),
        StatusCode::NOT_FOUND
    );
    let mut admin = Request::get(&alias);
    admin.set_header("Authorization", "Bearer synthetic-admin-token");
    let admin = response(admin);
    assert_eq!(admin.get_status(), StatusCode::OK);
    assert!(admin
        .get_header_str("Cache-Control")
        .unwrap()
        .contains("private"));

    let pending = "c".repeat(64);
    metadata(&pending, "active", "processing");
    let pending = response(Request::get(format!(
        "https://media.example.test/{pending}.hls"
    )));
    assert_eq!(pending.get_status(), StatusCode::ACCEPTED);
    assert!(pending.get_header_str("Location").is_none());
}

#[test]
#[ignore = "requires local synthetic metadata and HLS origin"]
fn hls_alias_cached_playlist_provenance_http_contract() {
    // The harness asserts storage served each playlist once, so every repeat
    // below is a POP Simple Cache hit and must keep the storage provenance.
    let hash = "d".repeat(64);
    let source = "e".repeat(64);
    metadata(&hash, "active", "complete");
    // A body-only entry in the current namespace is unreadable: it must be
    // served from storage and replaced, never served without provenance.
    simple_cache::get_or_set(
        hls_cache::key(&format!("{hash}/hls/stream_480p.m3u8")),
        &b"#EXTM3U\nstale-body-only-entry\n"[..],
        HLS_CACHE_TTL,
    )
    .unwrap();
    let alias = format!("https://media.example.test/{hash}.hls");
    let canonical = format!("https://media.example.test/{hash}/hls/master.m3u8");
    let variant = format!("https://media.example.test/{hash}/hls/stream_480p.m3u8");
    let master = "#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=100\nstream_480p.m3u8\n";
    let alias_master =
        format!("#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=100\n/{hash}/hls/stream_480p.m3u8\n");
    let variant_body = "#EXTM3U\n#EXTINF:4,\nsegment_0.ts\n#EXT-X-ENDLIST\n";
    let mut admin = Request::get(&alias);
    admin.set_header("Authorization", "Bearer synthetic-admin-token");
    for (label, request, body) in [
        ("master miss", Request::get(&alias), alias_master.as_str()),
        ("master hit", Request::get(&alias), &alias_master),
        ("canonical master hit", Request::get(&canonical), master),
        ("admin master hit", admin, &alias_master),
        (
            "variant unreadable entry",
            Request::get(&variant),
            variant_body,
        ),
        ("variant hit", Request::get(&variant), variant_body),
    ] {
        let mut response = response(request);
        assert_eq!(response.get_status(), StatusCode::OK, "{label}");
        assert_eq!(response.take_body_str(), body, "{label}");
        assert_eq!(
            response.get_header_str("X-C2PA-Manifest-Id"),
            Some("synthetic-manifest"),
            "{label}"
        );
        assert_eq!(
            response.get_header_str("X-Source-Sha256"),
            Some(source.as_str()),
            "{label}"
        );
    }
}

#[test]
#[ignore = "requires local synthetic metadata and HLS origin"]
fn hls_alias_url_bound_viewer_http_contract() {
    use base64::Engine;
    use k256::schnorr::{signature::hazmat::PrehashSigner, SigningKey};
    let key = SigningKey::from_bytes(&[7u8; 32]).unwrap();
    let owner = hex::encode(key.verifying_key().to_bytes());
    let hash = "a".repeat(64);
    let alias = format!("https://media.example.test/{hash}.hls");
    for status in ["age_restricted", "restricted"] {
        let value: BlobMetadata = serde_json::from_value(serde_json::json!({
            "sha256": hash, "size": 10, "type": "video/mp4", "owner": owner,
            "uploaded": "2026-01-01T00:00:00Z", "status": status,
            "transcode_status": "complete"
        }))
        .unwrap();
        put_blob_metadata(&value).unwrap();
        let now = unix_timestamp_secs();
        let mut event = crate::blossom::BlossomAuthEvent {
            id: String::new(),
            pubkey: owner.clone(),
            created_at: now,
            kind: 27235,
            tags: vec![
                vec!["u".into(), alias.clone()],
                vec!["method".into(), "GET".into()],
            ],
            content: String::new(),
            sig: String::new(),
        };
        let canonical = serde_json::json!([0, event.pubkey, now, 27235, event.tags, ""]);
        let id = Sha256::digest(serde_json::to_vec(&canonical).unwrap());
        let signature: k256::schnorr::Signature = key.sign_prehash(&id).unwrap();
        event.id = hex::encode(id);
        event.sig = hex::encode(signature.to_bytes());
        let mut request = Request::get(&alias);
        request.set_header(
            "Authorization",
            format!(
                "Nostr {}",
                base64::engine::general_purpose::STANDARD
                    .encode(serde_json::to_vec(&event).unwrap())
            ),
        );
        let mut response = response(request);
        assert_eq!(
            response.get_status(),
            StatusCode::OK,
            "URL-bound viewer must receive the alias manifest without re-signing a redirect"
        );
        assert!(response
            .get_header_str("Cache-Control")
            .unwrap()
            .contains("private"));
        assert!(response.get_header_str("Location").is_none());
        assert!(response
            .take_body_str()
            .contains(&format!("/{hash}/hls/stream_480p.m3u8")));
    }
}

#[test]
#[ignore = "requires local synthetic metadata, HLS origin and queue admission"]
fn hls_alias_failed_admission_keeps_playback_retryable() {
    let hash = "f".repeat(64);
    metadata(&hash, "active", "pending");
    let alias = format!("https://media.example.test/{hash}.hls");
    let failed = response(Request::get(&alias));
    assert_eq!(failed.get_status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(failed.get_header_str("Retry-After"), Some("5"));
    assert_eq!(
        get_blob_metadata(&hash).unwrap().unwrap().transcode_status,
        Some(TranscodeStatus::Pending)
    );
    let admitted = response(Request::get(&alias));
    assert_eq!(admitted.get_status(), StatusCode::ACCEPTED);
    assert_eq!(
        get_blob_metadata(&hash).unwrap().unwrap().transcode_status,
        Some(TranscodeStatus::Processing)
    );
    // Expiring the POP-local guard must not create another queued delivery.
    simple_cache::purge(format!("hls-admitted:v1:{hash}")).unwrap();
    assert_eq!(
        response(Request::get(&alias)).get_status(),
        StatusCode::ACCEPTED
    );

    if crate::request_bindings::config("hetzner_transcode_admission")
        .unwrap()
        .as_deref()
        == Some("true")
    {
        let _scope = crate::request_bindings::begin();
        for key in ["admin_token", "gcs_access_key", "gcs_secret_key", "fixture_a", "fixture_b"] {
            assert!(crate::request_bindings::secret(key).unwrap().is_some());
        }
        // The request already spent all five secret lookups; legacy intake
        // should remain available without reading or forwarding another secret.
        assert!(queue_transcode(&"e".repeat(64), &"b".repeat(64)).unwrap());
    }

    // A terminal callback that beats admission must retain its newer state.
    let before = get_blob_metadata(&hash).unwrap().unwrap();
    crate::metadata::update_transcode_status(&hash, TranscodeStatus::Complete).unwrap();
    crate::metadata::mark_transcode_admitted(&before).unwrap();
    assert_eq!(
        get_blob_metadata(&hash).unwrap().unwrap().transcode_status,
        Some(TranscodeStatus::Complete)
    );
}

#[test]
#[ignore = "requires local synthetic metadata and HLS origin"]
fn hls_alias_copy_only_missing_mp4_uses_original_fallback() {
    crate::storage::with_uncached_storage_for_test(|| {
        let hash = "9".repeat(64);
        let value: BlobMetadata = serde_json::from_value(serde_json::json!({
            "sha256": hash, "size": 14, "type": "video/mp4",
            "uploaded": "2026-01-01T00:00:00Z", "owner": "b".repeat(64),
            "status": "active", "transcode_status": "complete"
        }))
        .unwrap();
        put_blob_metadata(&value).unwrap();

        let url = format!("https://media.example.test/{hash}/480p.mp4");

        // Full GET falls back to the original MP4 without triggering transcode.
        let mut full = response(Request::get(&url));
        assert_eq!(full.get_status(), StatusCode::OK);
        assert_eq!(full.get_header_str("Content-Type"), Some("video/mp4"));
        assert_eq!(full.get_header_str("X-Blossom-Fallback"), Some("original"));
        assert_eq!(full.get_header_str("Content-Length"), Some("14"));
        assert_eq!(full.get_header_str("X-Content-Length"), Some("14"));
        assert!(full.get_header_str("Cache-Control").unwrap().contains("public"));
        assert_eq!(full.take_body_bytes(), b"original-video");

        // Ranged GET preserves 206 Partial Content and Content-Range.
        let mut ranged_req = Request::get(&url);
        ranged_req.set_header("Range", "bytes=0-3");
        let mut ranged = response(ranged_req);
        assert_eq!(ranged.get_status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(ranged.get_header_str("Content-Range"), Some("bytes 0-3/14"));
        assert_eq!(ranged.get_header_str("X-Blossom-Fallback"), Some("original"));
        assert_eq!(ranged.take_body_bytes(), b"orig");

        // HEAD returns 200 with original size and fallback marker.
        let head = response(Request::head(&url));
        assert_eq!(head.get_status(), StatusCode::OK);
        assert_eq!(head.get_header_str("Content-Type"), Some("video/mp4"));
        assert_eq!(head.get_header_str("Content-Length"), Some("14"));
        assert_eq!(head.get_header_str("X-Blossom-Fallback"), Some("original"));

        // Admin route also falls back to original with private cache headers.
        let mut admin = response(
            Request::get(format!("https://media.example.test/admin/api/blob/{hash}/480p.mp4"))
                .with_header("Authorization", "Bearer synthetic-admin-token"),
        );
        assert_eq!(admin.get_status(), StatusCode::OK);
        assert_eq!(admin.get_header_str("X-Blossom-Fallback"), Some("original"));
        assert!(admin.get_header_str("Cache-Control").unwrap().contains("private"));
        assert_eq!(admin.take_body_bytes(), b"original-video");

        // Terminal transcode failure on an allow-encode MP4 also falls back to original.
        let term_hash = "7".repeat(64);
        let term_meta: BlobMetadata = serde_json::from_value(serde_json::json!({
            "sha256": term_hash, "size": 14, "type": "video/mp4",
            "uploaded": "2026-01-01T00:00:00Z", "owner": "b".repeat(64),
            "status": "active", "video_encoding_allowed": true,
            "transcode_status": "failed", "transcode_terminal": true
        }))
        .unwrap();
        put_blob_metadata(&term_meta).unwrap();
        let term_url = format!("https://media.example.test/{term_hash}/480p.mp4");
        let mut term_resp = response(Request::get(&term_url));
        assert_eq!(term_resp.get_status(), StatusCode::OK);
        assert_eq!(term_resp.get_header_str("X-Blossom-Fallback"), Some("original"));
        assert_eq!(term_resp.take_body_bytes(), b"original-video");
        let term_head = response(Request::head(&term_url));
        assert_eq!(term_head.get_status(), StatusCode::OK);
        assert_eq!(term_head.get_header_str("X-Blossom-Fallback"), Some("original"));

        // A surviving TS rendition makes GET request an fMP4 remux, so HEAD must
        // not advertise the original for that terminal blob either.
        let ts_hash = "6".repeat(64);
        let ts_meta: BlobMetadata = serde_json::from_value(serde_json::json!({
            "sha256": ts_hash, "size": 14, "type": "video/mp4",
            "uploaded": "2026-01-01T00:00:00Z", "owner": "b".repeat(64),
            "status": "active", "video_encoding_allowed": true,
            "transcode_status": "failed", "transcode_terminal": true
        }))
        .unwrap();
        put_blob_metadata(&ts_meta).unwrap();
        let ts_url = format!("https://media.example.test/{ts_hash}/480p.mp4");
        let ts_get = response(Request::get(&ts_url));
        assert_eq!(ts_get.get_status(), StatusCode::ACCEPTED);
        assert!(ts_get.get_header_str("X-Blossom-Fallback").is_none());
        let ts_head = response(Request::head(&ts_url));
        assert_eq!(ts_head.get_status(), StatusCode::NOT_FOUND);
        assert!(ts_head.get_header_str("X-Blossom-Fallback").is_none());

        // An archive original that cannot be read (here no B2 binding; in production,
        // an exhausted per-request secret budget) keeps the previous 422 instead of
        // turning the fallback into a server error.
        let archive_hash = "5".repeat(64);
        let archive_meta: BlobMetadata = serde_json::from_value(serde_json::json!({
            "sha256": archive_hash, "size": 14, "type": "video/mp4",
            "uploaded": "2026-01-01T00:00:00Z", "owner": "b".repeat(64),
            "status": "active", "transcode_status": "complete",
            "archive_storage": {"bucket": "archive-test", "file_id": "synthetic-file"}
        }))
        .unwrap();
        put_blob_metadata(&archive_meta).unwrap();
        for req in [
            Request::get(format!("https://media.example.test/{archive_hash}/480p.mp4")),
            Request::get(format!(
                "https://media.example.test/admin/api/blob/{archive_hash}/480p.mp4"
            ))
            .with_header("Authorization", "Bearer synthetic-admin-token"),
        ] {
            let resp = response(req);
            assert_eq!(resp.get_status(), StatusCode::UNPROCESSABLE_ENTITY);
            assert!(resp.get_header_str("X-Blossom-Fallback").is_none());
            assert!(resp.get_header_str("Cache-Control").unwrap().contains("no-store"));
        }

        // A transient origin failure on the original, which read-through reports as
        // NotFound, keeps the uncacheable 422 rather than an edge-cacheable 404.
        let flaky_hash = "4".repeat(64);
        let flaky_meta: BlobMetadata = serde_json::from_value(serde_json::json!({
            "sha256": flaky_hash, "size": 14, "type": "video/mp4",
            "uploaded": "2026-01-01T00:00:00Z", "owner": "b".repeat(64),
            "status": "active", "transcode_status": "complete"
        }))
        .unwrap();
        put_blob_metadata(&flaky_meta).unwrap();
        let flaky = response(Request::get(format!(
            "https://media.example.test/{flaky_hash}/480p.mp4"
        )));
        assert_eq!(flaky.get_status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert!(flaky.get_header_str("X-Blossom-Fallback").is_none());
        assert!(flaky.get_header_str("Cache-Control").unwrap().contains("no-store"));

        // Access control still blocks banned copy-only media before fallback.
        metadata(&hash, "banned", "complete");
        assert_eq!(response(Request::get(&url)).get_status(), StatusCode::NOT_FOUND);
        assert_eq!(response(Request::head(&url)).get_status(), StatusCode::NOT_FOUND);

        // Non-MP4 copy-only original still returns 422 rather than lying about Content-Type.
        let webm_hash = "8".repeat(64);
        let webm_meta: BlobMetadata = serde_json::from_value(serde_json::json!({
            "sha256": webm_hash, "size": 14, "type": "video/webm",
            "uploaded": "2026-01-01T00:00:00Z", "owner": "b".repeat(64),
            "status": "active", "transcode_status": "complete"
        }))
        .unwrap();
        put_blob_metadata(&webm_meta).unwrap();
        let webm_url = format!("https://media.example.test/{webm_hash}/480p.mp4");
        for req in [
            Request::get(&webm_url),
            Request::head(&webm_url),
            Request::get(format!("https://media.example.test/admin/api/blob/{webm_hash}/480p.mp4"))
                .with_header("Authorization", "Bearer synthetic-admin-token"),
        ] {
            let resp = response(req);
            assert_eq!(resp.get_status(), StatusCode::UNPROCESSABLE_ENTITY);
            assert!(resp.get_header_str("Cache-Control").unwrap().contains("no-store"));
            assert!(resp.get_header_str("Retry-After").is_none());
        }
    });
}
