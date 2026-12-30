use super::*;

const HASH_BYTE: char = 'a';

fn hash() -> String {
    HASH_BYTE.to_string().repeat(64)
}

fn request(method: Method, path: &str, authenticated: bool) -> Request {
    let mut req = Request::new(method, format!("https://media.divine.video{path}"));
    if authenticated {
        req.set_header("Authorization", "Bearer synthetic-admin-token");
    }
    req
}

fn call(req: Request) -> Response {
    handle_request(req).unwrap_or_else(|error| error_response(&error))
}

fn change(action: &str, hold_id: &str) -> serde_json::Value {
    change_version(action, hold_id, if action == "hold" { 1 } else { 2 })
}

fn change_version(action: &str, hold_id: &str, version: u64) -> serde_json::Value {
    let mut req = request(Method::POST, "/admin/api/quarantine", true);
    req.set_body(
        serde_json::json!({"sha256": hash(), "hold_id": hold_id, "version": version, "action": action}).to_string(),
    );
    let mut resp = call(req);
    assert_eq!(resp.get_status(), StatusCode::OK);
    assert_eq!(
        resp.get_header_str("Cache-Control"),
        Some("private, no-store")
    );

    serde_json::from_str(&resp.take_body_str()).unwrap()
}

fn status() -> serde_json::Value {
    let mut resp = call(request(
        Method::GET,
        &format!("/admin/api/quarantine/{}", hash()),
        true,
    ));
    assert_eq!(resp.get_status(), StatusCode::OK);
    serde_json::from_str(&resp.take_body_str()).unwrap()
}

#[test]
#[ignore = "requires failing then recovering local purge backend"]
fn pending_cdn_intent_cannot_clear_when_purge_configuration_disappears() {
    let store = open_store().unwrap();
    let token = b2_cdn_purge::begin(&hash()).unwrap();
    assert_eq!(b2_cdn_purge::commit(&store, &token).unwrap(), b2_cdn_purge::CommitOutcome::Committed);
    let mut response = call(request(Method::POST, "/admin/api/b2-cdn-purge/drain?max=1", true));
    assert_eq!(response.get_status(), StatusCode::OK);
    let body: serde_json::Value = serde_json::from_str(&response.take_body_str()).unwrap();
    assert_eq!(body["result"], 0);
    assert_eq!(body["errors"], 1);
    assert_eq!(body["pending"], 1);
    let entries = store.build_list().prefix("b2-cdn-purge").execute().unwrap();
    for key in entries.keys() {
        let mut entry = store.lookup(key).unwrap();
        let value: serde_json::Value = serde_json::from_str(&entry.take_body().into_string()).unwrap();
        assert_eq!(value["state"], "committed");
    }
}

#[test]
#[ignore = "requires failing then recovering local purge backend"]
fn restore_without_cdn_keeps_existing_non_deleted_rejection() {
    let metadata: BlobMetadata = serde_json::from_value(serde_json::json!({
        "sha256": hash(), "size": 9, "type": "video/mp4", "uploaded": "2026-01-01T00:00:00Z",
        "owner": "b".repeat(64), "status": "active"
    })).unwrap();
    put_blob_metadata(&metadata).unwrap();
    let mut req = request(Method::POST, "/admin/api/restore", true);
    req.set_body(serde_json::json!({"sha256": hash()}).to_string());
    assert_eq!(call(req).get_status(), StatusCode::BAD_REQUEST);
}

#[test]
#[ignore = "requires failing then recovering local purge backend"]
fn bulk_approve_skip_purge_reports_durable_pending_hashes() {
    let metadata: BlobMetadata = serde_json::from_value(serde_json::json!({
        "sha256": hash(), "size": 9, "type": "video/mp4", "uploaded": "2026-01-01T00:00:00Z",
        "owner": "b".repeat(64), "status": "banned"
    })).unwrap();
    put_blob_metadata(&metadata).unwrap();
    let mut req = request(Method::POST, "/admin/api/bulk-approve", true);
    req.set_body(serde_json::json!({"hashes": [hash()], "skip_purge": true}).to_string());
    let mut response = call(req);
    assert_eq!(response.get_status(), StatusCode::OK);
    let body: serde_json::Value = serde_json::from_str(&response.take_body_str()).unwrap();
    assert_eq!(body["cdn_purge_pending_hashes"], serde_json::json!([hash()]));
    let store = open_store().unwrap();
    assert!(!store.build_list().prefix("b2-cdn-purge").execute().unwrap().keys().is_empty());
}

#[test]
#[ignore = "requires failing then recovering local purge backend"]
fn soft_delete_cdn_failure_cannot_be_acknowledged_before_eviction() {
    let metadata: BlobMetadata = serde_json::from_value(serde_json::json!({
        "sha256": hash(), "size": 9, "type": "video/mp4", "uploaded": "2026-01-01T00:00:00Z",
        "owner": "b".repeat(64), "status": "active"
    })).unwrap();
    put_blob_metadata(&metadata).unwrap();
    let mutate = || {
        let mut req = request(Method::POST, "/admin/api/moderate", true);
        req.set_body(serde_json::json!({"sha256": hash(), "action": "DELETE"}).to_string());
        call(req)
    };
    assert_eq!(mutate().get_status(), StatusCode::BAD_GATEWAY);
    assert_eq!(get_blob_metadata_uncached(&hash()).unwrap().unwrap().status, BlobStatus::Deleted);
    assert_eq!(mutate().get_status(), StatusCode::OK);
    assert_eq!(mutate().get_status(), StatusCode::OK);
}

#[test]
#[ignore = "requires failing then recovering local purge backend"]
fn restore_cdn_failure_keeps_durable_retry_after_status_commits() {
    let metadata: BlobMetadata = serde_json::from_value(serde_json::json!({
        "sha256": hash(), "size": 9, "type": "video/mp4", "uploaded": "2026-01-01T00:00:00Z",
        "owner": "b".repeat(64), "status": "deleted"
    })).unwrap();
    put_blob_metadata(&metadata).unwrap();
    let mutate = || {
        let mut req = request(Method::POST, "/admin/api/restore", true);
        req.set_body(serde_json::json!({"sha256": hash()}).to_string());
        call(req)
    };
    assert_eq!(mutate().get_status(), StatusCode::BAD_GATEWAY);
    assert_eq!(get_blob_metadata_uncached(&hash()).unwrap().unwrap().status, BlobStatus::Active);
    assert_eq!(mutate().get_status(), StatusCode::OK);
    assert_eq!(mutate().get_status(), StatusCode::OK);
}

#[test]
#[ignore = "requires failing then recovering local purge backend"]
fn cdn_purge_drain_requires_admin_and_rejects_oversized_batches() {
    for method in [Method::GET, Method::POST] {
        assert_eq!(call(request(method, "/admin/api/b2-cdn-purge/drain", false)).get_status(), StatusCode::UNAUTHORIZED);
    }
    assert_eq!(call(request(Method::GET, "/admin/api/b2-cdn-purge/drain", true)).get_status(), StatusCode::BAD_REQUEST);
    assert_eq!(call(request(Method::POST, "/admin/api/b2-cdn-purge/drain?max=3", true)).get_status(), StatusCode::BAD_REQUEST);
}

#[test]
#[ignore = "requires failing then recovering local purge backend"]
fn moderation_cdn_purge_failure_is_durable_and_same_status_retry_purges() {
    let metadata: BlobMetadata = serde_json::from_value(serde_json::json!({
        "sha256": hash(), "size": 9, "type": "video/mp4", "uploaded": "2026-01-01T00:00:00Z",
        "owner": "b".repeat(64), "status": "active"
    })).unwrap();
    put_blob_metadata(&metadata).unwrap();
    let mutate = |action: &str| {
        let mut req = request(Method::POST, "/admin/api/moderate", true);
        req.set_body(serde_json::json!({"sha256": hash(), "action": action}).to_string());
        call(req)
    };
    assert_eq!(mutate("BAN").get_status(), StatusCode::BAD_GATEWAY);
    assert_eq!(get_blob_metadata_uncached(&hash()).unwrap().unwrap().status, BlobStatus::Banned);
    let store = open_store().unwrap();
    assert!(!store.build_list().prefix("b2-cdn-purge").execute().unwrap().keys().is_empty());
    // The already-banned status must not skip a previously failed purge.
    assert_eq!(mutate("BAN").get_status(), StatusCode::OK);
    assert_eq!(mutate("APPROVE").get_status(), StatusCode::OK);
    assert_eq!(get_blob_metadata_uncached(&hash()).unwrap().unwrap().status, BlobStatus::Active);
}

#[test]
#[ignore = "requires failing then recovering local purge backend"]
fn quarantine_cdn_purge_failure_remains_denied_and_idempotently_retries() {
    let mutate = |action: &str, version: u64| {
        let mut req = request(Method::POST, "/admin/api/quarantine", true);
        req.set_body(serde_json::json!({
            "sha256": hash(), "hold_id": "synthetic", "version": version, "action": action
        }).to_string());
        call(req)
    };
    assert_eq!(mutate("hold", 1).get_status(), StatusCode::BAD_GATEWAY);
    assert_eq!(status()["quarantined"], true);
    let store = open_store().unwrap();
    let pending = store.build_list().prefix("b2-cdn-purge").execute().unwrap();
    assert!(!pending.keys().is_empty(), "failed purge lost durable retry discovery");
    for key in pending.keys() {
        let mut entry = store.lookup(key).unwrap();
        let value: serde_json::Value = serde_json::from_str(&entry.take_body().into_string()).unwrap();
        assert_eq!(value["state"], "committed");
    }
    // The state mutation is idempotent, but a failed invalidation is not an ack.
    assert_eq!(mutate("hold", 1).get_status(), StatusCode::OK);
    assert_eq!(status()["quarantined"], true);
    assert_eq!(mutate("release", 2).get_status(), StatusCode::OK);
    assert_eq!(status()["quarantined"], false);
}

#[test]
fn quarantine_response_source_hashes_cover_public_media_only() {
    let sha = "c".repeat(64);
    for path in [
        format!("/{sha}"),
        format!("/{sha}.mp4"),
        format!("/{sha}.jpg"),
        format!("/{sha}.hls"),
        format!("/{sha}/hls/master.m3u8"),
        format!("/{sha}/hls/stream_720p.ts"),
        format!("/{sha}/720p.mp4"),
        format!("/{sha}/480p"),
        format!("/{sha}.vtt"),
        format!("/{sha}/VTT"),
        format!("/{sha}.audio.m4a"),
        format!("/{sha}/sound"),
        format!("/v1/subtitles/by-hash/{sha}"),
    ] {
        assert_eq!(quarantine_source_hash(&path), Some(sha.clone()), "{path}");
        assert_eq!(
            quarantine_source_hash(&path.replace(&sha, &sha.to_uppercase())),
            Some(sha.clone())
        );
    }
    for path in [
        format!("/admin/api/blob/{sha}/content"),
        format!("/admin/api/blob/{sha}/720p.mp4"),
        format!("/{sha}/provenance"),
        format!("/{sha}0/hls/master.m3u8"),
        "/version".into(),
    ] {
        assert_eq!(quarantine_source_hash(&path), None, "{path}");
    }
}

fn late_quarantine_guard_contract() {
    let sha = "c".repeat(64);
    let key = format!("quarantine:v1:{sha}");
    let store = open_store().unwrap();
    // Simulate routing/origin work completing after state changes. In particular,
    // original and audio production HTTP cache transport is unavailable in Viceroy.
    for suffix in [
        "",
        ".mp4",
        ".jpg",
        ".hls",
        "/hls/master.m3u8",
        "/720p.mp4",
        ".vtt",
        "/VTT",
        ".audio.m4a",
    ] {
        for method in [Method::GET, Method::HEAD] {
            for admin in [false, true] {
                let path = format!("/{sha}{suffix}");
                let result =
                    with_quarantine_response_guard(request(method.clone(), &path, admin), |_| {
                        store
                        .insert(
                            &key,
                            r#"{"version":1,"holds":{"review:late":{"version":1,"active":true}}}"#,
                        )
                        .unwrap();
                        Ok(Response::from_status(StatusCode::PARTIAL_CONTENT)
                            .with_header("Surrogate-Control", "max-age=31536000")
                            .with_body("synthetic bytes that must be dropped"))
                    });
                assert!(
                    matches!(result, Err(BlossomError::NotFound(_))),
                    "{method} {path} admin={admin}"
                );
            }
        }
    }
    let result =
        with_quarantine_response_guard(request(Method::GET, &format!("/{sha}.mp4"), false), |_| {
            store.insert(&key, "malformed".to_string()).unwrap();
            Ok(Response::from_status(StatusCode::OK).with_body("must be dropped"))
        });
    assert!(matches!(result, Err(BlossomError::MetadataError(_))));
    // Failure in the final read must not retain headers from the origin response.
    let error = error_response(&result.unwrap_err());
    assert_eq!(error.get_status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_ne!(
        error.get_header_str("Surrogate-Control"),
        Some("max-age=31536000")
    );
    let mut preview = with_quarantine_response_guard(
        request(Method::GET, &format!("/{sha}/720p.mp4"), true),
        |_| {
            let mut response = Response::from_status(StatusCode::OK).with_body("private preview");
            add_private_cache_headers(&mut response, &sha);
            Ok(response)
        },
    )
    .unwrap();
    assert_eq!(
        preview.get_header_str("Cache-Control"),
        Some("private, no-store")
    );
    assert_eq!(preview.take_body_str(), "private preview");
}

#[test]
#[ignore = "requires the synthetic local KV/storage configuration in run-quarantine-tests.py"]
fn quarantine_hold_http_contract() {
    late_quarantine_guard_contract();
    let store = open_store().unwrap();
    let key = format!("blob:{}", hash());
    let base = serde_json::json!({"sha256": hash(), "size": 10, "type": "video/mp4",
        "owner": "b".repeat(64), "uploaded": "2026-01-01T00:00:00Z", "status": "active"});
    store.insert(&key, base.to_string()).unwrap();
    assert_eq!(
        get_blob_metadata(&hash())
            .unwrap()
            .unwrap()
            .access_for(None, false),
        BlobAccess::Allowed
    );

    let unauthorized = call(request(Method::POST, "/admin/api/quarantine", false));
    assert_eq!(unauthorized.get_status(), StatusCode::UNAUTHORIZED);
    assert_eq!(status()["base_status"], "active");

    assert_eq!(change("hold", "review:first")["quarantined"], true);
    assert_eq!(
        change("hold", "review:second")["hold_ids"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        change("hold", "review:first")["hold_ids"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(status()["effective_status"], "quarantined");
    assert_eq!(
        call(request(
            Method::GET,
            &format!("/admin/api/quarantine/{}", hash()),
            false
        ))
        .get_status(),
        StatusCode::UNAUTHORIZED
    );
    let canary = crate::canary::handle(Request::get(format!(
        "https://media-b2.divine.video/{}",
        hash()
    )));
    assert!(matches!(canary, Err(BlossomError::NotFound(_))));
    let raw: serde_json::Value =
        serde_json::from_str(&store.lookup(&key).unwrap().take_body().into_string()).unwrap();
    assert_eq!(raw["status"], "active");
    assert!(raw.get("quarantine_hold_ids").is_none());

    let paths = [
        format!("/{}.mp4", hash()),
        format!("/{}.jpg", hash()),
        format!("/{}.hls", hash()),
        format!("/{}/hls/master.m3u8", hash()),
        format!("/{}/hls/stream_720p.ts", hash()),
        format!("/{}/720p.mp4", hash()),
        format!("/{}.vtt", hash()),
        format!("/{}.audio.m4a", hash()),
    ];
    for path in paths {
        for method in [Method::GET, Method::HEAD] {
            let mut req = request(method.clone(), &path, false);
            req.set_header("Range", "bytes=1-3");
            assert_eq!(
                call(req).get_status(),
                StatusCode::NOT_FOUND,
                "{method} {path}"
            );
        }
    }
    let owner = "b".repeat(64);
    assert_eq!(
        get_blob_metadata(&hash())
            .unwrap()
            .unwrap()
            .access_for(Some(&owner), false),
        BlobAccess::NotFound
    );

    let mut preview = request(
        Method::GET,
        &format!("/admin/api/blob/{}/720p.mp4", hash()),
        true,
    );
    preview.set_header("Range", "bytes=1-3");
    let mut resp = call(preview);
    assert_eq!(
        resp.get_status(),
        StatusCode::PARTIAL_CONTENT,
        "{}",
        resp.take_body_str()
    );
    assert_eq!(
        resp.get_header_str("Cache-Control"),
        Some("private, no-store")
    );

    // This is the exact original-byte route used by the reviewer proxy, with no
    // transcode metadata or quality derivative required. Viceroy's unsupported
    // HTTP cache transport is bypassed only within this test scope.
    let original_path = format!("/admin/api/blob/{}/content", hash());
    assert_eq!(
        call(request(Method::GET, &original_path, false)).get_status(),
        StatusCode::UNAUTHORIZED
    );
    let mut cache_probe =
        Request::get("https://storage.googleapis.com/quarantine-test/original-cache-probe");
    cache_probe.set_before_send(|_| Ok(()));
    let cache_error = cache_probe
        .send("gcs_storage")
        .expect_err("Viceroy 0.20.1 has no HTTP cache host calls");
    assert!(matches!(
        cache_error.root_cause(),
        fastly::http::request::SendErrorCause::HttpCacheApiUnsupported
    ));
    crate::storage::with_uncached_storage_for_test(|| {
        let mut original = call(request(Method::GET, &original_path, true));
        assert_eq!(original.get_status(), StatusCode::OK);
        assert_eq!(
            original.get_header_str("Cache-Control"),
            Some("private, no-store")
        );
        assert_eq!(
            original.get_header_str("Surrogate-Control"),
            Some("no-store")
        );
        assert_eq!(original.take_body_str(), "0123456789");
        let mut range = request(Method::GET, &original_path, true);
        range.set_header("Range", "bytes=1-3");
        let mut range = call(range);
        assert_eq!(range.get_status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(range.get_header_str("Content-Range"), Some("bytes 1-3/10"));
        assert_eq!(
            range.get_header_str("Cache-Control"),
            Some("private, no-store")
        );
        assert_eq!(range.take_body_str(), "123");
    });

    assert_eq!(
        change("release", "review:first")["hold_ids"],
        serde_json::json!(["review:second"])
    );
    assert_eq!(change("release", "review:first")["quarantined"], true);
    update_blob_status(&hash(), BlobStatus::AgeRestricted).unwrap();
    assert_eq!(status()["base_status"], "age_restricted");
    assert_eq!(
        change("release", "review:second")["effective_status"],
        "age_restricted"
    );
    assert_eq!(
        get_blob_metadata(&hash())
            .unwrap()
            .unwrap()
            .access_for(None, false),
        BlobAccess::AgeGated
    );

    for base_status in [
        BlobStatus::Banned,
        BlobStatus::Deleted,
        BlobStatus::Restricted,
    ] {
        update_blob_status(&hash(), base_status).unwrap();
        let id = format!("review:{}", base_status.as_api_str());
        change("hold", &id);
        change("release", &id);
        assert_eq!(
            get_blob_metadata(&hash()).unwrap().unwrap().status,
            base_status
        );
        assert_eq!(status()["effective_status"], base_status.as_api_str());
    }

    change_version("release", "review:release-first", 4);
    let late = change_version("hold", "review:release-first", 3);
    assert_eq!(late["quarantined"], false);
    let released = late["holds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["hold_id"] == "review:release-first")
        .unwrap();
    assert_eq!(released["version"], 4);
    assert_eq!(released["active"], false);
    let mut conflicting = request(Method::POST, "/admin/api/quarantine", true);
    conflicting.set_body(
        serde_json::json!({"sha256": hash(), "hold_id": "review:release-first",
        "version": 4, "action": "hold"})
        .to_string(),
    );
    assert_eq!(call(conflicting).get_status(), StatusCode::CONFLICT);

    for version in [
        serde_json::json!(0),
        serde_json::json!(-1),
        serde_json::json!(1.5),
        serde_json::json!(9_007_199_254_740_992u64),
    ] {
        let mut invalid = request(Method::POST, "/admin/api/quarantine", true);
        invalid.set_body(serde_json::json!({"sha256": hash(), "hold_id": "review:invalid", "version": version, "action": "hold"}).to_string());
        assert_eq!(call(invalid).get_status(), StatusCode::BAD_REQUEST);
    }

    let mut absent = request(Method::POST, "/admin/api/quarantine", true);
    absent.set_body(serde_json::json!({"sha256": "d".repeat(64), "hold_id": "review:absent", "version": 1, "action": "hold"}).to_string());
    let mut absent = call(absent);
    assert_eq!(absent.get_status(), StatusCode::OK);
    let absent: serde_json::Value = serde_json::from_str(&absent.take_body_str()).unwrap();
    assert!(absent["base_status"].is_null());
    assert_eq!(absent["effective_status"], "quarantined");

    let full_hash = "e".repeat(64);
    let full_key = format!("quarantine:v1:{full_hash}");
    let entries: serde_json::Map<String, serde_json::Value> = (0..128)
        .map(|index| {
            (
                format!("review:{index}"),
                serde_json::json!({"version": 2, "active": false}),
            )
        })
        .collect();
    let full_record = serde_json::json!({"version": 1, "holds": entries}).to_string();
    store.insert(&full_key, full_record.clone()).unwrap();
    let mut overflow = request(Method::POST, "/admin/api/quarantine", true);
    overflow.set_body(serde_json::json!({"sha256": full_hash, "hold_id": "review:new", "version": 1, "action": "hold"}).to_string());
    assert_eq!(call(overflow).get_status(), StatusCode::CONFLICT);
    assert_eq!(
        store.lookup(&full_key).unwrap().take_body().into_string(),
        full_record
    );
    let mut existing = request(Method::POST, "/admin/api/quarantine", true);
    existing.set_body(serde_json::json!({"sha256": full_hash, "hold_id": "review:0", "version": 3, "action": "hold"}).to_string());
    let mut existing = call(existing);
    assert_eq!(existing.get_status(), StatusCode::OK);
    let existing: serde_json::Value = serde_json::from_str(&existing.take_body_str()).unwrap();
    assert_eq!(existing["hold_ids"], serde_json::json!(["review:0"]));

    let holds_key = format!("quarantine:v1:{}", hash());
    store.insert(&holds_key, "malformed".to_string()).unwrap();
    assert!(
        get_blob_metadata(&hash()).is_err(),
        "warm metadata must not bypass invalid holds"
    );
    assert!(get_blob_metadata_uncached(&hash()).is_err());
    assert_eq!(
        call(request(Method::GET, &format!("/{}.mp4", hash()), false)).get_status(),
        StatusCode::INTERNAL_SERVER_ERROR
    );
}

#[test]
#[ignore = "requires failing then recovering local purge backend"]
fn creator_physical_delete_waits_for_final_purge_without_replaying_absent_bytes() {
    let metadata: BlobMetadata = serde_json::from_value(serde_json::json!({
        "sha256": hash(), "size": 9, "type": "video/mp4", "uploaded": "2026-01-01T00:00:00Z",
        "owner": "b".repeat(64), "status": "active"
    })).unwrap();
    put_blob_metadata(&metadata).unwrap();
    let epoch = storage::begin_vanish_phase(&hash()).unwrap().unwrap();
    b2_cdn_phase::record_physical(&hash(), &epoch, b2_cdn_phase::Physical::Absent).unwrap();
    let result = delete_policy::handle_creator_delete(&hash(), &metadata, "synthetic", true, "synthetic");
    assert!(matches!(result, Err(BlossomError::Conflict(_))), "must report pending final purge, never replay physical or purge inline: {result:?}");
    assert_eq!(get_blob_metadata_uncached(&hash()).unwrap().unwrap().status, BlobStatus::Deleted);
    let store = open_store().unwrap();
    assert!(b2_cdn_phase::mark_final_purged(&store, &hash(), &epoch).unwrap());
    let deleted = get_blob_metadata_uncached(&hash()).unwrap().unwrap();
    let result = delete_policy::handle_creator_delete(&hash(), &deleted, "synthetic", true, "synthetic").unwrap();
    assert!(result.physical_deleted);
}

#[test]
#[ignore = "requires failing then recovering local purge backend"]
fn creator_physical_delete_retains_audio_discovery_until_both_final_receipts() {
    let metadata: BlobMetadata = serde_json::from_value(serde_json::json!({
        "sha256": hash(), "size": 9, "type": "video/mp4", "uploaded": "2026-01-01T00:00:00Z",
        "owner": "b".repeat(64), "status": "active"
    })).unwrap();
    put_blob_metadata(&metadata).unwrap();
    let audio = "c".repeat(64);
    metadata::put_audio_mapping(&blossom::AudioMapping {
        source_sha256: hash(), audio_sha256: audio.clone(), duration_seconds: 6.0,
        size_bytes: 3, mime_type: "audio/aac".into(),
    }).unwrap();
    let store = open_store().unwrap();
    for candidate in [&hash(), &audio] {
        let epoch = storage::begin_vanish_phase(candidate).unwrap().unwrap();
        b2_cdn_phase::record_physical(candidate, &epoch, b2_cdn_phase::Physical::Absent).unwrap();
        if candidate != &audio {
            b2_cdn_phase::ensure_final_intent(candidate).unwrap();
            assert!(b2_cdn_phase::mark_final_purged(&store, candidate, &epoch).unwrap());
        }
    }
    assert!(matches!(delete_policy::handle_creator_delete(&hash(), &metadata, "synthetic", true, "synthetic"), Err(BlossomError::Conflict(_))));
    assert!(metadata::get_audio_mapping(&hash()).unwrap().is_some(), "retry must still discover audio awaiting final purge");
    let epoch = b2_cdn_phase::epoch(&audio).unwrap().unwrap();
    assert!(b2_cdn_phase::mark_final_purged(&store, &audio, &epoch).unwrap());
    let deleted = get_blob_metadata_uncached(&hash()).unwrap().unwrap();
    assert!(delete_policy::handle_creator_delete(&hash(), &deleted, "synthetic", true, "synthetic").unwrap().physical_deleted);
    assert!(metadata::get_audio_mapping(&hash()).unwrap().is_none());
}

#[test]
#[ignore = "requires failing then recovering local purge backend"]
fn creator_physical_delete_unreadable_phase_fails_before_policy_mutation() {
    let metadata: BlobMetadata = serde_json::from_value(serde_json::json!({
        "sha256": hash(), "size": 9, "type": "video/mp4", "uploaded": "2026-01-01T00:00:00Z",
        "owner": "b".repeat(64), "status": "active"
    })).unwrap();
    put_blob_metadata(&metadata).unwrap();
    open_store().unwrap().insert(&format!("b2-cdn-phase:v1:{}", hash()), "{foreign}").unwrap();
    assert!(delete_policy::handle_creator_delete(&hash(), &metadata, "synthetic", true, "synthetic").is_err());
    assert_eq!(get_blob_metadata_uncached(&hash()).unwrap().unwrap().status, BlobStatus::Active);
}

#[test]
#[ignore = "requires failing then recovering local purge backend"]
fn cdn_drain_service_token_is_not_an_admin_credential() {
    let mut drain = request(Method::POST, "/admin/api/b2-cdn-purge/drain?max=2", false);
    drain.set_header("Authorization", "Bearer synthetic-drain-token");
    assert_eq!(call(drain).get_status(), StatusCode::OK);
    let mut moderation = request(Method::POST, "/admin/api/moderate", false);
    moderation.set_header("Authorization", "Bearer synthetic-drain-token");
    moderation.set_body(serde_json::json!({"sha256": hash(), "action": "BAN"}).to_string());
    assert_eq!(call(moderation).get_status(), StatusCode::UNAUTHORIZED);
    let mut wrong = request(Method::POST, "/admin/api/b2-cdn-purge/drain?max=2", false);
    wrong.set_header("Authorization", "Bearer invalid-drain-token");
    assert_eq!(call(wrong).get_status(), StatusCode::UNAUTHORIZED);
}

#[test]
#[ignore = "requires successful local service-scoped URL and realistic bulk-map purge backend"]
fn service_scoped_url_and_bulk_key_acknowledgements_complete_final_purge() {
    let epoch = b2_cdn_phase::begin_erase(&hash()).unwrap();
    assert!(b2_cdn_phase::record_physical(&hash(), &epoch, b2_cdn_phase::Physical::Absent).unwrap());
    assert!(b2_cdn_phase::ensure_final_intent(&hash()).unwrap());
    let mut response = call(request(Method::POST, "/admin/api/b2-cdn-purge/drain?max=1", true));
    assert_eq!(response.get_status(), StatusCode::OK);
    let body: serde_json::Value = serde_json::from_str(&response.take_body_str()).unwrap();
    assert_eq!(body["result"], 1);
    assert_eq!(body["errors"], 0);
    assert_eq!(body["pending"], 0);
    assert!(b2_cdn_phase::final_acked(&hash()).unwrap());
    assert!(b2_cdn_phase::complete_ready(&hash()).unwrap());
}

#[test]
#[ignore = "requires local URL404 and successful bulk purge backend"]
fn url_404_keeps_committed_final_purge_pending_without_ack() {
    let epoch = b2_cdn_phase::begin_erase(&hash()).unwrap();
    assert!(b2_cdn_phase::record_physical(&hash(), &epoch, b2_cdn_phase::Physical::Absent).unwrap());
    assert!(b2_cdn_phase::ensure_final_intent(&hash()).unwrap());
    let mut response = call(request(Method::POST, "/admin/api/b2-cdn-purge/drain?max=1", true));
    assert_eq!(response.get_status(), StatusCode::OK);
    let body: serde_json::Value = serde_json::from_str(&response.take_body_str()).unwrap();
    assert_eq!(body["result"], 0);
    assert_eq!(body["errors"], 1);
    assert_eq!(body["pending"], 1);
    assert!(!b2_cdn_phase::final_acked(&hash()).unwrap());
    assert!(!b2_cdn_phase::complete_ready(&hash()).unwrap());
    let store = open_store().unwrap();
    let entries = store.build_list().prefix("b2-cdn-purge").execute().unwrap();
    let mut retained = 0;
    for key in entries.keys() {
        if !key.starts_with("b2-cdn-purge:v1:") { continue; }
        let mut entry = store.lookup(key).unwrap();
        let record: serde_json::Value = serde_json::from_str(&entry.take_body().into_string()).unwrap();
        assert_eq!(record["state"], "committed");
        retained += 1;
    }
    assert_eq!(retained, 1);
}

#[test]
#[ignore = "requires failing then recovering local purge backend"]
fn missing_hash_key_purge_acknowledgement_is_not_success() {
    assert!(storage::invalidate_b2_cdn(&[hash()]).is_err());
}

#[test]
#[ignore = "requires failing then recovering local purge backend"]
fn unavailable_config_store_cannot_disable_durable_eviction() {
    assert!(b2_cdn_purge::configured(), "configuration read failure must not impersonate explicitly absent CDN keys");
}

#[test]
#[ignore = "requires synthetic B2 and Bunny providers; scripts/run-bunny-pilot-revocation-tests.py"]
fn bunny_pilot_age_gate_eviction_retries() {
    // Viceroy does not rate-limit writes. Inject the provider's 1/s rejection
    // before executing a real generation-conditional insert.
    let throttle_store = open_store().unwrap();
    let throttle_key = "fixture-bunny-kv-throttle";
    throttle_store.insert(throttle_key, "before").unwrap();
    let observed = throttle_store.lookup(throttle_key).unwrap().current_generation();
    let written = std::time::Instant::now();
    let mut attempts = 0;
    crate::metadata::retry_throttled_write(|| {
        attempts += 1;
        if written.elapsed() < std::time::Duration::from_secs(1) {
            return Err(fastly::kv_store::KVStoreError::TooManyRequests);
        }
        throttle_store.build_insert().if_generation_match(observed).execute(throttle_key,"after")
    }).unwrap();
    assert_eq!(attempts, 2);
    assert_eq!(throttle_store.lookup(throttle_key).unwrap().take_body().into_string(), "after");

    let hash = hash();
    let metadata = serde_json::from_value(serde_json::json!({
        "sha256": hash, "size": 9, "type": "video/mp4", "uploaded": "2026-01-01T00:00:00Z",
        "owner": "b".repeat(64), "status": "active"
    }))
    .unwrap();
    put_blob_metadata(&metadata).unwrap();
    // A previous runner held revocation but exited before doing any I/O.
    if storage::config_flag("bunny_fixture_resume_revoke") {
        parent_gate::archive_claim(&hash, &format!("bunny-revoke-{hash}")).unwrap();
    }

    let ready_key = format!("bunny-ready:v1:{hash}");
    open_store()
        .unwrap()
        .insert(&ready_key, "previous readiness")
        .unwrap();

    let meter = |phase: &str| {
        let response = Request::post("http://fixture.invalid/fixture/meter")
            .with_body(phase)
            .send("fixture_control")
            .unwrap();
        assert_eq!(response.get_status(), StatusCode::OK);
    };
    let mut moderate = request(Method::POST, "/admin/api/moderate", true);
    moderate.set_body(serde_json::json!({"sha256": hash, "action": "AGE_RESTRICT"}).to_string());
    assert_eq!(crate::request_bindings::metered(moderate).get_status(), StatusCode::BAD_GATEWAY);
    assert_eq!(
        get_blob_metadata_uncached(&hash).unwrap().unwrap().status,
        BlobStatus::AgeRestricted
    );
    assert_eq!(
        call(request(Method::GET, &format!("/{hash}"), false)).get_status(),
        StatusCode::UNAUTHORIZED
    );

    let store = open_store().unwrap();
    assert!(matches!(
        store.lookup(&ready_key),
        Err(fastly::kv_store::KVStoreError::ItemNotFound)
    ));
    let queue = store
        .build_list()
        .prefix("b2-cdn-purge:v1:")
        .execute()
        .unwrap();
    assert_eq!(queue.keys().len(), 1);
    let key = &queue.keys()[0];
    let intent_state = || {
        let record: serde_json::Value =
            serde_json::from_str(&store.lookup(key).unwrap().take_body().into_string()).unwrap();
        record["state"].clone()
    };
    assert_eq!(intent_state(), "committed");
    // Up to four version deletes per execution (or one per pass during 4-host
    // delivery rotation to stay within the 32-backend-request budget). Bounded
    // continuation stages must report errors: 0 with pending: 1, while a real
    // provider HTTP 503 reports errors: 1 with pending: 1.
    let no_bunny_503 = storage::config_flag("bunny_fixture_no_bunny_503");
    let mut continued_passes = 0usize;
    let mut error_passes = 0usize;
    let mut completed = false;
    for _ in 0..20 {
        let req = request(Method::POST, "/admin/api/b2-cdn-purge/drain?max=1", false)
            .with_header("Authorization", "Bearer synthetic-webhook-token");
        let mut retry = crate::request_bindings::metered(req);
        assert_eq!(retry.get_status(), StatusCode::OK);
        let reply: serde_json::Value = serde_json::from_str(&retry.take_body_str()).unwrap();
        assert_eq!(reply["unknown"], 0);
        if reply["result"] == 1 {
            assert_eq!(reply["errors"], 0);
            assert_eq!(reply["pending"], 0);
            completed = true;
            break;
        }
        assert_eq!(reply["result"], 0);
        assert_eq!(reply["pending"], 1);
        match reply["errors"].as_u64() {
            Some(0) => continued_passes += 1,
            Some(1) => error_passes += 1,
            other => panic!("unexpected drain errors count: {other:?}"),
        }
        assert_eq!(intent_state(), "committed");
    }
    assert!(completed, "eviction intent must drain to completion");
    if no_bunny_503 {
        assert_eq!(error_passes, 0, "clean multi-pass eviction must report zero drain errors");
        assert!(
            continued_passes >= 2,
            "expected multiple error-free continuation passes, got {continued_passes}"
        );
    } else if storage::config_flag("bunny_fixture_resume_revoke") {
        assert!(
            continued_passes >= 2,
            "paged B2 deletion must advance with errors: 0, got {continued_passes}"
        );
        assert_eq!(
            error_passes, 1,
            "real Bunny HTTP 503 failure must increment errors: 1"
        );
    } else if storage::optional_config("bunny_delivery_zones").unwrap().is_some() {
        assert_eq!(
            error_passes, 1,
            "real Bunny HTTP 503 failure must increment errors: 1"
        );
    }
    assert!(matches!(
        store.lookup(key),
        Err(fastly::kv_store::KVStoreError::ItemNotFound)
    ));
    let archived_key = key.replacen("b2-cdn-purge:v1:", "b2-cdn-cleared:v1:", 1);
    let archived: serde_json::Value = serde_json::from_str(
        &store
            .lookup(&archived_key)
            .unwrap()
            .take_body()
            .into_string(),
    )
    .unwrap();
    assert_eq!(archived["state"], "cleared");

    meter("unrelated");
    // Unenrolled hashes must not acquire or interfere with shared mirror gates.
    let unrelated = "c".repeat(64);
    crate::storage::invalidate_b2_cdn(&[unrelated.clone()]).unwrap();
    assert!(matches!(
        store.lookup(&format!("b2-sync:v1:{unrelated}")),
        Err(fastly::kv_store::KVStoreError::ItemNotFound)
    ));
    parent_gate::archive_claim(&unrelated, "unrelated-mirror").unwrap();
    crate::storage::invalidate_b2_cdn(&[unrelated.clone()]).unwrap();
    assert!(parent_gate::archive_owned(&unrelated, "unrelated-mirror").unwrap());
}


#[test]
#[ignore = "requires retained pilot with missing/malformed bundle"]
fn bunny_legacy_canonical_fallback() {
    let hash = if storage::config_flag("fixture_unenrolled") {
        "c".repeat(64)
    } else {
        hash()
    };
    b2_cdn_purge::enqueue(&hash, b2_cdn_purge::Phase::Single).unwrap();
    let drain = |auth| {
        let req = request(Method::POST, "/admin/api/b2-cdn-purge/drain?max=1", false)
            .with_header("Authorization", format!("Bearer {auth}"));
        let mut response = crate::request_bindings::metered(req);
        assert_eq!(response.get_status(), StatusCode::OK);
        serde_json::from_str::<serde_json::Value>(&response.take_body_str()).unwrap()["result"]
            .clone()
    };
    if storage::config_flag("fixture_failed_standalone_hint") {
        let store = open_store().unwrap();
        store.insert(&format!("canonical-purge-priority:v1:{hash}"), "1").unwrap();
        let key = store.build_list().prefix("b2-cdn-purge:v1:").execute().unwrap().keys()[0].clone();
        for _ in 0..7 {
            assert_eq!(drain("synthetic-drain-token"), 0);
            let body = store.lookup(&key).unwrap().take_body().into_string();
            assert_eq!(serde_json::from_str::<serde_json::Value>(&body).unwrap()["state"], "committed");
        }
        return;
    }
    if storage::config_flag("fixture_standalone_rejected") {
        let store = open_store().unwrap();
        let records = store
            .build_list()
            .prefix("b2-cdn-purge:v1:")
            .execute()
            .unwrap();
        assert_eq!(records.keys().len(), 1);
        let state = || {
            let body = store
                .lookup(&records.keys()[0])
                .unwrap()
                .take_body()
                .into_string();
            serde_json::from_str::<serde_json::Value>(&body).unwrap()["state"].clone()
        };
        assert_eq!(drain("synthetic-drain-token"), 0);
        assert_eq!(state(), "committed");
        assert_eq!(
            drain("synthetic-drain-token"),
            0,
            "Bunny failure must keep the outbox pending after canonical success"
        );
        assert_eq!(state(), "committed");
        assert_eq!(
            drain("synthetic-drain-token"),
            1,
            "the other valid purge credential must finish both rounds"
        );
        assert!(matches!(
            store.lookup(&records.keys()[0]),
            Err(fastly::kv_store::KVStoreError::ItemNotFound)
        ));
        let archived_key = records.keys()[0].replacen("b2-cdn-purge:v1:", "b2-cdn-cleared:v1:", 1);
        let archived: serde_json::Value = serde_json::from_str(
            &store
                .lookup(&archived_key)
                .unwrap()
                .take_body()
                .into_string(),
        )
        .unwrap();
        assert_eq!(archived["state"], "cleared");
        assert!(matches!(
            store.lookup(&format!("canonical-purge-priority:v1:{hash}")),
            Err(fastly::kv_store::KVStoreError::ItemNotFound)
        ));
        return;
    }
    let key = format!("canonical-purge-priority:v1:{hash}");
    if !storage::config_flag("fixture_immediate") {
        assert_eq!(drain("synthetic-webhook-token"), 0);
        assert!(
            open_store().unwrap().lookup(&key).is_ok(),
            "retry must reserve canonical priority"
        );
        assert_eq!(
            drain("synthetic-webhook-token"),
            0,
            "canonical-only retry cannot acknowledge Bunny"
        );
        assert!(open_store().unwrap().lookup(&key).is_err());
        let store = open_store().unwrap();
        let records = store
            .build_list()
            .prefix("b2-cdn-purge:v1:")
            .execute()
            .unwrap();
        assert_eq!(records.keys().len(), 1);
        let record = store
            .lookup(&records.keys()[0])
            .unwrap()
            .take_body()
            .into_string();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&record).unwrap()["state"],
            "committed"
        );
    } else {
        let result = drain(if storage::config_flag("fixture_webhook") {
            "synthetic-webhook-token"
        } else {
            "synthetic-drain-token"
        });
        assert_eq!(result, u8::from(storage::config_flag("fixture_unenrolled")));
    }
}

#[test]
#[ignore = "requires synthetic Fastly and Bunny providers; scripts/run-bunny-delivery-invalidation-tests.py"]
fn bunny_delivery_policy_purge_and_durable_retry() {
    let mode = storage::optional_config("fixture_delivery_mode")
        .unwrap()
        .unwrap_or_else(|| "bunny-only".to_string());

    if mode == "invalid-config" {
        assert!(b2_cdn_purge::configured());
        assert!(storage::invalidate_b2_cdn(&[hash()]).is_err());
        return;
    }

    if mode == "webhook-packed-budget" {
        let hash = "c".repeat(64);
        b2_cdn_purge::enqueue(&hash, b2_cdn_purge::Phase::Single).unwrap();
        let req = request(Method::POST, "/admin/api/b2-cdn-purge/drain?max=2", false)
            .with_header("Authorization", "Bearer synthetic-webhook-token");
        let mut response = crate::request_bindings::metered(req);
        assert_eq!(response.get_status(), StatusCode::OK);
        let reply: serde_json::Value = serde_json::from_str(&response.take_body_str()).unwrap();
        assert_eq!(reply["result"], 1);
        assert_eq!(reply["errors"], 0);
        assert_eq!(reply["pending"], 0);
        return;
    }

    if mode == "webhook-no-bundle-safe-failclosed" {
        b2_cdn_purge::enqueue(&hash(), b2_cdn_purge::Phase::Single).unwrap();
        let drain_with = |token: &str| {
            let req = request(Method::POST, "/admin/api/b2-cdn-purge/drain?max=2", false)
                .with_header("Authorization", format!("Bearer {token}"));
            let mut response = crate::request_bindings::metered(req);
            assert_eq!(response.get_status(), StatusCode::OK);
            serde_json::from_str::<serde_json::Value>(&response.take_body_str()).unwrap()
        };
        // Pass 1 (webhook, 4 secrets used): missing bundle stages standalone Fastly priority
        // and delivery purge hits secret-budget exhaustion (real error).
        let pass1 = drain_with("synthetic-webhook-token");
        assert_eq!(pass1["result"], 0);
        assert_eq!(pass1["pending"], 1);
        assert_eq!(pass1["errors"], 1);
        // Pass 2 (webhook): Fastly purges cleanly and stages Bunny retry hint without clearing.
        let pass2 = drain_with("synthetic-webhook-token");
        assert_eq!(pass2["result"], 0);
        assert_eq!(pass2["pending"], 1);
        assert_eq!(pass2["errors"], 0);
        // Pass 3 (webhook): Bunny delivery purges cleanly and clears hint, STILL does not clear intent
        // so Fastly is never bypassed on a stale priority hint.
        let pass3 = drain_with("synthetic-webhook-token");
        assert_eq!(pass3["result"], 0);
        assert_eq!(pass3["pending"], 1);
        assert_eq!(pass3["errors"], 0);
        // Pass 4 (dedicated drain token): both Fastly and Bunny succeed together and clear intent.
        let final_reply = drain_with("synthetic-drain-token");
        assert_eq!(final_reply["result"], 1);
        assert_eq!(final_reply["errors"], 0);
        assert_eq!(final_reply["pending"], 0);
        return;
    }

    if mode == "cold-pop-origin-retention" || mode == "stale-pop-origin-rotation" {
        assert!(b2_cdn_purge::configured());
        b2_cdn_purge::enqueue(&hash(), b2_cdn_purge::Phase::Single).unwrap();
        let req = request(Method::POST, "/admin/api/b2-cdn-purge/drain?max=2", false)
            .with_header("Authorization", "Bearer synthetic-drain-token");
        let mut response = crate::request_bindings::metered(req);
        assert_eq!(response.get_status(), StatusCode::OK);
        let reply: serde_json::Value = serde_json::from_str(&response.take_body_str()).unwrap();
        assert_eq!(reply["result"], 1);
        assert_eq!(reply["errors"], 0);
        assert_eq!(reply["pending"], 0);
        return;
    }

    if mode == "bunny-only-vanish-no-replica" || mode == "vanish-b2-replica-budget" {
        let hash = hash();
        if mode == "vanish-b2-replica-budget" {
            // Simulate a real vanish wave that has already spent 5 secrets before
            // reaching inline `purge_bunny_hashes`: phased CDN invalidation must
            // defer Bunny purging to `Phase::Final` drain without failing the wave.
            let _scope = crate::request_bindings::begin();
            for secret_name in [
                "b2_cdn_purge_drain_token",
                "admin_token",
                "webhook_secret",
                "fastly_api_token",
                "kv_origin_read_token",
            ] {
                let _ = crate::request_bindings::secret(secret_name);
            }
            let mut vanish_result = storage::VanishStorageResult::default();
            storage::purge_bunny_hashes(std::slice::from_ref(&hash), &mut vanish_result);
            assert!(
                vanish_result.failed_hashes.is_empty(),
                "phased vanish must not fail inline Bunny purge when 5 secrets are spent"
            );
        }
        let epoch = storage::begin_vanish_phase(&hash).unwrap().unwrap();
        let empty = std::collections::HashSet::new();
        assert!(storage::finish_vanish_phase(&hash, &epoch, &empty, &empty).unwrap());
        assert!(b2_cdn_phase::ensure_final_intent(&hash).unwrap());
        assert!(b2_cdn_phase::physical_absent(&hash).unwrap());
        let req = request(Method::POST, "/admin/api/b2-cdn-purge/drain?max=2", false)
            .with_header("Authorization", "Bearer synthetic-drain-token");
        let mut response = crate::request_bindings::metered(req);
        assert_eq!(response.get_status(), StatusCode::OK);
        let reply: serde_json::Value = serde_json::from_str(&response.take_body_str()).unwrap();
        assert_eq!(reply["result"], 1);
        assert!(storage::vanish_complete(&hash));
        return;
    }

    if mode == "pilot-plus-delivery-missing-bundle-webhook" {
        let hash = hash();
        b2_cdn_purge::enqueue(&hash, b2_cdn_purge::Phase::Single).unwrap();
        // Pass 1: webhook drain with 4 secrets spent tries missing bundle,
        // stages Standalone ("1").
        // Pass 2: Standalone purges Fastly and stages BunnyRetry ("bunny-retry")
        // even though bunny_pilot_configured() is also true.
        // Pass 3: BunnyRetry purges outer Bunny delivery zones and stages Packed
        // ("packed") so neither Fastly nor outer Bunny delivery is starved.
        for pass in 0..3 {
            let req = request(Method::POST, "/admin/api/b2-cdn-purge/drain?max=2", false)
                .with_header("Authorization", "Bearer synthetic-webhook-token");
            let mut resp = crate::request_bindings::metered(req);
            assert_eq!(resp.get_status(), StatusCode::OK);
            let reply: serde_json::Value = serde_json::from_str(&resp.take_body_str()).unwrap();
            assert_eq!(reply["result"], 0);
            assert_eq!(reply["pending"], 1);
            assert_eq!(
                reply["errors"],
                u64::from(pass == 0),
                "pass {pass} should report errors only on pass 0 missing-bundle failure"
            );
        }
        return;
    }

    if mode == "vanish-b2-replica-admin-auth-budget" {
        // 1. POST /admin/api/vanish with webhook_secret skips loading admin_token:
        // Attempt 1 spends webhook_secret + kv_origin_read_token -> DeferForKvOriginRetry (202),
        // Attempt 2 hits the local phase (0 kv_origin reads) -> Ready within 5 secrets,
        // drain completes Phase::Final, Attempt 3 finishes (200, vanished=true).
        let owner_webhook = "e".repeat(64);
        let webhook_hash = hash();
        let webhook_meta = serde_json::from_value(serde_json::json!({
            "sha256": webhook_hash,
            "size": 9,
            "type": "video/mp4",
            "uploaded": "2026-01-01T00:00:00Z",
            "owner": owner_webhook,
            "status": "active"
        }))
        .unwrap();
        put_blob_metadata(&webhook_meta).unwrap();
        crate::metadata::add_to_user_list(&owner_webhook, &webhook_hash).unwrap();

        let mut wh1 = request(Method::POST, "/admin/api/vanish", false)
            .with_header("Authorization", "Bearer synthetic-webhook-token");
        wh1.set_body(serde_json::json!({"pubkey": owner_webhook}).to_string());
        let mut wh1_resp = crate::request_bindings::metered(wh1);
        assert_eq!(wh1_resp.get_status(), StatusCode::ACCEPTED);
        let wh1_body: serde_json::Value =
            serde_json::from_str(&wh1_resp.take_body_str()).unwrap();
        assert_eq!(wh1_body["errors"], 0);
        assert_eq!(wh1_body["pending"], 1);
        assert!(!b2_cdn_phase::physical_absent(&webhook_hash).unwrap());

        let mut wh2 = request(Method::POST, "/admin/api/vanish", false)
            .with_header("Authorization", "Bearer synthetic-webhook-token");
        wh2.set_body(serde_json::json!({"pubkey": owner_webhook}).to_string());
        let mut wh2_resp = crate::request_bindings::metered(wh2);
        assert_eq!(wh2_resp.get_status(), StatusCode::ACCEPTED);
        let wh2_body: serde_json::Value =
            serde_json::from_str(&wh2_resp.take_body_str()).unwrap();
        assert_eq!(wh2_body["errors"], 0);
        assert_eq!(wh2_body["pending"], 1);
        assert!(b2_cdn_phase::physical_absent(&webhook_hash).unwrap());

        let mut cleared = 0u64;
        for _ in 0..5 {
            let drain_req = request(Method::POST, "/admin/api/b2-cdn-purge/drain?max=2", false)
                .with_header("Authorization", "Bearer synthetic-drain-token");
            let mut drain_resp = crate::request_bindings::metered(drain_req);
            assert_eq!(drain_resp.get_status(), StatusCode::OK);
            let reply: serde_json::Value =
                serde_json::from_str(&drain_resp.take_body_str()).unwrap();
            assert_eq!(reply["errors"], 0);
            let drained = reply["result"].as_u64().unwrap_or(0);
            cleared += drained;
            if drained == 0 && reply["pending"] == 0 {
                break;
            }
        }
        assert!(cleared >= 1, "expected queued intents to drain");
        assert!(storage::vanish_complete(&webhook_hash));

        let mut wh3 = request(Method::POST, "/admin/api/vanish", false)
            .with_header("Authorization", "Bearer synthetic-webhook-token");
        wh3.set_body(serde_json::json!({"pubkey": owner_webhook}).to_string());
        let mut wh3_resp = crate::request_bindings::metered(wh3);
        assert_eq!(wh3_resp.get_status(), StatusCode::OK);
        let wh3_body: serde_json::Value =
            serde_json::from_str(&wh3_resp.take_body_str()).unwrap();
        assert_eq!(wh3_body["errors"], 0);
        assert_eq!(wh3_body["pending"], 0);
        assert_eq!(wh3_body["vanished"], true);

        // 2. Creator delete via /admin/api/moderate with admin_token under
        // b2_replica_enabled=true cannot fit 5 FOS/B2/webhook secrets alongside
        // admin_token even on retries; fail visibly (502) rather than looping 409.
        let admin_delete_hash = "c".repeat(64);
        let admin_delete_meta = serde_json::from_value(serde_json::json!({
            "sha256": admin_delete_hash,
            "size": 9,
            "type": "video/mp4",
            "uploaded": "2026-01-01T00:00:00Z",
            "owner": "c".repeat(64),
            "status": "active"
        }))
        .unwrap();
        put_blob_metadata(&admin_delete_meta).unwrap();
        let mut del_req = request(Method::POST, "/admin/api/moderate", true);
        del_req.set_body(
            serde_json::json!({"sha256": admin_delete_hash, "action": "DELETE"}).to_string(),
        );
        assert_eq!(
            crate::request_bindings::metered(del_req).get_status(),
            StatusCode::BAD_GATEWAY
        );
        assert_eq!(
            get_blob_metadata_uncached(&admin_delete_hash)
                .unwrap()
                .unwrap()
                .status,
            BlobStatus::Deleted
        );
        assert!(!b2_cdn_phase::physical_absent(&admin_delete_hash).unwrap());

        // 3. POST /admin/api/vanish with admin_token cannot fit 5 physical wave
        // secrets alongside admin_token. Report it as its own outcome (409,
        // budget_refused=1) instead of a generic error or silent pending, and
        // keep the hash on the list for a caller with a cheaper credential.
        let owner_admin = "d".repeat(64);
        let admin_vanish_hash = "d".repeat(64);
        let admin_vanish_meta = serde_json::from_value(serde_json::json!({
            "sha256": admin_vanish_hash,
            "size": 9,
            "type": "video/mp4",
            "uploaded": "2026-01-01T00:00:00Z",
            "owner": owner_admin,
            "status": "active"
        }))
        .unwrap();
        put_blob_metadata(&admin_vanish_meta).unwrap();
        crate::metadata::add_to_user_list(&owner_admin, &admin_vanish_hash).unwrap();
        let mut admin_vanish_req = request(Method::POST, "/admin/api/vanish", true);
        admin_vanish_req.set_body(serde_json::json!({"pubkey": owner_admin}).to_string());
        let mut admin_vanish_resp = crate::request_bindings::metered(admin_vanish_req);
        assert_eq!(admin_vanish_resp.get_status(), StatusCode::CONFLICT);
        let admin_vanish_body: serde_json::Value =
            serde_json::from_str(&admin_vanish_resp.take_body_str()).unwrap();
        assert_eq!(admin_vanish_body["errors"], 0);
        assert_eq!(admin_vanish_body["budget_refused"], 1);
        assert_eq!(admin_vanish_body["pending"], 0);
        assert_eq!(admin_vanish_body["vanished"], false);
        assert!(!b2_cdn_phase::physical_absent(&admin_vanish_hash).unwrap());
        assert_eq!(
            crate::metadata::get_user_blobs(&owner_admin).unwrap(),
            vec![admin_vanish_hash.clone()]
        );
        return;
    }

    if mode == "vanish-b2-replica-final-intent-failure" {
        // A webhook-priced vanish whose storage wave succeeds but whose final
        // purge intent cannot be queued must count that error under
        // final_intent, not storage_failed, so vanish_timing names the step.
        // The phase is already open, as after an earlier deferred call, so
        // this call spends no kv_origin_read_token and runs the wave.
        let owner = "f".repeat(64);
        let blob = hash();
        crate::metadata::add_to_user_list(&owner, &blob).unwrap();
        b2_cdn_phase::begin_erase(&blob).unwrap();

        b2_cdn_purge::fail_enqueue_for_test(true);
        let mut execution = None;
        crate::request_bindings::metered_scoped("vanish-final-intent-failure", || {
            execution = Some(crate::execute_vanish(&owner));
        });
        b2_cdn_purge::fail_enqueue_for_test(false);
        let execution = execution.unwrap();

        assert!(b2_cdn_phase::physical_absent(&blob).unwrap());
        assert!(!b2_cdn_phase::final_queued(&blob).unwrap());
        assert_eq!(execution.budget_refused, 0);
        assert_eq!(execution.pending, 1);
        assert_eq!(
            execution.error_stages,
            crate::VanishErrorStages {
                // finish_vanish_phase and ensure_final_intent each try once.
                final_intent: 2,
                ..crate::VanishErrorStages::default()
            }
        );
        assert_eq!(execution.errors, 2);
        return;
    }

    if mode == "vanish-b2-replica-list-reorder-failure" {
        // The physical wave erases the first blob, whose final purge is still
        // unacknowledged, so the list update has nothing to remove. Losing it
        // must leave the account pending without an error. The same loss in a
        // call that ran no physical wave is still an error.
        let owner = "f".repeat(64);
        let (erased, untouched, third) = (hash(), "e".repeat(64), "d".repeat(64));
        for blob in [&erased, &untouched, &third] {
            crate::metadata::add_to_user_list(&owner, blob).unwrap();
        }
        // An open phase keeps kv_origin_read_token unspent, so the wave fits.
        b2_cdn_phase::begin_erase(&erased).unwrap();
        let vanish = |label: &str, fail_list_update: bool| {
            let mut execution = None;
            crate::delete_policy::fail_vanish_list_update_for_test(fail_list_update);
            crate::request_bindings::metered_scoped(label, || {
                execution = Some(crate::execute_vanish(&owner));
            });
            crate::delete_policy::fail_vanish_list_update_for_test(false);
            execution.unwrap()
        };
        let list = || crate::metadata::get_user_blobs(&owner).unwrap();

        let physical = vanish("vanish-list-failure-physical", true);
        assert!(b2_cdn_phase::physical_absent(&erased).unwrap());
        assert_eq!(physical.errors, 0);
        assert_eq!(physical.pending, 3);
        assert_eq!(physical.list_reorder_deferred, 1);
        assert!(!physical.vanished());
        assert_eq!(list(), vec![erased.clone(), untouched.clone(), third.clone()]);

        let no_wave = vanish("vanish-list-failure-no-wave", true);
        assert_eq!(no_wave.errors, 1);
        assert_eq!(no_wave.error_stages.list_update, 1);
        assert_eq!(no_wave.list_reorder_deferred, 0);

        let recovered = vanish("vanish-list-recovered", false);
        assert!(b2_cdn_phase::physical_absent(&untouched).unwrap());
        assert!(!b2_cdn_phase::physical_absent(&third).unwrap());
        assert_eq!(recovered.errors, 0);
        assert_eq!(recovered.pending, 3);
        assert_eq!(list(), vec![third, erased, untouched]);
        return;
    }

    if mode == "vanish-b2-replica-batch-finalize-complete-ready" {
        let store = crate::metadata::open_store().unwrap();
        let make_hash = |prefix: &str, idx: usize| format!("{prefix}{idx:062x}");
        let seed_blob = |owner: &str, blob_hash: &str| {
            let meta = serde_json::from_value(serde_json::json!({
                "sha256": blob_hash,
                "size": 9,
                "type": "video/mp4",
                "uploaded": "2026-01-01T00:00:00Z",
                "owner": owner,
                "status": "active"
            }))
            .unwrap();
            put_blob_metadata(&meta).unwrap();
            crate::metadata::add_to_user_list(owner, blob_hash).unwrap();
        };
        let mark_complete_ready = |blob_hash: &str| {
            let epoch = b2_cdn_phase::begin_erase(blob_hash).unwrap();
            b2_cdn_phase::record_physical(blob_hash, &epoch, b2_cdn_phase::Physical::Absent)
                .unwrap();
            b2_cdn_phase::ensure_final_intent(blob_hash).unwrap();
            assert!(b2_cdn_phase::mark_final_purged(&store, blob_hash, &epoch).unwrap());
            assert!(storage::vanish_complete(blob_hash));
        };

        // 1. Account with more complete_ready blobs than the per-call KV-only
        // cap batch-finalizes up to the cap in call 1 and finishes in call 2,
        // with zero physical storage requests.
        let owner_a = "1".repeat(64);
        let cap = crate::VANISH_PHASED_KV_ONLY_WAVES_PER_EXECUTION;
        let overflow = 2usize;
        for idx in 0..(cap + overflow) {
            let blob_hash = make_hash("aa", idx);
            seed_blob(&owner_a, &blob_hash);
            mark_complete_ready(&blob_hash);
        }

        let mut exec_a1 = None;
        crate::request_bindings::metered_scoped("vanish-batch-complete-ready-1", || {
            exec_a1 = Some(crate::execute_vanish(&owner_a));
        });
        let exec_a1 = exec_a1.unwrap();
        assert_eq!(exec_a1.fully_deleted, cap as u32);
        assert_eq!(exec_a1.errors, 0);
        assert_eq!(exec_a1.pending, overflow as u32);
        assert!(!exec_a1.vanished());

        let mut exec_a2 = None;
        crate::request_bindings::metered_scoped("vanish-batch-complete-ready-2", || {
            exec_a2 = Some(crate::execute_vanish(&owner_a));
        });
        let exec_a2 = exec_a2.unwrap();
        assert_eq!(exec_a2.fully_deleted, overflow as u32);
        assert_eq!(exec_a2.errors, 0);
        assert_eq!(exec_a2.pending, 0);
        assert!(exec_a2.vanished());

        // 2. Mixed list: an un-acked already-absent blob at index 0 does not
        // block finalizing subsequent complete_ready blobs, and the call stops
        // before the 5-secret B2 physical wave so the trailing list commit keeps
        // kv_origin_read_token available. Call 2 then runs at most one physical
        // wave and leaves the second physical blob untouched.
        let owner_b = "2".repeat(64);
        let unacked = make_hash("bb", 0);
        let ready_1 = make_hash("bb", 1);
        let ready_2 = make_hash("bb", 2);
        let phys_1 = make_hash("bb", 3);
        let phys_2 = make_hash("bb", 4);
        for blob in [&unacked, &ready_1, &ready_2, &phys_1, &phys_2] {
            seed_blob(&owner_b, blob);
        }
        let unacked_epoch = b2_cdn_phase::begin_erase(&unacked).unwrap();
        b2_cdn_phase::record_physical(&unacked, &unacked_epoch, b2_cdn_phase::Physical::Absent)
            .unwrap();
        b2_cdn_phase::ensure_final_intent(&unacked).unwrap();
        mark_complete_ready(&ready_1);
        mark_complete_ready(&ready_2);
        b2_cdn_phase::begin_erase(&phys_1).unwrap();
        b2_cdn_phase::begin_erase(&phys_2).unwrap();

        let mut exec_b1 = None;
        crate::request_bindings::metered_scoped("vanish-batch-mixed-1", || {
            exec_b1 = Some(crate::execute_vanish(&owner_b));
        });
        let exec_b1 = exec_b1.unwrap();
        assert_eq!(exec_b1.fully_deleted, 2);
        assert_eq!(exec_b1.errors, 0);
        assert_eq!(exec_b1.pending, 3);
        assert!(!exec_b1.vanished());
        assert!(!b2_cdn_phase::physical_absent(&phys_1).unwrap());
        assert!(!b2_cdn_phase::physical_absent(&phys_2).unwrap());
        assert_eq!(
            crate::metadata::get_user_blobs(&owner_b).unwrap(),
            vec![phys_1.clone(), phys_2.clone(), unacked.clone()]
        );

        let mut exec_b2 = None;
        crate::request_bindings::metered_scoped("vanish-batch-mixed-2", || {
            exec_b2 = Some(crate::execute_vanish(&owner_b));
        });
        let exec_b2 = exec_b2.unwrap();
        assert_eq!(exec_b2.fully_deleted, 0);
        assert_eq!(exec_b2.errors, 0);
        assert_eq!(exec_b2.pending, 3);
        assert!(!exec_b2.vanished());
        assert!(b2_cdn_phase::physical_absent(&phys_1).unwrap());
        assert!(!b2_cdn_phase::physical_absent(&phys_2).unwrap());
        assert_eq!(
            crate::metadata::get_user_blobs(&owner_b).unwrap(),
            vec![phys_2, unacked, phys_1]
        );

        // 3. Mixed list with a failing list write still leaves
        // kv_origin_read_token readable (the 5-secret B2 wave did not run
        // ahead of committing the finalizations).
        let owner_c = "3".repeat(64);
        let c_ready_1 = make_hash("cc", 0);
        let c_ready_2 = make_hash("cc", 1);
        let c_phys = make_hash("cc", 2);
        for blob in [&c_ready_1, &c_ready_2, &c_phys] {
            seed_blob(&owner_c, blob);
        }
        mark_complete_ready(&c_ready_1);
        mark_complete_ready(&c_ready_2);
        b2_cdn_phase::begin_erase(&c_phys).unwrap();

        let mut exec_c = None;
        let mut can_read_origin_after_mixed_fail = false;
        crate::delete_policy::fail_vanish_list_update_for_test(true);
        crate::request_bindings::metered_scoped("vanish-batch-mixed-list-fail", || {
            exec_c = Some(crate::execute_vanish(&owner_c));
            can_read_origin_after_mixed_fail =
                crate::request_bindings::can_read_secret("kv_origin_read_token");
        });
        crate::delete_policy::fail_vanish_list_update_for_test(false);
        let exec_c = exec_c.unwrap();
        assert!(can_read_origin_after_mixed_fail);
        assert!(!b2_cdn_phase::physical_absent(&c_phys).unwrap());
        assert_eq!(exec_c.fully_deleted, 0);
        assert_eq!(exec_c.errors, 2);
        assert_eq!(exec_c.error_stages.list_update, 2);

        // 4. A stuck copying parent gate at index 0 spends kv_origin_read_token
        // when trying to open its phase, but stopping without rotating the
        // erasable blob behind it lets call 2 erase the erasable blob instead
        // of starving it permanently.
        let owner_d = "4".repeat(64);
        let stuck_copying = make_hash("dd", 0);
        let erasable = make_hash("dd", 1);
        for blob in [&stuck_copying, &erasable] {
            seed_blob(&owner_d, blob);
        }
        crate::parent_gate::archive_claim(&stuck_copying, &"1".repeat(32)).unwrap();
        b2_cdn_phase::begin_erase(&erasable).unwrap();

        let mut exec_d1 = None;
        crate::request_bindings::metered_scoped("vanish-batch-stuck-plus-erasable-1", || {
            exec_d1 = Some(crate::execute_vanish(&owner_d));
        });
        let exec_d1 = exec_d1.unwrap();
        assert_eq!(exec_d1.errors, 1);
        assert_eq!(exec_d1.error_stages.phase_begin, 1);
        assert!(!b2_cdn_phase::physical_absent(&erasable).unwrap());
        assert_eq!(
            crate::metadata::get_user_blobs(&owner_d).unwrap(),
            vec![erasable.clone(), stuck_copying.clone()]
        );

        let mut exec_d2 = None;
        crate::request_bindings::metered_scoped("vanish-batch-stuck-plus-erasable-2", || {
            exec_d2 = Some(crate::execute_vanish(&owner_d));
        });
        let exec_d2 = exec_d2.unwrap();
        assert_eq!(exec_d2.errors, 0);
        assert!(b2_cdn_phase::physical_absent(&erasable).unwrap());
        assert_eq!(
            crate::metadata::get_user_blobs(&owner_d).unwrap(),
            vec![stuck_copying, erasable]
        );

        // 5. Large-uploader backlog: untouched blobs sit at the front while
        // already-purged blobs sit buried behind >7 un-acked retries at the
        // tail. `execute_vanish` must promote and batch-finalize up to the
        // per-call KV-only cap instead of stalling on untouched blobs.
        let owner_e = "5".repeat(64);
        let mut untouched_e = Vec::new();
        for idx in 0..10 {
            let blob_hash = make_hash("e0", idx);
            seed_blob(&owner_e, &blob_hash);
            untouched_e.push(blob_hash);
        }
        let ready_count = cap + 3;
        for idx in 0..ready_count {
            let blob_hash = make_hash("e1", idx);
            seed_blob(&owner_e, &blob_hash);
            mark_complete_ready(&blob_hash);
        }
        let unacked_tail = 12usize;
        for idx in 0..unacked_tail {
            let blob_hash = make_hash("e2", idx);
            seed_blob(&owner_e, &blob_hash);
            let epoch = b2_cdn_phase::begin_erase(&blob_hash).unwrap();
            b2_cdn_phase::record_physical(&blob_hash, &epoch, b2_cdn_phase::Physical::Absent)
                .unwrap();
            b2_cdn_phase::ensure_final_intent(&blob_hash).unwrap();
        }

        let mut exec_e1 = None;
        crate::request_bindings::metered_scoped("vanish-batch-large-backlog-1", || {
            exec_e1 = Some(crate::execute_vanish(&owner_e));
        });
        let exec_e1 = exec_e1.unwrap();
        assert_eq!(exec_e1.fully_deleted, cap as u32);
        assert_eq!(exec_e1.errors, 0);
        assert_eq!(
            exec_e1.pending,
            (untouched_e.len() + (ready_count - cap) + unacked_tail) as u32
        );
        assert!(!exec_e1.vanished());
        // None of the untouched front blobs ran a physical wave while the
        // acknowledged backlog was draining.
        assert!(!b2_cdn_phase::physical_absent(&untouched_e[0]).unwrap());

        let mut exec_e2 = None;
        crate::request_bindings::metered_scoped("vanish-batch-large-backlog-2", || {
            exec_e2 = Some(crate::execute_vanish(&owner_e));
        });
        let exec_e2 = exec_e2.unwrap();
        assert_eq!(exec_e2.fully_deleted, (ready_count - cap) as u32);
        assert_eq!(exec_e2.errors, 0);
        assert_eq!(exec_e2.pending, (untouched_e.len() + unacked_tail) as u32);
        assert!(!exec_e2.vanished());

        // 6. Same-request edge-KV lag after InsertMode::Add on BOTH the parent
        // gate and phase record: a fresh wave must not fail re-claiming the
        // gate, must still record Physical::Absent + final_queued via
        // `newly_created`, and a subsequent call seeing a propagating hash at
        // index 0 must count it pending exactly once and advance to index 1.
        let owner_f = "6".repeat(64);
        let lag_fresh_1 = make_hash("f0", 0);
        let lag_fresh_2 = make_hash("f0", 1);
        seed_blob(&owner_f, &lag_fresh_1);
        seed_blob(&owner_f, &lag_fresh_2);
        // Keep `cdn_invalidation_configured()` off the cold-POP origin lookup
        // path so fresh waves stay inside the 5-secret B2 budget (matching
        // production where delivery/Fastly purge config is present locally).
        store
            .insert(
                "bunny-delivery-retained-zones:v1",
                "media.divine.video,divine-media-cdn.b-cdn.net",
            )
            .unwrap();

        b2_cdn_phase::set_miss_edge_lookups_for_test(true);
        crate::parent_gate::set_miss_gate_lookups_for_test(true);
        let mut exec_f1 = None;
        crate::request_bindings::metered_scoped("vanish-edge-lag-fresh-1", || {
            exec_f1 = Some(crate::execute_vanish(&owner_f));
        });
        b2_cdn_phase::set_miss_edge_lookups_for_test(false);
        crate::parent_gate::set_miss_gate_lookups_for_test(false);

        let exec_f1 = exec_f1.unwrap();
        assert_eq!(exec_f1.errors, 0);
        assert_eq!(exec_f1.error_stages.storage_failed, 0);
        assert_eq!(exec_f1.error_stages.phase_begin, 0);
        assert_eq!(exec_f1.pending, 2);
        assert!(b2_cdn_phase::physical_absent(&lag_fresh_1).unwrap());
        assert!(b2_cdn_phase::final_queued(&lag_fresh_1).unwrap());

        // Simulate stale edge list still returning lag_fresh_1 at index 0 while
        // edge KV still misses both its gate and phase record: attempt 2 must
        // hold lag_fresh_1 as Propagating (0 errors, counted pending ONCE) and
        // advance to erase lag_fresh_2 in the same call.
        store
            .insert(
                &format!("list:{owner_f}"),
                serde_json::json!([lag_fresh_1, lag_fresh_2]).to_string(),
            )
            .unwrap();
        b2_cdn_phase::set_miss_edge_lookups_for_test(true);
        crate::parent_gate::set_miss_gate_lookups_for_test(true);
        let mut exec_f2 = None;
        crate::request_bindings::metered_scoped("vanish-edge-lag-propagating-2", || {
            exec_f2 = Some(crate::execute_vanish(&owner_f));
        });
        b2_cdn_phase::set_miss_edge_lookups_for_test(false);
        crate::parent_gate::set_miss_gate_lookups_for_test(false);

        let exec_f2 = exec_f2.unwrap();
        assert_eq!(exec_f2.errors, 0);
        assert_eq!(exec_f2.error_stages.phase_begin, 0);
        assert_eq!(exec_f2.error_stages.storage_failed, 0);
        assert_eq!(exec_f2.pending, 2);
        assert!(b2_cdn_phase::physical_absent(&lag_fresh_2).unwrap());
        assert!(b2_cdn_phase::final_queued(&lag_fresh_2).unwrap());
        return;
    }

    if mode == "vanish-b2-replica-cold-pop-rollback" {
        let hash = hash();
        let metadata = serde_json::from_value(serde_json::json!({
            "sha256": hash,
            "size": 9,
            "type": "video/mp4",
            "uploaded": "2026-01-01T00:00:00Z",
            "owner": "b".repeat(64),
            "status": "active"
        }))
        .unwrap();
        put_blob_metadata(&metadata).unwrap();
        // Cold-POP rollback with b2_replica_enabled=true on POST /admin/moderate:
        // Attempt 1 spends webhook_secret + kv_origin_read_token to discover
        // origin-retained Bunny delivery zones, opens the phase, and soft-deletes
        // without exceeding 5 secrets (deferring the 5-secret physical wave).
        let mut attempt1 = request(Method::POST, "/admin/moderate", false)
            .with_header("Authorization", "Bearer synthetic-webhook-token");
        attempt1.set_body(serde_json::json!({"sha256": hash, "action": "DELETE"}).to_string());
        assert_eq!(
            crate::request_bindings::metered(attempt1).get_status(),
            StatusCode::CONFLICT
        );
        assert_eq!(
            get_blob_metadata_uncached(&hash).unwrap().unwrap().status,
            BlobStatus::Deleted
        );
        assert!(!b2_cdn_phase::physical_absent(&hash).unwrap());

        // Attempt 2 sees the already-open local phase (0 kv_origin reads), runs
        // the 5-secret FOS + B2 + Cloud Run wave within budget, and queues Phase::Final.
        let mut attempt2 = request(Method::POST, "/admin/moderate", false)
            .with_header("Authorization", "Bearer synthetic-webhook-token");
        attempt2.set_body(serde_json::json!({"sha256": hash, "action": "DELETE"}).to_string());
        assert_eq!(
            crate::request_bindings::metered(attempt2).get_status(),
            StatusCode::CONFLICT
        );
        assert!(b2_cdn_phase::physical_absent(&hash).unwrap());

        let mut cleared = 0u64;
        for _ in 0..5 {
            let drain_req = request(Method::POST, "/admin/api/b2-cdn-purge/drain?max=2", false)
                .with_header("Authorization", "Bearer synthetic-drain-token");
            let mut drain_resp = crate::request_bindings::metered(drain_req);
            assert_eq!(drain_resp.get_status(), StatusCode::OK);
            let reply: serde_json::Value =
                serde_json::from_str(&drain_resp.take_body_str()).unwrap();
            assert_eq!(reply["errors"], 0);
            let drained = reply["result"].as_u64().unwrap_or(0);
            cleared += drained;
            if drained == 0 && reply["pending"] == 0 {
                break;
            }
        }
        assert!(cleared >= 1, "expected queued intents to drain");
        assert!(storage::vanish_complete(&hash));

        let mut attempt3 = request(Method::POST, "/admin/moderate", false)
            .with_header("Authorization", "Bearer synthetic-webhook-token");
        attempt3.set_body(serde_json::json!({"sha256": hash, "action": "DELETE"}).to_string());
        let mut finish_resp = crate::request_bindings::metered(attempt3);
        assert_eq!(finish_resp.get_status(), StatusCode::OK);
        let finish_body: serde_json::Value =
            serde_json::from_str(&finish_resp.take_body_str()).unwrap();
        assert_eq!(finish_body["physical_deleted"], true);
        return;
    }

    if mode == "vanish-cold-pop-pilot-rollback-blocks-completion" {
        let hash = hash();
        let metadata = serde_json::from_value(serde_json::json!({
            "sha256": hash,
            "size": 9,
            "type": "video/mp4",
            "uploaded": "2026-01-01T00:00:00Z",
            "owner": "b".repeat(64),
            "status": "active"
        }))
        .unwrap();
        put_blob_metadata(&metadata).unwrap();
        // Cold-POP Bunny pilot rollback (`bunny-pilot-retained-hosts:v1` only
        // at KV origin, `b2_replica_enabled=false`): physical creator delete
        // must stay <= 5 secrets and record `Physical::Failed` (never
        // `Physical::Absent`) so canonical B2 copies cannot be left behind.
        let mut delete_req = request(Method::POST, "/admin/api/moderate", true);
        delete_req.set_body(serde_json::json!({"sha256": hash, "action": "DELETE"}).to_string());
        let delete_resp = crate::request_bindings::metered(delete_req);
        assert_eq!(delete_resp.get_status(), StatusCode::CONFLICT);
        assert!(
            !b2_cdn_phase::physical_absent(&hash).unwrap(),
            "cold-POP pilot rollback with b2_replica_enabled=false must not record Physical::Absent"
        );
        assert!(!storage::vanish_complete(&hash));
        return;
    }

    if mode == "vanish-kv-origin-5-secret-budget"
        || mode == "vanish-cold-pop-rollback-5-secret-budget"
        || mode == "vanish-already-deleted-5-secret-budget"
    {
        let hash = hash();
        let initial_status = if mode == "vanish-already-deleted-5-secret-budget" {
            "deleted"
        } else {
            "active"
        };
        let metadata = serde_json::from_value(serde_json::json!({
            "sha256": hash,
            "size": 9,
            "type": "video/mp4",
            "uploaded": "2026-01-01T00:00:00Z",
            "owner": "b".repeat(64),
            "status": initial_status
        }))
        .unwrap();
        put_blob_metadata(&metadata).unwrap();
        // Physical creator delete with kv_origin + bunny_delivery_zones (active,
        // already-deleted retry, and cold-POP rollback where only KV origin
        // retains zones) must stay within the 5-secret Compute limit without
        // failing the physical wave, then complete after bounded Phase::Final drain.
        let mut delete_req = request(Method::POST, "/admin/api/moderate", true);
        delete_req.set_body(serde_json::json!({"sha256": hash, "action": "DELETE"}).to_string());
        let delete_resp = crate::request_bindings::metered(delete_req);
        assert_eq!(delete_resp.get_status(), StatusCode::CONFLICT);
        assert!(b2_cdn_phase::physical_absent(&hash).unwrap());

        // `handle_phased_creator_delete` enqueues both policy and Phase::Final
        // intents under random nonces while `handle_drain` clamps `limit = 1`.
        // Drain in a bounded loop until the queue is empty (`result == 0`).
        let mut cleared = 0u64;
        for _ in 0..5 {
            let drain_req = request(Method::POST, "/admin/api/b2-cdn-purge/drain?max=2", false)
                .with_header("Authorization", "Bearer synthetic-drain-token");
            let mut drain_resp = crate::request_bindings::metered(drain_req);
            assert_eq!(drain_resp.get_status(), StatusCode::OK);
            let reply: serde_json::Value =
                serde_json::from_str(&drain_resp.take_body_str()).unwrap();
            assert_eq!(reply["errors"], 0);
            let drained = reply["result"].as_u64().unwrap_or(0);
            cleared += drained;
            if drained == 0 && reply["pending"] == 0 {
                break;
            }
        }
        assert!(cleared >= 1, "expected queued intents to drain");
        assert!(storage::vanish_complete(&hash));

        let mut finish_req = request(Method::POST, "/admin/api/moderate", true);
        finish_req.set_body(serde_json::json!({"sha256": hash, "action": "DELETE"}).to_string());
        let mut finish_resp = crate::request_bindings::metered(finish_req);
        assert_eq!(finish_resp.get_status(), StatusCode::OK);
        let finish_body: serde_json::Value =
            serde_json::from_str(&finish_resp.take_body_str()).unwrap();
        assert_eq!(finish_body["physical_deleted"], true);
        return;
    }

    if mode == "bunny-retry-clears-on-target-error" {
        let hash = hash();
        let store = open_store().unwrap();
        let hint_key = format!("canonical-purge-priority:v1:{hash}");
        store.insert(&hint_key, "bunny-retry").unwrap();
        assert!(storage::invalidate_b2_cdn(std::slice::from_ref(&hash)).is_err());
        assert!(
            matches!(
                store.lookup(&hint_key),
                Err(fastly::kv_store::KVStoreError::ItemNotFound)
            ),
            "bunny-retry hint must clear even when bunny_delivery_purge_targets fails"
        );
        return;
    }

    if mode == "rotation-overflow" {
        let err = b2_cdn_purge::enqueue(&hash(), b2_cdn_purge::Phase::Single);
        assert!(err.is_err(), "third rotation exceeding 4 retained zones must fail closed");
        return;
    }

    if mode == "webhook-admin-moderate" {
        let hash = hash();
        let metadata = serde_json::from_value(serde_json::json!({
            "sha256": hash,
            "size": 9,
            "type": "video/mp4",
            "uploaded": "2026-01-01T00:00:00Z",
            "owner": "b".repeat(64),
            "status": "active"
        }))
        .unwrap();
        put_blob_metadata(&metadata).unwrap();
        let mut moderate = request(Method::POST, "/admin/moderate", false)
            .with_header("Authorization", "Bearer synthetic-webhook-token");
        moderate.set_body(serde_json::json!({"sha256": hash, "action": "BAN"}).to_string());
        let response = crate::request_bindings::metered(moderate);
        assert_eq!(response.get_status(), StatusCode::OK);
        assert_eq!(
            get_blob_metadata_uncached(&hash).unwrap().unwrap().status,
            BlobStatus::Banned
        );
        return;
    }

    if mode == "retained-after-removal" || mode == "zone-rotation" {
        assert!(b2_cdn_purge::configured());
        b2_cdn_purge::enqueue(&hash(), b2_cdn_purge::Phase::Single).unwrap();
        if mode == "zone-rotation" {
            let retained = open_store()
                .unwrap()
                .lookup("bunny-delivery-retained-zones:v1")
                .unwrap()
                .take_body()
                .into_string();
            assert_eq!(
                retained,
                "old.divine.video,old-cdn.b-cdn.net,media.divine.video,divine-media-cdn.b-cdn.net"
            );
        }
        let req = request(Method::POST, "/admin/api/b2-cdn-purge/drain?max=2", false)
            .with_header("Authorization", "Bearer synthetic-drain-token");
        let mut response = crate::request_bindings::metered(req);
        assert_eq!(response.get_status(), StatusCode::OK);
        let reply: serde_json::Value = serde_json::from_str(&response.take_body_str()).unwrap();
        assert_eq!(reply["result"], 1);
        assert_eq!(reply["errors"], 0);
        assert_eq!(reply["pending"], 0);
        return;
    }

    let hash = hash();
    let metadata = serde_json::from_value(serde_json::json!({
        "sha256": hash,
        "size": 9,
        "type": "video/mp4",
        "uploaded": "2026-01-01T00:00:00Z",
        "owner": "b".repeat(64),
        "status": "active"
    }))
    .unwrap();
    put_blob_metadata(&metadata).unwrap();

    let mut moderate = request(Method::POST, "/admin/api/moderate", true);
    moderate.set_body(serde_json::json!({"sha256": hash, "action": "BAN"}).to_string());
    assert_eq!(
        crate::request_bindings::metered(moderate).get_status(),
        StatusCode::BAD_GATEWAY
    );
    assert_eq!(
        get_blob_metadata_uncached(&hash).unwrap().unwrap().status,
        BlobStatus::Banned
    );
    assert_eq!(
        call(request(Method::GET, &format!("/{hash}"), false)).get_status(),
        StatusCode::NOT_FOUND
    );

    let store = open_store().unwrap();
    let retained = store
        .lookup("bunny-delivery-retained-zones:v1")
        .unwrap()
        .take_body()
        .into_string();
    assert_eq!(retained, "media.divine.video,divine-media-cdn.b-cdn.net");

    let queue = store
        .build_list()
        .prefix("b2-cdn-purge:v1:")
        .execute()
        .unwrap();
    assert_eq!(queue.keys().len(), 1);
    let key = &queue.keys()[0];
    let intent_state = || {
        let record: serde_json::Value =
            serde_json::from_str(&store.lookup(key).unwrap().take_body().into_string()).unwrap();
        record["state"].clone()
    };
    assert_eq!(intent_state(), "committed");

    // First drain still fails on one Bunny alias: intent must remain committed.
    let first_drain = request(Method::POST, "/admin/api/b2-cdn-purge/drain?max=2", false)
        .with_header("Authorization", "Bearer synthetic-drain-token");
    let mut first_resp = crate::request_bindings::metered(first_drain);
    assert_eq!(first_resp.get_status(), StatusCode::OK);
    let first_body: serde_json::Value =
        serde_json::from_str(&first_resp.take_body_str()).unwrap();
    assert_eq!(first_body["result"], 0);
    assert_eq!(first_body["errors"], 1);
    assert_eq!(first_body["pending"], 1);
    assert_eq!(intent_state(), "committed");

    // Second drain succeeds across both aliases and both rounds: intent clears.
    let second_drain = request(Method::POST, "/admin/api/b2-cdn-purge/drain?max=2", false)
        .with_header("Authorization", "Bearer synthetic-drain-token");
    let mut second_resp = crate::request_bindings::metered(second_drain);
    assert_eq!(second_resp.get_status(), StatusCode::OK);
    let second_body: serde_json::Value =
        serde_json::from_str(&second_resp.take_body_str()).unwrap();
    assert_eq!(second_body["result"], 1);
    assert_eq!(second_body["errors"], 0);
    assert_eq!(second_body["pending"], 0);
    assert!(matches!(
        store.lookup(key),
        Err(fastly::kv_store::KVStoreError::ItemNotFound)
    ));
    let archived_key = key.replacen("b2-cdn-purge:v1:", "b2-cdn-cleared:v1:", 1);
    let archived: serde_json::Value = serde_json::from_str(
        &store
            .lookup(&archived_key)
            .unwrap()
            .take_body()
            .into_string(),
    )
    .unwrap();
    assert_eq!(archived["state"], "cleared");
}
