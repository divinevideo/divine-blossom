//! `PUT /<sha256>/visibility` over HTTP, and what an owner-private blob hides.
use super::upload_routing_tests::{pubkey_of, signed_authorization_by};
use super::*;

const OWNER_KEY: [u8; 32] = [7; 32];
const STRANGER_KEY: [u8; 32] = [9; 32];

fn call(req: Request) -> Response {
    handle_request(req).unwrap_or_else(|error| error_response(&error))
}

fn seed(hash: &str, status: &str) {
    let owner = pubkey_of(&OWNER_KEY);
    let record = serde_json::json!({
        "sha256": hash, "size": 10, "type": "video/mp4", "status": status,
        "uploaded": "2026-01-01T00:00:00Z", "owner": owner,
        "transcode_status": "complete", "transcode_generation": 1,
        "transcript_status": "complete"
    });
    crate::metadata::open_store()
        .unwrap()
        .insert(&format!("blob:{hash}"), record.to_string())
        .unwrap();
    add_to_user_list(&owner, hash).unwrap();
}

fn put(hash: &str, authorization: Option<String>, body: &str) -> Response {
    let mut req = Request::put(format!("https://media.divine.video/{hash}/visibility"));
    if let Some(authorization) = authorization {
        req.set_header("Authorization", authorization);
    }
    req.set_body(body);
    call(req)
}

fn change(hash: &str, visibility: &str) -> Response {
    put(
        hash,
        Some(signed_authorization_by(
            &OWNER_KEY,
            "visibility",
            Some(hash),
        )),
        &serde_json::json!({ "visibility": visibility }).to_string(),
    )
}

fn assert_changed(hash: &str, visibility: &str) {
    let mut resp = change(hash, visibility);
    assert_eq!(
        resp.get_status(),
        StatusCode::OK,
        "{}",
        resp.take_body_str()
    );
    assert_eq!(
        resp.get_header_str("Access-Control-Allow-Origin"),
        Some("*")
    );
    let body: serde_json::Value = serde_json::from_str(&resp.take_body_str()).unwrap();
    assert_eq!(
        body,
        serde_json::json!({ "sha256": hash, "visibility": visibility })
    );
}

fn read(method: Method, path: &str, viewer: Option<(&[u8; 32], &str)>) -> Response {
    let mut req = Request::new(method, format!("https://media.divine.video{path}"));
    if let Some((key, hash)) = viewer {
        req.set_header(
            "Authorization",
            signed_authorization_by(key, "get", Some(hash)),
        );
    }
    crate::storage::with_uncached_storage_for_test(|| call(req))
}

fn listed(hash: &str, viewer: Option<&[u8; 32]>) -> bool {
    let owner = pubkey_of(&OWNER_KEY);
    let mut req = Request::get(format!("https://media.divine.video/list/{owner}"));
    if let Some(key) = viewer {
        req.set_header("Authorization", signed_authorization_by(key, "list", None));
    }
    let mut resp = call(req);
    assert_eq!(resp.get_status(), StatusCode::OK);
    let blobs: Vec<serde_json::Value> = serde_json::from_str(&resp.take_body_str()).unwrap();
    blobs.iter().any(|blob| blob["sha256"] == hash)
}

fn stored(hash: &str) -> BlobMetadata {
    crate::metadata::get_blob_metadata_uncached(hash)
        .unwrap()
        .unwrap()
}

#[test]
fn audited_authorization_cannot_be_replayed() {
    let event: crate::blossom::BlossomAuthEvent = serde_json::from_value(serde_json::json!({
        "id": "1".repeat(64), "pubkey": pubkey_of(&OWNER_KEY), "created_at": 1, "kind": 24242,
        "tags": [["t", "visibility"], ["x", "a".repeat(64)]], "content": "", "sig": "2".repeat(128)
    }))
    .unwrap();
    let audited = auth_event_without_signature(&event);
    assert!(!audited.contains(&event.sig));
    let audited: serde_json::Value = serde_json::from_str(&audited).unwrap();
    assert_eq!(audited["id"], event.id.as_str());
    assert_eq!(audited["pubkey"], event.pubkey.as_str());
    assert_eq!(audited["tags"][1][1], "a".repeat(64));
}

#[test]
fn owner_private_media_has_no_public_replica() {
    let hash = "a".repeat(64);
    let policy = |owner_private: bool| {
        let record = serde_json::json!({
            "sha256": hash, "size": 10, "type": "video/mp4", "status": "active",
            "uploaded": "2026-01-01T00:00:00Z", "owner": pubkey_of(&OWNER_KEY),
            "owner_private": owner_private
        });
        let origin = move |key: &str| {
            Ok(key
                .starts_with("blob:")
                .then(|| blossom_core::kv_origin::OriginEntry {
                    generation: 1,
                    body: record.to_string().into_bytes(),
                }))
        };
        crate::kv_origin::test_origin::with_lookup(Box::new(origin), || {
            crate::metadata::bunny_public_metadata(&hash)
        })
    };
    assert!(policy(false).is_ok());
    assert!(matches!(policy(true), Err(BlossomError::NotFound(_))));
}

#[test]
#[ignore = "loopback storage and purge fixtures; scripts/run-owner-visibility-tests.py"]
fn owner_visibility_hides_every_route_until_public_again() {
    let hash = "a".repeat(64);
    seed(&hash, "active");
    let served = [
        format!("/{hash}"),
        format!("/{hash}.mp4"),
        format!("/{hash}.jpg"),
        format!("/{hash}/720p.mp4"),
        format!("/{hash}/hls/stream_720p.mp4"),
        format!("/{hash}.hls"),
        format!("/{hash}/hls/master.m3u8"),
        format!("/{hash}.vtt"),
        format!("/{hash}/VTT"),
    ];
    let assert_public = || {
        for path in &served {
            let resp = read(Method::GET, path, None);
            assert_eq!(resp.get_status(), StatusCode::OK, "{path}");
            assert_ne!(
                resp.get_header_str("Surrogate-Control"),
                Some("no-store"),
                "{path}"
            );
        }
        assert!(listed(&hash, None));
    };
    assert_public();

    // Repeating a change is fine.
    assert_changed(&hash, "owner");
    assert_changed(&hash, "owner");
    let hidden = [
        format!("/{hash}/hls/stream_720p.ts"),
        format!("/{hash}/480p"),
        format!("/{hash}.audio.m4a"),
        format!("/{hash}/sound"),
    ];
    let assert_hidden = || {
        for path in served.iter().chain(&hidden) {
            for viewer in [None, Some((&STRANGER_KEY, hash.as_str()))] {
                for method in [Method::GET, Method::HEAD] {
                    assert_eq!(
                        read(method.clone(), path, viewer).get_status(),
                        StatusCode::NOT_FOUND,
                        "{method} {path} signed={}",
                        viewer.is_some()
                    );
                }
            }
        }
        assert_eq!(
            read(Method::GET, &format!("/v1/subtitles/by-hash/{hash}"), None).get_status(),
            StatusCode::NOT_FOUND
        );
        assert!(!listed(&hash, None));
        assert!(!listed(&hash, Some(&STRANGER_KEY)));
    };
    assert_hidden();

    // The CDN must never keep what only the owner may read.
    for path in &served {
        let resp = read(Method::GET, path, Some((&OWNER_KEY, &hash)));
        assert_eq!(resp.get_status(), StatusCode::OK, "{path}");
        assert_eq!(
            resp.get_header_str("Cache-Control"),
            Some("private, no-store"),
            "{path}"
        );
        assert_eq!(
            resp.get_header_str("Surrogate-Control"),
            Some("no-store"),
            "{path}"
        );
    }
    assert!(listed(&hash, Some(&OWNER_KEY)));

    let provenance = format!("/{hash}/provenance");
    for viewer in [None, Some((&STRANGER_KEY, hash.as_str()))] {
        assert_eq!(
            read(Method::GET, &provenance, viewer).get_status(),
            StatusCode::NOT_FOUND
        );
    }
    let own = read(Method::GET, &provenance, Some((&OWNER_KEY, &hash)));
    assert_eq!(own.get_status(), StatusCode::OK);
    assert_eq!(own.get_header_str("Surrogate-Control"), Some("no-store"));

    // An approval settles moderation, not the owner's choice. Neither does a
    // writer that still holds the record from before the change.
    update_blob_status(&hash, BlobStatus::Active).unwrap();
    let mut stale = stored(&hash);
    stale.owner_private = false;
    put_blob_metadata(&stale).unwrap();
    assert_hidden();

    assert_changed(&hash, "public");
    assert_public();
    let shown = read(Method::GET, &provenance, None);
    assert_eq!(shown.get_status(), StatusCode::OK);
    assert_eq!(
        shown.get_header_str("Surrogate-Key"),
        Some(hash.as_str()),
        "a later purge must reach the cached proof"
    );
}

#[test]
#[ignore = "loopback storage and purge fixtures; scripts/run-owner-visibility-tests.py"]
fn owner_visibility_public_keeps_the_moderation_decision() {
    for (digit, status, anonymous) in [
        ("b", BlobStatus::AgeRestricted, StatusCode::UNAUTHORIZED),
        ("c", BlobStatus::Restricted, StatusCode::NOT_FOUND),
    ] {
        let hash = digit.repeat(64);
        seed(&hash, status.as_api_str());
        let path = format!("/{hash}");
        assert_changed(&hash, "owner");
        // Not even the age gate may tell a stranger that the file exists.
        assert_eq!(
            read(Method::GET, &path, None).get_status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            read(Method::GET, &path, Some((&STRANGER_KEY, &hash))).get_status(),
            StatusCode::NOT_FOUND
        );
        assert_changed(&hash, "public");
        assert_eq!(stored(&hash).status, status);
        assert_eq!(read(Method::GET, &path, None).get_status(), anonymous);
    }
}

#[test]
#[ignore = "loopback storage and purge fixtures; scripts/run-owner-visibility-tests.py"]
fn owner_visibility_refuses_other_tokens_signers_and_blobs() {
    let hash = "d".repeat(64);
    let other = "e".repeat(64);
    let owner_body = r#"{"visibility":"owner"}"#;
    let sign = |key: &[u8; 32], action: &str, bound: Option<&str>| {
        Some(signed_authorization_by(key, action, bound))
    };
    seed(&hash, "active");

    for authorization in [
        None,
        sign(&OWNER_KEY, "upload", Some(&hash)),
        sign(&OWNER_KEY, "get", Some(&hash)),
        sign(&OWNER_KEY, "delete", Some(&hash)),
        sign(&OWNER_KEY, "visibility", None),
        sign(&OWNER_KEY, "visibility", Some(&other)),
    ] {
        assert_eq!(
            put(&hash, authorization, owner_body).get_status(),
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        put(
            &hash,
            sign(&STRANGER_KEY, "visibility", Some(&hash)),
            owner_body
        )
        .get_status(),
        StatusCode::FORBIDDEN
    );
    for body in ["", "{}", r#"{"visibility":"friends"}"#] {
        assert_eq!(
            put(&hash, sign(&OWNER_KEY, "visibility", Some(&hash)), body).get_status(),
            StatusCode::BAD_REQUEST,
            "{body}"
        );
    }
    assert_eq!(
        put(
            "not-a-hash",
            sign(&OWNER_KEY, "visibility", None),
            owner_body
        )
        .get_status(),
        StatusCode::BAD_REQUEST
    );

    // The same bytes back somebody else's post.
    add_to_blob_refs(&hash, &pubkey_of(&STRANGER_KEY)).unwrap();
    assert_eq!(change(&hash, "owner").get_status(), StatusCode::CONFLICT);
    assert!(!stored(&hash).owner_private);
    assert_changed(&hash, "public");

    let mut answers = vec![change(&other, "owner").take_body_str()];
    for status in ["banned", "deleted"] {
        seed(&other, status);
        let mut resp = change(&other, "owner");
        assert_eq!(resp.get_status(), StatusCode::NOT_FOUND, "{status}");
        answers.push(resp.take_body_str());
    }
    seed(&other, "active");
    let store = crate::metadata::open_store().unwrap();
    let hold = format!("quarantine:v1:{other}");
    store
        .insert(
            &hold,
            r#"{"version":1,"holds":{"review:synthetic":{"version":1,"active":true}}}"#,
        )
        .unwrap();
    let mut resp = change(&other, "owner");
    assert_eq!(resp.get_status(), StatusCode::NOT_FOUND);
    answers.push(resp.take_body_str());
    store.delete(&hold).unwrap();
    crate::metadata::put_tombstone(&other, "synthetic").unwrap();
    let mut resp = change(&other, "owner");
    assert_eq!(resp.get_status(), StatusCode::NOT_FOUND);
    answers.push(resp.take_body_str());
    // Every one of them answers like a file that was never here.
    assert!(answers.iter().all(|answer| *answer == answers[0]));
    assert!(!stored(&other).owner_private);
}

#[test]
#[ignore = "loopback storage and purge fixtures; scripts/run-owner-visibility-tests.py"]
fn owner_visibility_stays_private_when_eviction_fails() {
    // The fixture rejects the first eviction of this hash.
    let hash = "f".repeat(64);
    seed(&hash, "active");
    let failed = change(&hash, "owner");
    assert_eq!(failed.get_status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(failed.get_header_str("Retry-After"), Some("5"));
    assert!(stored(&hash).owner_private);
    assert_eq!(
        read(Method::GET, &format!("/{hash}"), None).get_status(),
        StatusCode::NOT_FOUND
    );
    assert_changed(&hash, "owner");
}

#[test]
#[ignore = "requires failing then recovering local purge backend"]
fn owner_visibility_cdn_failure_is_durable_and_retry_purges() {
    let hash = "a".repeat(64);
    seed(&hash, "active");
    assert_eq!(
        change(&hash, "owner").get_status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert!(stored(&hash).owner_private);
    let store = crate::metadata::open_store().unwrap();
    let pending = store.build_list().prefix("b2-cdn-purge").execute().unwrap();
    assert!(
        !pending.keys().is_empty(),
        "failed purge lost its durable retry"
    );
    // Nothing is left to store, but the eviction is still owed.
    assert_changed(&hash, "owner");
    assert_changed(&hash, "public");
}
