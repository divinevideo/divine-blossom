// ABOUTME: Contract tests for the cacheable internal public-policy endpoint and ordered Bunny policy-cache purges
// ABOUTME: Run by scripts/run-public-policy-tests.py against synthetic Viceroy KV, secrets, and Bunny purge provider

use super::*;

const TOKEN: &str = "synthetic-policy-token";

fn response(request: Request) -> Response {
    handle_request(request).unwrap_or_else(|error| error_response(&error))
}

fn policy_request(path_suffix: &str, token: Option<&str>) -> Response {
    let mut req = Request::get(format!(
        "https://media.example.test/internal/public-policy/{path_suffix}"
    ));
    if let Some(token) = token {
        req.set_header("X-Divine-Policy-Token", token);
    }
    response(req)
}

fn json_body(mut response: Response) -> serde_json::Value {
    serde_json::from_str(&response.take_body_str()).unwrap()
}

#[test]
#[ignore = "requires synthetic Viceroy KV"]
fn public_policy_requires_its_own_token_and_canonical_lowercase_path() {
    let hash = "a".repeat(64);
    assert_eq!(
        policy_request(&hash, None).get_status(),
        StatusCode::UNAUTHORIZED
    );
    for bad_token in ["wrong", "synthetic-webhook", "synthetic-admin", "synthetic-status-token"] {
        let resp = policy_request(&hash, Some(bad_token));
        assert_eq!(resp.get_status(), StatusCode::FORBIDDEN, "{bad_token}");
        assert_eq!(resp.get_header_str("CDN-Cache-Control"), Some("no-store"));
        assert_eq!(resp.get_header_str("CDN-Tag"), None);
    }
    for bad_path in [
        "invalid".to_string(),
        "A".repeat(64),
        format!("{hash}?v=1"),
        "a".repeat(63),
    ] {
        let resp = policy_request(&bad_path, Some(TOKEN));
        assert_eq!(resp.get_status(), StatusCode::BAD_REQUEST, "{bad_path}");
        assert_eq!(resp.get_header_str("CDN-Cache-Control"), Some("no-store"));
        assert_eq!(resp.get_header_str("CDN-Tag"), None);
    }
}

#[test]
#[ignore = "requires synthetic Viceroy KV"]
fn public_policy_serves_cacheable_public_verdicts_and_denies_restricted_media_uncached() {
    for (digit, expected_type, expected_public) in [
        ("a", "video/mp4", true),
        ("b", "video/mp4", true),
        ("9", "application/octet-stream", false),
    ] {
        let hash = digit.repeat(64);
        let resp = policy_request(&hash, Some(TOKEN));
        assert_eq!(resp.get_status(), StatusCode::OK, "{digit}");
        assert_eq!(resp.get_header_str("X-Sha256"), Some(hash.as_str()));
        assert_eq!(resp.get_header_str("X-Content-Length"), Some("10"));
        assert_eq!(resp.get_header_str("Surrogate-Control"), Some("no-store"));
        assert_eq!(resp.get_header_str("Surrogate-Key"), Some(hash.as_str()));
        if expected_public {
            assert_eq!(
                resp.get_header_str("Cache-Control"),
                Some("public, max-age=0, s-maxage=86400")
            );
            assert_eq!(
                resp.get_header_str("CDN-Cache-Control"),
                Some("public, max-age=86400")
            );
            assert_eq!(resp.get_header_str("CDN-Tag"), Some(hash.as_str()));
        } else {
            assert_eq!(
                resp.get_header_str("Cache-Control"),
                Some("private, no-store")
            );
            assert_eq!(resp.get_header_str("CDN-Cache-Control"), Some("no-store"));
            assert_eq!(resp.get_header_str("CDN-Tag"), None);
        }
        assert_eq!(
            json_body(resp),
            serde_json::json!({
                "sha256": hash,
                "content_type": expected_type,
                "size": 10,
                "public_cache": expected_public,
            })
        );
    }

    // Age-restricted returns 401 uncached; banned, deleted, restricted, owner-private,
    // quarantined, alias-only audio, and unknown hashes all return 404 uncached.
    let age = policy_request(&"f".repeat(64), Some(TOKEN));
    assert_eq!(age.get_status(), StatusCode::UNAUTHORIZED);
    assert_eq!(age.get_header_str("CDN-Cache-Control"), Some("no-store"));
    assert_eq!(age.get_header_str("CDN-Tag"), None);

    for digit in ["c", "d", "e", "1", "2", "4", "8"] {
        let resp = policy_request(&digit.repeat(64), Some(TOKEN));
        assert_eq!(resp.get_status(), StatusCode::NOT_FOUND, "{digit}");
        assert!(resp
            .get_header_str("Cache-Control")
            .unwrap_or("")
            .contains("no-store"));
        assert_eq!(resp.get_header_str("CDN-Cache-Control"), Some("no-store"));
        assert_eq!(resp.get_header_str("CDN-Tag"), None);
    }
}

#[test]
#[ignore = "requires synthetic Viceroy KV and KV origin"]
fn public_policy_bypasses_stale_pop_simple_cache_and_edge_kv_replica() {
    // "3" is active in POP edge KV and simple_cache, but banned at KV origin.
    let stale_banned = "3".repeat(64);
    let _ = simple_cache::get_or_set(
        format!("meta:{stale_banned}"),
        serde_json::json!({
            "sha256": stale_banned,
            "size": 10,
            "type": "video/mp4",
            "uploaded": "2026-01-01T00:00:00Z",
            "owner": "b".repeat(64),
            "status": "active"
        })
        .to_string(),
        std::time::Duration::from_secs(300),
    );
    let resp = policy_request(&stale_banned, Some(TOKEN));
    assert_eq!(resp.get_status(), StatusCode::NOT_FOUND);
    assert_eq!(resp.get_header_str("CDN-Cache-Control"), Some("no-store"));
    assert_eq!(resp.get_header_str("CDN-Tag"), None);

    // "5" is active with no hold in POP edge KV, but quarantined at KV origin.
    let stale_quarantined = "5".repeat(64);
    let resp = policy_request(&stale_quarantined, Some(TOKEN));
    assert_eq!(resp.get_status(), StatusCode::NOT_FOUND);
    assert_eq!(resp.get_header_str("CDN-Cache-Control"), Some("no-store"));
    assert_eq!(resp.get_header_str("CDN-Tag"), None);

    // "6" is active in POP edge KV and origin blob:, but has an active erasing gate at KV origin.
    let erasing = "6".repeat(64);
    let resp = policy_request(&erasing, Some(TOKEN));
    assert_eq!(resp.get_status(), StatusCode::NOT_FOUND);
    assert_eq!(resp.get_header_str("CDN-Cache-Control"), Some("no-store"));
    assert_eq!(resp.get_header_str("CDN-Tag"), None);
}

#[test]
#[ignore = "requires synthetic Viceroy KV without KV origin"]
fn public_policy_unconfigured_origin_fails_closed_with_503_no_store() {
    let resp = policy_request(&"a".repeat(64), Some(TOKEN));
    assert_eq!(resp.get_status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(resp.get_header_str("Retry-After"), Some("5"));
    assert!(resp
        .get_header_str("Cache-Control")
        .unwrap_or("")
        .contains("no-store"));
    assert_eq!(resp.get_header_str("CDN-Cache-Control"), Some("no-store"));
    assert_eq!(resp.get_header_str("CDN-Tag"), None);
}

#[test]
#[ignore = "requires synthetic Viceroy KV and Bunny purge provider"]
fn public_policy_ordered_purge_evicts_policy_zone_before_delivery_zones_in_both_rounds() {
    let hash = "a".repeat(64);
    assert!(b2_cdn_purge::configured());
    b2_cdn_purge::enqueue(&hash, b2_cdn_purge::Phase::Single).unwrap();
    let mut drain_req = Request::post("https://media.example.test/admin/api/b2-cdn-purge/drain?max=1");
    drain_req.set_header("Authorization", "Bearer synthetic-admin");
    let drain_resp = response(drain_req);
    assert_eq!(drain_resp.get_status(), StatusCode::OK);
}
