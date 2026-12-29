// ABOUTME: Contract tests for the internal media status read used by AI processing pilots
// ABOUTME: Run by scripts/run-media-status-tests.py against synthetic Viceroy KV, origin and secrets

use super::*;

const TOKEN: &str = "synthetic-status-token";

fn response(request: Request) -> Response {
    handle_request(request).unwrap_or_else(|error| error_response(&error))
}

fn status_request(hash: &str, token: Option<&str>) -> Response {
    let mut req = Request::get(format!(
        "https://media.example.test/internal/media-status/{hash}"
    ));
    if let Some(token) = token {
        req.set_header("Authorization", format!("Bearer {token}"));
    }
    response(req)
}

fn body(mut response: Response) -> serde_json::Value {
    serde_json::from_str(&response.take_body_str()).unwrap()
}

#[test]
#[ignore = "requires synthetic Viceroy KV"]
fn media_status_accepts_only_its_own_token() {
    let hash = "a".repeat(64);
    assert_eq!(status_request(&hash, None).get_status(), StatusCode::UNAUTHORIZED);
    // Neither the moderation webhook secret nor the admin token grants status reads.
    for token in ["wrong", "synthetic-webhook", "synthetic-admin"] {
        assert_eq!(
            status_request(&hash, Some(token)).get_status(),
            StatusCode::FORBIDDEN,
            "{token}"
        );
    }
    assert_eq!(status_request(&hash, Some(TOKEN)).get_status(), StatusCode::OK);
}

#[test]
#[ignore = "requires synthetic Viceroy KV"]
fn media_status_rejects_invalid_hashes() {
    for hash in ["invalid", &"g".repeat(64), &"a".repeat(63)] {
        assert_eq!(
            status_request(hash, Some(TOKEN)).get_status(),
            StatusCode::BAD_REQUEST,
            "{hash}"
        );
    }
}

#[test]
#[ignore = "requires synthetic Viceroy KV"]
fn media_status_reports_every_origin_status_uncached() {
    for (digit, status) in [
        ("a", "active"),
        ("b", "pending"),
        ("c", "banned"),
        ("d", "deleted"),
        ("e", "restricted"),
        ("f", "age_restricted"),
    ] {
        let hash = digit.repeat(64);
        let response = status_request(&hash, Some(TOKEN));
        assert_eq!(response.get_status(), StatusCode::OK, "{status}");
        assert!(response
            .get_header_str("Cache-Control")
            .unwrap()
            .contains("no-store"));
        assert_eq!(response.get_header_str("Surrogate-Control"), Some("no-store"));
        assert_eq!(
            body(response),
            serde_json::json!({"sha256": hash, "status": status, "quarantined": false})
        );
    }
}

#[test]
#[ignore = "requires synthetic Viceroy KV"]
fn media_status_reports_active_quarantine_holds() {
    let hash = "1".repeat(64);
    assert_eq!(
        body(status_request(&hash, Some(TOKEN))),
        serde_json::json!({"sha256": hash, "status": "active", "quarantined": true})
    );
}

#[test]
#[ignore = "requires synthetic Viceroy KV"]
fn media_status_never_reports_owner_private_media_as_active() {
    let hash = "4".repeat(64);
    assert_eq!(
        body(status_request(&hash, Some(TOKEN))),
        serde_json::json!({"sha256": hash, "status": "restricted", "quarantined": false})
    );
}

#[test]
#[ignore = "requires synthetic Viceroy KV"]
fn media_status_reads_the_origin_not_stale_pop_metadata() {
    // The local POP copy still says active; the origin has since banned it.
    let hash = "3".repeat(64);
    put_blob_metadata(
        &serde_json::from_value(serde_json::json!({
            "sha256": hash, "size": 10, "type": "video/mp4",
            "uploaded": "2026-01-01T00:00:00Z", "owner": "b".repeat(64),
            "status": "active"
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(body(status_request(&hash, Some(TOKEN)))["status"], "banned");
}

#[test]
#[ignore = "requires synthetic Viceroy KV"]
fn media_status_unknown_media_is_not_found() {
    let response = status_request(&"2".repeat(64), Some(TOKEN));
    assert_eq!(response.get_status(), StatusCode::NOT_FOUND);
    assert!(response
        .get_header_str("Cache-Control")
        .unwrap()
        .contains("no-store"));
}

#[test]
#[ignore = "requires synthetic Viceroy KV without an origin"]
fn media_status_unconfigured_origin_cannot_answer() {
    let response = status_request(&"a".repeat(64), Some(TOKEN));
    assert_eq!(response.get_status(), StatusCode::SERVICE_UNAVAILABLE);
}
