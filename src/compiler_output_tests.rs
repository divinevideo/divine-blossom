//! Finished compilations register like any upload, minus the automatic transcript.
//! Run by scripts/run-compiler-output-tests.py, which also checks which jobs
//! reached the transcoder.
use super::*;
use crate::upload_routing_tests::{pubkey_of, signed_authorization_by};
use base64::Engine;

/// Synthetic keys. The driver lists both compiler pubkeys in config.
const COMPILER: [u8; 32] = [11; 32];
const COMPILER_ROTATED: [u8; 32] = [12; 32];
const SOMEONE: [u8; 32] = [7; 32];
const AUDIO: &[u8] = b"synthetic audio";

fn response(request: Request) -> Response {
    crate::storage::with_uncached_storage_for_test(|| {
        handle_request(request).unwrap_or_else(|error| error_response(&error))
    })
}

fn complete(authorization: String, hash: &str) -> Response {
    response(
        Request::post("https://media.divine.video/upload/synthetic/complete")
            .with_header(header::AUTHORIZATION, authorization)
            .with_body(serde_json::json!({"sha256": hash}).to_string()),
    )
}

fn register(key: &[u8; 32], hash: &str) -> Response {
    complete(signed_authorization_by(key, "upload", Some(hash)), hash)
}

/// Small enough for the edge to store itself, without the upload service.
fn put_audio() -> Request {
    Request::put("https://media.divine.video/upload")
        .with_header(header::CONTENT_TYPE, "audio/mpeg")
        .with_header(header::CONTENT_LENGTH, AUDIO.len().to_string())
        .with_body(AUDIO)
}

fn init(key: &[u8; 32], hash: &str) -> Response {
    response(
        Request::post("https://media.divine.video/upload/init")
            .with_header(
                header::AUTHORIZATION,
                signed_authorization_by(key, "upload", Some(hash)),
            )
            .with_body(
                serde_json::json!({
                    "sha256": hash, "size": 64, "contentType": "video/mp4", "fileName": "out.mp4"
                })
                .to_string(),
            ),
    )
}

/// Store a video that someone uploaded before the test began.
fn store_earlier_upload(hash: &str, transcript_status: Option<&str>) {
    let earlier: BlobMetadata = serde_json::from_value(serde_json::json!({
        "sha256": hash, "size": 64, "type": "video/mp4",
        "uploaded": "2026-01-01T00:00:00Z", "owner": pubkey_of(&SOMEONE),
        "status": "active", "transcript_status": transcript_status
    }))
    .unwrap();
    put_blob_metadata(&earlier).unwrap();
}

/// The moderation service reads this URL for every video it scans.
fn transcript_status_code(hash: &str) -> StatusCode {
    let url = format!("https://media.divine.video/{hash}.vtt");
    let get = response(Request::get(&url)).get_status();
    assert_eq!(
        response(Request::head(&url)).get_status(),
        get,
        "HEAD {url}"
    );
    get
}

fn stored(hash: &str) -> BlobMetadata {
    get_blob_metadata_uncached(hash).unwrap().unwrap()
}

#[test]
#[ignore = "loopback fixtures; scripts/run-compiler-output-tests.py"]
fn compiler_output_registers_without_starting_jobs() {
    // One hash per aspect of the same render.
    for hash in ["1", "2", "3"].map(|digit| digit.repeat(64)) {
        let mut registered = register(&COMPILER, &hash);
        assert_eq!(registered.get_status(), StatusCode::OK);
        let descriptor: serde_json::Value =
            serde_json::from_str(&registered.take_body_str()).unwrap();
        let url = format!("https://media.divine.video/{hash}.mp4");
        assert_eq!(descriptor["url"], url);
        let mut served = response(Request::get(&url));
        assert_eq!(served.get_status(), StatusCode::OK);
        assert_eq!(served.take_body_str(), "synthetic video");

        assert_eq!(transcript_status_code(&hash), StatusCode::NOT_FOUND);
        let stored = stored(&hash);
        assert_eq!(stored.owner, pubkey_of(&COMPILER));
        assert_eq!(stored.transcript_status, None);
        assert_eq!(stored.transcode_status, Some(TranscodeStatus::Pending));
    }
}

#[test]
#[ignore = "loopback fixtures; scripts/run-compiler-output-tests.py"]
fn compiler_output_uploaded_again_by_the_compiler_starts_no_jobs() {
    let hash = "4".repeat(64);
    // The second key stands for the compiler after its signing key is rotated.
    for key in [COMPILER, COMPILER_ROTATED] {
        assert_eq!(register(&key, &hash).get_status(), StatusCode::OK);
        assert_eq!(init(&key, &hash).get_status(), StatusCode::CONFLICT);
    }
    assert_eq!(transcript_status_code(&hash), StatusCode::NOT_FOUND);
    assert_eq!(stored(&hash).transcript_status, None);
}

#[test]
#[ignore = "loopback fixtures; scripts/run-compiler-output-tests.py"]
fn compiler_output_exemption_leaves_ordinary_uploads_alone() {
    let hash = "5".repeat(64);
    assert_eq!(register(&SOMEONE, &hash).get_status(), StatusCode::OK);
    assert_eq!(
        stored(&hash).transcript_status,
        Some(TranscriptStatus::Processing)
    );
    assert_eq!(transcript_status_code(&hash), StatusCode::ACCEPTED);
}

#[test]
#[ignore = "loopback fixtures; scripts/run-compiler-output-tests.py"]
fn compiler_output_exemption_needs_the_compilers_signature() {
    let hash = "6".repeat(64);
    let signed = signed_authorization_by(&SOMEONE, "upload", Some(&hash));
    let engine = base64::engine::general_purpose::STANDARD;
    let mut event: serde_json::Value =
        serde_json::from_slice(&engine.decode(&signed["Nostr ".len()..]).unwrap()).unwrap();
    // Claim the compiler's pubkey and recompute the event ID, so that only the
    // signature is wrong.
    event["pubkey"] = pubkey_of(&COMPILER).into();
    let claimed = serde_json::json!([
        0,
        event["pubkey"],
        event["created_at"],
        event["kind"],
        event["tags"],
        event["content"]
    ]);
    event["id"] = hex::encode(Sha256::digest(claimed.to_string())).into();
    let forged = format!("Nostr {}", engine.encode(event.to_string()));
    let mut refused = complete(forged, &hash);
    assert_eq!(refused.get_status(), StatusCode::UNAUTHORIZED);
    assert!(refused.take_body_str().contains("signature"));
    assert!(get_blob_metadata_uncached(&hash).unwrap().is_none());
}

#[test]
#[ignore = "loopback fixtures; scripts/run-compiler-output-tests.py"]
fn compiler_output_uploaded_by_someone_else_gets_its_transcript() {
    // Someone downloads a compilation and uploads the same bytes themselves.
    // Storage already holds them, so init normally answers and nothing completes.
    for (digit, already_exists) in [("7", false), ("8", true)] {
        let hash = digit.repeat(64);
        assert_eq!(register(&COMPILER, &hash).get_status(), StatusCode::OK);
        if already_exists {
            assert_eq!(init(&SOMEONE, &hash).get_status(), StatusCode::CONFLICT);
        } else {
            assert_eq!(register(&SOMEONE, &hash).get_status(), StatusCode::OK);
        }
        assert_eq!(
            stored(&hash).transcript_status,
            Some(TranscriptStatus::Processing),
            "already_exists={already_exists}"
        );
        assert_eq!(transcript_status_code(&hash), StatusCode::ACCEPTED);
    }
}

#[test]
#[ignore = "loopback fixtures; scripts/run-compiler-output-tests.py"]
fn compiler_output_exemption_does_not_spread_to_media_uploaded_before() {
    // The bytes were someone's upload first, so their transcript stays available,
    // including on an older record that never had a transcript status.
    for (digit, transcript_status) in [("9", Some("pending")), ("c", None)] {
        let hash = digit.repeat(64);
        store_earlier_upload(&hash, transcript_status);
        assert_eq!(register(&COMPILER, &hash).get_status(), StatusCode::OK);
        assert_eq!(transcript_status_code(&hash), StatusCode::ACCEPTED);
    }
}

#[test]
#[ignore = "loopback fixtures; scripts/run-compiler-output-tests.py"]
fn compiler_output_check_at_init_starts_nothing_for_ordinary_media() {
    for (digit, transcript_status) in [("f", Some("pending")), ("0", None)] {
        let hash = digit.repeat(64);
        store_earlier_upload(&hash, transcript_status);
        let before = stored(&hash).transcript_status;
        assert_eq!(init(&SOMEONE, &hash).get_status(), StatusCode::CONFLICT);
        assert_eq!(stored(&hash).transcript_status, before);
    }
}

#[test]
#[ignore = "loopback fixtures; scripts/run-compiler-output-tests.py"]
fn direct_video_put_keeps_automatic_transcription_for_a_listed_signer() {
    // All direct video uploads go through the same upload service as resumable
    // completion. Only resumable completion registers compiler output.
    let body = b"direct video";
    let hash = hex::encode(Sha256::digest(body));
    let uploaded = response(
        Request::put("https://media.divine.video/upload")
            .with_header(header::CONTENT_TYPE, "video/mp4")
            .with_header(header::CONTENT_LENGTH, body.len().to_string())
            .with_header(
                header::AUTHORIZATION,
                signed_authorization_by(&COMPILER, "upload", Some(&hash)),
            )
            .with_body(body.as_slice()),
    );
    assert_eq!(uploaded.get_status(), StatusCode::CREATED);
    assert_eq!(
        stored(&hash).transcript_status,
        Some(TranscriptStatus::Processing)
    );
    assert_eq!(transcript_status_code(&hash), StatusCode::ACCEPTED);
}

#[test]
#[ignore = "loopback fixtures; scripts/run-compiler-output-tests.py"]
fn compiler_output_exemption_covers_only_the_signed_hash() {
    // The compiler's authorization names one file. Other bytes stored under it
    // follow the ordinary rules on every route.
    let authorization = signed_authorization_by(&COMPILER, "upload", Some(&"1".repeat(64)));
    let completed = "a".repeat(64);
    let put = hex::encode(Sha256::digest(AUDIO));
    for (hash, request) in [
        (
            completed.as_str(),
            // The upload service answers this session with a hash the edge was not told.
            Request::post(format!(
                "https://media.divine.video/upload/{completed}/complete"
            )),
        ),
        (put.as_str(), put_audio()),
    ] {
        let status =
            response(request.with_header(header::AUTHORIZATION, &authorization)).get_status();
        assert!(status.is_success(), "{hash}: {status}");
        assert_eq!(
            stored(hash).transcript_status,
            Some(TranscriptStatus::Processing),
            "{hash}"
        );
        assert_eq!(transcript_status_code(hash), StatusCode::ACCEPTED);
    }
}

#[test]
#[ignore = "loopback fixtures; scripts/run-compiler-output-tests.py"]
fn unreachable_transcoder_does_not_leave_someone_elses_upload_exempt() {
    // The driver runs this one without a transcoder, so the job cannot start at
    // upload time. The next transcript request must be able to start it instead.
    let put = hex::encode(Sha256::digest(AUDIO));
    let by_someone = |hash: &str| signed_authorization_by(&SOMEONE, "upload", Some(hash));
    for (route, hash) in [
        ("complete", "d".repeat(64)),
        ("init", "e".repeat(64)),
        ("put", put),
    ] {
        assert_eq!(register(&COMPILER, &hash).get_status(), StatusCode::OK);
        assert_eq!(transcript_status_code(&hash), StatusCode::NOT_FOUND);
        let (answer, expected) = match route {
            "complete" => (register(&SOMEONE, &hash), StatusCode::OK),
            "init" => (init(&SOMEONE, &hash), StatusCode::CONFLICT),
            _ => (
                response(put_audio().with_header(header::AUTHORIZATION, by_someone(&hash))),
                StatusCode::OK,
            ),
        };
        assert_eq!(answer.get_status(), expected, "{route}");
        assert_eq!(
            stored(&hash).transcript_status,
            Some(TranscriptStatus::Pending),
            "{route}"
        );
        assert_eq!(transcript_status_code(&hash), StatusCode::ACCEPTED);
    }
}
