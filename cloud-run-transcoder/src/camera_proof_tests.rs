use super::*;
use crate::object_storage::tests::Origin;
use axum::{body::Body, http::header, routing::get};
use bytes::Bytes;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, sync::atomic::AtomicUsize, sync::atomic::Ordering};
use tokio::sync::mpsc;
use tower::ServiceExt;

const CAPTURE: &str = "http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture";
const PEM: &str = "-----BEGIN CERTIFICATE-----\nQQ==\n-----END CERTIFICATE-----\n";
const ROTATED_PEM: &str = "-----BEGIN CERTIFICATE-----\nQg==\n-----END CERTIFICATE-----\n";

/// Serves a trust-anchor bundle that a test can swap or take away.
struct AnchorServer {
    url: String,
    bundle: Arc<Mutex<Option<String>>>,
    requests: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for AnchorServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl AnchorServer {
    async fn start(bundle: &str) -> Self {
        let bundle = Arc::new(Mutex::new(Some(bundle.to_string())));
        let requests = Arc::new(AtomicUsize::new(0));
        let (served, counted) = (bundle.clone(), requests.clone());
        let app: Router = Router::new().route(
            "/anchors.pem",
            get(move || {
                counted.fetch_add(1, Ordering::SeqCst);
                let bundle = served.lock().unwrap().clone();
                async move { bundle.ok_or(StatusCode::BAD_GATEWAY) }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/anchors.pem", listener.local_addr().unwrap());
        let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self {
            url,
            bundle,
            requests,
            task,
        }
    }

    fn serve(&self, bundle: Option<&str>) {
        *self.bundle.lock().unwrap() = bundle.map(str::to_string);
    }

    fn requests(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }
}

/// A checker on loopback storage and anchors, with the synthetic reader.
struct Lab {
    origin: Origin,
    anchors: AnchorServer,
    checker: Checker,
}

impl Lab {
    async fn new() -> Self {
        let anchors = AnchorServer::start(PEM).await;
        let mut checker = Checker::new(&anchors.url);
        checker.tool =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/synthetic-c2pa-reader.sh");
        checker.retry_delay = Duration::from_millis(1);
        checker.reader_timeout = Duration::from_secs(20);
        Self {
            origin: Origin::start().await,
            anchors,
            checker,
        }
    }

    /// Stores an original and returns its request, declared as `declared`.
    async fn store(&self, bytes: impl Into<Bytes>, declared: &str) -> CheckRequest {
        let bytes = bytes.into();
        let hash = hex::encode(Sha256::digest(&bytes));
        self.origin
            .store()
            .put_verified(&hash, bytes, declared, HashMap::new(), None)
            .await
            .unwrap();
        CheckRequest {
            hash,
            declared_type: Some(declared.to_string()),
            upload_route: Some(UploadRoute::DirectPut),
            claimed_unverified_proof_headers: None,
        }
    }

    async fn check(&self, request: &CheckRequest) -> Option<Finding> {
        self.checker.check(&self.origin.store(), request).await
    }

    /// Checks a video for which the reader runs `plan`.
    async fn check_video(&self, plan: &str) -> Finding {
        let request = self.store(video(plan), "video/mp4").await;
        self.check(&request)
            .await
            .expect("a video is always judged")
    }

    /// Accepts a request as the route does and waits for its log line.
    async fn log(self: &Arc<Self>, request: CheckRequest) -> (StatusCode, Option<Value>) {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let checker = Arc::new(Checker {
            tool: self.checker.tool.clone(),
            ..Checker::new(&self.anchors.url)
        });
        let response = accept(self.origin.store(), checker, request, move |line| {
            tx.send(line).unwrap()
        });
        let line = rx.recv().await;
        (
            response.status(),
            line.map(|line| serde_json::from_str(&line).unwrap()),
        )
    }
}

/// The first box of an MP4, then instructions for the synthetic reader.
fn video(plan: &str) -> Vec<u8> {
    let mut bytes = b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom\n#reader\n".to_vec();
    bytes.extend_from_slice(plan.as_bytes());
    bytes
}

/// A plan that prints a report for a recording from one camera.
fn report(state: &str, source: &str, failures: &[&str]) -> String {
    let failures: Vec<_> = failures.iter().map(|code| json!({"code": code})).collect();
    let trusted = if state == "Trusted" {
        json!([{"code": "signingCredential.trusted",
                "url": "self#jumbf=/c2pa/urn:c2pa:one/c2pa.signature"}])
    } else {
        json!([])
    };
    let report = json!({
        "active_manifest": "urn:c2pa:one",
        "validation_state": state,
        "validation_results": {"activeManifest": {"success": trusted, "failure": failures}},
        "manifests": {"urn:c2pa:one": {
            "signature_info": {"issuer": "Synthetic Signer"},
            "assertions": [{"label": "c2pa.actions.v2", "data": {"actions": [
                {"action": "c2pa.created", "digitalSourceType": source}
            ]}}],
        }},
    });
    format!("cat <<'REPORT'\n{report}\nREPORT\n")
}

fn refusal(message: &str) -> String {
    format!("echo 'Error: {message}' >&2; exit 1")
}

fn judged(finding: &Finding) -> (Outcome, Option<&'static str>) {
    (finding.outcome, finding.reason)
}

fn unavailable(reason: &'static str) -> (Outcome, Option<&'static str>) {
    (Outcome::Unavailable, Some(reason))
}

#[tokio::test]
async fn each_reader_answer_gets_its_own_outcome() {
    let lab = Lab::new().await;
    for (plan, expected) in [
        (report("Trusted", CAPTURE, &[]), Outcome::Verified),
        (
            report("Trusted", "http://synthetic/screenCapture", &[]),
            Outcome::NotCameraCapture,
        ),
        (
            report("Valid", CAPTURE, &["signingCredential.untrusted"]),
            Outcome::UntrustedSigner,
        ),
        (
            report("Invalid", CAPTURE, &["assertion.bmffHash.mismatch"]),
            Outcome::Invalid,
        ),
        (refusal("No claim found"), Outcome::NoCredentials),
    ] {
        let finding = lab.check_video(&plan).await;
        assert_eq!(judged(&finding), (expected, None), "{plan}");
        assert_eq!(finding.container, Some(Container::Mp4));
        assert_eq!(finding.size, Some(video(&plan).len() as u64));
        let expected_signer = match expected {
            Outcome::Verified | Outcome::NotCameraCapture => Some(SignerCategory::Trusted),
            Outcome::UntrustedSigner | Outcome::Invalid => Some(SignerCategory::Untrusted),
            Outcome::NoCredentials | Outcome::Unavailable => None,
        };
        assert_eq!(finding.signer, expected_signer);
        assert_eq!(
            finding.signer_trusted,
            matches!(expected, Outcome::Verified | Outcome::NotCameraCapture)
        );
    }
}

#[tokio::test]
async fn a_reader_that_cannot_judge_is_unavailable_and_never_unsigned() {
    let mut lab = Lab::new().await;
    for (plan, reason) in [
        (refusal("Unsupported file type"), "unsupported_format"),
        (refusal("failed to fill whole buffer"), "file_unreadable"),
        (refusal("Could not configure c2pa-rs"), "reader_failed"),
        (
            refusal("must fetch remote manifests from url"),
            "remote_manifest",
        ),
        ("echo not json".to_string(), "report_unreadable"),
        ("echo '{}'".to_string(), "report_unreadable"),
        ("exit 0".to_string(), "report_unreadable"),
        ("exit 101".to_string(), "reader_failed"),
        ("kill -9 $$".to_string(), "reader_failed"),
        // More output than is kept must neither block the reader nor count.
        ("head -c 17000000 /dev/zero".to_string(), "reader_failed"),
    ] {
        let finding = lab.check_video(&plan).await;
        assert_eq!(judged(&finding), unavailable(reason), "{plan}");
    }
    lab.checker.reader_timeout = Duration::from_millis(200);
    let finding = lab.check_video("exec sleep 30").await;
    assert_eq!(judged(&finding), unavailable("reader_timeout"));
    lab.checker.tool = "/nonexistent/synthetic-reader".into();
    let finding = lab.check_video("exit 0").await;
    assert_eq!(judged(&finding), unavailable("reader_failed"));
}

#[tokio::test]
async fn a_broken_manifest_is_invalid_only_when_the_file_holds_one() {
    let lab = Lab::new().await;
    let mut with_manifest = b"\x00\x00\x00\x10ftypmp42\x00\x00\x00\x00".to_vec();
    let plan = format!("\n#reader\n{}", refusal("invalid JUMBF header"));
    with_manifest.extend_from_slice(&(24 + plan.len() as u32).to_be_bytes());
    with_manifest.extend_from_slice(b"uuid");
    with_manifest.extend_from_slice(&[
        0xd8, 0xfe, 0xc3, 0xd6, 0x1b, 0x0e, 0x48, 0x3c, 0x92, 0x97, 0x58, 0x28, 0x87, 0x7e, 0xc4,
        0x81,
    ]);
    with_manifest.extend_from_slice(plan.as_bytes());
    let request = lab.store(with_manifest, "video/mp4").await;
    let finding = lab.check(&request).await.unwrap();
    assert_eq!(judged(&finding), (Outcome::Invalid, None));

    let finding = lab.check_video(&refusal("invalid JUMBF header")).await;
    assert_eq!(judged(&finding), unavailable("file_unreadable"));
}

#[tokio::test]
async fn storage_trouble_is_unavailable_and_retried() {
    let mut lab = Lab::new().await;
    let request = lab
        .store(video(&report("Trusted", CAPTURE, &[])), "video/mp4")
        .await;

    let missing = CheckRequest {
        hash: "f".repeat(64),
        ..request.clone()
    };
    let finding = lab.check(&missing).await.unwrap();
    assert_eq!(judged(&finding), unavailable("original_missing"));

    lab.origin.objects.lock().await.fail = Some(StatusCode::FORBIDDEN);
    let finding = lab.check(&request).await.unwrap();
    assert_eq!(judged(&finding), unavailable("storage_unavailable"));
    lab.origin.objects.lock().await.fail = None;

    // The bytes that arrive are not the bytes the hash names.
    {
        let mut objects = lab.origin.objects.lock().await;
        objects.corrupt = true;
        objects.requests.clear();
    }
    let finding = lab.check(&request).await.unwrap();
    assert_eq!(judged(&finding), unavailable("download_failed"));
    {
        let mut objects = lab.origin.objects.lock().await;
        objects.corrupt = false;
        let reads = objects
            .requests
            .iter()
            .filter(|(method, ..)| method == "GET");
        // One look at the first bytes, then every download attempt.
        assert_eq!(reads.count(), 1 + STORAGE_ATTEMPTS as usize);
    }

    lab.checker.max_video_bytes = 10;
    let finding = lab.check(&request).await.unwrap();
    assert_eq!(judged(&finding), unavailable("too_large"));
    assert!(finding.size.unwrap() > 10);

    lab.checker.max_video_bytes = MAX_VIDEO_BYTES;
    let finding = lab.check(&request).await.unwrap();
    assert_eq!(judged(&finding), (Outcome::Verified, None));
}

#[tokio::test]
async fn content_decides_what_is_a_video() {
    let lab = Lab::new().await;
    let plan = refusal("No claim found");
    for declared in ["application/octet-stream", "image/jpeg", "video/mp4"] {
        let request = lab.store(video(&plan), declared).await;
        let finding = lab.check(&request).await.expect(declared);
        assert_eq!(
            judged(&finding),
            (Outcome::NoCredentials, None),
            "{declared}"
        );
        assert_eq!(finding.container, Some(Container::Mp4));
    }
    // Declared as a video, but in no container this build knows.
    let odd = format!("synthetic\n#reader\n{}", refusal("Unsupported file type"));
    let request = lab.store(odd, "video/x-synthetic").await;
    let finding = lab.check(&request).await.unwrap();
    assert_eq!(judged(&finding), unavailable("unsupported_format"));
    assert_eq!(finding.container, None);

    for (bytes, declared) in [
        (&b"\xff\xd8\xff\xe0 synthetic photo"[..], "image/jpeg"),
        (
            &b"\x00\x00\x00\x18ftypheic\x00\x00\x00\x00"[..],
            "image/heic",
        ),
        (
            &b"\x00\x00\x00\x18ftypM4A \x00\x00\x00\x00"[..],
            "audio/mp4",
        ),
        (&b"synthetic text"[..], "application/octet-stream"),
        (&b"x"[..], "application/octet-stream"),
    ] {
        let request = lab.store(bytes, declared).await;
        assert_eq!(lab.check(&request).await, None, "{declared}");
    }
}

#[test]
fn containers_are_recognised_by_their_first_bytes() {
    let mut transport_stream = vec![0u8; 376];
    transport_stream[0] = 0x47;
    transport_stream[188] = 0x47;
    // EBML headers with DocType (`0x42 0x82`), matching FFmpeg's WebM and Matroska layouts.
    let webm_header =
        b"\x1a\x45\xdf\xa3\x9f\x42\x86\x81\x01\x42\xf7\x81\x01\x42\xf2\x81\x04\x42\xf3\x81\x08\x42\x82\x84webm\x42\x87\x81\x02\x42\x85\x81\x02";
    let webm_nul_padded = b"\x1a\x45\xdf\xa3\x88\x42\x82\x85webm\x00";
    let webm_indefinite = b"\x1a\x45\xdf\xa3\xff\x42\x82\x84webm";
    let matroska_header =
        b"\x1a\x45\xdf\xa3\x01\x00\x00\x00\x00\x00\x00\x23\x42\x86\x81\x01\x42\xf7\x81\x01\x42\xf2\x81\x04\x42\xf3\x81\x08\x42\x82\x88matroska\x42\x87\x81\x04\x42\x85\x81\x02";
    let unknown_ebml = b"\x1a\x45\xdf\xa3\x88\x42\x82\x85other";
    let malformed_ebml = b"\x1a\x45\xdf\xa3\x00\x42\x82\x84webm";
    for (head, expected) in [
        (&b"\x00\x00\x00\x18ftypisom"[..], Some(Container::Mp4)),
        (&b"\x00\x00\x00\x14ftypqt  "[..], Some(Container::Mov)),
        (&b"\x00\x00\x00\x08wide\x00\x00"[..], Some(Container::Mov)),
        (&webm_header[..], Some(Container::Webm)),
        (&webm_nul_padded[..], Some(Container::Webm)),
        (&webm_indefinite[..], Some(Container::Webm)),
        (&matroska_header[..], Some(Container::Matroska)),
        (&unknown_ebml[..], Some(Container::Ebml)),
        (&malformed_ebml[..], Some(Container::Ebml)),
        (&b"\x1a\x45\xdf\xa3\x01"[..], Some(Container::Ebml)),
        (&b"\x1a\x45\xdf\xa3"[..], Some(Container::Ebml)),
        (&b"RIFF\x00\x00\x00\x00AVI "[..], Some(Container::Avi)),
        (&b"RIFF\x00\x00\x00\x00WAVE"[..], None),
        (&b"FLV\x01\x05"[..], Some(Container::Flv)),
        (&b"\x00\x00\x01\xba\x44"[..], Some(Container::MpegPs)),
        (&transport_stream[..], Some(Container::MpegTs)),
        (&transport_stream[..188], None),
        (&b"\x00\x00\x00\x18ftypavif"[..], None),
        (&b"\x89PNG\r\n\x1a\n"[..], None),
        (&b""[..], None),
    ] {
        assert_eq!(Container::sniff(head), expected, "{head:?}");
    }
    assert_eq!(Container::Webm.name(), "webm");
    assert_eq!(Container::Webm.extension(), "webm");
    assert_eq!(Container::Matroska.name(), "matroska");
    assert_eq!(Container::Matroska.extension(), "mkv");
    assert_eq!(Container::Ebml.name(), "ebml");
    assert_eq!(Container::Ebml.extension(), "ebml");
}

#[tokio::test]
async fn the_reader_runs_offline_and_without_service_settings() {
    let lab = Lab::new().await;
    // Cargo sets CARGO_MANIFEST_DIR for this process, so an inherited
    // environment would reach the reader.
    let plan = format!(
        "[ -z \"$CARGO_MANIFEST_DIR\" ] || exit 3\n{}",
        report("Trusted", CAPTURE, &[])
    );
    assert_eq!(lab.check_video(&plan).await.outcome, Outcome::Verified);

    let settings: Value = serde_json::from_str(&reader_settings(PEM)).unwrap();
    assert_eq!(settings["core"]["allowed_network_hosts"], json!([]));
    assert_eq!(
        settings["verify"],
        json!({
            "verify_after_reading": true, "verify_trust": true,
            "verify_timestamp_trust": false, "ocsp_fetch": false,
            "remote_manifest_fetch": false,
        })
    );
    assert_eq!(settings["trust"]["trust_anchors"], PEM);
    assert_eq!(settings["trust"]["allowed_list"], PEM);
}

/// Trusts the video only once the reader is given the rotated anchors.
fn plan_for_rotated_anchors() -> String {
    format!(
        "if grep -q 'Qg==' \"$settings\"; then\n{}else\n{}fi\n",
        report("Trusted", CAPTURE, &[]),
        report("Valid", CAPTURE, &["signingCredential.untrusted"])
    )
}

#[tokio::test]
async fn a_key_rotation_does_not_turn_our_signer_into_someone_else() {
    let mut lab = Lab::new().await;
    lab.checker.anchors.min_gap = Duration::ZERO;
    lab.check_video(&refusal("No claim found")).await;
    assert_eq!(lab.anchors.requests(), 1);
    lab.anchors.serve(Some(ROTATED_PEM));
    let finding = lab.check_video(&plan_for_rotated_anchors()).await;
    assert_eq!(judged(&finding), (Outcome::Verified, None));
    assert_eq!(lab.anchors.requests(), 2);
}

#[tokio::test]
async fn an_untrusted_signer_is_only_recorded_against_current_anchors() {
    let mut lab = Lab::new().await;
    lab.checker.anchors.min_gap = Duration::ZERO;
    lab.check_video(&refusal("No claim found")).await;
    lab.anchors.serve(None);
    // Cached anchors still settle everything but a foreign signer.
    let finding = lab.check_video(&report("Trusted", CAPTURE, &[])).await;
    assert_eq!(judged(&finding), (Outcome::Verified, None));
    let finding = lab.check_video(&plan_for_rotated_anchors()).await;
    assert_eq!(judged(&finding), unavailable("trust_anchors_unavailable"));
}

#[tokio::test]
async fn missing_anchors_make_every_video_unavailable() {
    let lab = Lab::new().await;
    for bundle in [
        None,
        Some("no certificate here"),
        Some(&*"x".repeat(70_000)),
    ] {
        let anchors = TrustAnchors::new(&lab.anchors.url);
        lab.anchors.serve(bundle);
        assert!(anchors.load(false).await.is_none());
    }
    lab.anchors.serve(None);
    let finding = lab.check_video(&report("Trusted", CAPTURE, &[])).await;
    assert_eq!(judged(&finding), unavailable("trust_anchors_unavailable"));
}

#[tokio::test]
async fn anchors_are_cached_and_requested_sparingly() {
    let server = AnchorServer::start(PEM).await;
    let mut anchors = TrustAnchors::new(&server.url);
    assert!(anchors.load(false).await.unwrap().fresh);
    // A forced load right after a request does not ask again.
    assert!(anchors.load(true).await.unwrap().fresh);
    assert_eq!(server.requests(), 1);

    anchors.min_gap = Duration::ZERO;
    assert!(!anchors.load(false).await.unwrap().fresh);
    assert_eq!(server.requests(), 1);
    anchors.refresh_after = Duration::ZERO;
    server.serve(None);
    assert!(!anchors.load(false).await.unwrap().fresh);
    assert_eq!(server.requests(), 2);
    anchors.max_stale = Duration::ZERO;
    assert!(anchors.load(false).await.is_none());

    // A failed request also starts the pause.
    anchors.min_gap = Duration::from_secs(60);
    assert!(anchors.load(false).await.is_none());
    assert_eq!(server.requests(), 3);
}

#[test]
fn only_certificates_are_kept_from_a_bundle() {
    let bundle =
        format!("# Synthetic Root\n{PEM}# Another\n{ROTATED_PEM}-----BEGIN CERTIFICATE-----");
    assert_eq!(
        certificates_only(&bundle).unwrap(),
        format!("{PEM}{ROTATED_PEM}")
    );
    assert_eq!(certificates_only("nothing"), None);
}

#[tokio::test]
async fn the_log_line_names_the_file_and_nothing_about_the_uploader() {
    let lab = Arc::new(Lab::new().await);
    let plan = report("Valid", CAPTURE, &["signingCredential.untrusted"]);
    let mut request = lab.store(video(&plan), "application/octet-stream").await;
    request.upload_route = Some(UploadRoute::ResumableComplete);
    let claimed = json!({
        "c2pa": true, "signature": true, "public_key": true,
        "attestation": false, "manifest": false,
    });
    request.claimed_unverified_proof_headers = serde_json::from_value(claimed.clone()).unwrap();
    let hash = request.hash.clone();
    let (status, line) = lab.log(request).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let mut line = line.unwrap();
    assert!(line["duration_ms"].take().is_u64());
    assert_eq!(
        line,
        json!({
            "severity": "INFO",
            "event": "camera_proof_check",
            "schema_version": 1,
            "sha256": hash,
            "outcome": "untrusted_signer",
            "reason": null,
            "signer": "untrusted",
            "signer_trusted": false,
            "size": video(&plan).len(),
            "declared_type": "application/octet-stream",
            "container": "mp4",
            "upload_route": "resumable_complete",
            "claimed_unverified_proof_headers": claimed,
            "duration_ms": null,
        })
    );
}

#[test]
fn log_line_normalizes_media_type_and_omits_free_form_names_and_emails() {
    assert_eq!(
        normalize_media_type("VIDEO/MP4; codecs=\"avc1.42E01E\"; name=\"alice@example.com\"")
            .as_deref(),
        Some("video/mp4")
    );
    assert_eq!(
        normalize_media_type("  application/vnd.apple.mpegurl ; charset=utf-8 ").as_deref(),
        Some("application/vnd.apple.mpegurl")
    );
    for invalid in [
        "",
        "video/",
        "/mp4",
        "alice@example.com",
        "video/alice@example.com",
        "video/mp4/extra",
        "video/mp4 bad",
        &format!("video/{}", "a".repeat(MAX_DECLARED_TYPE_CHARS)),
    ] {
        assert_eq!(normalize_media_type(invalid), None, "{invalid:?}");
    }
    assert!(is_video_type("VIDEO/MP4; name=\"alice@example.com\""));
    assert!(!is_video_type("video/alice@example.com"));

    let request = CheckRequest {
        hash: "a".repeat(64),
        declared_type: Some("VIDEO/MP4; name=\"carol@example.com\"".to_string()),
        upload_route: Some(UploadRoute::DirectPut),
        claimed_unverified_proof_headers: None,
    };
    let finding = Finding {
        signer: Some(SignerCategory::Untrusted),
        stored_type: Some("video/quicktime; name=\"dave@example.com\"".to_string()),
        container: Some(Container::Matroska),
        ..Finding::new(Outcome::UntrustedSigner)
    };
    let raw = log_line(&request, &finding, Instant::now());
    assert!(!raw.contains('@'), "{raw}");
    assert!(!raw.contains("carol"), "{raw}");
    assert!(!raw.contains("dave"), "{raw}");
    let parsed: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(parsed["signer"], "untrusted");
    assert_eq!(parsed["declared_type"], "video/mp4");
    assert_eq!(parsed["container"], "matroska");

    // Malformed client type falls back to the normalized stored type.
    let bad_declared = CheckRequest {
        declared_type: Some("carol@example.com".to_string()),
        ..request.clone()
    };
    let parsed: Value =
        serde_json::from_str(&log_line(&bad_declared, &finding, Instant::now())).unwrap();
    assert_eq!(parsed["declared_type"], "video/quicktime");

    // When neither type is a valid token pair, declared_type is null.
    let bad_stored = Finding {
        stored_type: Some("dave@example.com".to_string()),
        ..finding
    };
    let parsed: Value =
        serde_json::from_str(&log_line(&bad_declared, &bad_stored, Instant::now())).unwrap();
    assert_eq!(parsed["declared_type"], Value::Null);
}

#[tokio::test]
#[ignore = "requires ffmpeg and ffprobe"]
async fn audio_only_mp4_is_skipped_even_when_declared_video_and_ebml_containers_distinguished() {
    let dir = tempfile::tempdir().unwrap();
    let run = |script: &str| {
        let output = std::process::Command::new("sh")
            .args(["-c", script])
            .current_dir(dir.path())
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{script}\n{stderr}");
    };
    run("ffmpeg -v error -f lavfi -i sine -t 1 -c:a aac -brand isom sound.mp4 && \
         ffmpeg -v error -f lavfi -i testsrc=size=64x64:rate=5 -t 1 -c:v libvpx clip.webm && \
         ffmpeg -v error -f lavfi -i testsrc=size=64x64:rate=5 -t 1 -c:v mpeg4 clip.mkv");

    let lab = Lab::new().await;
    let sound = std::fs::read(dir.path().join("sound.mp4")).unwrap();
    for declared in ["application/octet-stream", "video/mp4"] {
        let request = lab.store(sound.clone(), declared).await;
        assert_eq!(lab.check(&request).await, None, "{declared}");
    }

    let webm = std::fs::read(dir.path().join("clip.webm")).unwrap();
    let mkv = std::fs::read(dir.path().join("clip.mkv")).unwrap();
    assert_eq!(Container::sniff(&webm), Some(Container::Webm));
    assert_eq!(Container::sniff(&mkv), Some(Container::Matroska));
}

#[tokio::test]
async fn a_file_that_is_no_video_leaves_no_line() {
    let lab = Arc::new(Lab::new().await);
    let request = lab
        .store(&b"\xff\xd8\xff synthetic photo"[..], "image/jpeg")
        .await;
    assert_eq!(lab.log(request).await, (StatusCode::ACCEPTED, None));
}

#[tokio::test]
async fn the_answer_does_not_wait_and_one_hash_runs_once() {
    let lab = Lab::new().await;
    let request = lab.store(video("exec sleep 30"), "video/mp4").await;
    let checker = Arc::new(Checker {
        max_backlog: 1,
        ..lab.checker
    });
    let (tx, mut rx) = mpsc::unbounded_channel();
    let send = |request: CheckRequest| {
        let tx = tx.clone();
        let emit = move |line: String| tx.send(line).unwrap();
        accept(lab.origin.store(), checker.clone(), request, emit).status()
    };
    // `accept` is not async: the answer exists before the reader has started.
    assert_eq!(send(request.clone()), StatusCode::ACCEPTED);
    assert_eq!(send(request.clone()), StatusCode::ACCEPTED);
    assert!(rx.try_recv().is_err());

    let other = CheckRequest {
        hash: "e".repeat(64),
        ..request
    };
    assert_eq!(send(other), StatusCode::TOO_MANY_REQUESTS);
    let line: Value = serde_json::from_str(&rx.try_recv().unwrap()).unwrap();
    assert_eq!(line["outcome"], "unavailable");
    assert_eq!(line["reason"], "busy");
}

#[test]
fn only_log_switches_the_check_on() {
    let mode = |value: Option<&str>| {
        CameraProofConfig::from_lookup(&mut |key| {
            (key == "CAMERA_PROOF_MODE").then(|| value.map(str::to_string))?
        })
        .mode
    };
    assert_eq!(mode(Some("log")), Mode::Log);
    for value in [
        None,
        Some(""),
        Some("off"),
        Some("enforce"),
        Some("true"),
        Some("LOG"),
    ] {
        assert_eq!(mode(value), Mode::Off, "{value:?}");
    }
}

#[tokio::test]
async fn the_route_is_closed_unless_configured_and_authenticated() {
    async fn request(
        settings: &'static [(&str, &str)],
        secret: Option<&str>,
        hash: &str,
    ) -> StatusCode {
        use google_cloud_storage::client::{Client, ClientConfig};
        let gcs_client = Client::new(ClientConfig::default().anonymous());
        let state = Arc::new(AppState {
            media_storage: MediaStorage::gcs(gcs_client.clone(), "synthetic".into()),
            gcs_client,
            config: crate::Config::from_lookup(|key| {
                let setting = settings.iter().find(|(name, _)| *name == key);
                setting.map(|(_, value)| value.to_string())
            }),
            provider_semaphore: Arc::new(Semaphore::new(1)),
        });
        let mut request =
            Request::post("/camera-proof").header(header::CONTENT_TYPE, "application/json");
        if let Some(secret) = secret {
            request = request.header(SECRET_HEADER, secret);
        }
        let body = Body::from(json!({ "hash": hash }).to_string());
        let app = router(state.clone()).with_state(state);
        app.oneshot(request.body(body).unwrap())
            .await
            .unwrap()
            .status()
    }
    const SECRET: (&str, &str) = ("CAMERA_PROOF_SECRET", "synthetic-secret");
    const LOG: (&str, &str) = ("CAMERA_PROOF_MODE", "log");
    let right = Some("synthetic-secret");
    assert_eq!(
        request(&[SECRET], right, "no-hash").await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        request(&[LOG], right, "no-hash").await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        request(&[LOG, SECRET], None, "no-hash").await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request(&[LOG, SECRET], Some("wrong"), "no-hash").await,
        StatusCode::UNAUTHORIZED
    );
    // Past the credential, the request itself is judged.
    assert_eq!(
        request(&[LOG, SECRET], right, "no-hash").await,
        StatusCode::BAD_REQUEST
    );
}

#[test]
fn a_request_from_another_version_is_still_understood() {
    let request: CheckRequest = serde_json::from_value(
        json!({"hash": "a", "upload_route": "synthetic_route", "extra": true}),
    )
    .unwrap();
    assert_eq!(request.upload_route, Some(UploadRoute::Unknown));
    let request: CheckRequest = serde_json::from_value(json!({"hash": "a"})).unwrap();
    assert_eq!(request.upload_route, None);
    assert_eq!(request.claimed_unverified_proof_headers, None);
}

#[test]
fn a_proof_header_is_yes_no_or_unknown_and_never_a_value() {
    let request = |headers: Value| {
        serde_json::from_value::<CheckRequest>(
            json!({"hash": "a", "claimed_unverified_proof_headers": headers}),
        )
    };
    let headers = request(json!({"attestation": true}))
        .unwrap()
        .claimed_unverified_proof_headers
        .unwrap();
    assert_eq!(headers.attestation, Some(true));
    assert_eq!(headers.signature, None, "not reported is not a no");
    assert!(request(json!({"attestation": "synthetic value"})).is_err());
}

#[tokio::test]
async fn claimed_proof_headers_do_not_change_the_outcome() {
    let lab = Arc::new(Lab::new().await);
    let mut request = lab
        .store(video(&refusal("No claim found")), "video/mp4")
        .await;
    let without = lab.check(&request).await.unwrap();
    request.claimed_unverified_proof_headers = serde_json::from_value(json!({
        "c2pa": true, "signature": true, "public_key": true,
        "attestation": true, "manifest": true,
    }))
    .unwrap();
    assert_eq!(without.outcome, Outcome::NoCredentials);
    assert_eq!(lab.check(&request).await.unwrap(), without);
}

/// Runs the real c2patool on clips signed with throwaway certificates.
mod with_c2patool {
    use super::*;

    const EXTENSIONS: &str = "[req]\ndistinguished_name=dn\n[dn]\n\
        [ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n\
        subjectKeyIdentifier=hash\n\
        [leaf]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n\
        extendedKeyUsage=critical,emailProtection\nsubjectKeyIdentifier=hash\n\
        authorityKeyIdentifier=keyid\n";

    struct Studio(tempfile::TempDir);

    impl Studio {
        fn new() -> Self {
            let studio = Self(tempfile::tempdir().unwrap());
            studio.write("ext.cnf", EXTENSIONS);
            studio.write(
                "sign.json",
                &json!({"version": 1, "builder": {"actions": {
                    "auto_opened_action": {"enabled": true}
                }}})
                .to_string(),
            );
            studio.run(
                "ffmpeg -v error -f lavfi -i testsrc=size=160x120:rate=10 -t 1 \
                 -c:v mpeg4 plain.mp4 && \
                 ffmpeg -v error -f lavfi -i sine -t 1 -c:a aac -brand isom sound.mp4",
            );
            for signer in ["Ours", "Other"] {
                studio.run(&format!(
                    "openssl ecparam -name prime256v1 -genkey -noout -out ca.ec && \
                     openssl req -x509 -new -sha256 -key ca.ec -days 2 -config ext.cnf \
                       -extensions ca -subj '/O=Synthetic {signer}/CN=Root' -out {signer}-ca.pem && \
                     openssl ecparam -name prime256v1 -genkey -noout -out leaf.ec && \
                     openssl pkcs8 -topk8 -nocrypt -in leaf.ec -out {signer}.key && \
                     openssl req -new -key {signer}.key -config ext.cnf \
                       -subj '/O=Synthetic {signer}/CN=Camera' -out leaf.csr && \
                     openssl x509 -req -sha256 -in leaf.csr -CA {signer}-ca.pem -CAkey ca.ec \
                       -set_serial 7 -days 1 -extfile ext.cnf -extensions leaf -out leaf.pem && \
                     cat leaf.pem {signer}-ca.pem > {signer}.pem"
                ));
            }
            studio
        }

        fn write(&self, name: &str, text: &str) {
            std::fs::write(self.0.path().join(name), text).unwrap();
        }

        fn read(&self, name: &str) -> Vec<u8> {
            std::fs::read(self.0.path().join(name)).unwrap()
        }

        fn run(&self, script: &str) {
            let output = std::process::Command::new("sh")
                .args(["-c", script])
                .current_dir(self.0.path())
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(output.status.success(), "{script}\n{stderr}");
        }

        /// Signs `source`, as a recording or as an edit of `parent`.
        fn sign(&self, signer: &str, source_type: &str, parent: Option<&str>, out: &str) {
            let assertions = match parent {
                // The reader adds the matching `c2pa.opened` action itself.
                Some(_) => json!([]),
                None => json!([{"label": "c2pa.actions", "data": {"actions": [
                    {"action": "c2pa.created", "digitalSourceType": source_type}
                ]}}]),
            };
            let manifest = json!({
                "alg": "es256",
                "private_key": format!("{signer}.key"),
                "sign_cert": format!("{signer}.pem"),
                "claim_generator_info": [{"name": "synthetic"}],
                "assertions": assertions,
            });
            self.write("manifest.json", &manifest.to_string());
            let parent = parent.map_or(String::new(), |parent| format!("-p {parent}"));
            self.run(&format!(
                "c2patool plain.mp4 -m manifest.json --settings sign.json {parent} -o {out}"
            ));
        }
    }

    #[tokio::test]
    #[ignore = "needs c2patool, ffmpeg and openssl"]
    async fn signed_clips_get_the_outcome_their_history_supports() {
        let studio = Studio::new();
        let synthetic = "http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia";
        studio.sign("Ours", CAPTURE, None, "capture.mp4");
        studio.sign("Ours", synthetic, None, "synthetic.mp4");
        studio.sign("Other", CAPTURE, None, "other.mp4");
        studio.sign("Ours", CAPTURE, Some("capture.mp4"), "edit.mp4");
        studio.sign("Ours", CAPTURE, Some("synthetic.mp4"), "synthetic-edit.mp4");
        studio.sign("Ours", CAPTURE, Some("other.mp4"), "other-edit.mp4");
        studio.sign("Ours", CAPTURE, Some("plain.mp4"), "unsigned-edit.mp4");

        let mut tampered = studio.read("capture.mp4");
        let media = tampered
            .windows(4)
            .position(|kind| kind == b"mdat")
            .unwrap();
        tampered[media + 40] ^= 0xff;
        let mut broken = studio.read("capture.mp4");
        let claim = broken
            .windows(10)
            .position(|text| text == b"c2pa.claim")
            .unwrap();
        broken[claim + 60..claim + 90].fill(0xff);

        let mut lab = Lab::new().await;
        lab.checker.tool = "c2patool".into();
        let root = String::from_utf8(studio.read("Ours-ca.pem")).unwrap();
        lab.anchors.serve(Some(&root));

        for (name, bytes, expected, signer) in [
            (
                "capture",
                studio.read("capture.mp4"),
                Outcome::Verified,
                Some(SignerCategory::Trusted),
            ),
            (
                "edit",
                studio.read("edit.mp4"),
                Outcome::Verified,
                Some(SignerCategory::Trusted),
            ),
            (
                "synthetic",
                studio.read("synthetic.mp4"),
                Outcome::NotCameraCapture,
                Some(SignerCategory::Trusted),
            ),
            (
                "synthetic edit",
                studio.read("synthetic-edit.mp4"),
                Outcome::NotCameraCapture,
                Some(SignerCategory::Trusted),
            ),
            (
                "unsigned edit",
                studio.read("unsigned-edit.mp4"),
                Outcome::NotCameraCapture,
                Some(SignerCategory::Trusted),
            ),
            (
                "other",
                studio.read("other.mp4"),
                Outcome::UntrustedSigner,
                Some(SignerCategory::Untrusted),
            ),
            (
                "other edit",
                studio.read("other-edit.mp4"),
                Outcome::UntrustedSigner,
                Some(SignerCategory::Trusted),
            ),
            (
                "tampered",
                tampered,
                Outcome::Invalid,
                Some(SignerCategory::Trusted),
            ),
            ("broken", broken, Outcome::Invalid, None),
            (
                "plain",
                studio.read("plain.mp4"),
                Outcome::NoCredentials,
                None,
            ),
        ] {
            // Sent without naming a video type, so the content has to tell.
            let request = lab.store(bytes, "application/octet-stream").await;
            let finding = lab.check(&request).await.expect(name);
            assert_eq!(judged(&finding), (expected, None), "{name}");
            assert_eq!(finding.signer, signer, "{name}");
        }

        // An audio file in the same container is not a video, even when
        // declared as one.
        let sound = studio.read("sound.mp4");
        for declared in ["application/octet-stream", "video/mp4"] {
            let request = lab.store(sound.clone(), declared).await;
            assert_eq!(lab.check(&request).await, None, "{declared}");
        }
    }

    #[tokio::test]
    #[ignore = "needs c2patool"]
    async fn files_the_reader_cannot_open_are_unavailable() {
        let mut lab = Lab::new().await;
        lab.checker.tool = "c2patool".into();
        for (bytes, reason) in [
            (
                &b"\x1a\x45\xdf\xa3 synthetic webm"[..],
                "unsupported_format",
            ),
            (&b"not a video at all"[..], "file_unreadable"),
        ] {
            let request = lab.store(bytes, "video/mp4").await;
            let finding = lab.check(&request).await.unwrap();
            assert_eq!(judged(&finding), unavailable(reason));
        }
    }
}
