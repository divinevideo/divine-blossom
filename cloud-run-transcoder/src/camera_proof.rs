//! Log-only camera-proof (C2PA) check for uploaded videos.
//!
//! `POST /camera-proof` names one stored original. The route answers at once
//! and the check runs afterwards: it reads the original back, decides by its
//! content whether it is a video, reads its C2PA manifest with `c2patool`, and
//! prints one JSON line with the outcome. It writes nothing, calls nobody back
//! and changes no media state, so it can be repeated for any hash. The rules
//! behind the outcomes are in `camera_proof_rules`.
//!
//! The route exists only while `CAMERA_PROOF_MODE=log`. See
//! `docs/runbooks/camera-proof-log.md`.

use crate::{
    camera_proof_rules::{evaluate, Outcome, SignerCategory},
    constant_time_eq, media_command,
    object_storage::{MediaStorage, ObjectMetadata},
    valid_transcode_hash, AppState,
};
use anyhow::{anyhow, Context, Result};
use axum::{
    extract::{Request, State},
    http::StatusCode,
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    env,
    fs::File,
    future::Future,
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    process::Stdio,
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    process::Command,
    sync::Semaphore,
};
use tracing::{error, warn};

const SECRET_HEADER: &str = "x-divine-camera-proof-secret";
/// Divine's canonical bundle, the one the app and the verifier service read.
const DEFAULT_ANCHORS_URL: &str =
    "https://proofsign.divine.video/.well-known/c2pa-trust-anchors.pem";
const MAX_ANCHOR_BYTES: usize = 64 * 1024;
const ANCHOR_TIMEOUT: Duration = Duration::from_secs(10);

/// Scratch space is instance memory on Cloud Run, shared with transcodes.
const MAX_VIDEO_BYTES: u64 = 256 * 1024 * 1024;
const MAX_CONCURRENT_CHECKS: usize = 2;
/// Checks running or waiting on one instance. Beyond it a video is logged as
/// unavailable instead of queueing without bound.
const MAX_BACKLOG: usize = 64;
const CHECK_DEADLINE: Duration = Duration::from_secs(300);
const READER_TIMEOUT: Duration = Duration::from_secs(60);
const STORAGE_ATTEMPTS: u32 = 3;
const MAX_REPORT_BYTES: usize = 16 * 1024 * 1024;
const MAX_READER_ERROR_BYTES: usize = 16 * 1024;
/// Enough for two MPEG-TS packet starts; every other container needs less.
const SNIFF_BYTES: usize = 512;
const MAX_DECLARED_TYPE_CHARS: usize = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Off,
    Log,
}

pub(crate) struct CameraProofConfig {
    mode: Mode,
    secret: Option<String>,
    anchors_url: String,
}

impl CameraProofConfig {
    pub(crate) fn from_lookup(lookup: &mut impl FnMut(&str) -> Option<String>) -> Self {
        let mut value = |key: &str| {
            lookup(key)
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty())
        };
        let mode = match value("CAMERA_PROOF_MODE").as_deref() {
            Some("log") => Mode::Log,
            None | Some("off") => Mode::Off,
            Some(other) => {
                error!("CAMERA_PROOF_MODE must be off or log, not {other:?}; the check stays off");
                Mode::Off
            }
        };
        Self {
            mode,
            secret: value("CAMERA_PROOF_SECRET"),
            anchors_url: value("CAMERA_PROOF_TRUST_ANCHORS_URL")
                .unwrap_or_else(|| DEFAULT_ANCHORS_URL.to_string()),
        }
    }
}

pub(crate) fn router(state: Arc<AppState>) -> Router<Arc<AppState>> {
    Router::new().route(
        "/camera-proof",
        post(handle).route_layer(middleware::from_fn_with_state(state, require_secret)),
    )
}

/// The service accepts public traffic, so the route needs its own credential.
/// While the check is off the route does not exist.
async fn require_secret(
    State(state): State<Arc<AppState>>,
    request: Request,
    next: Next,
) -> Response {
    let config = &state.config.camera_proof;
    if config.mode == Mode::Off {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Some(expected) = config.secret.as_deref() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "camera-proof secret not configured",
        )
            .into_response();
    };
    let provided = request.headers().get(SECRET_HEADER);
    if !provided.is_some_and(|value| constant_time_eq(value.as_bytes(), expected.as_bytes())) {
        return (StatusCode::UNAUTHORIZED, "invalid camera-proof secret").into_response();
    }
    next.run(request).await
}

/// One upload to check. Carries no uploader identity.
#[derive(Debug, Clone, Deserialize)]
struct CheckRequest {
    hash: String,
    /// The type the client declared. Falls back to the stored one.
    #[serde(default)]
    declared_type: Option<String>,
    #[serde(default)]
    upload_route: Option<UploadRoute>,
    #[serde(default)]
    claimed_unverified_proof_headers: Option<ClaimedProofHeaders>,
}

/// Which of the app's proof headers came with the upload. Anyone can send them
/// and nobody has verified them, so they never affect the outcome. The type
/// admits yes or no only: a value could identify a device or a person.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
struct ClaimedProofHeaders {
    c2pa: Option<bool>,
    signature: Option<bool>,
    public_key: Option<bool>,
    attestation: Option<bool>,
    manifest: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum UploadRoute {
    DirectPut,
    ResumableComplete,
    Mirror,
    /// Anything a newer or older caller sends that this build does not know.
    #[serde(other)]
    Unknown,
}

async fn handle(State(state): State<Arc<AppState>>, Json(request): Json<CheckRequest>) -> Response {
    static CHECKER: OnceLock<Arc<Checker>> = OnceLock::new();
    let checker =
        CHECKER.get_or_init(|| Arc::new(Checker::new(&state.config.camera_proof.anchors_url)));
    accept(
        state.media_storage.clone(),
        checker.clone(),
        request,
        |line| println!("{line}"),
    )
}

/// Answers the caller and leaves the check running on its own task, so neither
/// a slow check nor a caller that hangs up affects the other.
fn accept(
    storage: MediaStorage,
    checker: Arc<Checker>,
    mut request: CheckRequest,
    emit: impl FnOnce(String) + Send + 'static,
) -> Response {
    request.hash.make_ascii_lowercase();
    if !valid_transcode_hash(&request.hash) {
        return (StatusCode::BAD_REQUEST, "Invalid hash format").into_response();
    }
    let started = Instant::now();
    let claim = match InFlight::claim(&checker, &request.hash) {
        Claim::Started(claim) => claim,
        Claim::AlreadyRunning => return StatusCode::ACCEPTED.into_response(),
        Claim::Full => {
            emit(log_line(&request, &Finding::unavailable("busy"), started));
            // Not a 5xx: the edge repeats those, which would log this twice.
            return (StatusCode::TOO_MANY_REQUESTS, "camera-proof backlog full").into_response();
        }
    };
    tokio::spawn(async move {
        let _claim = claim;
        let job = request.clone();
        let check = tokio::spawn(async move {
            let _permit = checker.permits.acquire().await;
            match tokio::time::timeout(CHECK_DEADLINE, checker.check(&storage, &job)).await {
                Ok(finding) => finding,
                Err(_) => Some(Finding::unavailable("timeout")),
            }
        });
        // A panic is a check that did not run, never a missing line.
        let finding = check.await.unwrap_or_else(|error| {
            error!("Camera-proof check stopped: {error}");
            Some(Finding::unavailable("internal_error"))
        });
        if let Some(finding) = finding {
            emit(log_line(&request, &finding, started));
        }
    });
    StatusCode::ACCEPTED.into_response()
}

/// The line that is counted later. Holds nothing about the uploader.
#[derive(Serialize)]
struct LogLine<'a> {
    severity: &'static str,
    event: &'static str,
    schema_version: u32,
    sha256: &'a str,
    outcome: Outcome,
    /// Why the check could not run, set only for `unavailable`.
    reason: Option<&'static str>,
    signer: Option<SignerCategory>,
    signer_trusted: bool,
    size: Option<u64>,
    declared_type: Option<String>,
    /// Container found in the bytes, whatever type was declared.
    container: Option<&'static str>,
    upload_route: Option<UploadRoute>,
    claimed_unverified_proof_headers: Option<ClaimedProofHeaders>,
    duration_ms: u64,
}

fn log_line(request: &CheckRequest, finding: &Finding, started: Instant) -> String {
    let line = LogLine {
        severity: "INFO",
        event: "camera_proof_check",
        schema_version: 1,
        sha256: &request.hash,
        outcome: finding.outcome,
        reason: finding.reason,
        signer: finding.signer,
        signer_trusted: finding.signer_trusted,
        size: finding.size,
        declared_type: request
            .declared_type
            .as_deref()
            .and_then(normalize_media_type)
            .or_else(|| {
                finding
                    .stored_type
                    .as_deref()
                    .and_then(normalize_media_type)
            }),
        container: finding.container.map(Container::name),
        upload_route: request.upload_route,
        claimed_unverified_proof_headers: request.claimed_unverified_proof_headers,
        duration_ms: started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64,
    };
    serde_json::to_string(&line).expect("a camera-proof line always serializes")
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Finding {
    outcome: Outcome,
    reason: Option<&'static str>,
    signer: Option<SignerCategory>,
    signer_trusted: bool,
    size: Option<u64>,
    stored_type: Option<String>,
    container: Option<Container>,
}

impl Finding {
    fn new(outcome: Outcome) -> Self {
        Self {
            outcome,
            reason: None,
            signer: None,
            signer_trusted: false,
            size: None,
            stored_type: None,
            container: None,
        }
    }

    fn unavailable(reason: &'static str) -> Self {
        Self {
            reason: Some(reason),
            ..Self::new(Outcome::Unavailable)
        }
    }
}

struct Checker {
    /// The C2PA reader, installed in the image next to FFmpeg.
    tool: PathBuf,
    anchors: TrustAnchors,
    reader_timeout: Duration,
    retry_delay: Duration,
    max_video_bytes: u64,
    max_backlog: usize,
    permits: Semaphore,
    in_flight: Mutex<HashSet<String>>,
}

impl Checker {
    fn new(anchors_url: &str) -> Self {
        Self {
            tool: "c2patool".into(),
            anchors: TrustAnchors::new(anchors_url),
            reader_timeout: READER_TIMEOUT,
            retry_delay: Duration::from_secs(2),
            max_video_bytes: MAX_VIDEO_BYTES,
            max_backlog: MAX_BACKLOG,
            permits: Semaphore::new(MAX_CONCURRENT_CHECKS),
            in_flight: Mutex::new(HashSet::new()),
        }
    }

    /// `None` means the upload is not a video, which is not logged. Everything
    /// that keeps a video from being judged is `Unavailable`, never
    /// `NoCredentials`.
    async fn check(&self, storage: &MediaStorage, request: &CheckRequest) -> Option<Finding> {
        let found = self
            .retry(|| async {
                let Some((store, object)) = storage.find_processing_input(&request.hash).await?
                else {
                    return Ok(None);
                };
                let head = store.read_prefix(&object, SNIFF_BYTES).await?;
                Ok(Some((store, object, head)))
            })
            .await;
        let (store, object, head) = match found {
            Ok(Some(found)) => found,
            Ok(None) => return Some(Finding::unavailable("original_missing")),
            Err(error) => {
                warn!("Camera-proof read failed for {}: {error:#}", request.hash);
                return Some(Finding::unavailable("storage_unavailable"));
            }
        };
        let container = Container::sniff(&head);
        let declared_video = [
            request.declared_type.as_deref(),
            Some(object.content_type.as_str()),
        ]
        .into_iter()
        .flatten()
        .any(is_video_type);
        if container.is_none() && !declared_video {
            return None;
        }
        let finding = self.check_candidate(store, &object, container).await?;
        Some(Finding {
            size: Some(object.size),
            stored_type: Some(object.content_type),
            container,
            ..finding
        })
    }

    async fn check_candidate(
        &self,
        store: &MediaStorage,
        object: &ObjectMetadata,
        container: Option<Container>,
    ) -> Option<Finding> {
        if object.size > self.max_video_bytes {
            return Some(Finding::unavailable("too_large"));
        }
        let hash = &object.reference.key;
        let Ok(scratch) = tempfile::tempdir() else {
            return Some(Finding::unavailable("internal_error"));
        };
        // The reader picks its parser by file extension.
        let video = scratch.path().join(format!(
            "video.{}",
            container.map_or("mp4", Container::extension)
        ));
        if let Err(error) = self
            .retry(|| store.download_original(object, hash, &video))
            .await
        {
            warn!("Camera-proof download failed for {hash}: {error:#}");
            return Some(Finding::unavailable("download_failed"));
        }
        if has_no_video_stream(&video).await {
            return None;
        }
        Some(self.judge(hash, &video, scratch.path()).await)
    }

    async fn judge(&self, hash: &str, video: &Path, scratch: &Path) -> Finding {
        let Some(anchors) = self.anchors.load(false).await else {
            return Finding::unavailable("trust_anchors_unavailable");
        };
        let finding = self.read(hash, video, scratch, &anchors.pem).await;
        if finding.outcome != Outcome::UntrustedSigner || anchors.fresh {
            return finding;
        }
        // The cached bundle can predate a key rotation, so ask again before
        // recording our own signer as someone else's.
        match self.anchors.load(true).await {
            Some(anchors) if anchors.fresh => self.read(hash, video, scratch, &anchors.pem).await,
            _ => Finding::unavailable("trust_anchors_unavailable"),
        }
    }

    async fn read(&self, hash: &str, video: &Path, scratch: &Path, pem: &str) -> Finding {
        match self.run_reader(video, scratch, pem).await {
            Ok(Reading::Report(report)) => {
                let verdict = serde_json::from_slice(&report)
                    .ok()
                    .and_then(|report| evaluate(&report));
                match verdict {
                    Some(verdict) => Finding {
                        signer: verdict.signer,
                        signer_trusted: verdict.signer_trusted,
                        ..Finding::new(verdict.outcome)
                    },
                    None => Finding::unavailable("report_unreadable"),
                }
            }
            Ok(Reading::Refused(message)) => {
                let finding = classify_refusal(&message, video);
                if finding.outcome != Outcome::NoCredentials {
                    warn!(
                        "Camera-proof reader refused {hash}: outcome={:?} reason={}",
                        finding.outcome,
                        finding.reason.unwrap_or("none")
                    );
                }
                finding
            }
            Err(error) => {
                let reason = if error.is::<tokio::time::error::Elapsed>() {
                    "reader_timeout"
                } else {
                    "reader_failed"
                };
                warn!("Camera-proof reader failed for {hash}: reason={reason}");
                Finding::unavailable(reason)
            }
        }
    }

    /// Runs the reader as a child, so untrusted bytes are parsed outside this
    /// process and a stuck parse can be killed. The child gets no service
    /// credentials and no network.
    async fn run_reader(&self, video: &Path, scratch: &Path, pem: &str) -> Result<Reading> {
        let settings = scratch.join("settings.json");
        tokio::fs::write(&settings, reader_settings(pem)).await?;
        let mut child = Command::new(&self.tool)
            .arg(video)
            .arg("--settings")
            .arg(&settings)
            .current_dir(scratch)
            .env_clear()
            .env("PATH", env::var_os("PATH").unwrap_or_default())
            .env("HOME", scratch)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .context("C2PA reader could not start")?;
        let stdout = child.stdout.take().expect("stdout is piped");
        let stderr = child.stderr.take().expect("stderr is piped");
        let (report, message, status) = tokio::time::timeout(self.reader_timeout, async {
            tokio::try_join!(
                read_bounded(stdout, MAX_REPORT_BYTES),
                read_bounded(stderr, MAX_READER_ERROR_BYTES),
                child.wait(),
            )
        })
        .await??;
        match status.code() {
            Some(0) if report.len() <= MAX_REPORT_BYTES => Ok(Reading::Report(report)),
            Some(0) => Err(anyhow!("C2PA report exceeded {MAX_REPORT_BYTES} bytes")),
            Some(1) => Ok(Reading::Refused(
                String::from_utf8_lossy(&message).trim().to_string(),
            )),
            _ => Err(anyhow!("C2PA reader stopped with {status}")),
        }
    }

    async fn retry<T, F, Fut>(&self, mut operation: F) -> Result<T>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<T>>,
    {
        let mut attempt = 1;
        loop {
            match operation().await {
                Err(_) if attempt < STORAGE_ATTEMPTS => {
                    tokio::time::sleep(self.retry_delay * attempt).await;
                    attempt += 1;
                }
                result => return result,
            }
        }
    }
}

enum Reading {
    Report(Vec<u8>),
    /// The reader ran and gave a reason instead of a report.
    Refused(String),
}

/// Keeps at most one byte more than `limit`, enough to tell that it was
/// exceeded, and drains the rest so the child is never blocked on a full pipe.
async fn read_bounded(
    mut source: impl AsyncRead + Unpin,
    limit: usize,
) -> std::io::Result<Vec<u8>> {
    let mut kept = Vec::new();
    (&mut source)
        .take(limit as u64 + 1)
        .read_to_end(&mut kept)
        .await?;
    tokio::io::copy(&mut source, &mut tokio::io::sink()).await?;
    Ok(kept)
}

/// The app's reader settings, with the network shut off as well.
fn reader_settings(pem: &str) -> String {
    serde_json::json!({
        "version": 1,
        "core": {"allowed_network_hosts": []},
        "verify": {
            "verify_after_reading": true,
            "verify_trust": true,
            "verify_timestamp_trust": false,
            "ocsp_fetch": false,
            "remote_manifest_fetch": false,
        },
        "trust": {"trust_anchors": pem, "allowed_list": pem},
    })
    .to_string()
}

/// Tells a missing manifest, a broken one and an unreadable file apart. Only
/// the reader's explicit "no claim" counts as no manifest.
fn classify_refusal(message: &str, video: &Path) -> Finding {
    let says = |text: &str| message.contains(text);
    if says("No claim found") {
        Finding::new(Outcome::NoCredentials)
    } else if says("Unsupported file type") {
        Finding::unavailable("unsupported_format")
    } else if says("must fetch remote manifests") {
        Finding::unavailable("remote_manifest")
    } else if says("Could not configure") {
        Finding::unavailable("reader_failed")
    } else if File::open(video).is_ok_and(|file| has_manifest_box(file).unwrap_or(false)) {
        Finding::new(Outcome::Invalid)
    } else {
        Finding::unavailable("file_unreadable")
    }
}

/// Whether an MP4 or QuickTime file has a top-level C2PA `uuid` box.
fn has_manifest_box(mut file: impl Read + Seek) -> std::io::Result<bool> {
    const C2PA_UUID: [u8; 16] = [
        0xd8, 0xfe, 0xc3, 0xd6, 0x1b, 0x0e, 0x48, 0x3c, 0x92, 0x97, 0x58, 0x28, 0x87, 0x7e, 0xc4,
        0x81,
    ];
    const MAX_BOXES: usize = 4096;
    let end = file.seek(SeekFrom::End(0))?;
    let mut at = 0u64;
    for _ in 0..MAX_BOXES {
        if end.saturating_sub(at) < 24 {
            return Ok(false);
        }
        file.seek(SeekFrom::Start(at))?;
        let mut header = [0u8; 8];
        file.read_exact(&mut header)?;
        let mut size = u64::from(u32::from_be_bytes(header[..4].try_into().unwrap()));
        let mut header_len = 8;
        if size == 1 {
            let mut large = [0u8; 8];
            file.read_exact(&mut large)?;
            size = u64::from_be_bytes(large);
            header_len = 16;
        } else if size == 0 {
            size = end - at;
        }
        if &header[4..] == b"uuid" {
            let mut uuid = [0u8; 16];
            file.read_exact(&mut uuid)?;
            if uuid == C2PA_UUID {
                return Ok(true);
            }
        }
        if size < header_len {
            return Ok(false);
        }
        at = at.saturating_add(size);
    }
    Ok(false)
}

/// Normalizes a media type to lowercase `type/subtype`, stripping MIME
/// parameters and rejecting malformed or free-form strings.
fn normalize_media_type(value: &str) -> Option<String> {
    let essence = value.split(';').next()?.trim();
    if essence.is_empty() || essence.len() > MAX_DECLARED_TYPE_CHARS {
        return None;
    }
    let (kind, subtype) = essence.split_once('/')?;
    if !is_media_type_token(kind) || !is_media_type_token(subtype) {
        return None;
    }
    Some(essence.to_ascii_lowercase())
}

fn is_media_type_token(token: &str) -> bool {
    token
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
        && token.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#' | b'$' | b'&' | b'^' | b'_' | b'.' | b'+' | b'-'
                )
        })
}

fn is_video_type(value: &str) -> bool {
    normalize_media_type(value).is_some_and(|media_type| media_type.starts_with("video/"))
}

/// Audio in an MP4 or WebM container starts with the same bytes as a video.
/// Only a clean probe that finds no video stream rules a file out; cover art
/// does not count as one.
async fn has_no_video_stream(path: &Path) -> bool {
    let mut probe = Command::new("ffprobe");
    probe
        .args(["-v", "error", "-select_streams", "V"])
        .args(["-show_entries", "stream=codec_type", "-of", "csv=p=0"])
        .arg(path);
    match media_command::output(&mut probe, media_command::PROBE_TIMEOUT).await {
        Ok(output) => output.status.success() && output.stdout.trim_ascii().is_empty(),
        Err(_) => false,
    }
}

/// A container that can hold video, recognised by its first bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Container {
    Mp4,
    Mov,
    Webm,
    Matroska,
    Ebml,
    Avi,
    MpegTs,
    MpegPs,
    Flv,
    Asf,
}

impl Container {
    fn sniff(head: &[u8]) -> Option<Self> {
        if let (Some(kind), brand) = (head.get(4..8), head.get(8..12)) {
            match (kind, brand) {
                (b"ftyp", Some(brand)) => return Self::from_brand(brand),
                (b"moov" | b"mdat" | b"wide" | b"free" | b"skip" | b"pnot", _) => {
                    return Some(Self::Mov)
                }
                _ => {}
            }
        }
        if head.starts_with(b"RIFF") && head.get(8..12) == Some(b"AVI ") {
            return Some(Self::Avi);
        }
        if head.first() == Some(&0x47) && head.get(188) == Some(&0x47) {
            return Some(Self::MpegTs);
        }
        if head.starts_with(&[0x1a, 0x45, 0xdf, 0xa3]) {
            return Some(Self::from_ebml(head));
        }
        [
            (&[0x00, 0x00, 0x01, 0xba][..], Self::MpegPs),
            (&b"FLV\x01"[..], Self::Flv),
            (
                &[0x30, 0x26, 0xb2, 0x75, 0x8e, 0x66, 0xcf, 0x11][..],
                Self::Asf,
            ),
        ]
        .into_iter()
        .find(|(magic, _)| head.starts_with(magic))
        .map(|(_, container)| container)
    }

    /// Distinguishes WebM and Matroska via the EBML header's `DocType`
    /// element (`0x42 0x82`), falling back to `Ebml` when unknown or truncated.
    fn from_ebml(head: &[u8]) -> Self {
        let Some((header_size, size_len)) = read_ebml_vint(&head[4..]) else {
            return Self::Ebml;
        };
        let mut pos = 4 + size_len;
        let header_end = match header_size {
            Some(size) => usize::try_from(size)
                .ok()
                .and_then(|len| pos.checked_add(len))
                .map_or(head.len(), |end| end.min(head.len())),
            None => head.len(),
        };
        while pos < header_end {
            let first = head[pos];
            if first == 0 {
                break;
            }
            let id_len = first.leading_zeros() as usize + 1;
            if id_len > 4 || pos + id_len > header_end {
                break;
            }
            let id = &head[pos..pos + id_len];
            pos += id_len;
            let Some((Some(data_size), len_bytes)) = read_ebml_vint(&head[pos..header_end]) else {
                break;
            };
            pos += len_bytes;
            let Some(next) = usize::try_from(data_size)
                .ok()
                .and_then(|len| pos.checked_add(len))
                .filter(|&end| end <= header_end)
            else {
                break;
            };
            if id == [0x42, 0x82] {
                let mut doc_type = &head[pos..next];
                while let Some(0) = doc_type.last() {
                    doc_type = &doc_type[..doc_type.len() - 1];
                }
                return match doc_type {
                    b"webm" => Self::Webm,
                    b"matroska" => Self::Matroska,
                    _ => Self::Ebml,
                };
            }
            pos = next;
        }
        Self::Ebml
    }

    /// HEIF photos and audio-only files share the MP4 box layout.
    fn from_brand(brand: &[u8]) -> Option<Self> {
        match brand {
            b"heic" | b"heix" | b"heim" | b"heis" | b"hevc" | b"hevx" | b"mif1" | b"msf1"
            | b"avif" | b"avis" | b"M4A " | b"M4B " | b"M4P " => None,
            b"qt  " => Some(Self::Mov),
            _ => Some(Self::Mp4),
        }
    }

    /// The container name recorded in the log.
    fn name(self) -> &'static str {
        match self {
            Self::Mp4 => "mp4",
            Self::Mov => "mov",
            Self::Webm => "webm",
            Self::Matroska => "matroska",
            Self::Ebml => "ebml",
            Self::Avi => "avi",
            Self::MpegTs => "ts",
            Self::MpegPs => "mpg",
            Self::Flv => "flv",
            Self::Asf => "asf",
        }
    }

    /// The file extension passed to the C2PA reader.
    fn extension(self) -> &'static str {
        match self {
            Self::Matroska => "mkv",
            other => other.name(),
        }
    }
}

/// Decodes an EBML variable-size data length. Returns `(Some(size), width)`
/// for a finite size, `(None, width)` for an unknown/indefinite size (all data
/// bits set), or `None` if invalid or truncated.
fn read_ebml_vint(bytes: &[u8]) -> Option<(Option<u64>, usize)> {
    let &first = bytes.first()?;
    if first == 0 {
        return None;
    }
    let leading_zeros = first.leading_zeros() as usize;
    let width = leading_zeros + 1;
    if bytes.len() < width {
        return None;
    }
    let mask = (1u8 << (7 - leading_zeros)) - 1;
    let mut value = u64::from(first & mask);
    for &byte in &bytes[1..width] {
        value = (value << 8) | u64::from(byte);
    }
    let all_ones = (1u64 << (7 * width)) - 1;
    Some(((value != all_ones).then_some(value), width))
}

/// Holds a hash in the in-flight set until dropped.
struct InFlight {
    checker: Arc<Checker>,
    hash: String,
}

enum Claim {
    Started(InFlight),
    AlreadyRunning,
    Full,
}

impl InFlight {
    fn claim(checker: &Arc<Checker>, hash: &str) -> Claim {
        let mut running = checker.in_flight.lock().expect("in-flight set poisoned");
        if running.contains(hash) {
            return Claim::AlreadyRunning;
        }
        if running.len() >= checker.max_backlog {
            return Claim::Full;
        }
        running.insert(hash.to_string());
        Claim::Started(Self {
            checker: checker.clone(),
            hash: hash.to_string(),
        })
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        if let Ok(mut running) = self.checker.in_flight.lock() {
            running.remove(&self.hash);
        }
    }
}

/// The ProofSign trust anchors, cached the way the app caches them.
struct TrustAnchors {
    url: String,
    /// Age after which a cached bundle is fetched again before use.
    refresh_after: Duration,
    /// Age after which a bundle is no longer used, even when a fetch fails.
    max_stale: Duration,
    /// Shortest gap between two requests, whether they worked or not.
    min_gap: Duration,
    state: tokio::sync::Mutex<AnchorState>,
}

#[derive(Default)]
struct AnchorState {
    cached: Option<(String, Instant)>,
    last_request: Option<(bool, Instant)>,
}

struct Anchors {
    pem: String,
    /// Fetched by this load, or by a request less than `min_gap` before it.
    fresh: bool,
}

impl TrustAnchors {
    fn new(url: &str) -> Self {
        Self {
            url: url.to_string(),
            refresh_after: Duration::from_secs(60 * 60),
            max_stale: Duration::from_secs(7 * 24 * 60 * 60),
            min_gap: Duration::from_secs(60),
            state: Default::default(),
        }
    }

    async fn load(&self, force: bool) -> Option<Anchors> {
        // Held across the request, so checks that start together share it.
        let mut state = self.state.lock().await;
        let recent = state
            .last_request
            .filter(|(_, at)| at.elapsed() < self.min_gap)
            .map(|(worked, _)| worked);
        let cached = |state: &AnchorState, limit: Duration, fresh: bool| {
            state
                .cached
                .as_ref()
                .filter(|(_, at)| at.elapsed() < limit)
                .map(|(pem, _)| Anchors {
                    pem: pem.clone(),
                    fresh,
                })
        };
        if recent == Some(true) {
            return cached(&state, self.max_stale, true);
        }
        if !force {
            if let Some(anchors) = cached(&state, self.refresh_after, false) {
                return Some(anchors);
            }
        }
        if recent.is_none() {
            let fetched = self.fetch().await;
            state.last_request = Some((fetched.is_ok(), Instant::now()));
            match fetched {
                Ok(pem) => {
                    state.cached = Some((pem.clone(), Instant::now()));
                    return Some(Anchors { pem, fresh: true });
                }
                Err(error) => warn!("Camera-proof trust anchors unavailable: {error:#}"),
            }
        }
        cached(&state, self.max_stale, false)
    }

    async fn fetch(&self) -> Result<String> {
        static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
        let client = CLIENT.get_or_init(|| {
            reqwest::Client::builder()
                .timeout(ANCHOR_TIMEOUT)
                .build()
                .expect("failed to build the trust anchor client")
        });
        let mut response = client.get(&self.url).send().await?.error_for_status()?;
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            body.extend_from_slice(&chunk);
            if body.len() > MAX_ANCHOR_BYTES {
                return Err(anyhow!("bundle exceeds {MAX_ANCHOR_BYTES} bytes"));
            }
        }
        certificates_only(std::str::from_utf8(&body)?).context("bundle has no certificate")
    }
}

/// Keeps only the certificate blocks, dropping the comments between them.
fn certificates_only(bundle: &str) -> Option<String> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut certificates = String::new();
    let mut rest = bundle;
    while let Some(begin) = rest.find(BEGIN) {
        let Some(end) = rest[begin..].find(END) else {
            break;
        };
        certificates.push_str(&rest[begin..begin + end + END.len()]);
        certificates.push('\n');
        rest = &rest[begin + end + END.len()..];
    }
    (!certificates.is_empty()).then_some(certificates)
}

#[cfg(test)]
#[path = "camera_proof_tests.rs"]
mod tests;
