// ABOUTME: Rust Cloud Run service for Blossom blob uploads
// ABOUTME: Handles Nostr auth validation, streaming upload to GCS, and SHA-256 hashing

mod bunny_worker;
mod cleanup;
mod mp4;
mod resumable;
mod tasks;
mod thumbnail;
mod thumbnail_auth;

use anyhow::{anyhow, Result};
use axum::{
    body::Body,
    extract::{Path, State},
    http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode},
    response::{IntoResponse, Json, Response},
    routing::{delete, get, head, options, post, put},
    Router,
};
use bytes::Bytes;
use futures::{stream, StreamExt};
use google_cloud_storage::{
    client::{Client as GcsClient, ClientConfig},
    http::objects::{
        download::Range as DownloadRange,
        get::GetObjectRequest,
        upload::{Media, UploadObjectRequest, UploadType},
        Object,
    },
};
use hyper_util::rt::TokioIo;
use hyper_util::server::conn::auto::Builder;
use k256::schnorr::{
    signature::hazmat::PrehashVerifier, signature::Signer, Signature, SigningKey, VerifyingKey,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    env,
    sync::{Arc, LazyLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use tempfile::NamedTempFile;
use tokio::sync::{Mutex, Semaphore};
use tower::Service;
use tower_http::cors::{Any, CorsLayer};
use tracing::{error, info, warn};

// Configuration
#[derive(Clone)]
struct Config {
    gcs_bucket: String,
    cdn_base_url: String,
    upload_base_url: String,
    port: u16,
    migration_nsec: Option<String>,
    webhook_secret: Option<String>,
    transcoder_url: Option<String>,
    transcriber_url: Option<String>,
    resumable_session_ttl_secs: u64,
    resumable_chunk_size: u64,
    /// Cloud Tasks queue for transcode jobs. `None` leaves transcoding on the
    /// direct-dispatch path, so the service runs before the queue is created.
    transcode_queue: Option<tasks::TaskQueueConfig>,
    /// Who may call `/thumbnail/<hash>`; see `thumbnail_auth`.
    thumbnail_auth: thumbnail_auth::Policy,
}

impl Config {
    fn from_env() -> Result<Self> {
        Ok(Self {
            gcs_bucket: env::var("GCS_BUCKET")
                .unwrap_or_else(|_| "divine-blossom-media".to_string()),
            cdn_base_url: env::var("CDN_BASE_URL")
                .unwrap_or_else(|_| "https://media.divine.video".to_string()),
            upload_base_url: env::var("UPLOAD_BASE_URL")
                .unwrap_or_else(|_| "https://upload.divine.video".to_string()),
            port: env::var("PORT")
                .unwrap_or_else(|_| "8080".to_string())
                .parse()
                .unwrap_or(8080),
            migration_nsec: env::var("MIGRATION_NSEC").ok(),
            webhook_secret: env::var("WEBHOOK_SECRET").ok(),
            transcode_queue: tasks::TaskQueueConfig::from_env(),
            // URL of the divine-transcoder service for HLS generation
            transcoder_url: env::var("TRANSCODER_URL").ok(),
            // URL of the transcription service (defaults to TRANSCODER_URL when not explicitly set)
            transcriber_url: env::var("TRANSCRIBER_URL")
                .ok()
                .or_else(|| env::var("TRANSCODER_URL").ok()),
            resumable_session_ttl_secs: env::var("RESUMABLE_SESSION_TTL_SECS")
                .ok()
                .and_then(|value| value.parse().ok())
                .unwrap_or(resumable::DEFAULT_RESUMABLE_SESSION_TTL_SECS),
            resumable_chunk_size: env::var("RESUMABLE_CHUNK_SIZE")
                .ok()
                .and_then(|value| value.parse().ok())
                .unwrap_or(resumable::DEFAULT_RESUMABLE_CHUNK_SIZE),
            thumbnail_auth: thumbnail_auth::Policy::from_env()?,
        })
    }
}

fn init_sentry(service_name: &str) -> sentry::ClientInitGuard {
    let environment = env::var("SENTRY_ENVIRONMENT")
        .ok()
        .filter(|value| !value.is_empty());
    let server_name = env::var("SENTRY_SERVER_NAME")
        .ok()
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| service_name.to_string());

    sentry::init(sentry::ClientOptions {
        dsn: env::var("SENTRY_DSN")
            .ok()
            .filter(|value| !value.is_empty())
            .and_then(|value| value.parse().ok()),
        environment: environment.map(Into::into),
        server_name: Some(server_name.into()),
        release: sentry::release_name!(),
        ..Default::default()
    })
}

fn report_derivative_failure_to_sentry(
    service: &'static str,
    derivative: &'static str,
    hash: &str,
    error_code: &str,
    error_message: &str,
    terminal: bool,
    content_type: Option<&str>,
    owner: Option<&str>,
) {
    // User-caused invalid media (corrupt uploads, missing moov atom, etc.) are warnings,
    // not errors — they don't indicate system failures.
    let level = if error_code == "invalid_media" {
        sentry::Level::Warning
    } else {
        sentry::Level::Error
    };
    let fingerprint = [service, derivative, error_code];
    sentry::with_scope(
        |scope| {
            scope.set_level(Some(level));
            scope.set_fingerprint(Some(fingerprint.as_ref()));
            scope.set_tag("service", service);
            scope.set_tag("derivative", derivative);
            scope.set_tag("error_code", error_code);
            scope.set_tag("terminal", terminal.to_string());
            if let Some(content_type) = content_type {
                scope.set_tag("content_type", content_type);
            }
            scope.set_extra("sha256", serde_json::json!(hash));
            if let Some(owner) = owner {
                scope.set_extra("owner", serde_json::json!(owner));
            }
        },
        || {
            sentry::capture_message(error_message, level);
        },
    );
}

// App state shared across handlers
struct AppState {
    gcs_client: GcsClient,
    config: Config,
}

// Nostr auth event structure
#[derive(Debug, Deserialize)]
struct NostrEvent {
    id: String,
    pubkey: String,
    created_at: i64,
    kind: u32,
    tags: Vec<Vec<String>>,
    content: String,
    sig: String,
}

// Upload response
#[derive(Serialize)]
struct UploadResponse {
    sha256: String,
    size: u64,
    #[serde(rename = "type")]
    content_type: String,
    uploaded: u64,
    url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    thumbnail_url: Option<String>,
    /// Video dimensions as "WIDTHxHEIGHT" (display dimensions after rotation)
    #[serde(skip_serializing_if = "Option::is_none")]
    dim: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    storage_generation: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    transcode_error_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    transcode_error_message: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    transcode_terminal: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    transcript_error_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    transcript_error_message: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    transcript_terminal: bool,
}

// Migration request
#[derive(Deserialize)]
struct MigrateRequest {
    source_url: String,
    expected_hash: Option<String>,
    owner: Option<String>, // Owner pubkey for GCS metadata durability
}

// Migration response
#[derive(Serialize)]
struct MigrateResponse {
    sha256: String,
    size: u64,
    #[serde(rename = "type")]
    content_type: String,
    migrated: bool,
    source_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    storage_generation: Option<String>,
}

fn positive_storage_generation(generation: i64) -> Option<String> {
    (generation > 0).then(|| generation.to_string())
}

#[derive(Deserialize)]
struct DeleteBlobRequest {
    hash: String,
    expected_bucket: String,
}

#[derive(Deserialize)]
struct DeleteBlobsRequest {
    hashes: Vec<String>,
    expected_bucket: String,
}

#[derive(Serialize)]
struct BatchCleanupResponse {
    status: cleanup::CleanupStatus,
    results: Vec<cleanup::HashCleanupResult>,
}

const MAX_BATCH_CLEANUP_HASHES: usize = 20;
const BATCH_CLEANUP_CONCURRENCY: usize = 8;

#[derive(Deserialize)]
struct DeliveryProbeRequest {
    hashes: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum DeliveryProbeOutcome {
    Absent,
    Present,
    Inconclusive,
}

#[derive(Serialize)]
struct DeliveryProbeResult {
    hash: String,
    outcome: DeliveryProbeOutcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<u16>,
}

#[derive(Serialize)]
struct DeliveryProbeResponse {
    checked: u32,
    absent: u32,
    present: u32,
    inconclusive: u32,
    results: Vec<DeliveryProbeResult>,
}

/// The edge probes one small sample per erase batch, so the cap bounds how
/// much latency this endpoint can add to a single vanish call. The vanish call
/// has a 10s edge budget and the janitor a 10s client timeout, so the probe
/// must not consume seconds of that on its own.
const MAX_DELIVERY_PROBE_HASHES: usize = 3;
const DELIVERY_PROBE_REQUEST_TIMEOUT: Duration = Duration::from_millis(1_500);
const DELIVERY_PROBE_TOTAL_TIMEOUT: Duration = Duration::from_millis(2_500);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeliveryProbeValidationError {
    InvalidCount,
    InvalidHash,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BatchCleanupValidationError {
    InvalidCount,
    InvalidHash,
    BucketMismatch,
}

#[derive(Serialize)]
struct CleanupErrorResponse {
    status: cleanup::CleanupStatus,
    error: String,
}

#[derive(Serialize)]
struct CleanupHealthResponse {
    status: cleanup::CleanupStatus,
}

const EXPECTED_GCS_BUCKET_HEADER: &str = "x-expected-gcs-bucket";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WebhookAuthError {
    Unavailable,
    Unauthorized,
}

// Error response
#[derive(Serialize)]
struct ErrorResponse {
    error: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DerivativeFailureSignal {
    error_code: String,
    error_message: String,
    terminal: bool,
}

const BLOSSOM_AUTH_KIND: u32 = 24242;

fn is_false(value: &bool) -> bool {
    !*value
}

fn build_router(state: Arc<AppState>) -> Router {
    // CORS configuration
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods([
            Method::GET,
            Method::HEAD,
            Method::PUT,
            Method::POST,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([
            header::AUTHORIZATION,
            header::CONTENT_TYPE,
            header::CONTENT_RANGE,
            HeaderName::from_static("x-divine-video-processing"),
        ])
        .expose_headers([
            HeaderName::from_static("upload-offset"),
            HeaderName::from_static("upload-length"),
            HeaderName::from_static("upload-expires"),
            HeaderName::from_static("x-divine-chunk-size"),
        ])
        .max_age(std::time::Duration::from_secs(86400));

    Router::new()
        .route("/upload", put(handle_upload))
        .route("/upload", options(handle_cors_preflight))
        .route("/upload/init", post(handle_resumable_init))
        .route("/upload/init", options(handle_cors_preflight))
        .route(
            "/upload/:upload_id/complete",
            post(handle_resumable_complete),
        )
        .route(
            "/upload/:upload_id/complete",
            options(handle_cors_preflight),
        )
        .route("/upload/:upload_id", delete(handle_resumable_abort))
        .route("/upload/:upload_id", options(handle_cors_preflight))
        .route("/sessions/:upload_id", put(handle_session_chunk))
        .route("/sessions/:upload_id", head(handle_session_head))
        .route("/sessions/:upload_id", options(handle_cors_preflight))
        .route("/migrate", post(handle_migrate))
        .route("/migrate", options(handle_cors_preflight))
        .route("/audit", post(handle_audit_log))
        .route("/audit/vanish", post(handle_vanish_audit_log))
        .route("/delete-blob", post(handle_delete_blob))
        .route("/delete-blobs", post(handle_delete_blobs))
        .route("/delete-blobs/ready", get(handle_delete_blobs_ready))
        .route("/internal/bunny-pilot/v1", post(bunny_worker::handle))
        .route("/probe-delivery", post(handle_probe_delivery))
        .route("/delete-blob/health", get(handle_delete_blob_health))
        .route("/thumbnail/auth-check", get(handle_thumbnail_auth_check))
        .route("/thumbnail/:hash", get(handle_thumbnail_generate))
        .route("/thumbnail/:hash", options(handle_cors_preflight))
        .route("/", put(handle_upload))
        .route("/", options(handle_cors_preflight))
        .layer(cors)
        .with_state(state)
}

pub(crate) fn build_tracing_filter(
    rust_log: Option<&str>,
) -> Result<tracing_subscriber::EnvFilter> {
    let base = tracing_subscriber::EnvFilter::new(rust_log.unwrap_or(""));
    Ok(base.add_directive("blossom_upload=info".parse()?))
}

#[tokio::main]
async fn main() -> Result<()> {
    let _sentry_guard = init_sentry("divine-upload");

    // Initialize tracing
    tracing_subscriber::fmt()
        .with_env_filter(build_tracing_filter(env::var("RUST_LOG").ok().as_deref())?)
        .init();

    let config = Config::from_env()?;
    let port = config.port;
    match config.thumbnail_auth {
        thumbnail_auth::Policy::Required(_) => info!("{}", config.thumbnail_auth.startup_message()),
        _ => warn!("{}", config.thumbnail_auth.startup_message()),
    }

    // Initialize GCS client
    let gcs_config = ClientConfig::default().with_auth().await?;
    let gcs_client = GcsClient::new(gcs_config);

    let state = Arc::new(AppState { gcs_client, config });

    let app = build_router(state);

    let addr = format!("0.0.0.0:{}", port);
    info!("Starting HTTP/2 server on {}", addr);

    let listener = tokio::net::TcpListener::bind(&addr).await?;

    // Use hyper's auto builder which supports both HTTP/1 and HTTP/2
    loop {
        let (stream, _) = listener.accept().await?;
        let io = TokioIo::new(stream);
        let app = app.clone();

        tokio::spawn(async move {
            let builder = Builder::new(hyper_util::rt::TokioExecutor::new());
            if let Err(e) = builder
                .serve_connection(
                    io,
                    hyper::service::service_fn(move |req| {
                        let mut app = app.clone();
                        async move { app.call(req).await }
                    }),
                )
                .await
            {
                error!("Connection error: {}", e);
            }
        });
    }
}

async fn handle_cors_preflight() -> impl IntoResponse {
    StatusCode::NO_CONTENT
}

fn validate_webhook_auth(
    headers: &HeaderMap,
    expected_secret: Option<&str>,
) -> std::result::Result<(), WebhookAuthError> {
    let expected_secret = expected_secret.ok_or(WebhookAuthError::Unavailable)?;
    let provided = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .ok_or(WebhookAuthError::Unauthorized)?;
    if !bool::from(provided.as_bytes().ct_eq(expected_secret.as_bytes())) {
        return Err(WebhookAuthError::Unauthorized);
    }
    Ok(())
}

fn cleanup_error(
    status: StatusCode,
    cleanup_status: cleanup::CleanupStatus,
    error: &str,
) -> Response {
    (
        status,
        Json(CleanupErrorResponse {
            status: cleanup_status,
            error: error.to_string(),
        }),
    )
        .into_response()
}

fn cleanup_response_status(status: cleanup::CleanupStatus) -> StatusCode {
    match status {
        cleanup::CleanupStatus::Completed => StatusCode::OK,
        cleanup::CleanupStatus::Retryable => StatusCode::SERVICE_UNAVAILABLE,
        cleanup::CleanupStatus::Permanent => StatusCode::BAD_REQUEST,
    }
}

fn cleanup_bucket_matches(expected_bucket: &str, configured_bucket: &str) -> bool {
    expected_bucket == configured_bucket
}

fn validate_batch_cleanup_request(
    request: DeleteBlobsRequest,
    configured_bucket: &str,
) -> std::result::Result<std::collections::BTreeSet<String>, BatchCleanupValidationError> {
    if request.hashes.is_empty() || request.hashes.len() > MAX_BATCH_CLEANUP_HASHES {
        return Err(BatchCleanupValidationError::InvalidCount);
    }
    if request.hashes.iter().any(|hash| !cleanup::valid_hash(hash)) {
        return Err(BatchCleanupValidationError::InvalidHash);
    }
    if !cleanup_bucket_matches(&request.expected_bucket, configured_bucket) {
        return Err(BatchCleanupValidationError::BucketMismatch);
    }
    Ok(request
        .hashes
        .into_iter()
        .map(|hash| hash.to_ascii_lowercase())
        .collect())
}

fn batch_cleanup_status(results: &[cleanup::HashCleanupResult]) -> cleanup::CleanupStatus {
    if results
        .iter()
        .all(|result| result.status == cleanup::CleanupStatus::Completed)
    {
        cleanup::CleanupStatus::Completed
    } else {
        cleanup::CleanupStatus::Retryable
    }
}

async fn handle_delete_blob(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(request): Json<DeleteBlobRequest>,
) -> Response {
    if let Err(error) = validate_webhook_auth(&headers, state.config.webhook_secret.as_deref()) {
        return match error {
            WebhookAuthError::Unavailable => cleanup_error(
                StatusCode::SERVICE_UNAVAILABLE,
                cleanup::CleanupStatus::Retryable,
                "cleanup authentication unavailable",
            ),
            WebhookAuthError::Unauthorized => cleanup_error(
                StatusCode::UNAUTHORIZED,
                cleanup::CleanupStatus::Permanent,
                "unauthorized",
            ),
        };
    }
    if !cleanup::valid_hash(&request.hash) {
        return cleanup_error(
            StatusCode::BAD_REQUEST,
            cleanup::CleanupStatus::Permanent,
            "hash must be 64 hexadecimal characters",
        );
    }
    if !cleanup_bucket_matches(&request.expected_bucket, &state.config.gcs_bucket) {
        return cleanup_error(
            StatusCode::CONFLICT,
            cleanup::CleanupStatus::Retryable,
            "cleanup bucket does not match the edge configuration",
        );
    }

    let backend = cleanup::GcsCleanupBackend::new(&state.gcs_client, &state.config.gcs_bucket);
    let result = cleanup::cleanup_hash(&backend, &request.hash.to_ascii_lowercase()).await;
    (cleanup_response_status(result.status), Json(result)).into_response()
}

async fn handle_delete_blobs(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(request): Json<DeleteBlobsRequest>,
) -> Response {
    if let Err(error) = validate_webhook_auth(&headers, state.config.webhook_secret.as_deref()) {
        return match error {
            WebhookAuthError::Unavailable => cleanup_error(
                StatusCode::SERVICE_UNAVAILABLE,
                cleanup::CleanupStatus::Retryable,
                "cleanup authentication unavailable",
            ),
            WebhookAuthError::Unauthorized => cleanup_error(
                StatusCode::UNAUTHORIZED,
                cleanup::CleanupStatus::Permanent,
                "unauthorized",
            ),
        };
    }
    let hashes = match validate_batch_cleanup_request(request, &state.config.gcs_bucket) {
        Ok(hashes) => hashes,
        Err(BatchCleanupValidationError::InvalidCount) => {
            return cleanup_error(
                StatusCode::BAD_REQUEST,
                cleanup::CleanupStatus::Permanent,
                "hashes must contain between 1 and 20 entries",
            );
        }
        Err(BatchCleanupValidationError::InvalidHash) => {
            return cleanup_error(
                StatusCode::BAD_REQUEST,
                cleanup::CleanupStatus::Permanent,
                "every hash must be 64 hexadecimal characters",
            );
        }
        Err(BatchCleanupValidationError::BucketMismatch) => {
            return cleanup_error(
                StatusCode::CONFLICT,
                cleanup::CleanupStatus::Retryable,
                "cleanup bucket does not match the edge configuration",
            );
        }
    };
    let backend = cleanup::GcsCleanupBackend::new(&state.gcs_client, &state.config.gcs_bucket);
    let deadline = tokio::time::Instant::now() + cleanup::CLEANUP_REQUEST_DEADLINE;
    let results = stream::iter(hashes)
        .map(|hash| {
            let backend = &backend;
            async move { cleanup::cleanup_hash_before(backend, &hash, deadline).await }
        })
        .buffer_unordered(BATCH_CLEANUP_CONCURRENCY)
        .collect::<Vec<_>>()
        .await;
    let status = batch_cleanup_status(&results);
    (
        cleanup_response_status(status),
        Json(BatchCleanupResponse { status, results }),
    )
        .into_response()
}

fn validate_delivery_probe_request(
    request: DeliveryProbeRequest,
) -> std::result::Result<Vec<String>, DeliveryProbeValidationError> {
    if request.hashes.is_empty() || request.hashes.len() > MAX_DELIVERY_PROBE_HASHES {
        return Err(DeliveryProbeValidationError::InvalidCount);
    }
    if request.hashes.iter().any(|hash| !cleanup::valid_hash(hash)) {
        return Err(DeliveryProbeValidationError::InvalidHash);
    }
    Ok(request
        .hashes
        .into_iter()
        .map(|hash| hash.to_ascii_lowercase())
        .collect())
}

fn delivery_probe_url(base_url: &str, hash: &str) -> String {
    format!("{}/{}", base_url.trim_end_matches('/'), hash)
}

/// A 2xx means an edge cache still serves the erased object, which is the
/// failure this probe exists to surface. 404 is the expected absent answer;
/// every other status and transport failure is inconclusive, never a failure.
fn classify_delivery_probe_status(status: reqwest::StatusCode) -> DeliveryProbeOutcome {
    if status == reqwest::StatusCode::NOT_FOUND {
        DeliveryProbeOutcome::Absent
    } else if status.is_success() {
        DeliveryProbeOutcome::Present
    } else {
        DeliveryProbeOutcome::Inconclusive
    }
}

fn delivery_probe_response(results: Vec<DeliveryProbeResult>) -> DeliveryProbeResponse {
    let checked = results.len() as u32;
    let absent = results
        .iter()
        .filter(|result| result.outcome == DeliveryProbeOutcome::Absent)
        .count() as u32;
    let present = results
        .iter()
        .filter(|result| result.outcome == DeliveryProbeOutcome::Present)
        .count() as u32;
    let inconclusive = results
        .iter()
        .filter(|result| result.outcome == DeliveryProbeOutcome::Inconclusive)
        .count() as u32;
    DeliveryProbeResponse {
        checked,
        absent,
        present,
        inconclusive,
        results,
    }
}

async fn probe_delivery_url(
    client: &reqwest::Client,
    base_url: &str,
    hash: &str,
) -> DeliveryProbeResult {
    let url = delivery_probe_url(base_url, hash);
    match client.get(&url).send().await {
        Ok(response) => {
            let status = response.status();
            DeliveryProbeResult {
                hash: hash.to_string(),
                outcome: classify_delivery_probe_status(status),
                status: Some(status.as_u16()),
            }
        }
        Err(error) => {
            warn!(hash = %hash, error = %error, "delivery probe request failed");
            DeliveryProbeResult {
                hash: hash.to_string(),
                outcome: DeliveryProbeOutcome::Inconclusive,
                status: None,
            }
        }
    }
}

/// Post-purge check for the vanish path: fetch the erased blobs through the
/// public media host and report whether an edge cache still serves them.
async fn handle_probe_delivery(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(request): Json<DeliveryProbeRequest>,
) -> Response {
    probe_delivery(
        state.config.webhook_secret.as_deref(),
        &state.config.cdn_base_url,
        headers,
        request,
    )
    .await
}

/// The route body, split out so tests can exercise authentication and request
/// validation without building the full application state.
async fn probe_delivery(
    webhook_secret: Option<&str>,
    cdn_base_url: &str,
    headers: HeaderMap,
    request: DeliveryProbeRequest,
) -> Response {
    if let Err(error) = validate_webhook_auth(&headers, webhook_secret) {
        return match error {
            WebhookAuthError::Unavailable => (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ErrorResponse {
                    error: "delivery probe authentication unavailable".to_string(),
                }),
            )
                .into_response(),
            WebhookAuthError::Unauthorized => (
                StatusCode::UNAUTHORIZED,
                Json(ErrorResponse {
                    error: "unauthorized".to_string(),
                }),
            )
                .into_response(),
        };
    }
    let hashes = match validate_delivery_probe_request(request) {
        Ok(hashes) => hashes,
        Err(DeliveryProbeValidationError::InvalidCount) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse {
                    error: format!(
                        "hashes must contain between 1 and {MAX_DELIVERY_PROBE_HASHES} entries"
                    ),
                }),
            )
                .into_response();
        }
        Err(DeliveryProbeValidationError::InvalidHash) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse {
                    error: "every hash must be 64 hexadecimal characters".to_string(),
                }),
            )
                .into_response();
        }
    };

    let client = match reqwest::Client::builder()
        .timeout(DELIVERY_PROBE_REQUEST_TIMEOUT)
        .build()
    {
        Ok(client) => client,
        Err(error) => {
            error!(error = %error, "failed to build delivery probe client");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "delivery probe unavailable".to_string(),
                }),
            )
                .into_response();
        }
    };

    let probes = hashes
        .iter()
        .map(|hash| probe_delivery_url(&client, cdn_base_url, hash));
    let results = match tokio::time::timeout(
        DELIVERY_PROBE_TOTAL_TIMEOUT,
        futures::future::join_all(probes),
    )
    .await
    {
        Ok(results) => results,
        Err(_) => {
            warn!(hashes = hashes.len(), "delivery probe timed out");
            return (
                StatusCode::GATEWAY_TIMEOUT,
                Json(ErrorResponse {
                    error: "delivery probe timed out".to_string(),
                }),
            )
                .into_response();
        }
    };

    let response = delivery_probe_response(results);
    info!(
        checked = response.checked,
        absent = response.absent,
        present = response.present,
        inconclusive = response.inconclusive,
        "delivery probe completed"
    );
    (StatusCode::OK, Json(response)).into_response()
}

const BAKED_UPLOAD_TREE_SHA_PATH: &str = "/app/upload-tree-sha.txt";

fn parse_baked_upload_tree_sha(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.len() == 32
        && trimmed
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        Some(trimmed.to_string())
    } else {
        None
    }
}

fn baked_upload_tree_sha() -> Option<&'static str> {
    static BAKED_SHA: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    BAKED_SHA
        .get_or_init(|| {
            std::fs::read_to_string(BAKED_UPLOAD_TREE_SHA_PATH)
                .ok()
                .and_then(|raw| parse_baked_upload_tree_sha(&raw))
        })
        .as_deref()
}

fn runtime_revision() -> Option<String> {
    std::env::var("K_REVISION")
        .ok()
        .map(|raw| raw.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn build_delete_blobs_ready_body(
    upload_tree_sha: Option<&str>,
    revision: Option<&str>,
) -> serde_json::Value {
    serde_json::json!({
        "status": "ready",
        "contract": "vanish-batch-v2",
        "private_family_cleanup": "all-versions-v1",
        "max_hashes": MAX_BATCH_CLEANUP_HASHES,
        "deadline_seconds": cleanup::CLEANUP_REQUEST_DEADLINE.as_secs(),
        "vanish_audit": "authenticated-v1",
        "bunny_pilot_worker": "verified-v2",
        "delivery_probe": "authenticated-v1",
        "upload_tree_sha": upload_tree_sha,
        "revision": revision,
    })
}

async fn handle_delete_blobs_ready() -> impl IntoResponse {
    let revision = runtime_revision();
    Json(build_delete_blobs_ready_body(
        baked_upload_tree_sha(),
        revision.as_deref(),
    ))
}

async fn handle_delete_blob_health(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(error) = validate_webhook_auth(&headers, state.config.webhook_secret.as_deref()) {
        return match error {
            WebhookAuthError::Unavailable => cleanup_error(
                StatusCode::SERVICE_UNAVAILABLE,
                cleanup::CleanupStatus::Retryable,
                "cleanup authentication unavailable",
            ),
            WebhookAuthError::Unauthorized => cleanup_error(
                StatusCode::UNAUTHORIZED,
                cleanup::CleanupStatus::Permanent,
                "unauthorized",
            ),
        };
    }

    let expected_bucket = match headers
        .get(EXPECTED_GCS_BUCKET_HEADER)
        .and_then(|value| value.to_str().ok())
    {
        Some(bucket) if !bucket.is_empty() => bucket,
        _ => {
            return cleanup_error(
                StatusCode::BAD_REQUEST,
                cleanup::CleanupStatus::Permanent,
                "expected cleanup bucket header is required",
            )
        }
    };
    if !cleanup_bucket_matches(expected_bucket, &state.config.gcs_bucket) {
        return cleanup_error(
            StatusCode::CONFLICT,
            cleanup::CleanupStatus::Retryable,
            "cleanup bucket does not match the expected edge configuration",
        );
    }

    (
        StatusCode::OK,
        Json(CleanupHealthResponse {
            status: cleanup::CleanupStatus::Completed,
        }),
    )
        .into_response()
}

fn auth_error_response(error: anyhow::Error) -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(ErrorResponse {
            error: error.to_string(),
        }),
    )
        .into_response()
}

fn resumable_error_response(error: resumable::ResumableError) -> Response {
    (
        error.status_code(),
        Json(ErrorResponse {
            error: error.to_string(),
        }),
    )
        .into_response()
}

async fn collect_body_bytes(body: Body) -> Result<Bytes> {
    let mut stream = body.into_data_stream();
    let mut bytes = Vec::new();
    while let Some(chunk) = stream.next().await {
        bytes.extend_from_slice(&chunk.map_err(|error| anyhow!("Stream error: {}", error))?);
    }
    Ok(Bytes::from(bytes))
}

fn header_value(value: u64) -> HeaderValue {
    HeaderValue::from_str(&value.to_string()).expect("numeric header values must be valid")
}

/// POST /audit - Receive audit log entries from Fastly edge and write as structured logs.
/// Cloud Run structured logging: JSON on stdout is auto-ingested by Cloud Logging.
/// This gives us: queryable logs, retention policies, export to BigQuery, alerting.
fn emit_audit_log(body: &[u8]) -> Response {
    match serde_json::from_slice::<serde_json::Value>(body) {
        Ok(mut entry) => {
            entry["severity"] = serde_json::json!("NOTICE");
            entry["logging.googleapis.com/labels"] = serde_json::json!({
                "service": "divine-blossom",
                "component": "audit"
            });
            println!("{}", entry);
            StatusCode::OK.into_response()
        }
        Err(error) => {
            error!("Invalid audit log entry: {}", error);
            StatusCode::BAD_REQUEST.into_response()
        }
    }
}

async fn handle_audit_log(body: axum::body::Bytes) -> Response {
    emit_audit_log(&body)
}

async fn handle_vanish_audit_log(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    if validate_webhook_auth(&headers, state.config.webhook_secret.as_deref()).is_err() {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    emit_audit_log(&body)
}

// This header only defers eager HLS work; it never grants encoding permission.
#[derive(Debug, thiserror::Error)]
#[error("X-Divine-Video-Processing must contain exactly one copy-only value")]
struct InvalidVideoProcessing;

fn upload_copy_only(headers: &HeaderMap) -> std::result::Result<bool, InvalidVideoProcessing> {
    let mut values = headers.get_all("x-divine-video-processing").iter();
    let Some(value) = values.next() else {
        return Ok(false);
    };
    if values.next().is_some() || value.as_bytes() != b"copy-only" {
        return Err(InvalidVideoProcessing);
    }
    Ok(true)
}

async fn handle_upload(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    body: Body,
) -> Response {
    match process_upload(state, headers, body).await {
        Ok(response) => (StatusCode::OK, Json(response)).into_response(),
        Err(e) => {
            error!("Upload error: {}", e);
            let status = if e.is::<InvalidVideoProcessing>() {
                StatusCode::BAD_REQUEST
            } else if e.to_string().contains("auth") || e.to_string().contains("Auth") {
                StatusCode::UNAUTHORIZED
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            };
            (
                status,
                Json(ErrorResponse {
                    error: e.to_string(),
                }),
            )
                .into_response()
        }
    }
}

fn resumable_manager(
    state: &AppState,
) -> resumable::ResumableManager<resumable::GcsResumableBackend, resumable::GcsSessionStore> {
    resumable::ResumableManager::new(
        resumable::GcsResumableBackend::new(
            state.gcs_client.clone(),
            state.config.gcs_bucket.clone(),
        ),
        resumable::GcsSessionStore::new(state.gcs_client.clone(), state.config.gcs_bucket.clone()),
        state.config.upload_base_url.clone(),
        state.config.resumable_chunk_size,
        state.config.resumable_session_ttl_secs,
    )
}

async fn handle_resumable_init(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Json(request): Json<resumable::ResumableUploadInitRequest>,
) -> Response {
    let auth_event = match validate_auth(&headers, "upload") {
        Ok(event) => event,
        Err(error) => return auth_error_response(error),
    };

    if let Some(expected_hash) = get_tag_value(&auth_event.tags, "x") {
        if expected_hash.to_lowercase() != request.sha256.to_lowercase() {
            return resumable_error_response(resumable::ResumableError::BadRequest(
                "Declared sha256 does not match Blossom auth hash tag".to_string(),
            ));
        }
    }

    let manager = resumable_manager(state.as_ref());
    match manager.init_session(&auth_event.pubkey, request).await {
        Ok(response) => (StatusCode::OK, Json(response)).into_response(),
        Err(error) => resumable_error_response(error),
    }
}

async fn handle_session_head(
    State(state): State<Arc<AppState>>,
    Path(upload_id): Path<String>,
    headers: axum::http::HeaderMap,
) -> Response {
    let manager = resumable_manager(state.as_ref());
    match manager
        .head_session(
            &upload_id,
            headers
                .get(header::AUTHORIZATION)
                .and_then(|value| value.to_str().ok()),
        )
        .await
    {
        Ok(status) => {
            let mut response = Response::new(Body::empty());
            *response.status_mut() = StatusCode::NO_CONTENT;
            response.headers_mut().insert(
                resumable::SESSION_OFFSET_HEADER,
                header_value(status.next_offset),
            );
            response.headers_mut().insert(
                resumable::SESSION_LENGTH_HEADER,
                header_value(status.declared_size),
            );
            response.headers_mut().insert(
                resumable::SESSION_EXPIRES_HEADER,
                HeaderValue::from_str(&status.expires_at)
                    .expect("session expiry header must be valid ASCII"),
            );
            response.headers_mut().insert(
                resumable::SESSION_CHUNK_SIZE_HEADER,
                header_value(status.chunk_size),
            );
            response
        }
        Err(error) => resumable_error_response(error),
    }
}

async fn handle_session_chunk(
    State(state): State<Arc<AppState>>,
    Path(upload_id): Path<String>,
    headers: axum::http::HeaderMap,
    body: Body,
) -> Response {
    let content_range = match headers
        .get(header::CONTENT_RANGE)
        .and_then(|value| value.to_str().ok())
    {
        Some(value) => value.to_string(),
        None => {
            return resumable_error_response(resumable::ResumableError::BadRequest(
                "Content-Range header required".to_string(),
            ))
        }
    };

    let chunk = match collect_body_bytes(body).await {
        Ok(bytes) => bytes,
        Err(error) => {
            return resumable_error_response(resumable::ResumableError::BadRequest(format!(
                "Failed to read request body: {}",
                error
            )))
        }
    };

    let manager = resumable_manager(state.as_ref());
    match manager
        .upload_chunk(
            &upload_id,
            headers
                .get(header::AUTHORIZATION)
                .and_then(|value| value.to_str().ok()),
            &content_range,
            chunk,
        )
        .await
    {
        Ok(status) => {
            let mut response = Response::new(Body::empty());
            *response.status_mut() = StatusCode::NO_CONTENT;
            response.headers_mut().insert(
                resumable::SESSION_OFFSET_HEADER,
                header_value(status.next_offset),
            );
            response.headers_mut().insert(
                resumable::SESSION_LENGTH_HEADER,
                header_value(status.declared_size),
            );
            response.headers_mut().insert(
                resumable::SESSION_EXPIRES_HEADER,
                HeaderValue::from_str(&status.expires_at)
                    .expect("session expiry header must be valid ASCII"),
            );
            response.headers_mut().insert(
                resumable::SESSION_CHUNK_SIZE_HEADER,
                header_value(status.chunk_size),
            );
            response
        }
        Err(error) => resumable_error_response(error),
    }
}

async fn handle_resumable_complete(
    State(state): State<Arc<AppState>>,
    Path(upload_id): Path<String>,
    headers: axum::http::HeaderMap,
) -> Response {
    let copy_only = match upload_copy_only(&headers) {
        Ok(value) => value,
        Err(error) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse {
                    error: error.to_string(),
                }),
            )
                .into_response()
        }
    };
    let auth_event = match validate_auth(&headers, "upload") {
        Ok(event) => event,
        Err(error) => return auth_error_response(error),
    };

    let manager = resumable_manager(state.as_ref());
    match manager
        .complete_session(&upload_id, &auth_event.pubkey)
        .await
    {
        Ok(mut response) => {
            // Parity with PUT /upload: the poster resolves lazily through the
            // edge, so this path can advertise the same URL instead of a
            // `null` clients must special-case.
            response.thumbnail_url = video_thumbnail_url(
                &state.config.cdn_base_url,
                &response.content_type,
                &response.sha256,
            );

            maybe_trigger_derivatives(
                state.config.transcoder_url.as_deref(),
                state.config.transcriber_url.as_deref(),
                &response,
                &auth_event.pubkey,
                copy_only,
            )
            .await;

            (StatusCode::OK, Json(response)).into_response()
        }
        Err(error) => resumable_error_response(error),
    }
}

async fn handle_resumable_abort(
    State(state): State<Arc<AppState>>,
    Path(upload_id): Path<String>,
    headers: axum::http::HeaderMap,
) -> Response {
    let manager = resumable_manager(state.as_ref());
    match manager
        .abort_session(
            &upload_id,
            headers
                .get(header::AUTHORIZATION)
                .and_then(|value| value.to_str().ok()),
        )
        .await
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => resumable_error_response(error),
    }
}

async fn process_upload(
    state: Arc<AppState>,
    headers: axum::http::HeaderMap,
    body: Body,
) -> Result<UploadResponse> {
    let copy_only = upload_copy_only(&headers)?;
    // Validate auth
    let auth_event = validate_auth(&headers, "upload")?;

    // Get content type
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/octet-stream")
        .to_string();

    // Stream body while hashing (with owner metadata for durability)
    let (sha256_hash, size, all_bytes, sanitize_error, storage_generation) =
        stream_to_gcs_with_hash(
            &state.gcs_client,
            &state.config.gcs_bucket,
            &content_type,
            body,
            &auth_event.pubkey,
        )
        .await?;

    // The poster is no longer extracted here. Clients supply their own cover
    // (mobile uploads the frame the user picked and prefers it over ours), and
    // a request for `{hash}.jpg` that finds nothing in GCS is served by
    // `GET /thumbnail/:hash` via the edge. Returning the URL keeps it resolvable
    // for callers that use it; it is generated on first request instead of on
    // every upload.
    let thumbnail_url =
        video_thumbnail_url(&state.config.cdn_base_url, &content_type, &sha256_hash);

    let mut probe_error: Option<String> = None;
    // Probe video dimensions (non-blocking - failures don't fail the upload)
    let dim = if thumbnail::is_video_type(&content_type) {
        match probe_video_dimensions(&all_bytes).await {
            Ok(d) => {
                info!("Probed video dimensions for {}: {}", sha256_hash, d);
                Some(d)
            }
            Err(e) => {
                error!("Video probe failed for {}: {}", sha256_hash, e);
                probe_error = Some(e.to_string());
                None
            }
        }
    } else {
        None
    };

    let derivative_failure = classify_invalid_media_signal(
        &content_type,
        sanitize_error.as_deref(),
        probe_error.as_deref(),
    );

    if let Some(signal) = derivative_failure.as_ref() {
        report_derivative_failure_to_sentry(
            "divine-upload",
            "derivative-validation",
            &sha256_hash,
            &signal.error_code,
            &signal.error_message,
            signal.terminal,
            Some(&content_type),
            Some(&auth_event.pubkey),
        );
    }

    // Trigger HLS transcoding for videos. Never blocks the upload response, and
    // never fails the upload: the GCS object is already durable at this point.
    // Copy-only callers defer HLS admission until edge policy metadata is committed.
    if !copy_only && thumbnail::is_video_type(&content_type) && derivative_failure.is_none() {
        if let Some(ref transcoder_url) = state.config.transcoder_url {
            let transcoder_url = transcoder_url.clone();
            let hash = sha256_hash.clone();
            let owner = auth_event.pubkey.clone();
            let queue = state.config.transcode_queue.clone();
            tokio::spawn(async move {
                if let Err(e) =
                    trigger_transcoding(&transcoder_url, &hash, &owner, queue.as_ref()).await
                {
                    error!("Failed to trigger transcoding for {}: {}", hash, e);
                }
            });
        } else {
            info!(
                "TRANSCODER_URL not configured, skipping HLS transcoding for {}",
                sha256_hash
            );
        }
    } else if let Some(signal) = derivative_failure.as_ref() {
        warn!(
            "Skipping HLS transcoding for {} due to terminal derivative validation failure {}",
            sha256_hash, signal.error_code
        );
    }

    // Trigger transcript generation for transcribable media (audio/video)
    if is_transcribable_type(&content_type) && derivative_failure.is_none() {
        if let Some(ref transcriber_url) = state.config.transcriber_url {
            let transcriber_url = transcriber_url.clone();
            let hash = sha256_hash.clone();
            let owner = auth_event.pubkey.clone();
            tokio::spawn(async move {
                if let Err(e) = trigger_transcription(&transcriber_url, &hash, &owner).await {
                    error!("Failed to trigger transcription for {}: {}", hash, e);
                }
            });
        } else {
            info!(
                "TRANSCRIBER_URL not configured, skipping transcript generation for {}",
                sha256_hash
            );
        }
    } else if let Some(signal) = derivative_failure.as_ref() {
        warn!(
            "Skipping transcript generation for {} due to terminal derivative validation failure {}",
            sha256_hash, signal.error_code
        );
    }

    // Build response
    let extension = get_extension(&content_type);
    let uploaded = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let transcode_error_code = derivative_failure
        .as_ref()
        .map(|signal| signal.error_code.clone());
    let transcode_error_message = derivative_failure
        .as_ref()
        .map(|signal| signal.error_message.clone());
    let transcode_terminal = derivative_failure
        .as_ref()
        .map(|signal| signal.terminal)
        .unwrap_or(false);

    let transcript_error_code = derivative_failure
        .as_ref()
        .map(|signal| signal.error_code.clone());
    let transcript_error_message = derivative_failure
        .as_ref()
        .map(|signal| signal.error_message.clone());
    let transcript_terminal = derivative_failure
        .as_ref()
        .map(|signal| signal.terminal)
        .unwrap_or(false);

    Ok(UploadResponse {
        sha256: sha256_hash.clone(),
        size,
        content_type,
        uploaded,
        url: format!(
            "{}/{}.{}",
            state.config.cdn_base_url, sha256_hash, extension
        ),
        thumbnail_url,
        dim,
        storage_generation,
        transcode_error_code,
        transcode_error_message,
        transcode_terminal,
        transcript_error_code,
        transcript_error_message,
        transcript_terminal,
    })
}

/// CDN URL where a video's poster is (or will be) served.
///
/// The object may not exist yet: the edge proxies a `{hash}.jpg` miss to
/// `GET /thumbnail/:hash`, which generates and stores the poster on first
/// request. Non-video uploads have no poster and get `None`.
fn video_thumbnail_url(cdn_base_url: &str, content_type: &str, sha256: &str) -> Option<String> {
    thumbnail::is_video_type(content_type).then(|| format!("{}/{}.jpg", cdn_base_url, sha256))
}

/// Whether the upload needs the ffmpeg remux before derivatives can use it.
///
/// A video that already carries moov before mdat is web-compatible as-is, so
/// the remux would only rewrite it into the layout it already has. Clients that
/// export with faststart — which divine-mobile does on every render path — land
/// here and skip an ffmpeg process entirely.
///
/// Anything we cannot positively classify as faststart still gets sanitized,
/// including non-MP4 containers and truncated files. That keeps the remux
/// covering the case it was added for: iPhone captures, which carry moov at the
/// end alongside the malformed atoms the remux strips.
fn needs_derivative_sanitize(content_type: &str, bytes: &[u8]) -> bool {
    thumbnail::is_video_type(content_type) && mp4::is_faststart(bytes) != Some(true)
}

async fn stream_to_gcs_with_hash(
    client: &GcsClient,
    bucket: &str,
    content_type: &str,
    body: Body,
    owner: &str,
) -> Result<(String, u64, Bytes, Option<String>, Option<String>)> {
    let mut original_bytes = Vec::new();

    // Collect body stream first; original bytes remain the source of truth for hashing/storage.
    let mut stream = body.into_data_stream();
    while let Some(chunk_result) = stream.next().await {
        let chunk = chunk_result.map_err(|e| anyhow!("Stream error: {}", e))?;
        original_bytes.extend_from_slice(&chunk);
    }

    // Keep original bytes immutable for hash/storage integrity. Sharing them as
    // `Bytes` keeps the later clones refcount bumps instead of full copies.
    let original_bytes = Bytes::from(original_bytes);

    // The remux output stays in-process: only ffprobe reads it, and it is never
    // stored. The transcoder fetches the original blob from GCS itself, so a
    // skipped remux changes nothing about what downstream services receive.
    let mut sanitize_error = None;

    let derivative_bytes = if needs_derivative_sanitize(content_type, &original_bytes) {
        match sanitize_video(&original_bytes).await {
            Ok(sanitized) => {
                info!(
                    "Prepared sanitized derivative bytes: {} -> {} bytes",
                    original_bytes.len(),
                    sanitized.len(),
                );
                Bytes::from(sanitized)
            }
            Err(e) => {
                // Non-fatal: user-caused (corrupt upload, missing moov atom, etc.)
                // Keep original bytes for derivative processing if sanitization fails
                warn!(
                    "Video sanitization failed for derivatives, using original: {}",
                    e
                );
                sanitize_error = Some(e.to_string());
                original_bytes.clone()
            }
        }
    } else {
        if thumbnail::is_video_type(content_type) {
            info!("Video is already faststart, skipping the derivative remux");
        }
        original_bytes.clone()
    };

    // Hash and store the original uploaded bytes.
    let mut hasher = Sha256::new();
    hasher.update(&original_bytes);
    let total_size = original_bytes.len() as u64;
    let sha256_hash = hex::encode(hasher.finalize());

    // Check if blob already exists
    let exists = client
        .get_object(
            &google_cloud_storage::http::objects::get::GetObjectRequest {
                bucket: bucket.to_string(),
                object: sha256_hash.clone(),
                ..Default::default()
            },
        )
        .await
        .is_ok();

    if exists {
        info!("Blob {} already exists, skipping upload", sha256_hash);
        // Never claim an unverified pre-existing object's generation is verified.
        return Ok((sha256_hash, total_size, derivative_bytes, sanitize_error, None));
    }

    // Upload to GCS
    let upload_type = UploadType::Simple(Media::new(sha256_hash.clone()));
    let req = UploadObjectRequest {
        bucket: bucket.to_string(),
        ..Default::default()
    };

    let uploaded = client
        .upload_object(&req, original_bytes.clone(), &upload_type)
        .await
        .map_err(|e| anyhow!("GCS upload failed: {}", e))?;
    let storage_generation = positive_storage_generation(uploaded.generation);

    // Set content type and owner metadata for durability
    let mut metadata_map = std::collections::HashMap::new();
    metadata_map.insert("owner".to_string(), owner.to_string());

    let update_req = google_cloud_storage::http::objects::patch::PatchObjectRequest {
        bucket: bucket.to_string(),
        object: sha256_hash.clone(),
        if_generation_match: (uploaded.generation > 0).then_some(uploaded.generation),
        metadata: Some(Object {
            content_type: Some(content_type.to_string()),
            metadata: Some(metadata_map),
            ..Default::default()
        }),
        ..Default::default()
    };
    let _ = client.patch_object(&update_req).await;

    info!(
        "Uploaded {} bytes as {} (owner: {})",
        total_size, sha256_hash, owner
    );
    Ok((
        sha256_hash,
        total_size,
        derivative_bytes,
        sanitize_error,
        storage_generation,
    ))
}

fn media_source_candidates(hash: &str) -> [String; 3] {
    [
        hash.to_string(),
        format!("{}/hls/stream_720p.ts", hash),
        format!("{}/hls/stream_480p.ts", hash),
    ]
}

async fn download_best_available_media_bytes(
    client: &GcsClient,
    bucket: &str,
    hash: &str,
) -> Result<(Vec<u8>, String)> {
    let mut failures = Vec::new();

    for object in media_source_candidates(hash) {
        match client
            .download_object(
                &GetObjectRequest {
                    bucket: bucket.to_string(),
                    object: object.clone(),
                    ..Default::default()
                },
                &DownloadRange::default(),
            )
            .await
        {
            Ok(data) => {
                if object == hash {
                    return Ok((data, object));
                }

                warn!(
                    "Original blob missing for {}, using fallback media source {} for thumbnail generation",
                    hash, object
                );
                return Ok((data, object));
            }
            Err(e) => failures.push(format!("{}: {}", object, e)),
        }
    }

    Err(anyhow!(
        "No recoverable media source found for {} ({})",
        hash,
        failures.join(" | ")
    ))
}

/// Concurrent on-demand poster extractions allowed per instance.
///
/// Each extraction runs a whole ffmpeg process over a temp copy of the video.
/// `spawn_blocking` alone would let a cold-feed burst launch one per request
/// up to the blocking pool's size; this bound keeps such a burst from
/// exhausting the instance's CPU and memory while queued requests wait.
const MAX_CONCURRENT_THUMBNAIL_EXTRACTIONS: usize = 8;
const THUMBNAIL_EXTRACTION_WAIT: Duration = Duration::from_secs(12);
const THUMBNAIL_NEGATIVE_CACHE_TTL: Duration = Duration::from_secs(5 * 60);

static THUMBNAIL_EXTRACTION_SLOTS: LazyLock<Semaphore> =
    LazyLock::new(|| Semaphore::new(MAX_CONCURRENT_THUMBNAIL_EXTRACTIONS));
static THUMBNAIL_IN_FLIGHT: LazyLock<Mutex<HashMap<String, Arc<Mutex<()>>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static THUMBNAIL_NEGATIVE_CACHE: LazyLock<Mutex<HashMap<String, Instant>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn attach_thumbnail_cache_headers(response: &mut Response) {
    // Once a token decides who gets a thumbnail (or on `/thumbnail/auth-check`),
    // no shared cache may store any answer from this route (issue divine-upload-server#52).
    let headers = response.headers_mut();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    headers.append(
        header::VARY,
        HeaderValue::from_static(thumbnail_auth::HEADER),
    );
}

/// Non-destructive credential check for repair and backfill scripts before they
/// delete stored JPEGs. Distinguishes open mode vs a verified token without
/// touching storage or emitting `/thumbnail/:hash` rollout logs.
async fn handle_thumbnail_auth_check(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    let mut response = match &state.config.thumbnail_auth {
        thumbnail_auth::Policy::Open => (
            StatusCode::NO_CONTENT,
            [(thumbnail_auth::AUTH_STATUS_HEADER, "open")],
        )
            .into_response(),
        thumbnail_auth::Policy::Observe(_) | thumbnail_auth::Policy::Required(_) => {
            if state.config.thumbnail_auth.verify_presented_token(&headers) {
                (
                    StatusCode::NO_CONTENT,
                    [(thumbnail_auth::AUTH_STATUS_HEADER, "verified")],
                )
                    .into_response()
            } else {
                thumbnail_not_found()
            }
        }
    };
    attach_thumbnail_cache_headers(&mut response);
    response
}

/// On-demand thumbnail generation endpoint.
///
/// Downloads video from GCS, generates thumbnail, stores it, returns the image.
async fn handle_thumbnail_generate(
    State(state): State<Arc<AppState>>,
    Path(hash): Path<String>,
    headers: HeaderMap,
) -> Response {
    let guarded = !matches!(state.config.thumbnail_auth, thumbnail_auth::Policy::Open);
    let mut response = thumbnail_response(state, hash, headers).await;
    if guarded {
        attach_thumbnail_cache_headers(&mut response);
    }
    response
}

/// 404 for a thumbnail whose video can't be found. A request refused for a
/// missing service token gets this same response, so a refusal reveals nothing.
fn thumbnail_not_found() -> Response {
    (
        StatusCode::NOT_FOUND,
        [(header::CONTENT_TYPE, "application/json")],
        Json(ErrorResponse {
            error: "Video not found".to_string(),
        })
        .into_response(),
    )
        .into_response()
}

async fn thumbnail_response(state: Arc<AppState>, hash: String, headers: HeaderMap) -> Response {
    // Blossom decides who may see a thumbnail before it calls this route, so
    // only the caller holding its service token should reach storage. Check
    // first: a refused caller gets the missing-video 404 before any storage I/O.
    let decision = state.config.thumbnail_auth.decide(&headers);
    thumbnail_auth::log_decision(&state.config.thumbnail_auth, &decision, &headers);
    if matches!(decision, thumbnail_auth::Decision::Reject(_)) {
        return thumbnail_not_found();
    }

    // Validate hash format (64 hex characters)
    if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
        return (
            StatusCode::BAD_REQUEST,
            [(header::CONTENT_TYPE, "application/json")],
            Json(ErrorResponse {
                error: "Invalid hash format".to_string(),
            })
            .into_response(),
        )
            .into_response();
    }

    let hash = hash.to_lowercase();
    generate_thumbnail_response(state, hash).await
}

async fn generate_thumbnail_response(state: Arc<AppState>, hash: String) -> Response {
    // First check if thumbnail already exists
    let thumb_path = format!("{}.jpg", hash);
    if let Some(response) = download_existing_thumbnail(&state, &thumb_path).await {
        return response;
    }

    if thumbnail_generation_recently_failed(&hash).await {
        return thumbnail_generation_unavailable_response("Thumbnail generation previously failed");
    }

    let generation_lock = thumbnail_generation_lock(&hash).await;
    let _generation_guard =
        match tokio::time::timeout(THUMBNAIL_EXTRACTION_WAIT, generation_lock.lock()).await {
            Ok(guard) => guard,
            Err(_) => {
                warn!(
                    "Timed out waiting for in-flight thumbnail generation for {}",
                    hash
                );
                return thumbnail_generation_busy_response();
            }
        };

    // Another request may have generated or failed this poster while we waited.
    if let Some(response) = download_existing_thumbnail(&state, &thumb_path).await {
        finish_thumbnail_generation(&hash, &generation_lock).await;
        return response;
    }
    if thumbnail_generation_recently_failed(&hash).await {
        finish_thumbnail_generation(&hash, &generation_lock).await;
        return thumbnail_generation_unavailable_response("Thumbnail generation previously failed");
    }

    // Download the original blob, or fall back to the best available HLS transport stream.
    let (video_data, source_object) = match download_best_available_media_bytes(
        &state.gcs_client,
        &state.config.gcs_bucket,
        &hash,
    )
    .await
    {
        Ok(result) => result,
        Err(e) => {
            error!("Failed to download video {}: {}", hash, e);
            finish_thumbnail_generation(&hash, &generation_lock).await;
            return thumbnail_not_found();
        }
    };

    if source_object != hash {
        warn!(
            "Generating thumbnail for {} from fallback source {}",
            hash, source_object
        );
    }

    // Generate thumbnail. `extract_thumbnail` shells out with a synchronous
    // `Command`, so it must not run on a runtime worker — a cold feed can ask
    // for many posters at once and would otherwise stall unrelated requests.
    // The semaphore bounds how many of those ffmpeg processes run at once.
    let extraction = match tokio::time::timeout(
        THUMBNAIL_EXTRACTION_WAIT,
        THUMBNAIL_EXTRACTION_SLOTS.acquire(),
    )
    .await
    {
        Ok(permit) => {
            let permit = permit.expect("the extraction semaphore is never closed");
            let extraction =
                tokio::task::spawn_blocking(move || thumbnail::extract_thumbnail(&video_data))
                    .await
                    .map_err(|e| anyhow!("Thumbnail extraction task panicked: {}", e))
                    .and_then(|result| result);
            drop(permit);
            extraction
        }
        Err(_) => {
            warn!(
                "Timed out waiting for thumbnail extraction slot for {}",
                hash
            );
            finish_thumbnail_generation(&hash, &generation_lock).await;
            return thumbnail_generation_busy_response();
        }
    };

    let thumb_result = match extraction {
        Ok(result) => result,
        Err(e) => {
            error!("Failed to generate thumbnail for {}: {}", hash, e);
            remember_thumbnail_generation_failure(&hash).await;
            finish_thumbnail_generation(&hash, &generation_lock).await;
            return thumbnail_generation_unavailable_response("Failed to generate thumbnail");
        }
    };

    // Upload thumbnail to GCS
    let thumb_path = format!("{}.jpg", hash);
    let mut media = Media::new(thumb_path.clone());
    media.content_type = thumb_result.content_type.clone().into();
    let upload_type = UploadType::Simple(media);
    let req = UploadObjectRequest {
        bucket: state.config.gcs_bucket.clone(),
        ..Default::default()
    };

    if let Err(e) = state
        .gcs_client
        .upload_object(&req, Bytes::from(thumb_result.data.clone()), &upload_type)
        .await
    {
        error!("Failed to upload thumbnail for {}: {}", hash, e);
        // Still return the thumbnail even if upload failed
    }

    info!("Generated on-demand thumbnail for {}", hash);
    clear_thumbnail_generation_failure(&hash).await;
    finish_thumbnail_generation(&hash, &generation_lock).await;

    // Return the thumbnail image
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "image/jpeg")],
        thumb_result.data,
    )
        .into_response()
}

async fn download_existing_thumbnail(state: &Arc<AppState>, thumb_path: &str) -> Option<Response> {
    let thumb_exists = state
        .gcs_client
        .get_object(&GetObjectRequest {
            bucket: state.config.gcs_bucket.clone(),
            object: thumb_path.to_string(),
            ..Default::default()
        })
        .await
        .is_ok();

    if !thumb_exists {
        return None;
    }

    match state
        .gcs_client
        .download_object(
            &GetObjectRequest {
                bucket: state.config.gcs_bucket.clone(),
                object: thumb_path.to_string(),
                ..Default::default()
            },
            &DownloadRange::default(),
        )
        .await
    {
        Ok(data) => {
            Some((StatusCode::OK, [(header::CONTENT_TYPE, "image/jpeg")], data).into_response())
        }
        Err(e) => {
            error!("Failed to download existing thumbnail: {}", e);
            None
        }
    }
}

async fn thumbnail_generation_lock(hash: &str) -> Arc<Mutex<()>> {
    let mut in_flight = THUMBNAIL_IN_FLIGHT.lock().await;
    in_flight
        .entry(hash.to_string())
        .or_insert_with(|| Arc::new(Mutex::new(())))
        .clone()
}

async fn finish_thumbnail_generation(hash: &str, lock: &Arc<Mutex<()>>) {
    let mut in_flight = THUMBNAIL_IN_FLIGHT.lock().await;
    if in_flight
        .get(hash)
        .is_some_and(|current| Arc::ptr_eq(current, lock) && Arc::strong_count(lock) == 2)
    {
        in_flight.remove(hash);
    }
}

async fn thumbnail_generation_recently_failed(hash: &str) -> bool {
    let now = Instant::now();
    let mut cache = THUMBNAIL_NEGATIVE_CACHE.lock().await;
    match cache.get(hash) {
        Some(expires_at) if *expires_at > now => true,
        Some(_) => {
            cache.remove(hash);
            false
        }
        None => false,
    }
}

async fn remember_thumbnail_generation_failure(hash: &str) {
    THUMBNAIL_NEGATIVE_CACHE.lock().await.insert(
        hash.to_string(),
        Instant::now() + THUMBNAIL_NEGATIVE_CACHE_TTL,
    );
}

async fn clear_thumbnail_generation_failure(hash: &str) {
    THUMBNAIL_NEGATIVE_CACHE.lock().await.remove(hash);
}

fn thumbnail_generation_busy_response() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::RETRY_AFTER, "5"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        Json(ErrorResponse {
            error: "Thumbnail generation is busy".to_string(),
        })
        .into_response(),
    )
        .into_response()
}

fn thumbnail_generation_unavailable_response(message: &str) -> Response {
    (
        StatusCode::UNPROCESSABLE_ENTITY,
        [(header::CONTENT_TYPE, "application/json")],
        Json(ErrorResponse {
            error: message.to_string(),
        })
        .into_response(),
    )
        .into_response()
}

fn new_temp_media_path(suffix: &str) -> Result<tempfile::TempPath> {
    NamedTempFile::with_suffix(suffix)
        .map(|file| file.into_temp_path())
        .map_err(|e| anyhow!("Failed to create temp file {}: {}", suffix, e))
}

/// Sanitize a video file by remuxing with ffmpeg
/// This strips invalid MP4 atoms (e.g. malformed clap boxes from iPhone),
/// ensures faststart (moov before mdat), and produces a web-compatible MP4.
/// Uses -c copy so it's lossless and fast (no re-encoding).
async fn sanitize_video(input_bytes: &[u8]) -> Result<Vec<u8>> {
    use tokio::process::Command;

    let input_path = new_temp_media_path(".mp4")?;
    let output_path = new_temp_media_path(".mp4")?;

    // Write input to temp file
    tokio::fs::write(&input_path, input_bytes)
        .await
        .map_err(|e| anyhow!("Failed to write temp input: {}", e))?;

    // Remux with ffmpeg: -c copy (no re-encode), +faststart (moov at front)
    let output = Command::new("ffmpeg")
        .args([
            "-y", // Overwrite output
            "-v",
            "warning", // Only show warnings/errors
            "-i",
            input_path.to_str().unwrap(),
            "-c",
            "copy", // Copy streams without re-encoding
            "-movflags",
            "+faststart", // Put moov atom at front
            output_path.to_str().unwrap(),
        ])
        .output()
        .await
        .map_err(|e| anyhow!("Failed to run ffmpeg: {}", e))?;

    // Clean up input
    let _ = input_path.close();

    if !output.status.success() {
        let _ = output_path.close();
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(anyhow!("ffmpeg sanitize failed: {}", stderr));
    }

    // Read sanitized output
    let sanitized = tokio::fs::read(&output_path)
        .await
        .map_err(|e| anyhow!("Failed to read sanitized output: {}", e))?;

    // Clean up output
    let _ = output_path.close();

    Ok(sanitized)
}

/// Probe video data with ffprobe to get display dimensions (respecting rotation metadata).
/// Returns "WIDTHxHEIGHT" string suitable for the Nostr `dim` imeta tag.
async fn probe_video_dimensions(video_bytes: &[u8]) -> Result<String> {
    use tokio::process::Command;

    let probe_path = new_temp_media_path(".mp4")?;

    // Write to temp file for ffprobe
    tokio::fs::write(&probe_path, video_bytes)
        .await
        .map_err(|e| anyhow!("Failed to write temp file for probe: {}", e))?;

    let output = Command::new("ffprobe")
        .args([
            "-v",
            "quiet",
            "-print_format",
            "json",
            "-show_streams",
            "-select_streams",
            "v:0",
            probe_path.to_str().unwrap(),
        ])
        .output()
        .await
        .map_err(|e| anyhow!("Failed to run ffprobe: {}", e))?;

    // Clean up temp file
    let _ = probe_path.close();

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(anyhow!("ffprobe failed: {}", stderr));
    }

    let json: serde_json::Value = serde_json::from_slice(&output.stdout)
        .map_err(|e| anyhow!("Failed to parse ffprobe output: {}", e))?;

    let stream = json["streams"]
        .as_array()
        .and_then(|s| s.first())
        .ok_or_else(|| anyhow!("No video stream found"))?;

    let width = stream["width"].as_u64().unwrap_or(0) as u32;
    let height = stream["height"].as_u64().unwrap_or(0) as u32;

    if width == 0 || height == 0 {
        return Err(anyhow!("Could not determine video dimensions"));
    }

    // Check rotation from tags (older FFmpeg / older files)
    let mut rotation: i32 = stream["tags"]["rotate"]
        .as_str()
        .and_then(|r| r.parse().ok())
        .unwrap_or(0);

    // Check side_data_list for Display Matrix rotation (newer FFmpeg)
    if rotation == 0 {
        if let Some(side_data) = stream["side_data_list"].as_array() {
            for sd in side_data {
                if sd["side_data_type"].as_str() == Some("Display Matrix") {
                    if let Some(r) = sd["rotation"].as_f64() {
                        rotation = r.round() as i32;
                    } else if let Some(r) =
                        sd["rotation"].as_str().and_then(|s| s.parse::<f64>().ok())
                    {
                        rotation = r.round() as i32;
                    }
                }
            }
        }
    }

    let rotation_abs = rotation.unsigned_abs() % 360;

    // Compute display dimensions (after applying rotation)
    let (display_width, display_height) = if rotation_abs == 90 || rotation_abs == 270 {
        (height, width)
    } else {
        (width, height)
    };

    Ok(format!("{}x{}", display_width, display_height))
}

#[cfg(test)]
mod tests {
    use super::{
        batch_cleanup_status, classify_delivery_probe_status, classify_invalid_media_signal,
        cleanup_bucket_matches, cleanup_response_status, delivery_probe_response,
        delivery_probe_url, media_source_candidates, needs_derivative_sanitize,
        new_temp_media_path, probe_delivery, validate_batch_cleanup_request,
        validate_delivery_probe_request, validate_webhook_auth, video_thumbnail_url,
        BatchCleanupValidationError, DeleteBlobsRequest, DeliveryProbeOutcome,
        DeliveryProbeRequest, DeliveryProbeResult, DeliveryProbeValidationError,
        EXPECTED_GCS_BUCKET_HEADER, MAX_BATCH_CLEANUP_HASHES, MAX_DELIVERY_PROBE_HASHES,
    };
    use axum::http::{header, HeaderMap, HeaderValue, StatusCode};

    #[test]
    fn cleanup_outcomes_have_distinct_http_classes() {
        assert_eq!(
            cleanup_response_status(crate::cleanup::CleanupStatus::Completed),
            axum::http::StatusCode::OK
        );
        assert_eq!(
            cleanup_response_status(crate::cleanup::CleanupStatus::Retryable),
            axum::http::StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            cleanup_response_status(crate::cleanup::CleanupStatus::Permanent),
            axum::http::StatusCode::BAD_REQUEST
        );
    }

    #[test]
    fn cleanup_requires_the_edge_and_cloud_run_bucket_to_match() {
        assert!(cleanup_bucket_matches("media", "media"));
        assert!(!cleanup_bucket_matches("edge-media", "cloud-media"));
        assert_eq!(EXPECTED_GCS_BUCKET_HEADER, "x-expected-gcs-bucket");
    }

    #[test]
    fn cleanup_authorization_rejects_missing_and_wrong_bearer_tokens() {
        let mut headers = HeaderMap::new();
        assert!(validate_webhook_auth(&headers, Some("expected")).is_err());

        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer wrong"),
        );
        assert!(validate_webhook_auth(&headers, Some("expected")).is_err());
        assert!(validate_webhook_auth(&headers, None).is_err());
    }

    #[test]
    fn cleanup_authorization_accepts_matching_bearer_token() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer expected"),
        );

        assert!(validate_webhook_auth(&headers, Some("expected")).is_ok());
    }

    #[test]
    fn batch_cleanup_accepts_the_edge_limit_and_normalizes_hashes() {
        let hashes = (0..MAX_BATCH_CLEANUP_HASHES)
            .map(|index| format!("{index:064X}"))
            .collect();
        let validated = validate_batch_cleanup_request(
            DeleteBlobsRequest {
                hashes,
                expected_bucket: "media".to_string(),
            },
            "media",
        )
        .expect("the documented edge batch must fit");

        assert_eq!(validated.len(), MAX_BATCH_CLEANUP_HASHES);
        assert!(validated
            .iter()
            .all(|hash| hash == &hash.to_ascii_lowercase()));
    }

    #[test]
    fn batch_cleanup_rejects_invalid_count_hash_and_bucket() {
        let hash = "a".repeat(64);
        let too_many = vec![hash.clone(); MAX_BATCH_CLEANUP_HASHES + 1];

        assert_eq!(
            validate_batch_cleanup_request(
                DeleteBlobsRequest {
                    hashes: too_many,
                    expected_bucket: "media".to_string(),
                },
                "media",
            ),
            Err(BatchCleanupValidationError::InvalidCount)
        );
        assert_eq!(
            validate_batch_cleanup_request(
                DeleteBlobsRequest {
                    hashes: vec!["not-a-hash".to_string()],
                    expected_bucket: "media".to_string(),
                },
                "media",
            ),
            Err(BatchCleanupValidationError::InvalidHash)
        );
        assert_eq!(
            validate_batch_cleanup_request(
                DeleteBlobsRequest {
                    hashes: vec![hash],
                    expected_bucket: "other-media".to_string(),
                },
                "media",
            ),
            Err(BatchCleanupValidationError::BucketMismatch)
        );
    }

    #[tokio::test]
    async fn cleanup_readiness_advertises_private_generation_contract() {
        let response =
            axum::response::IntoResponse::into_response(super::handle_delete_blobs_ready().await);
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["private_family_cleanup"], "all-versions-v1");
        assert!(body.get("upload_tree_sha").is_some());
        assert!(body.get("revision").is_some());

        let populated = super::build_delete_blobs_ready_body(
            Some("0123456789abcdef0123456789abcdef"),
            Some("blossom-upload-rust-00054-abc"),
        );
        assert_eq!(
            populated["upload_tree_sha"],
            "0123456789abcdef0123456789abcdef"
        );
        assert_eq!(populated["revision"], "blossom-upload-rust-00054-abc");
    }

    #[test]
    fn parse_baked_upload_tree_sha_requires_32_lowercase_hex_chars() {
        assert_eq!(
            super::parse_baked_upload_tree_sha("0123456789abcdef0123456789abcdef\n").as_deref(),
            Some("0123456789abcdef0123456789abcdef")
        );
        assert_eq!(super::parse_baked_upload_tree_sha(""), None);
        assert_eq!(
            super::parse_baked_upload_tree_sha("0123456789ABCDEF0123456789ABCDEF"),
            None
        );
        assert_eq!(super::parse_baked_upload_tree_sha("0123456789abcdef"), None);
    }

    #[test]
    fn batch_cleanup_rollup_is_retryable_if_any_hash_fails() {
        let completed = crate::cleanup::HashCleanupResult {
            hash: "a".repeat(64),
            status: crate::cleanup::CleanupStatus::Completed,
            main_deleted_or_absent: true,
            private_family: Some(crate::cleanup::PrivateFamilyCleanup::Absent),
            bounded_progress: false,
            deleted: 1,
            absent: 0,
            failures: Vec::new(),
        };
        let retryable = crate::cleanup::HashCleanupResult {
            hash: "b".repeat(64),
            status: crate::cleanup::CleanupStatus::Retryable,
            main_deleted_or_absent: true,
            private_family: None,
            bounded_progress: false,
            deleted: 0,
            absent: 1,
            failures: vec!["verification failed".to_string()],
        };

        assert_eq!(
            batch_cleanup_status(&[completed]),
            crate::cleanup::CleanupStatus::Completed
        );
        assert_eq!(
            batch_cleanup_status(&[retryable]),
            crate::cleanup::CleanupStatus::Retryable
        );
    }

    #[test]
    fn temp_media_paths_are_unique_per_request() {
        let first = new_temp_media_path(".mp4").expect("first temp path");
        let second = new_temp_media_path(".mp4").expect("second temp path");
        let first_path = first.to_string_lossy().to_string();
        let second_path = second.to_string_lossy().to_string();

        assert_ne!(first_path, second_path);
        assert!(first_path.ends_with(".mp4"));
        assert!(second_path.ends_with(".mp4"));
    }

    #[test]
    fn media_source_candidates_prefer_original_then_hls_variants() {
        let hash = "5b48aa1fcf30af61243ac9307eb98b7fa22df1c58573c3ca5d1b14fc30099929";
        let candidates = media_source_candidates(hash);

        assert_eq!(candidates[0], hash);
        assert_eq!(candidates[1], format!("{}/hls/stream_720p.ts", hash));
        assert_eq!(candidates[2], format!("{}/hls/stream_480p.ts", hash));
    }

    #[test]
    fn invalid_media_classification_marks_sanitize_failure_terminal() {
        let signal = classify_invalid_media_signal(
            "video/mp4",
            Some("ffmpeg sanitize failed: moov atom not found"),
            None,
        )
        .expect("sanitize failure should mark invalid media");

        assert_eq!(signal.error_code, "invalid_media");
        assert!(signal.terminal);
        assert!(signal.error_message.contains("moov atom not found"));
    }

    #[test]
    fn invalid_media_classification_marks_probe_failure_terminal() {
        let signal = classify_invalid_media_signal(
            "video/mp4",
            None,
            Some("ffprobe failed: Invalid data found when processing input"),
        )
        .expect("probe failure should mark invalid media");

        assert_eq!(signal.error_code, "invalid_media");
        assert!(signal.terminal);
        assert!(signal
            .error_message
            .contains("Invalid data found when processing input"));
    }

    #[test]
    fn invalid_media_classification_ignores_non_video_uploads() {
        // Images never run the derivative pipeline, so a stray error string
        // must not gate them out of anything.
        let signal = classify_invalid_media_signal(
            "image/jpeg",
            Some("ffmpeg sanitize failed: moov atom not found"),
            Some("ffprobe failed: Invalid data found when processing input"),
        );

        assert!(signal.is_none());
    }

    #[test]
    fn invalid_media_classification_passes_clean_videos() {
        assert!(classify_invalid_media_signal("video/mp4", None, None).is_none());
    }

    /// Build a minimal top-level box sequence for the sanitize-gate tests.
    fn mp4_with_box_order(order: [&[u8; 4]; 2]) -> Vec<u8> {
        let mut data = Vec::new();
        for box_type in [b"ftyp", order[0], order[1]] {
            data.extend((16u32).to_be_bytes());
            data.extend_from_slice(box_type);
            data.extend(std::iter::repeat_n(0u8, 8));
        }
        data
    }

    #[test]
    fn sanitize_gate_skips_videos_that_are_already_faststart() {
        let faststart = mp4_with_box_order([b"moov", b"mdat"]);

        assert!(!needs_derivative_sanitize("video/mp4", &faststart));
    }

    #[test]
    fn sanitize_gate_remuxes_videos_with_trailing_moov() {
        let trailing_moov = mp4_with_box_order([b"mdat", b"moov"]);

        assert!(needs_derivative_sanitize("video/mp4", &trailing_moov));
    }

    #[test]
    fn sanitize_gate_remuxes_videos_it_cannot_classify() {
        // WebM and anything else we cannot parse must keep going through the
        // remux — skipping on "unknown" would ship unsanitized bytes onward.
        let webm = [0x1A, 0x45, 0xDF, 0xA3, 0x01, 0x00, 0x00, 0x00];

        assert!(needs_derivative_sanitize("video/webm", &webm));
        assert!(needs_derivative_sanitize("video/mp4", &[]));
    }

    #[test]
    fn sanitize_gate_ignores_non_video_uploads() {
        assert!(!needs_derivative_sanitize(
            "image/jpeg",
            &[0xFF, 0xD8, 0xFF, 0xE0]
        ));
    }

    #[test]
    fn thumbnail_url_is_only_advertised_for_videos() {
        let hash = "0a828bd76eb27c56dee1e970a2e73fe2b2e1ca4443550bbf6e0ee3aa9273e421";

        assert_eq!(
            video_thumbnail_url("https://cdn.example.com", "video/mp4", hash),
            Some(format!("https://cdn.example.com/{hash}.jpg"))
        );
        assert_eq!(
            video_thumbnail_url("https://cdn.example.com", "image/jpeg", hash),
            None
        );
    }

    #[test]
    fn delivery_probe_accepts_a_bounded_sample_and_normalizes_hashes() {
        let upper = "0A828BD76EB27C56DEE1E970A2E73FE2B2E1CA4443550BBF6E0EE3AA9273E421";
        let request = DeliveryProbeRequest {
            hashes: vec![upper.to_string()],
        };

        let hashes = validate_delivery_probe_request(request).expect("bounded sample accepted");
        assert_eq!(hashes, vec![upper.to_ascii_lowercase()]);

        let too_many = DeliveryProbeRequest {
            hashes: vec!["ab".repeat(32); MAX_DELIVERY_PROBE_HASHES + 1],
        };
        assert_eq!(
            validate_delivery_probe_request(too_many),
            Err(DeliveryProbeValidationError::InvalidCount)
        );

        let empty = DeliveryProbeRequest { hashes: vec![] };
        assert_eq!(
            validate_delivery_probe_request(empty),
            Err(DeliveryProbeValidationError::InvalidCount)
        );
    }

    #[test]
    fn delivery_probe_rejects_anything_that_is_not_a_full_hex_hash() {
        for bad in ["", "abc", &"g".repeat(64), &"a".repeat(63), &"a".repeat(65)] {
            let request = DeliveryProbeRequest {
                hashes: vec![bad.to_string()],
            };
            assert_eq!(
                validate_delivery_probe_request(request),
                Err(DeliveryProbeValidationError::InvalidHash),
                "expected {bad:?} to be rejected"
            );
        }
    }

    #[test]
    fn delivery_probe_classifies_only_2xx_as_present() {
        assert_eq!(
            classify_delivery_probe_status(reqwest::StatusCode::OK),
            DeliveryProbeOutcome::Present
        );
        assert_eq!(
            classify_delivery_probe_status(reqwest::StatusCode::NO_CONTENT),
            DeliveryProbeOutcome::Present
        );
        assert_eq!(
            classify_delivery_probe_status(reqwest::StatusCode::NOT_FOUND),
            DeliveryProbeOutcome::Absent
        );
        for status in [
            reqwest::StatusCode::UNAUTHORIZED,
            reqwest::StatusCode::FORBIDDEN,
            reqwest::StatusCode::INTERNAL_SERVER_ERROR,
        ] {
            assert_eq!(
                classify_delivery_probe_status(status),
                DeliveryProbeOutcome::Inconclusive
            );
        }
    }

    #[test]
    fn delivery_probe_response_counts_every_outcome() {
        let result = |outcome, status: Option<u16>| DeliveryProbeResult {
            hash: "ab".repeat(32),
            outcome,
            status,
        };
        let response = delivery_probe_response(vec![
            result(DeliveryProbeOutcome::Absent, Some(404)),
            result(DeliveryProbeOutcome::Present, Some(200)),
            result(DeliveryProbeOutcome::Inconclusive, None),
        ]);

        assert_eq!(response.checked, 3);
        assert_eq!(response.absent, 1);
        assert_eq!(response.present, 1);
        assert_eq!(response.inconclusive, 1);
        assert_eq!(response.results.len(), 3);
    }

    #[test]
    fn delivery_probe_url_normalizes_the_base_and_preserves_the_hash_case() {
        let hash = "0a828bd76eb27c56dee1e970a2e73fe2b2e1ca4443550bbf6e0ee3aa9273e421";

        assert_eq!(
            delivery_probe_url("https://media.divine.video", hash),
            format!("https://media.divine.video/{hash}")
        );
        assert_eq!(
            delivery_probe_url("https://media.divine.video/", hash),
            format!("https://media.divine.video/{hash}")
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn delivery_probe_route_requires_the_webhook_bearer() {
        let hash = "ab".repeat(32);

        let unconfigured = probe_delivery(
            None,
            "https://media.divine.video",
            HeaderMap::new(),
            DeliveryProbeRequest {
                hashes: vec![hash.clone()],
            },
        )
        .await;
        assert_eq!(unconfigured.status(), StatusCode::SERVICE_UNAVAILABLE);

        let missing = probe_delivery(
            Some("expected"),
            "https://media.divine.video",
            HeaderMap::new(),
            DeliveryProbeRequest {
                hashes: vec![hash.clone()],
            },
        )
        .await;
        assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);

        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer wrong"),
        );
        let wrong = probe_delivery(
            Some("expected"),
            "https://media.divine.video",
            headers,
            DeliveryProbeRequest { hashes: vec![hash] },
        )
        .await;
        assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn delivery_probe_route_rejects_a_bad_sample_before_probing() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer expected"),
        );

        let empty = probe_delivery(
            Some("expected"),
            "https://media.divine.video",
            headers.clone(),
            DeliveryProbeRequest { hashes: vec![] },
        )
        .await;
        assert_eq!(empty.status(), StatusCode::BAD_REQUEST);

        let invalid = probe_delivery(
            Some("expected"),
            "https://media.divine.video",
            headers.clone(),
            DeliveryProbeRequest {
                hashes: vec!["not-a-hash".to_string()],
            },
        )
        .await;
        assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);

        let too_many = probe_delivery(
            Some("expected"),
            "https://media.divine.video",
            headers,
            DeliveryProbeRequest {
                hashes: vec!["ab".repeat(32); MAX_DELIVERY_PROBE_HASHES + 1],
            },
        )
        .await;
        assert_eq!(too_many.status(), StatusCode::BAD_REQUEST);
    }
}

/// Regression tests for `maybe_trigger_derivatives`.
///
/// These tests guard against the regression reported in PR #59, where
/// `handle_resumable_complete` did not call `trigger_transcoding` or
/// `trigger_transcription` after a successful session completion.  Any future
/// refactor that removes or misconditions those calls will cause at least one
/// of these tests to fail.
///
/// Each test spins up a `wiremock` mock HTTP server in-process, points
/// `maybe_trigger_derivatives` at it, and asserts on which mock endpoints were
/// (or were not) reached.  The spawned tasks are fire-and-forget, so we give
/// them a short yield before asserting received requests.
#[cfg(test)]
mod derivative_trigger_tests {
    use super::{maybe_trigger_derivatives, resumable::CompleteUploadResponse};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// Build a minimal `CompleteUploadResponse` for the given content type.
    fn fake_response(content_type: &str) -> CompleteUploadResponse {
        CompleteUploadResponse {
            sha256: "abc123".to_string(),
            size: 1024,
            content_type: content_type.to_string(),
            thumbnail_url: None,
            dim: None,
            storage_generation: None,
        }
    }

    /// Poll the mock server until it has received at least `expected` requests.
    /// For `expected == 0`, sleep a bounded amount to give any incorrectly
    /// spawned task a chance to misfire before `verify()` catches it.
    async fn wait_for_n_requests(server: &MockServer, expected: usize) {
        if expected == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            return;
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let count = loop {
            let count = server
                .received_requests()
                .await
                .map(|requests| {
                    requests
                        .iter()
                        .filter(|request| request.url.path() != "/transcode/queue")
                        .count()
                })
                .unwrap_or(0);
            if count >= expected {
                return;
            }
            if std::time::Instant::now() >= deadline {
                break count;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        };
        panic!("timed out waiting for {expected} requests; received {count}");
    }

    #[tokio::test]
    async fn coordinated_upload_admission_retries_without_legacy_dispatch() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/transcode/queue"))
            .respond_with(ResponseTemplate::new(503))
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/transcode/queue"))
            .respond_with(ResponseTemplate::new(202))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/transcode"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;
        super::trigger_transcoding(&server.uri(), &"a".repeat(64), &"b".repeat(64), None)
            .await
            .unwrap();
    }

    /// video/mp4 → transcoder /transcode should be called.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn spawns_transcoder_for_video() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/transcode"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;

        // Transcriber also responds (video is transcribable too).
        Mock::given(method("POST"))
            .and(path("/transcribe"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;

        let response = fake_response("video/mp4");
        maybe_trigger_derivatives(
            Some(&server.uri()),
            Some(&server.uri()),
            &response,
            "pubkey_abc",
            false,
        )
        .await;

        // Video fires both /transcode and /transcribe — wait for both.
        wait_for_n_requests(&server, 2).await;

        // wiremock verifies the `expect(1)` on drop.
        server.verify().await;
    }

    /// audio/mpeg → transcriber /transcribe should be called; transcoder should NOT.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn spawns_transcriber_for_audio_not_transcoder() {
        let server = MockServer::start().await;

        // /transcode must NOT be called for audio.
        Mock::given(method("POST"))
            .and(path("/transcode"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/transcribe"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;

        let response = fake_response("audio/mpeg");
        maybe_trigger_derivatives(
            Some(&server.uri()),
            Some(&server.uri()),
            &response,
            "pubkey_abc",
            false,
        )
        .await;

        // Audio fires only /transcribe.
        wait_for_n_requests(&server, 1).await;

        server.verify().await;
    }

    /// image/jpeg → neither transcoder nor transcriber should be called.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn noop_for_image() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/transcode"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/transcribe"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;

        let response = fake_response("image/jpeg");
        maybe_trigger_derivatives(
            Some(&server.uri()),
            Some(&server.uri()),
            &response,
            "pubkey_abc",
            false,
        )
        .await;

        // Images should produce zero requests; sleep to catch any misfire.
        wait_for_n_requests(&server, 0).await;

        server.verify().await;
    }

    /// video/mp4 with TRANSCODER_URL=None → no HTTP calls, no panic.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn skips_when_transcoder_url_missing() {
        let server = MockServer::start().await;

        // Nothing should be called on the transcoder endpoint.
        Mock::given(method("POST"))
            .and(path("/transcode"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;

        // Transcription may still be called when a transcriber_url is provided.
        Mock::given(method("POST"))
            .and(path("/transcribe"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;

        let response = fake_response("video/mp4");
        // transcoder_url = None, transcriber_url = Some
        maybe_trigger_derivatives(None, Some(&server.uri()), &response, "pubkey_abc", false).await;

        // Only /transcribe fires (transcoder_url is None).
        wait_for_n_requests(&server, 1).await;

        server.verify().await;
    }

    /// video/mp4, transcoder returns HTTP 500 → spawn completes without propagating the error
    /// (fire-and-forget contract is preserved; the handler still returns 200 to the client).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn handles_transcoder_errors_gracefully() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/transcode"))
            .respond_with(ResponseTemplate::new(500).set_body_string("internal error"))
            .expect(1)
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/transcribe"))
            .respond_with(ResponseTemplate::new(500).set_body_string("internal error"))
            .expect(1)
            .mount(&server)
            .await;

        let response = fake_response("video/mp4");
        // This must not panic even though the transcoder returns 500.
        maybe_trigger_derivatives(
            Some(&server.uri()),
            Some(&server.uri()),
            &response,
            "pubkey_abc",
            false,
        )
        .await;

        // Both /transcode and /transcribe fire; both return 500 but the spawned
        // tasks swallow the error rather than panicking.
        wait_for_n_requests(&server, 2).await;

        // The requests were sent (transcoder was hit), just with an error response.
        server.verify().await;
    }
}

fn validate_auth(headers: &axum::http::HeaderMap, required_action: &str) -> Result<NostrEvent> {
    let auth_header = headers
        .get(header::AUTHORIZATION)
        .ok_or_else(|| anyhow!("Authorization header required"))?
        .to_str()
        .map_err(|_| anyhow!("Invalid authorization header"))?;

    if !auth_header.starts_with("Nostr ") {
        return Err(anyhow!("Authorization must start with 'Nostr '"));
    }

    use base64::{
        engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
        Engine,
    };
    let encoded_event = &auth_header[6..];
    let event_json = URL_SAFE_NO_PAD
        .decode(encoded_event)
        .or_else(|_| STANDARD.decode(encoded_event))
        .map_err(|e| anyhow!("Invalid base64: {}", e))?;

    let event: NostrEvent =
        serde_json::from_slice(&event_json).map_err(|e| anyhow!("Invalid event JSON: {}", e))?;

    validate_event(&event, required_action)?;

    Ok(event)
}

fn validate_event(event: &NostrEvent, required_action: &str) -> Result<()> {
    // Check kind
    if event.kind != BLOSSOM_AUTH_KIND {
        return Err(anyhow!(
            "Invalid event kind: expected {}",
            BLOSSOM_AUTH_KIND
        ));
    }

    // Check action tag
    let action = get_tag_value(&event.tags, "t");
    if action.as_deref() != Some(required_action) {
        return Err(anyhow!(
            "Action mismatch: expected {}, got {:?}",
            required_action,
            action
        ));
    }

    // Check expiration
    if let Some(expiration) = get_tag_value(&event.tags, "expiration") {
        let exp: i64 = expiration.parse().unwrap_or(0);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        if now > exp {
            return Err(anyhow!("Authorization expired"));
        }
    }

    // Verify event ID
    let computed_id = compute_event_id(event)?;
    if computed_id != event.id {
        return Err(anyhow!("Invalid event ID"));
    }

    // Verify signature
    verify_signature(event)?;

    Ok(())
}

fn get_tag_value(tags: &[Vec<String>], tag_name: &str) -> Option<String> {
    tags.iter()
        .find(|tag| tag.len() >= 2 && tag[0] == tag_name)
        .map(|tag| tag[1].clone())
}

fn compute_event_id(event: &NostrEvent) -> Result<String> {
    let serialized = serde_json::to_string(&(
        0,
        &event.pubkey,
        event.created_at,
        event.kind,
        &event.tags,
        &event.content,
    ))
    .map_err(|e| anyhow!("Serialization error: {}", e))?;

    let mut hasher = Sha256::new();
    hasher.update(serialized.as_bytes());
    Ok(hex::encode(hasher.finalize()))
}

fn verify_signature(event: &NostrEvent) -> Result<()> {
    let pubkey_bytes = hex::decode(&event.pubkey).map_err(|_| anyhow!("Invalid pubkey hex"))?;
    let sig_bytes = hex::decode(&event.sig).map_err(|_| anyhow!("Invalid signature hex"))?;
    let msg_bytes = hex::decode(&event.id).map_err(|_| anyhow!("Invalid event ID hex"))?;

    // Convert Vec<u8> to [u8; 32] for pubkey
    let pubkey_array: [u8; 32] = pubkey_bytes
        .try_into()
        .map_err(|_| anyhow!("Invalid pubkey length"))?;

    let verifying_key =
        VerifyingKey::from_bytes(&pubkey_array).map_err(|e| anyhow!("Invalid pubkey: {}", e))?;

    let signature = Signature::try_from(sig_bytes.as_slice())
        .map_err(|e| anyhow!("Invalid signature: {}", e))?;

    // Use verify_prehash since the event ID is already a SHA-256 hash
    verifying_key
        .verify_prehash(&msg_bytes, &signature)
        .map_err(|_| anyhow!("Invalid signature"))?;

    Ok(())
}

fn get_extension(content_type: &str) -> &'static str {
    match content_type {
        "image/png" => "png",
        "image/jpeg" => "jpg",
        "image/gif" => "gif",
        "image/webp" => "webp",
        "video/mp4" => "mp4",
        "video/webm" => "webm",
        "video/quicktime" => "mov",
        "audio/mpeg" => "mp3",
        "audio/ogg" => "ogg",
        "application/pdf" => "pdf",
        _ => "bin",
    }
}

fn is_transcribable_type(content_type: &str) -> bool {
    content_type.starts_with("video/") || content_type.starts_with("audio/")
}

/// Spawn derivative-generation tasks (transcoding + transcription) for a newly completed upload.
///
/// This is the authoritative branching point: video → transcode + transcribe, audio → transcribe
/// only, image → neither. Copy-only callers defer HLS but still transcribe.
/// Extracted from `handle_resumable_complete` so it can be unit-tested in
/// isolation. See PR #59 for the regression where resumable uploads skipped these triggers.
async fn maybe_trigger_derivatives(
    transcoder_url: Option<&str>,
    transcriber_url: Option<&str>,
    response: &resumable::CompleteUploadResponse,
    pubkey: &str,
    copy_only: bool,
) {
    // Trigger HLS transcoding for videos (fire-and-forget).
    // Without this, resumable uploads never reach the transcoder and
    // /{hash}/720p.mp4 stays in "Processing" forever. See the
    // 2026-04-05 720p-mp4-stuck investigation.
    if !copy_only && thumbnail::is_video_type(&response.content_type) {
        if let Some(url) = transcoder_url {
            let transcoder_url = url.to_owned();
            let hash = response.sha256.clone();
            let owner = pubkey.to_owned();
            tokio::spawn(async move {
                if let Err(e) = trigger_transcoding(&transcoder_url, &hash, &owner, None).await {
                    error!("Failed to trigger transcoding for {}: {}", hash, e);
                }
            });
        } else {
            info!(
                "TRANSCODER_URL not configured, skipping HLS transcoding for {}",
                response.sha256
            );
        }
    }

    // Trigger transcript generation for transcribable media (audio/video).
    if is_transcribable_type(&response.content_type) {
        if let Some(url) = transcriber_url {
            let transcriber_url = url.to_owned();
            let hash = response.sha256.clone();
            let owner = pubkey.to_owned();
            tokio::spawn(async move {
                if let Err(e) = trigger_transcription(&transcriber_url, &hash, &owner).await {
                    error!("Failed to trigger transcription for {}: {}", hash, e);
                }
            });
        } else {
            info!(
                "TRANSCRIBER_URL not configured, skipping transcript generation for {}",
                response.sha256
            );
        }
    }
}

/// Classify whether the upload produced signals indicating the media is
/// fundamentally invalid (corrupt container, missing moov atom, etc.).
/// Returns a terminal failure signal that the edge can record to avoid
/// retrying derivatives on media that will never transcode.
fn classify_invalid_media_signal(
    content_type: &str,
    sanitize_error: Option<&str>,
    probe_error: Option<&str>,
) -> Option<DerivativeFailureSignal> {
    if !thumbnail::is_video_type(content_type) {
        return None;
    }

    if let Some(message) = sanitize_error {
        return Some(DerivativeFailureSignal {
            error_code: "invalid_media".to_string(),
            error_message: message.to_string(),
            terminal: true,
        });
    }

    if let Some(message) = probe_error {
        return Some(DerivativeFailureSignal {
            error_code: "invalid_media".to_string(),
            error_message: message.to_string(),
            terminal: true,
        });
    }

    None
}

/// Hand HLS work to the coordinated transcoder. A legacy service returns
/// 404 from the queue-only route, so its existing dispatch path still works.
async fn trigger_transcoding(
    transcoder_url: &str,
    hash: &str,
    owner: &str,
    legacy_queue: Option<&tasks::TaskQueueConfig>,
) -> Result<()> {
    let base = transcoder_url.trim_end_matches('/');
    let client = reqwest::Client::new();
    let payload = serde_json::json!({"hash": hash, "owner": owner});
    let admission_url = format!("{base}/transcode/queue");

    for attempt in 0..3 {
        let response = client
            .post(&admission_url)
            .timeout(std::time::Duration::from_secs(12))
            .json(&payload)
            .send()
            .await;
        match response {
            Ok(response) if response.status() == reqwest::StatusCode::ACCEPTED => return Ok(()),
            Ok(response) if response.status() == reqwest::StatusCode::NOT_FOUND => break,
            Ok(response)
                if !response.status().is_server_error()
                    && response.status() != reqwest::StatusCode::TOO_MANY_REQUESTS =>
            {
                return Err(anyhow!(
                    "Transcode admission rejected ({})",
                    response.status()
                ));
            }
            _ if attempt == 2 => return Err(anyhow!("Transcode queue admission unavailable")),
            _ => tokio::time::sleep(std::time::Duration::from_millis(250 << attempt)).await,
        }
    }

    if let Some(queue) = legacy_queue {
        match tasks::enqueue_transcode(queue, base, hash, owner).await {
            Ok(()) => return Ok(()),
            Err(error) => {
                warn!("Legacy queue enqueue failed, falling back to direct dispatch: {error}")
            }
        }
    }
    let response = client
        .post(format!("{base}/transcode"))
        .json(&payload)
        .send()
        .await?;
    if !response.status().is_success() {
        return Err(anyhow!("Legacy transcoder returned {}", response.status()));
    }
    Ok(())
}

/// Trigger transcript generation for audio/video (fire-and-forget)
async fn trigger_transcription(transcriber_url: &str, hash: &str, owner: &str) -> Result<()> {
    info!(
        "Triggering transcript generation for {} via {}",
        hash, transcriber_url
    );

    let client = reqwest::Client::new();
    let request_payload = serde_json::json!({
        "hash": hash,
        "owner": owner
    });

    let response = client
        .post(format!("{}/transcribe", transcriber_url))
        .header("Content-Type", "application/json")
        .json(&request_payload)
        .send()
        .await
        .map_err(|e| anyhow!("Failed to call transcriber: {}", e))?;

    if response.status().is_success() {
        info!("Transcription triggered successfully for {}", hash);
        Ok(())
    } else {
        let status = response.status();
        let body = response.text().await.unwrap_or_default();
        Err(anyhow!("Transcriber returned error {}: {}", status, body))
    }
}

/// Handle migration requests - fetch from URL and upload to GCS
/// POST /migrate { "source_url": "https://cdn.example.com/hash", "expected_hash": "abc123" }
async fn handle_migrate(
    State(state): State<Arc<AppState>>,
    Json(request): Json<MigrateRequest>,
) -> Response {
    match process_migrate(state, request).await {
        Ok(response) => (StatusCode::OK, Json(response)).into_response(),
        Err(e) => {
            error!("Migration error: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: e.to_string(),
                }),
            )
                .into_response()
        }
    }
}

async fn process_migrate(state: Arc<AppState>, request: MigrateRequest) -> Result<MigrateResponse> {
    info!("Migration request for: {}", request.source_url);

    // Validate URL is from allowed Blossom/CDN sources
    // Expanded to include popular Blossom servers for BUD-04 mirror support
    let allowed_domains = [
        // Divine infrastructure
        "cdn.divine.video",
        "blossom.divine.video",
        // Satellite.earth
        "cdn.satellite.earth",
        "satellite.earth",
        // nostr.build - popular media host
        "nostr.build",
        "image.nostr.build",
        "media.nostr.build",
        "video.nostr.build",
        // void.cat - another popular host
        "void.cat",
        // Primal
        "primal.b-cdn.net",
        "media.primal.net",
        // Other Blossom servers
        "blossom.oxtr.dev",
        "blossom.primal.net",
        "files.sovbit.host",
        "blossom.f7z.io",
        "nostrcheck.me",
    ];
    let url = url::Url::parse(&request.source_url).map_err(|e| anyhow!("Invalid URL: {}", e))?;

    let host = url
        .host_str()
        .ok_or_else(|| anyhow!("URL must have a host"))?;
    if !allowed_domains.iter().any(|d| host.ends_with(d)) {
        return Err(anyhow!("Source URL must be from an allowed domain"));
    }

    // Fetch content from source
    let client = reqwest::Client::new();
    let mut response = client
        .get(&request.source_url)
        .send()
        .await
        .map_err(|e| anyhow!("Failed to fetch source: {}", e))?;

    // If we get 401, try with Nostr auth
    if response.status() == reqwest::StatusCode::UNAUTHORIZED {
        info!("Source requires auth, attempting Nostr auth...");

        if let Some(nsec) = &state.config.migration_nsec {
            let auth_header = create_blossom_auth(nsec, "get", &request.source_url)?;
            response = client
                .get(&request.source_url)
                .header("Authorization", auth_header)
                .send()
                .await
                .map_err(|e| anyhow!("Failed to fetch source with auth: {}", e))?;
        } else {
            return Err(anyhow!(
                "Source requires auth but no MIGRATION_NSEC configured"
            ));
        }
    }

    if !response.status().is_success() {
        return Err(anyhow!("Source returned status: {}", response.status()));
    }

    // Get content type from response
    let content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/octet-stream")
        .to_string();

    // Stream and hash the content
    let mut hasher = Sha256::new();
    let mut all_bytes = Vec::new();
    let mut total_size: u64 = 0;

    let mut stream = response.bytes_stream();
    while let Some(chunk_result) = stream.next().await {
        let chunk = chunk_result.map_err(|e| anyhow!("Stream error: {}", e))?;
        hasher.update(&chunk);
        total_size += chunk.len() as u64;
        all_bytes.extend_from_slice(&chunk);
    }

    let sha256_hash = hex::encode(hasher.finalize());

    // Verify hash if expected_hash is provided
    if let Some(expected) = &request.expected_hash {
        if &sha256_hash != expected {
            return Err(anyhow!(
                "Hash mismatch: expected {}, got {}",
                expected,
                sha256_hash
            ));
        }
    }

    // Check if blob already exists in GCS
    let exists = state
        .gcs_client
        .get_object(
            &google_cloud_storage::http::objects::get::GetObjectRequest {
                bucket: state.config.gcs_bucket.clone(),
                object: sha256_hash.clone(),
                ..Default::default()
            },
        )
        .await
        .is_ok();

    if exists {
        info!("Blob {} already exists, skipping migration", sha256_hash);
        return Ok(MigrateResponse {
            sha256: sha256_hash,
            size: total_size,
            content_type,
            migrated: false,
            source_url: request.source_url,
            storage_generation: None,
        });
    }

    // Upload to GCS
    let upload_type = UploadType::Simple(Media::new(sha256_hash.clone()));
    let req = UploadObjectRequest {
        bucket: state.config.gcs_bucket.clone(),
        ..Default::default()
    };

    let uploaded = state
        .gcs_client
        .upload_object(&req, Bytes::from(all_bytes), &upload_type)
        .await
        .map_err(|e| anyhow!("GCS upload failed: {}", e))?;
    let storage_generation = positive_storage_generation(uploaded.generation);

    // Set content type and owner metadata for durability
    let metadata_map = request.owner.as_ref().map(|owner| {
        let mut m = std::collections::HashMap::new();
        m.insert("owner".to_string(), owner.clone());
        m
    });

    let update_req = google_cloud_storage::http::objects::patch::PatchObjectRequest {
        bucket: state.config.gcs_bucket.clone(),
        object: sha256_hash.clone(),
        if_generation_match: (uploaded.generation > 0).then_some(uploaded.generation),
        metadata: Some(Object {
            content_type: Some(content_type.clone()),
            metadata: metadata_map,
            ..Default::default()
        }),
        ..Default::default()
    };
    let _ = state.gcs_client.patch_object(&update_req).await;

    info!(
        "Migrated {} bytes as {} from {} (owner: {:?})",
        total_size, sha256_hash, request.source_url, request.owner
    );

    Ok(MigrateResponse {
        sha256: sha256_hash,
        size: total_size,
        content_type,
        migrated: true,
        source_url: request.source_url,
        storage_generation,
    })
}

/// Create a Blossom auth header from an nsec
/// nsec is a bech32-encoded Nostr secret key
fn create_blossom_auth(nsec: &str, action: &str, _url: &str) -> Result<String> {
    // Decode nsec (bech32)
    let secret_key_bytes = decode_nsec(nsec)?;

    // Create signing key
    let signing_key = SigningKey::from_bytes(&secret_key_bytes)
        .map_err(|e| anyhow!("Invalid secret key: {}", e))?;

    // Get public key
    let verifying_key = signing_key.verifying_key();
    let pubkey_bytes = verifying_key.to_bytes();
    let pubkey_hex = hex::encode(pubkey_bytes);

    // Create event timestamp
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;

    // Create expiration (5 minutes from now)
    let expiration = now + 300;

    // Create tags
    let tags = vec![
        vec!["t".to_string(), action.to_string()],
        vec!["expiration".to_string(), expiration.to_string()],
    ];

    // Create event (without id and sig)
    let event_data = serde_json::json!([0, pubkey_hex, now, BLOSSOM_AUTH_KIND, tags, ""]);

    // Hash to get event ID
    let event_str = serde_json::to_string(&event_data)?;
    let mut hasher = Sha256::new();
    hasher.update(event_str.as_bytes());
    let event_id = hex::encode(hasher.finalize());

    // Sign the event ID
    let id_bytes = hex::decode(&event_id)?;
    let signature = signing_key.sign(&id_bytes);
    let sig_hex = hex::encode(signature.to_bytes());

    // Create full event
    let event = serde_json::json!({
        "id": event_id,
        "pubkey": pubkey_hex,
        "created_at": now,
        "kind": BLOSSOM_AUTH_KIND,
        "tags": tags,
        "content": "",
        "sig": sig_hex
    });

    // Base64 encode for Authorization header
    let event_json = serde_json::to_string(&event)?;
    let encoded = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, event_json);

    Ok(format!("Nostr {}", encoded))
}

/// Decode an nsec (bech32-encoded Nostr secret key) to raw bytes
fn decode_nsec(nsec: &str) -> Result<[u8; 32]> {
    if !nsec.starts_with("nsec1") {
        return Err(anyhow!("Invalid nsec: must start with 'nsec1'"));
    }

    // Simple bech32 decode (Nostr uses bech32 without checksum verification for keys)
    let data = &nsec[5..]; // Skip "nsec1" prefix

    // Bech32 alphabet
    const CHARSET: &str = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

    let mut bits: Vec<u8> = Vec::new();
    for c in data.chars() {
        let val = CHARSET
            .find(c)
            .ok_or_else(|| anyhow!("Invalid bech32 character: {}", c))? as u8;
        bits.push(val);
    }

    // Convert 5-bit groups to 8-bit bytes
    let mut result = Vec::new();
    let mut acc: u32 = 0;
    let mut bits_count = 0;

    for val in bits {
        acc = (acc << 5) | (val as u32);
        bits_count += 5;
        while bits_count >= 8 {
            bits_count -= 8;
            result.push((acc >> bits_count) as u8);
            acc &= (1 << bits_count) - 1;
        }
    }

    // Take the first 32 bytes (ignore any padding/checksum)
    if result.len() < 32 {
        return Err(anyhow!("Invalid nsec: decoded data too short"));
    }

    let mut key = [0u8; 32];
    key.copy_from_slice(&result[..32]);
    Ok(key)
}

#[cfg(test)]
mod upload_policy_tests;

#[cfg(test)]
mod thumbnail_token_tests;

#[cfg(test)]
mod thumbnail_busy_tests {
    use super::*;

    #[test]
    fn busy_response_is_503_with_retry_after_and_no_store() {
        let resp = thumbnail_generation_busy_response();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            resp.headers()
                .get(header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("5")
        );
        assert_eq!(
            resp.headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        assert_eq!(MAX_CONCURRENT_THUMBNAIL_EXTRACTIONS, 8);
    }

    #[test]
    fn storage_generation_helpers_and_responses_only_emit_positive_generations() {
        assert_eq!(positive_storage_generation(0), None);
        assert_eq!(positive_storage_generation(-5), None);
        assert_eq!(
            positive_storage_generation(1712345678901234).as_deref(),
            Some("1712345678901234")
        );

        let upload = UploadResponse {
            sha256: "a".repeat(64),
            size: 123,
            content_type: "video/mp4".to_string(),
            uploaded: 1_767_000_000,
            url: format!("https://media.divine.video/{}.mp4", "a".repeat(64)),
            thumbnail_url: None,
            dim: None,
            storage_generation: Some("1712345678901234".to_string()),
            transcode_error_code: None,
            transcode_error_message: None,
            transcode_terminal: false,
            transcript_error_code: None,
            transcript_error_message: None,
            transcript_terminal: false,
        };
        let upload_json = serde_json::to_value(&upload).unwrap();
        assert_eq!(upload_json["storage_generation"], "1712345678901234");

        let skipped_migrate = MigrateResponse {
            sha256: "b".repeat(64),
            size: 123,
            content_type: "video/mp4".to_string(),
            migrated: false,
            source_url: "https://cdn.divine.video/test".to_string(),
            storage_generation: None,
        };
        let skipped_json = serde_json::to_value(&skipped_migrate).unwrap();
        assert!(skipped_json.get("storage_generation").is_none());
    }
}
