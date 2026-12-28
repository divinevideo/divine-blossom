// ABOUTME: GPU video transcoding Cloud Run service for HLS generation
// ABOUTME: Downloads video from GCS, transcodes to HLS with NVENC, uploads segments

use anyhow::{anyhow, Context, Result};
use axum::{
    extract::{DefaultBodyLimit, Query, Request, State},
    http::{header, Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Json, Response},
    routing::{get, options, post},
    Router,
};
use base64::Engine as _;
use bytes::Bytes;
use google_cloud_storage::{
    client::{Client as GcsClient, ClientConfig},
    http::objects::{
        delete::DeleteObjectRequest,
        download::Range as DownloadRange,
        get::GetObjectRequest,
        upload::{Media, UploadObjectRequest, UploadType},
    },
};
use hyper_util::rt::TokioIo;
use hyper_util::server::conn::auto::Builder;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    env,
    path::Path,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, OnceLock,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tempfile::{NamedTempFile, TempDir};
use tokio::process::Command;
use tokio::sync::Semaphore;
use tower::Service;
use tower_http::cors::{Any, CorsLayer};
use tracing::{error, info, warn};

mod aspect_media;
mod aspect_playlist;
mod aspect_repair;
mod camera_proof;
mod camera_proof_rules;
mod caption_inference;
mod hls_claim;
mod hls_dispatch;
use hls_claim::{Claim, ClaimStore, Dirty};
mod local_translation;
mod media_command;
mod media_policy;
mod media_reuse;
use media_policy::MediaPolicy;
mod mp4;
mod object_storage;
mod priming;
mod sound_classification;
mod transcription_google_stt_v2;
mod translation_google_v3;
mod translation_jobs;
use translation_jobs::{handle_translate, require_translate_secret};

// Configuration
struct Config {
    gcs_bucket: String,
    port: u16,
    use_gpu: bool,
    /// URL of the Fastly edge service for status webhook callbacks
    webhook_url: Option<String>,
    /// Secret for authenticating webhook calls
    webhook_secret: Option<String>,
    /// Authoritative per-hash permission; absent means stream copy only.
    media_processing_policy_url: Option<String>,
    /// URL of transcription provider API (e.g. OpenAI /audio/transcriptions endpoint)
    transcription_api_url: Option<String>,
    /// API key for the transcription provider
    transcription_api_key: Option<String>,
    /// Model name for transcription API requests
    transcription_model: String,
    /// Optional explicit Vertex AI Gemini `thinkingConfig.thinkingBudget` override.
    /// When unset, `gemini-2.5-flash*` models default to `0` (thinking disabled)
    /// so speech-to-text does not burn hidden reasoning tokens or extra latency.
    transcription_thinking_budget: Option<u32>,
    gemini_fallback_daily_limit: u32,
    /// Explicit URL for a private OpenAI-compatible sidecar. Never inherit API credentials.
    local_asr_url: Option<String>,
    local_asr_model: Option<String>,
    local_asr_shadow: bool,
    transcription_provider: String,
    /// GCP project ID for Vertex AI (required for Gemini provider)
    gcp_project_id: String,
    /// GCP region for Vertex AI
    gcp_region: String,
    /// URL of the Fastly edge service for transcript status webhook callbacks
    transcript_webhook_url: Option<String>,
    transcription_max_in_flight: usize,
    transcription_max_retries: u32,
    transcription_retry_base_ms: u64,
    transcription_retry_max_ms: u64,
    transcription_retry_total_ms: u64,
    /// Per-attempt HTTP request timeout (seconds) for OpenAI-compatible
    /// transcription providers (including the local Whisper sidecar). Prevents a
    /// stalled connection from holding a detached `provider_semaphore` permit forever.
    transcription_request_timeout_secs: u64,
    /// GCP location for STT V2 (default "global"). Distinct from `gcp_region`,
    /// which Vertex AI uses.
    google_stt_location: String,
    /// Recognizer identifier. Either short id ("_") or full path
    /// `projects/{project}/locations/{location}/recognizers/{id}`.
    google_stt_recognizer: String,
    /// STT model name (e.g. "chirp_3").
    google_stt_model: String,
    /// Comma-separated language hints, parsed into Vec.
    google_stt_language_codes: Vec<String>,
    google_stt_enable_automatic_punctuation: bool,
    google_stt_enable_word_time_offsets: bool,
    google_stt_max_alternatives: u32,
    /// Cloud Translation v3 location for subtitle translation (default
    /// `global`). Independent of the STT location.
    google_translate_location: String,
    translation_provider: String,
    local_translation_url: Option<String>,
    local_translation_model: Option<String>,
    /// If set and the primary provider returns a `ProviderError`, retry once
    /// with this provider (subject to `transcription_fallback_on_provider_error`).
    transcription_fallback_provider: Option<String>,
    /// If true, fall back even when the primary returned a successful but empty
    /// transcript. Default false because empty is often the correct answer
    /// (silent media). Has no effect on guards (silence/repeat/json-artifact),
    /// which always remain non-fallback.
    ///
    /// Reserved: parsed and tested today, but not yet wired into
    /// `transcribe_with_fallback`. The empty-output fallback path will
    /// land alongside production canary evidence that primary providers
    /// are returning silent transcripts on non-silent media.
    #[allow(dead_code)]
    transcription_fallback_on_empty: bool,
    /// If true, fall back when primary returns a `ProviderError`. Default true.
    transcription_fallback_on_provider_error: bool,
    /// Base URL of the Parakeet ASR sidecar (Cloud Run, GPU). Required when
    /// `transcription_provider == "parakeet"`. Audience for the
    /// Cloud Run identity token is the same URL.
    parakeet_asr_url: Option<String>,
    /// Base URL of the audio analyzer sidecar (Cloud Run, CPU). When set,
    /// audio-only uploads are classified as music / sfx alongside
    /// transcription. Also the audience of the Cloud Run identity token.
    audio_analyzer_url: Option<String>,
    /// Shared secret authorizing `POST /transcribe/audio`. The upload-service
    /// proxy injects it; the service is `--allow-unauthenticated`, so when this
    /// is unset the route fails closed (503).
    transcribe_shared_secret: Option<String>,
    /// Dedicated operator credential for explicit derivative regeneration.
    transcode_repair_secret: Option<String>,
    /// Edge-to-worker authentication; leave unset until disclosure and client labeling ship.
    translate_shared_secret: Option<String>,
    /// When true, status callbacks are enqueued to Cloud Tasks instead of sent
    /// directly. Default false keeps direct POST as the rollback path.
    status_queue_enabled: bool,
    /// Cloud Tasks location for durable derivative status callbacks.
    status_queue_location: String,
    /// Cloud Tasks queue id for durable derivative status callbacks.
    status_queue_name: String,
    /// Cloud Tasks queue and stable worker origin for durable HLS admission.
    transcode_queue: Option<String>,
    transcode_worker_url: Option<String>,
    transcode_dispatch_secret: Option<String>,
    transcode_admission_auth_required: bool,
    transcode_admission_secret: Option<String>,
    /// Admit ordinary jobs during cutover while all rendition writes are paused.
    transcode_writes_paused: bool,
    /// Log-only camera-proof check of uploaded videos. Off unless configured.
    camera_proof: camera_proof::CameraProofConfig,
}

impl Config {
    fn from_env() -> Self {
        Self::from_lookup(|key| env::var(key).ok())
    }

    fn from_lookup<F>(mut lookup: F) -> Self
    where
        F: FnMut(&str) -> Option<String>,
    {
        fn parse_value<F, T>(lookup: &mut F, key: &str, default: T) -> T
        where
            F: FnMut(&str) -> Option<String>,
            T: std::str::FromStr,
        {
            lookup(key)
                .and_then(|value| value.parse::<T>().ok())
                .unwrap_or(default)
        }

        fn parse_bool<F>(lookup: &mut F, key: &str, default: bool) -> bool
        where
            F: FnMut(&str) -> Option<String>,
        {
            lookup(key)
                .map(|value| {
                    let normalized = value.to_ascii_lowercase();
                    normalized == "true" || normalized == "1"
                })
                .unwrap_or(default)
        }

        // Check if GPU is explicitly enabled via env var (more reliable than checking NVIDIA_VISIBLE_DEVICES)
        // Set USE_GPU=true when deploying with actual GPU support
        Self {
            gcs_bucket: lookup("GCS_BUCKET").unwrap_or_else(|| "divine-blossom-media".to_string()),
            port: parse_value(&mut lookup, "PORT", 8080),
            use_gpu: parse_bool(&mut lookup, "USE_GPU", false),
            // Webhook URL for status updates (e.g., https://media.divine.video/admin/transcode-status)
            webhook_url: lookup("WEBHOOK_URL"),
            // Secret for webhook authentication
            webhook_secret: lookup("WEBHOOK_SECRET"),
            media_processing_policy_url: lookup("MEDIA_PROCESSING_POLICY_URL"),
            // Transcription provider URL (defaults to OpenAI transcription endpoint)
            transcription_api_url: lookup("TRANSCRIPTION_API_URL")
                .or_else(|| lookup("OPENAI_API_URL"))
                .or_else(|| Some("https://api.openai.com/v1/audio/transcriptions".to_string())),
            // Provider auth token (treat blank/whitespace values as unset so
            // local OpenAI-compatible servers like Whisper sidecars receive no
            // malformed `Authorization: Bearer ` header).
            transcription_api_key: lookup("TRANSCRIPTION_API_KEY")
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .or_else(|| {
                    lookup("OPENAI_API_KEY")
                        .map(|v| v.trim().to_string())
                        .filter(|v| !v.is_empty())
                }),
            // Provider model
            transcription_model: lookup("TRANSCRIPTION_MODEL")
                .or_else(|| lookup("OPENAI_MODEL"))
                .unwrap_or_else(|| "whisper-1".to_string()),
            transcription_thinking_budget: lookup("TRANSCRIPTION_THINKING_BUDGET").and_then(|v| {
                let trimmed = v.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    match trimmed.parse::<u32>() {
                        Ok(budget) => Some(budget),
                        Err(e) => {
                            warn!(
                                "Ignoring invalid TRANSCRIPTION_THINKING_BUDGET={trimmed:?}: {e}"
                            );
                            None
                        }
                    }
                }
            }),
            gemini_fallback_daily_limit: lookup("GEMINI_FALLBACK_DAILY_LIMIT")
                .and_then(|v| v.parse::<u32>().ok())
                .filter(|n| *n <= 100)
                .unwrap_or(0),
            local_asr_model: lookup("LOCAL_ASR_MODEL").filter(|v| !v.trim().is_empty()),
            local_asr_shadow: parse_bool(&mut lookup, "LOCAL_ASR_SHADOW", false),
            local_asr_url: lookup("LOCAL_ASR_URL").filter(|s| !s.trim().is_empty()),
            transcription_provider: lookup("TRANSCRIPTION_PROVIDER")
                .unwrap_or_else(|| "gemini".to_string()),
            gcp_project_id: lookup("GCP_PROJECT_ID")
                .unwrap_or_else(|| "rich-compiler-479518-d2".to_string()),
            gcp_region: lookup("GCP_REGION").unwrap_or_else(|| "us-central1".to_string()),
            // Transcript webhook URL (defaults to same host + /admin/transcript-status)
            transcript_webhook_url: lookup("TRANSCRIPT_WEBHOOK_URL"),
            transcription_max_in_flight: parse_value(&mut lookup, "TRANSCRIPTION_MAX_IN_FLIGHT", 4)
                .max(1),
            transcription_max_retries: parse_value(&mut lookup, "TRANSCRIPTION_MAX_RETRIES", 3),
            transcription_retry_base_ms: parse_value(
                &mut lookup,
                "TRANSCRIPTION_RETRY_BASE_MS",
                1_000,
            )
            .max(1),
            transcription_retry_max_ms: parse_value(
                &mut lookup,
                "TRANSCRIPTION_RETRY_MAX_MS",
                15_000,
            )
            .max(1),
            transcription_retry_total_ms: parse_value(
                &mut lookup,
                "TRANSCRIPTION_RETRY_TOTAL_MS",
                180_000,
            )
            .max(1_000),
            transcription_request_timeout_secs: parse_value(
                &mut lookup,
                "TRANSCRIPTION_REQUEST_TIMEOUT_SECS",
                90,
            )
            .max(1),
            google_stt_location: lookup("GOOGLE_CLOUD_LOCATION")
                .filter(|v| !v.trim().is_empty())
                // Chirp 3 is served by `us` and `eu` multi-regions only;
                // `global` does NOT serve `chirp_3`. Default to `us`.
                .unwrap_or_else(|| "us".to_string()),
            google_stt_recognizer: lookup("GOOGLE_STT_RECOGNIZER")
                .filter(|v| !v.trim().is_empty())
                .unwrap_or_else(|| "_".to_string()),
            google_stt_model: lookup("GOOGLE_STT_MODEL")
                .filter(|v| !v.trim().is_empty())
                .unwrap_or_else(|| "chirp_3".to_string()),
            google_stt_language_codes: lookup("GOOGLE_STT_LANGUAGE_CODES")
                .filter(|v| !v.trim().is_empty())
                .map(|v| {
                    v.split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_else(|| vec!["en-US".to_string()]),
            google_stt_enable_automatic_punctuation: parse_bool(
                &mut lookup,
                "GOOGLE_STT_ENABLE_AUTOMATIC_PUNCTUATION",
                true,
            ),
            google_stt_enable_word_time_offsets: parse_bool(
                &mut lookup,
                "GOOGLE_STT_ENABLE_WORD_TIME_OFFSETS",
                true,
            ),
            google_stt_max_alternatives: parse_value(
                &mut lookup,
                "GOOGLE_STT_MAX_ALTERNATIVES",
                1u32,
            )
            .max(1),
            translate_shared_secret: lookup("TRANSLATE_SHARED_SECRET")
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty()),
            translation_provider: lookup("TRANSLATION_PROVIDER").unwrap_or_else(|| "google".into()),
            local_translation_url: lookup("LOCAL_TRANSLATION_URL").filter(|v| !v.trim().is_empty()),
            local_translation_model: lookup("LOCAL_TRANSLATION_MODEL")
                .filter(|v| !v.trim().is_empty()),
            google_translate_location: lookup("GOOGLE_TRANSLATE_LOCATION")
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| "global".to_string()),
            transcription_fallback_provider: lookup("TRANSCRIPTION_FALLBACK_PROVIDER")
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty()),
            transcription_fallback_on_empty: parse_bool(
                &mut lookup,
                "TRANSCRIPTION_FALLBACK_ON_EMPTY",
                false,
            ),
            transcription_fallback_on_provider_error: parse_bool(
                &mut lookup,
                "TRANSCRIPTION_FALLBACK_ON_PROVIDER_ERROR",
                true,
            ),
            parakeet_asr_url: lookup("PARAKEET_ASR_URL")
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty()),
            audio_analyzer_url: lookup("AUDIO_ANALYZER_URL")
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty()),
            transcribe_shared_secret: lookup("TRANSCRIBE_SHARED_SECRET")
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty()),
            transcode_repair_secret: lookup("TRANSCODE_REPAIR_SECRET")
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty()),
            transcode_queue: lookup("TRANSCODE_QUEUE").filter(|v| !v.trim().is_empty()),
            transcode_worker_url: lookup("TRANSCODE_WORKER_URL").filter(|v| !v.trim().is_empty()),
            transcode_dispatch_secret: lookup("TRANSCODE_DISPATCH_SECRET")
                .filter(|v| !v.is_empty()),
            // Only explicit false or 0 disables the flag. A typo cannot open admission.
            transcode_admission_auth_required: lookup("TRANSCODE_ADMISSION_AUTH_REQUIRED")
                .is_some_and(|value| {
                    !matches!(value.trim().to_ascii_lowercase().as_str(), "false" | "0")
                }),
            transcode_admission_secret: lookup("TRANSCODE_ADMISSION_SECRET")
                .map(|value| value.trim().to_string()),
            transcode_writes_paused: parse_bool(&mut lookup, "TRANSCODE_WRITES_PAUSED", false),
            status_queue_enabled: parse_bool(&mut lookup, "STATUS_QUEUE_ENABLED", false),
            status_queue_location: lookup("STATUS_QUEUE_LOCATION")
                .or_else(|| lookup("GCP_REGION"))
                .filter(|v| !v.trim().is_empty())
                .unwrap_or_else(|| "us-central1".to_string()),
            status_queue_name: lookup("STATUS_QUEUE_NAME")
                .filter(|v| !v.trim().is_empty())
                .unwrap_or_else(|| "derivative-status".to_string()),
            camera_proof: camera_proof::CameraProofConfig::from_lookup(&mut lookup),
        }
    }

    pub(crate) fn transcription_model_for_log(&self) -> String {
        match self.transcription_provider.as_str() {
            "google_stt_v2" => self.google_stt_model.clone(),
            "parakeet" => "parakeet-tdt".to_string(),
            "local" => self.local_asr_model.clone().unwrap_or_default(),
            _ => self.transcription_model.clone(),
        }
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

fn derivative_failure_sentry_level(error_code: &str) -> Option<sentry::Level> {
    match error_code {
        // Expected terminal rejection when a copy-only source cannot be
        // packaged as HLS via stream copy. The terminal status webhook
        // carries the rejection code, and run_ffmpeg_hls counts it as the
        // archive_remux_incompatible hls_counter event.
        "archive_remux_incompatible" => None,
        // User-caused invalid media (corrupt uploads, missing moov atom, etc.) are warnings,
        // not errors — they don't indicate system failures.
        "invalid_media" => Some(sentry::Level::Warning),
        _ => Some(sentry::Level::Error),
    }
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
    attempt_count: Option<u32>,
) {
    let Some(level) = derivative_failure_sentry_level(error_code) else {
        return;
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
            if let Some(attempt_count) = attempt_count {
                scope.set_extra("attempt_count", serde_json::json!(attempt_count));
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
    media_storage: object_storage::MediaStorage,
    config: Config,
    provider_semaphore: Arc<Semaphore>,
}

// Transcode request
#[derive(Debug, Deserialize)]
struct TranscodeRequest {
    /// SHA256 hash of the original video
    hash: String,
    /// Regenerate derivatives even when an HLS master already exists.
    #[serde(default)]
    force: bool,
    /// Optional owner pubkey for metadata
    #[serde(default)]
    owner: Option<String>,
    /// Optional subtitle job id from API layer
    #[serde(default)]
    job_id: Option<String>,
    /// Optional requested language code
    #[serde(default)]
    lang: Option<String>,
    /// Optional per-dispatch attempt token propagated back in transcript webhooks
    #[serde(default)]
    dispatch_token: Option<String>,
    /// Optional opaque edge blob-claim correlation ID propagated back in
    /// transcript webhooks so delayed contention/backpressure callbacks cannot
    /// clear an unrelated newer edge `Processing` claim.
    #[serde(default)]
    dispatch_claim_id: Option<String>,
    /// True when the edge already observed a readable primary VTT and is
    /// asking the worker to verify/repair its required backup under lock.
    #[serde(default)]
    verify_existing_vtt: bool,
}

// Audio extraction request
#[derive(Debug, Deserialize)]
struct AudioExtractRequest {
    /// SHA256 hash of the source video
    sha256: String,
    /// Owner pubkey
    owner: String,
}

// Audio extraction response
#[derive(Serialize)]
struct AudioExtractResponse {
    audio_sha256: String,
    duration: f64,
    size: u64,
    mime_type: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AudioExtractErrorKind {
    NotAVideo,
    NoAudioTrack,
    Other,
}

fn classify_audio_extract_error(message: &str) -> AudioExtractErrorKind {
    if message.contains("not_a_video") {
        AudioExtractErrorKind::NotAVideo
    } else if message.contains("no_audio_track") {
        AudioExtractErrorKind::NoAudioTrack
    } else {
        AudioExtractErrorKind::Other
    }
}

// Transcode response
#[derive(Serialize)]
struct TranscodeResponse {
    hash: String,
    status: String,
    hls_master: String,
    variants: Vec<HlsVariant>,
    /// Display width after rotation (visual width)
    #[serde(skip_serializing_if = "Option::is_none")]
    display_width: Option<u32>,
    /// Display height after rotation (visual height)
    #[serde(skip_serializing_if = "Option::is_none")]
    display_height: Option<u32>,
    /// Repair completed, but its lock needs operator investigation before retrying.
    #[serde(skip_serializing_if = "Option::is_none")]
    repair_lock_warning: Option<String>,
    /// Copy-only HLS succeeded, but these optional MP4 aliases were not regenerated.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    skipped_progressive_aliases: Vec<String>,
}

// Transcript response
#[derive(Serialize)]
struct TranscribeResponse {
    hash: String,
    status: String,
    vtt_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    transcript_confidence: Option<TranscriptConfidence>,
}

struct ParsedVtt {
    content: String,
    text: String,
    language: Option<String>,
    duration_ms: u64,
    cue_count: u32,
    confidence: Option<TranscriptConfidence>,
}

impl ParsedVtt {
    fn empty(duration_ms: u64) -> Self {
        Self {
            content: "WEBVTT\n\n".to_string(),
            text: String::new(),
            language: None,
            duration_ms,
            cue_count: 0,
            confidence: None,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq)]
struct TranscriptConfidence {
    average_token_confidence: f64,
    average_logprob: f64,
    low_confidence_token_ratio: f64,
    token_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ProviderFailureKind {
    Other,
    Timeout,
    Transport,
    CredentialUnavailable,
    WorkBudgetExhausted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProviderFailure {
    status_code: Option<u16>,
    retry_after: Option<Duration>,
    body: String,
    kind: ProviderFailureKind,
}

impl ProviderFailure {
    fn work_budget_exhausted(message: impl Into<String>) -> Self {
        Self {
            status_code: None,
            retry_after: None,
            body: message.into(),
            kind: ProviderFailureKind::WorkBudgetExhausted,
        }
    }
}

#[derive(Debug, Clone)]
struct ProviderError {
    failure: ProviderFailure,
    exhausted_retryable: bool,
    attempts: u32,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum TranscriptLockStatus {
    Processing,
    CoolingDown,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct TranscriptLockState {
    status: TranscriptLockStatus,
    started_at_epoch_secs: u64,
    cooldown_until_epoch_secs: Option<u64>,
    error_code: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TranscriptLockAction {
    StartWork,
    AlreadyProcessing,
    ReclaimStaleLock,
    CoolingDown,
}

#[derive(Debug, Clone)]
struct TranscriptLockHandle {
    path: String,
    generation: i64,
    /// Monotonic instant captured when the persisted `started_at_epoch_secs`
    /// was computed (before lock creation/reclamation) so slow lock writes
    /// never erode the safety margin before the 900s lease becomes reclaimable.
    lease_started_at: Instant,
}

impl ProviderError {
    fn error_code(&self) -> &'static str {
        if self.attempts == 0 && self.failure.kind == ProviderFailureKind::WorkBudgetExhausted {
            "lock_lease_expired"
        } else if self.failure.status_code == Some(429) {
            "provider_rate_limited"
        } else if self.failure.kind == ProviderFailureKind::Timeout {
            "provider_timeout"
        } else if self.failure.kind == ProviderFailureKind::Transport {
            "provider_transport_failed"
        } else {
            "provider_failed"
        }
    }

    fn retry_after(&self) -> Option<Duration> {
        self.failure.retry_after
    }
}

impl std::fmt::Display for ProviderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let suffix = if self.exhausted_retryable {
            " after exhausting retries"
        } else {
            ""
        };
        match self.failure.status_code {
            Some(status) => write!(
                f,
                "Transcription provider returned {}{}: {}",
                status, suffix, self.failure.body
            ),
            None => write!(
                f,
                "Transcription provider request failed{}: {}",
                suffix, self.failure.body
            ),
        }
    }
}

impl std::error::Error for ProviderError {}

fn decide_transcript_lock_action(
    now_epoch_secs: u64,
    existing: Option<&TranscriptLockState>,
    stale_after_secs: u64,
) -> TranscriptLockAction {
    let Some(existing) = existing else {
        return TranscriptLockAction::StartWork;
    };

    match existing.status {
        TranscriptLockStatus::CoolingDown
            if existing
                .cooldown_until_epoch_secs
                .map(|cooldown_until| cooldown_until > now_epoch_secs)
                .unwrap_or(false) =>
        {
            TranscriptLockAction::CoolingDown
        }
        TranscriptLockStatus::Processing
            if now_epoch_secs.saturating_sub(existing.started_at_epoch_secs) < stale_after_secs =>
        {
            TranscriptLockAction::AlreadyProcessing
        }
        _ => TranscriptLockAction::ReclaimStaleLock,
    }
}

impl TranscriptConfidence {
    fn from_logprobs(logprobs: &[f64]) -> Option<Self> {
        if logprobs.is_empty() {
            return None;
        }

        let token_count = logprobs.len().min(u32::MAX as usize) as u32;
        let average_logprob = logprobs.iter().sum::<f64>() / logprobs.len() as f64;
        let average_token_confidence = logprobs
            .iter()
            .map(|logprob| logprob.exp().clamp(0.0, 1.0))
            .sum::<f64>()
            / logprobs.len() as f64;
        let low_confidence_token_ratio =
            logprobs.iter().filter(|&&v| v <= -1.0).count() as f64 / logprobs.len() as f64;

        Some(Self {
            average_token_confidence,
            average_logprob,
            low_confidence_token_ratio,
            token_count,
        })
    }

    fn is_low_confidence(&self) -> bool {
        self.average_logprob <= -1.0
            || self.low_confidence_token_ratio >= 0.5
            || (self.token_count <= 4 && self.average_token_confidence <= 0.45)
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct AudioAnalysis {
    duration_ms: u64,
    silent_duration_ms: u64,
    mean_volume_db: Option<f64>,
    max_volume_db: Option<f64>,
}

impl AudioAnalysis {
    fn silence_ratio(&self) -> f64 {
        if self.duration_ms == 0 {
            return 0.0;
        }
        self.silent_duration_ms as f64 / self.duration_ms as f64
    }

    fn is_effectively_silent(&self) -> bool {
        let silence_ratio = self.silence_ratio();
        let max_is_very_quiet = self.max_volume_db.map(|db| db <= -33.0).unwrap_or(false);
        let mean_is_very_quiet = self.mean_volume_db.map(|db| db <= -45.0).unwrap_or(false);

        self.duration_ms > 0
            && (silence_ratio >= 0.98
                || (silence_ratio >= 0.95 && mean_is_very_quiet)
                || (silence_ratio >= 0.90 && max_is_very_quiet)
                || (max_is_very_quiet && mean_is_very_quiet))
    }

    fn is_low_signal(&self) -> bool {
        let silence_ratio = self.silence_ratio();
        let max_is_quiet = self.max_volume_db.map(|db| db <= -26.0).unwrap_or(false);
        let mean_is_quiet = self.mean_volume_db.map(|db| db <= -38.0).unwrap_or(false);

        silence_ratio >= 0.85 || (max_is_quiet && (mean_is_quiet || silence_ratio >= 0.60))
    }
}

/// Video probe result from ffprobe
#[derive(Debug, Clone)]
struct VideoInfo {
    /// Raw pixel width from codec
    width: u32,
    /// Raw pixel height from codec
    height: u32,
    /// Rotation from metadata (0, 90, 180, 270)
    rotation: u32,
    /// Visual width after applying rotation
    display_width: u32,
    /// Visual height after applying rotation
    display_height: u32,
    /// Whether the video has an audio stream
    has_audio: bool,
    /// Whether the encode must emit the source's own frames rather than
    /// resample to the container's guessed rate. Set only when that guess runs
    /// ahead of the measured average.
    preserve_source_timing: bool,
    /// Measured source video bitrate in bits/sec, if reported or derivable.
    video_bitrate_bps: Option<u64>,
    /// Measured source audio bitrate in bits/sec, if an audio stream is present and reported.
    audio_bitrate_bps: Option<u64>,
}

#[derive(Serialize)]
struct HlsVariant {
    resolution: String,
    playlist: String,
    bandwidth: u32,
}

#[derive(Debug, PartialEq, Eq)]
enum HlsMethod {
    Encode,
    StreamCopy,
}

impl HlsMethod {
    fn completion_counter(&self) -> &'static str {
        match self {
            Self::Encode => "encode_completed",
            Self::StreamCopy => "stream_copy_verified",
        }
    }
}

struct HlsGeneration {
    variants: Vec<HlsVariant>,
    method: HlsMethod,
}

#[derive(Debug, Clone, Default)]
struct SourceObjectMetadata {
    content_type: Option<String>,
    custom: HashMap<String, String>,
}

// Error response
#[derive(Serialize)]
struct ErrorResponse {
    error: String,
}

// Health check response
#[derive(Serialize)]
struct HealthResponse {
    status: String,
    gpu_available: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    let command = aspect_repair::Command::parse(env::args_os().skip(1).collect())?;
    let _sentry_guard = init_sentry("divine-transcoder");

    // Initialize tracing
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env()
                .add_directive("divine_transcoder=info".parse()?),
        )
        .init();

    let config = Config::from_env();
    if command.is_some() {
        aspect_repair::check_config(&config, env::var_os("TRANSCODE_WRITES_PAUSED").as_deref())?;
    }
    let port = config.port;
    let use_gpu = config.use_gpu;

    info!(
        "GPU acceleration: {}",
        if use_gpu {
            "enabled"
        } else {
            "disabled (CPU fallback)"
        }
    );

    // Initialize GCS client
    let gcs_config = ClientConfig::default().with_auth().await?;
    let gcs_client = GcsClient::new(gcs_config);
    let media_storage = object_storage::MediaStorage::configured(
        object_storage::StorageConfiguration::parse(|name| std::env::var(name).ok())?,
        Some(gcs_client.clone()),
        config.gcs_bucket.clone(),
    )?;
    let provider_semaphore = Arc::new(Semaphore::new(config.transcription_max_in_flight));

    let state = Arc::new(AppState {
        gcs_client,
        media_storage,
        config,
        provider_semaphore,
    });

    if let Some(command) = command {
        return command.run(&state).await;
    }

    // CORS configuration
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
        .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE])
        .max_age(std::time::Duration::from_secs(86400));

    // Build router
    let app = Router::new()
        .route("/transcode", post(handle_transcode))
        .route(hls_dispatch::route(), post(hls_dispatch::worker))
        .route("/transcode", options(handle_cors_preflight))
        .route("/transcode/queue", post(handle_queue_transcode))
        .route("/transcribe", post(handle_transcribe))
        .route("/transcribe", options(handle_cors_preflight))
        .route(
            "/analyze-sound",
            post(sound_classification::handle_analyze_sound).route_layer(
                middleware::from_fn_with_state(state.clone(), require_transcribe_secret),
            ),
        )
        .route(
            "/translate",
            post(handle_translate).route_layer(middleware::from_fn_with_state(
                state.clone(),
                require_translate_secret,
            )),
        )
        .route("/translate", options(handle_cors_preflight))
        .route(
            "/transcribe/audio",
            post(handle_transcribe_audio)
                .route_layer(middleware::from_fn_with_state(
                    state.clone(),
                    require_transcribe_secret,
                ))
                .layer(DefaultBodyLimit::max(MAX_TRANSCRIBE_AUDIO_BYTES)),
        )
        .route("/transcribe/audio", options(handle_cors_preflight))
        .route("/backfill-fmp4", post(handle_backfill_fmp4))
        .route(
            "/audio/extract",
            post(handle_audio_extract).route_layer(middleware::from_fn_with_state(
                state.clone(),
                require_audio_extract_secret,
            )),
        )
        .route("/audio/extract", options(handle_cors_preflight))
        .merge(camera_proof::router(state.clone()))
        .route("/health", get(handle_health))
        .route("/", get(handle_health))
        .layer(cors)
        .with_state(state);

    let addr = format!("0.0.0.0:{}", port);
    info!("Starting transcoder service on {}", addr);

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

async fn handle_health(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(HealthResponse {
        status: "healthy".to_string(),
        gpu_available: state.config.use_gpu,
    })
}

async fn handle_transcode(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Json(mut request): Json<TranscodeRequest>,
) -> Response {
    if let Err(rejection) = authorize_transcode_repair(&state.config, &headers, request.force) {
        return rejection;
    }
    request.hash.make_ascii_lowercase();
    if !valid_transcode_hash(&request.hash) {
        return (StatusCode::BAD_REQUEST, "Invalid hash format").into_response();
    }
    if request.force {
        if state.config.transcode_writes_paused {
            return paused_transcode_response();
        }
        return transcode_response(await_repair(process_transcode(state, request)).await, false);
    }
    admit_transcode(state, headers, request).await
}

async fn handle_queue_transcode(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Json(mut request): Json<TranscodeRequest>,
) -> Response {
    request.hash.make_ascii_lowercase();
    if request.force || !valid_transcode_hash(&request.hash) {
        return (
            StatusCode::BAD_REQUEST,
            "Invalid ordinary transcode request",
        )
            .into_response();
    }
    admit_transcode(state, headers, request).await
}

async fn admit_transcode(
    state: Arc<AppState>,
    headers: axum::http::HeaderMap,
    request: TranscodeRequest,
) -> Response {
    if let Err(rejection) = hls_dispatch::authorize_admission(&state.config, &headers) {
        return rejection;
    }
    let hash = request.hash.clone();
    match await_repair(async move { hls_dispatch::enqueue(&state.config, &request).await }).await {
        Ok(()) => (
            StatusCode::ACCEPTED,
            Json(serde_json::json!({"status": "queued", "hash": hash})),
        )
            .into_response(),
        Err(error) => {
            hls_claim::count("admission_failed");
            error!("Transcode admission failed: {error:#}");
            (StatusCode::SERVICE_UNAVAILABLE, "Could not queue transcode").into_response()
        }
    }
}

fn paused_transcode_response() -> Response {
    (StatusCode::SERVICE_UNAVAILABLE, "Transcode writes paused").into_response()
}

fn valid_transcode_hash(hash: &str) -> bool {
    hash.len() == 64 && hash.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn transcode_response(result: Result<TranscodeResponse>, retry_busy: bool) -> Response {
    match result {
        Ok(response) => (StatusCode::OK, Json(response)).into_response(),
        Err(error) => transcode_error_response(error, retry_busy),
    }
}

fn transcode_error_response(error: anyhow::Error, retry_busy: bool) -> Response {
    let status = if error.is::<hls_claim::Busy>() || error.is::<hls_claim::OwnershipLost>() {
        hls_claim::count("duplicate_deferred");
        // Non-2xx leaves the task in Cloud Tasks. 503/429 would also throttle
        // unrelated hashes at the queue level.
        if retry_busy {
            StatusCode::CONFLICT
        } else {
            StatusCode::INTERNAL_SERVER_ERROR
        }
    } else {
        error!("Transcode error: {error:#}");
        StatusCode::INTERNAL_SERVER_ERROR
    };
    (
        status,
        Json(ErrorResponse {
            error: format!("{error:#}"),
        }),
    )
        .into_response()
}

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct TerminalTranscode(anyhow::Error);

fn authorize_transcode_repair(
    config: &Config,
    headers: &axum::http::HeaderMap,
    force: bool,
) -> std::result::Result<(), Response> {
    if !force {
        return Ok(());
    }
    let Some(expected) = config.transcode_repair_secret.as_deref() else {
        return Err((StatusCode::SERVICE_UNAVAILABLE, "repair not configured").into_response());
    };
    let provided = headers
        .get("x-divine-repair-secret")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    if constant_time_eq(provided.as_bytes(), expected.as_bytes()) {
        Ok(())
    } else {
        Err((StatusCode::UNAUTHORIZED, "invalid repair credential").into_response())
    }
}

// Keep repair ownership independent of the HTTP response waiter.
async fn await_repair<F, T>(repair: F) -> Result<T>
where
    F: std::future::Future<Output = Result<T>> + Send + 'static,
    T: Send + 'static,
{
    // Dropping a JoinHandle detaches the task rather than aborting it. The task
    // owns lock acquisition, all uploads, and release, even if the caller leaves.
    tokio::spawn(repair).await.map_err(|e| {
        anyhow!(
            "Repair task stopped; inspect derivatives and lock before retrying: {}",
            e
        )
    })?
}

fn repair_outcome<T>(result: Result<T>, release: Result<()>) -> Result<(T, Option<String>)> {
    match release {
        Ok(()) => result.map(|value| (value, None)),
        Err(error) => {
            let warning = format!(
                "Could not release transcode lock: {}. Confirm no writer remains before removing the lock",
                error
            );
            warn!("{}", warning);
            match result {
                Ok(value) => Ok((value, Some(warning))),
                Err(error) => Err(error.context(format!("Repair failed; {warning}"))),
            }
        }
    }
}

/// GCS transcript lock lease duration before another worker may reclaim it.
const TRANSCRIPT_LOCK_LEASE_SECS: u64 = 900;
/// Maximum elapsed time from persisted lease start to acquire a provider permit
/// and complete provider inference. Leaves 300s before lock reclaim.
const TRANSCRIPT_LOCK_WORK_BUDGET_SECS: u64 = 600;
/// Hard deadline from persisted lease start bounding ALL storage publication
/// (primary PUT, verification, and required backup repair). Leaves 180s
/// (> object_storage::CONTROL_TIMEOUT = 120s) before the 900s lock becomes
/// reclaimable so even an ambiguous in-flight PUT settles well before reclaim.
const TRANSCRIPT_LOCK_PUBLISH_BUDGET_SECS: u64 = 720;

/// Minimum remaining lease work budget required before submitting an inference
/// request to a transcription provider. Prevents doomed near-expiry dispatches
/// (e.g. acquiring a permit with 1 second left before `lock_work_deadline`)
/// from starting sidecar inference that would immediately time out locally.
const TRANSCRIPTION_MIN_REMAINING_WORK_BUDGET_SECS: u64 = 60;

async fn run_within_lock_work_budget<T, Fut>(
    work_deadline: Instant,
    operation: &'static str,
    future: Fut,
) -> Result<T>
where
    Fut: std::future::Future<Output = Result<T>>,
{
    let Some(remaining) = work_deadline.checked_duration_since(Instant::now()) else {
        return Err(anyhow!(
            "Transcript lock work budget expired before {operation}"
        ));
    };
    if remaining.is_zero() {
        return Err(anyhow!(
            "Transcript lock work budget expired before {operation}"
        ));
    }
    match tokio::time::timeout(remaining, future).await {
        Ok(result) => result,
        Err(_) => Err(anyhow!(
            "Transcript lock work budget expired during {operation}"
        )),
    }
}

fn detached_min_provider_budget() -> Duration {
    Duration::from_secs(TRANSCRIPTION_MIN_REMAINING_WORK_BUDGET_SECS)
}

fn ensure_min_work_budget_for_provider(
    work_deadline: Instant,
    min_budget: Duration,
) -> Result<Duration> {
    let Some(remaining) = work_deadline.checked_duration_since(Instant::now()) else {
        return Err(anyhow!(
            "Transcript lock work budget expired before provider dispatch"
        ));
    };
    if remaining < min_budget {
        return Err(anyhow!(
            "Insufficient remaining transcript lock work budget ({}s < {}s) before provider dispatch",
            remaining.as_secs(),
            min_budget.as_secs()
        ));
    }
    Ok(remaining)
}

#[cfg(test)]
struct TestPrepDelayState {
    delay: Duration,
    /// Optional deterministic crossing: when the Nth preparation entry
    /// (1-indexed) runs, sleep until this exact `Instant` instead of a fixed
    /// relative delay so earlier entries incur zero artificial delay and the
    /// target entry always crosses below `min_budget` regardless of CI load.
    sleep_until_on_entry: Option<(usize, Instant)>,
    entries: Arc<std::sync::atomic::AtomicUsize>,
}

#[cfg(test)]
tokio::task_local! {
    /// Deterministic test-only delay & entry counter injected during provider
    /// request preparation (between passing outer eligibility and the pre-send
    /// minimum-budget check) so tests verify exact branch entry without racing
    /// wall-clock margins.
    static TEST_PROVIDER_REQUEST_PREP_DELAY: TestPrepDelayState;
}

#[cfg(test)]
pub(crate) async fn maybe_inject_test_request_prep_delay() {
    let action = TEST_PROVIDER_REQUEST_PREP_DELAY
        .try_with(|state| {
            let entry = state.entries.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            match state.sleep_until_on_entry {
                Some((target, until)) if entry == target => (Duration::ZERO, Some(until)),
                _ => (state.delay, None),
            }
        })
        .ok();
    if let Some((delay, sleep_until)) = action {
        if let Some(until) = sleep_until {
            tokio::time::sleep_until(tokio::time::Instant::from_std(until)).await;
        } else if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
    }
}

tokio::task_local! {
    /// Tracks whether at least one real primary/fallback provider HTTP request
    /// reached `.send()` inside the current by-hash transcription attempt, so
    /// an outer `lock_work_deadline` timeout that wins a race against a stalled
    /// provider still reports `provider_timeout` (consuming an attempt) while
    /// zero-attempt budget exhaustion retains `lock_lease_expired` (refund).
    static PROVIDER_DISPATCH_RECORDED: Arc<std::sync::atomic::AtomicBool>;
}

tokio::task_local! {
    /// Per-attempt flag set immediately before `.send()` on any provider
    /// (OpenAI/Whisper, Gemini, Google STT v2, Parakeet) so an inner
    /// `request_timeout` expiring during audio preparation or credential fetch
    /// returns zero-attempt `WorkBudgetExhausted` instead of consuming a
    /// provider attempt.
    static ATTEMPT_DISPATCH_RECORDED: Arc<std::sync::atomic::AtomicBool>;
}

tokio::task_local! {
    /// Preceding primary provider error recorded immediately before entering
    /// fallback inside a detached by-hash transcription job, so an outer
    /// hard-deadline timeout during fallback never discards the primary
    /// provider's retryable failure, attempt count, or cooldown `Retry-After`.
    static PRIMARY_PROVIDER_FAILURE: Arc<std::sync::Mutex<Option<ProviderError>>>;
}

tokio::task_local! {
    /// Opaque edge blob-claim correlation ID scoped to the active `/transcribe`
    /// worker or rejection-recovery task so every emitted transcript status
    /// webhook carries `dispatch_claim_id`.
    static CURRENT_TRANSCRIPT_DISPATCH_CLAIM_ID: Option<String>;
}

fn sanitize_dispatch_claim_id(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || !trimmed.chars().all(|c| c.is_ascii_graphic())
    {
        return None;
    }
    Some(trimmed.to_string())
}

const BY_HASH_PROVIDER_HARD_DEADLINE_GRACE: Duration = Duration::from_secs(2);

#[derive(Debug)]
enum ByHashProviderOutcome {
    Success(String, String),
    ProviderError(ProviderError),
    OuterTimeout { dispatched: bool },
}

fn resolve_by_hash_outer_timeout(
    dispatched: bool,
    primary_failure: Option<ProviderError>,
) -> ByHashProviderOutcome {
    if let Some(primary_err) = primary_failure {
        if !dispatched {
            // Fallback stalled before dispatching any HTTP request; preserve
            // the primary provider's exact error, attempt count, retryability,
            // and Retry-After cooldown.
            return ByHashProviderOutcome::ProviderError(primary_err);
        }
        // Fallback did dispatch and timed out after primary failed; preserve
        // primary's Retry-After and exhausted-retryable cooldown semantics
        // while accounting for the timed-out fallback attempt.
        return ByHashProviderOutcome::ProviderError(ProviderError {
            failure: ProviderFailure {
                kind: ProviderFailureKind::Timeout,
                status_code: None,
                retry_after: primary_err.retry_after(),
                body: "Fallback transcription provider timed out at lock work deadline".to_string(),
            },
            exhausted_retryable: true,
            attempts: primary_err.attempts.saturating_add(1),
        });
    }
    ByHashProviderOutcome::OuterTimeout { dispatched }
}

#[allow(clippy::too_many_arguments)]
async fn run_by_hash_transcription_provider(
    state: Arc<AppState>,
    provider_permit: tokio::sync::OwnedSemaphorePermit,
    temp_dir: Arc<tempfile::TempDir>,
    audio_path: std::path::PathBuf,
    requested_lang: Option<String>,
    lock_work_deadline: Instant,
    hard_deadline: Instant,
    min_provider_budget: Duration,
) -> ByHashProviderOutcome {
    let provider_dispatched = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let provider_dispatched_for_task = Arc::clone(&provider_dispatched);
    let primary_failure = Arc::new(std::sync::Mutex::new(None::<ProviderError>));
    let primary_failure_for_task = Arc::clone(&primary_failure);

    // Single authoritative deadline owner (`hard_deadline`, with `caller_deadline: None`)
    // eliminates any race where a duplicate caller-side receiver timeout could
    // fire ahead of an inner fallback result delivered at `lock_work_deadline`.
    match run_transcription_with_completion_aware_permit_opt_caller(
        provider_permit,
        None,
        Some(tokio::time::Instant::from_std(hard_deadline)),
        move || async move {
            let _keep_temp_dir = temp_dir;
            PROVIDER_DISPATCH_RECORDED
                .scope(provider_dispatched_for_task, async move {
                    PRIMARY_PROVIDER_FAILURE
                        .scope(primary_failure_for_task, async move {
                            transcribe_with_fallback_with_deadline_and_min_budget(
                                &state,
                                &audio_path,
                                requested_lang.as_deref(),
                                Some(lock_work_deadline),
                                min_provider_budget,
                            )
                            .await
                        })
                        .await
                })
                .await
        },
    )
    .await
    {
        Ok(Ok((raw_output, used_provider))) => {
            ByHashProviderOutcome::Success(raw_output, used_provider)
        }
        Ok(Err(e)) => ByHashProviderOutcome::ProviderError(e),
        Err(()) => {
            let dispatched = provider_dispatched.load(std::sync::atomic::Ordering::SeqCst);
            let prior_primary = primary_failure
                .lock()
                .ok()
                .and_then(|mut slot| slot.take());
            resolve_by_hash_outer_timeout(dispatched, prior_primary)
        }
    }
}

pub(crate) fn mark_provider_inference_dispatched() {
    let _ = PROVIDER_DISPATCH_RECORDED.try_with(|flag| {
        flag.store(true, std::sync::atomic::Ordering::SeqCst);
    });
    let _ = ATTEMPT_DISPATCH_RECORDED.try_with(|flag| {
        flag.store(true, std::sync::atomic::Ordering::SeqCst);
    });
}

async fn run_provider_attempt_with_dispatch_aware_timeout<Fut>(
    request_timeout: Option<Duration>,
    timeout_message: &str,
    fut: Fut,
) -> std::result::Result<String, ProviderFailure>
where
    Fut: std::future::Future<Output = std::result::Result<String, ProviderFailure>>,
{
    let attempt_dispatched = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let scoped = ATTEMPT_DISPATCH_RECORDED.scope(Arc::clone(&attempt_dispatched), fut);
    match request_timeout {
        Some(limit) => tokio::time::timeout(limit, scoped).await.unwrap_or_else(|_| {
            if attempt_dispatched.load(std::sync::atomic::Ordering::SeqCst) {
                Err(parse_provider_status(None, None, timeout_message, true))
            } else {
                Err(ProviderFailure::work_budget_exhausted(
                    "Transcription work budget expired during request preparation before provider dispatch",
                ))
            }
        }),
        None => scoped.await,
    }
}

fn outer_provider_timeout_failure_classification(dispatched: bool) -> (&'static str, &'static str) {
    if dispatched {
        (
            "provider_timeout",
            "Transcription provider timed out at lock work deadline",
        )
    } else {
        (
            "lock_lease_expired",
            "Transcript lock work budget expired before provider dispatch",
        )
    }
}

pub(crate) fn remaining_budget_for_dispatch(
    deadline: Option<Instant>,
    min_dispatch_budget: Duration,
    stage: &str,
) -> std::result::Result<Option<Duration>, ProviderFailure> {
    match deadline {
        Some(d) => match d.checked_duration_since(Instant::now()) {
            Some(rem) if !rem.is_zero() && rem >= min_dispatch_budget => Ok(Some(rem)),
            _ => Err(ProviderFailure {
                kind: ProviderFailureKind::WorkBudgetExhausted,
                status_code: None,
                retry_after: None,
                body: format!(
                    "Transcription work budget below minimum required ({}ms) {stage}",
                    min_dispatch_budget.as_millis()
                ),
            }),
        },
        None => Ok(None),
    }
}

/// Typed context wrapping an ambiguous conditional GCS transcript lock create
/// (timeout, transport error, HTTP 408, or 5xx server error where GCS may have
/// committed the lock without returning its generation handle). Preserves lock
/// ownership and the underlying error chain, and carries `lease_started_at` so
/// `lock_failed` fences retries until the potentially orphaned lock becomes
/// reclaimable.
#[derive(Debug)]
struct AmbiguousTranscriptLockCreate {
    lease_started_at: Instant,
}

impl std::fmt::Display for AmbiguousTranscriptLockCreate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Ambiguous conditional transcript lock create (outcome unconfirmed)"
        )
    }
}

impl std::error::Error for AmbiguousTranscriptLockCreate {}

fn is_confirmed_lock_create_rejection_status(status: u16) -> bool {
    // Any 4xx client refusal EXCEPT HTTP 408 Request Timeout proves GCS did
    // not commit the conditional object create. Transport errors, HTTP 408,
    // and 5xx server errors may follow a committed mutation and must be
    // treated as ambiguous.
    (400..=499).contains(&status) && status != 408
}

fn is_ambiguous_lock_create_error(error: &anyhow::Error) -> bool {
    if error
        .chain()
        .any(|cause| cause.downcast_ref::<TranscriptLockControlTimeout>().is_some())
        || object_storage::is_ambiguous_media_write(error)
    {
        return true;
    }
    error.chain().any(|cause| {
        match cause.downcast_ref::<google_cloud_storage::http::Error>() {
            Some(google_cloud_storage::http::Error::Response(resp)) => {
                !is_confirmed_lock_create_rejection_status(resp.code)
            }
            Some(google_cloud_storage::http::Error::HttpClient(err)) => err
                .status()
                .map(|status| !is_confirmed_lock_create_rejection_status(status.as_u16()))
                .unwrap_or(true),
            _ => false,
        }
    })
}

fn transcript_lock_failure_retry_after_secs(error: &anyhow::Error) -> u64 {
    if let Some(ambiguous) = error
        .downcast_ref::<AmbiguousTranscriptLockCreate>()
        .or_else(|| {
            error
                .chain()
                .find_map(|cause| cause.downcast_ref::<AmbiguousTranscriptLockCreate>())
        })
    {
        return preserved_lock_retry_after_secs(ambiguous.lease_started_at, Instant::now()).max(5);
    }
    5
}

/// Hard per-operation timeout bounding GCS transcript lock metadata reads,
/// payload downloads, conditional creates, and conditional deletes so stalled
/// GCS responses cannot permanently pin detached queue or rejection permits.
const TRANSCRIPT_LOCK_CONTROL_TIMEOUT: Duration = Duration::from_secs(30);

/// Typed error marking a timed-out GCS transcript lock control-plane operation.
/// Used to preserve generation-conditional ownership when a conditional lock
/// creation times out ambiguously (the write may have committed on GCS).
#[derive(Debug)]
struct TranscriptLockControlTimeout {
    operation: &'static str,
}

impl std::fmt::Display for TranscriptLockControlTimeout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Transcript lock control operation timed out during {}",
            self.operation
        )
    }
}

impl std::error::Error for TranscriptLockControlTimeout {}

/// Hard HTTP request ceiling for detached OpenAI-compatible (local Whisper)
/// transcription calls. Always at least the caller request timeout and the
/// lock work budget (600s default), so slow legitimate CPU inference holds the
/// provider permit until completion while a permanently dead/stalled sidecar
/// connection cannot exhaust provider permits forever.
fn openai_detached_hard_timeout(config: &Config) -> Duration {
    Duration::from_secs(
        config
            .transcription_request_timeout_secs
            .max(TRANSCRIPT_LOCK_WORK_BUDGET_SECS),
    )
}

/// Guards edge-supplied subtitle job associations (`job_id`, `dispatch_token`),
/// explicit language hints (`lang`), and `verify_existing_vtt` on
/// `POST /transcribe` with `Authorization: Bearer <WEBHOOK_SECRET>`.
///
/// Plain `{hash, owner}` requests (e.g. from `divine-upload-server`) remain
/// accepted without this header; any request setting trusted job/verification
/// or language-hint fields fails closed (503 when `WEBHOOK_SECRET` is
/// unset/blank, 401 when missing or wrong).
fn authorize_transcribe_trusted_fields(
    config: &Config,
    headers: &axum::http::HeaderMap,
    request: &TranscodeRequest,
) -> std::result::Result<(), Response> {
    if request.job_id.is_none()
        && request.dispatch_token.is_none()
        && request.lang.is_none()
        && !request.verify_existing_vtt
    {
        return Ok(());
    }
    let Some(expected) = config
        .webhook_secret
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "transcribe job-association secret not configured",
        )
            .into_response());
    };
    let provided = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .unwrap_or_default();
    if constant_time_eq(provided.as_bytes(), expected.as_bytes()) {
        Ok(())
    } else {
        Err((
            StatusCode::UNAUTHORIZED,
            "invalid transcribe job-association secret",
        )
            .into_response())
    }
}

/// Maximum number of detached ordinary `/transcribe` jobs queued or running in
/// memory at once. Bounds memory under bursty fire-and-forget traffic (e.g.
/// Fastly `send_async`) while allowing jobs to finish after caller disconnect.
const MAX_DETACHED_TRANSCRIBE_JOBS: usize = 32;
/// Maximum concurrent detached webhook-recovery tasks emitted when the ordinary
/// `/transcribe` queue rejects a request with 503.
const MAX_DETACHED_TRANSCRIBE_REJECTION_NOTIFICATIONS: usize = 16;

fn detached_transcribe_queue_semaphore() -> &'static Arc<Semaphore> {
    static SEMAPHORE: std::sync::OnceLock<Arc<Semaphore>> = std::sync::OnceLock::new();
    SEMAPHORE.get_or_init(|| Arc::new(Semaphore::new(MAX_DETACHED_TRANSCRIBE_JOBS)))
}

fn detached_transcribe_rejection_semaphore() -> &'static Arc<Semaphore> {
    static SEMAPHORE: std::sync::OnceLock<Arc<Semaphore>> = std::sync::OnceLock::new();
    SEMAPHORE.get_or_init(|| {
        Arc::new(Semaphore::new(
            MAX_DETACHED_TRANSCRIBE_REJECTION_NOTIFICATIONS,
        ))
    })
}

/// Notify the edge that a queue-rejected `/transcribe` request should transition
/// to retryable `failed` (so tracked subtitle jobs do not strand in `Processing`
/// when fire-and-forget callers discard the 503 response), **only** when neither
/// an existing transcript nor an active concurrent lock/cooldown owns the hash.
/// `attempt_generation` is captured at rejection time so any later concurrent
/// attempt strictly supersedes this callback via Fastly's generation guard.
async fn notify_queue_rejection_if_unclaimed(
    config: &Config,
    hash: &str,
    job_id: Option<&str>,
    dispatch_token: Option<&str>,
    lang: Option<&str>,
    attempt_generation: u64,
    has_existing_transcript: bool,
    active_lock_or_cooldown: bool,
) -> bool {
    if has_existing_transcript || active_lock_or_cooldown {
        return false;
    }
    send_transcript_status_webhook(
        config,
        hash,
        "failed",
        job_id,
        dispatch_token,
        lang,
        None,
        None,
        None,
        Some(5),
        Some("transcription_queue_full"),
        Some("transcription queue full"),
        status_event_generation(attempt_generation, STATUS_EVENT_TERMINAL),
        false,
    )
    .await;
    true
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum QueueRejectionRecoveryDecision {
    Suppress,
    QueueFull,
    LockContention {
        action: TranscriptLockAction,
        existing: Option<TranscriptLockState>,
    },
}

/// Decide how a queue-rejected `/transcribe` request should recover.
///
/// Order matters: every worker uploads `main.vtt` **before** deleting `.lock`.
/// Checking the lock **first** distinguishes:
/// - **Unreadable lock** (`Err`): fail safe (`Suppress`).
/// - **Confirmed active lock or cooldown**:
///   - For **jobless** requests (`!has_tracked_job`): `Suppress` (the active
///     lock owner or cooldown handles the hash).
///   - For **tracked** subtitle jobs (`has_tracked_job`): emit token-scoped
///     `LockContention` (`already_processing` / `cooling_down`) so the newly
///     tracked job is refunded and clears its dispatch token instead of stranding
///     in `Processing` for 900s if an eager jobless owner subsequently fails.
/// - **Confirmed lock absence / reclaimable lock**:
///   - For **tracked** jobs: emit `QueueFull` even if `main.vtt` exists (edge
///     non-authoritative guard protects `Complete` blobs and `Ready` jobs).
///   - For **jobless** requests: emit `QueueFull` only when `main.vtt` is
///     confirmed absent.
async fn decide_queue_rejection_recovery<LockF, LockFut, VttF, VttFut>(
    has_tracked_job: bool,
    verify_existing_vtt: bool,
    now_epoch_secs: u64,
    fetch_lock: LockF,
    check_vtt_exists: VttF,
) -> QueueRejectionRecoveryDecision
where
    LockF: FnOnce() -> LockFut,
    LockFut: std::future::Future<Output = Result<Option<TranscriptLockState>>>,
    VttF: FnOnce() -> VttFut,
    VttFut: std::future::Future<Output = Result<bool>>,
{
    match fetch_lock().await {
        Ok(Some(lock_state)) => {
            let action = decide_transcript_lock_action(
                now_epoch_secs,
                Some(&lock_state),
                TRANSCRIPT_LOCK_LEASE_SECS,
            );
            if matches!(
                action,
                TranscriptLockAction::AlreadyProcessing | TranscriptLockAction::CoolingDown
            ) {
                if has_tracked_job || action == TranscriptLockAction::CoolingDown {
                    return QueueRejectionRecoveryDecision::LockContention {
                        action,
                        existing: Some(lock_state),
                    };
                }
                return QueueRejectionRecoveryDecision::Suppress;
            }
        }
        Ok(None) => {}
        Err(_) => return QueueRejectionRecoveryDecision::Suppress,
    }
    if has_tracked_job || verify_existing_vtt {
        return QueueRejectionRecoveryDecision::QueueFull;
    }
    if matches!(check_vtt_exists().await, Ok(false)) {
        QueueRejectionRecoveryDecision::QueueFull
    } else {
        QueueRejectionRecoveryDecision::Suppress
    }
}

#[cfg(test)]
async fn should_notify_queue_rejection<LockF, LockFut, VttF, VttFut>(
    has_tracked_job: bool,
    check_lock_active: LockF,
    check_vtt_exists: VttF,
) -> bool
where
    LockF: FnOnce() -> LockFut,
    LockFut: std::future::Future<Output = Result<bool>>,
    VttF: FnOnce() -> VttFut,
    VttFut: std::future::Future<Output = Result<bool>>,
{
    let now_secs = 1_800_000_000u64;
    let decision = decide_queue_rejection_recovery(
        has_tracked_job,
        false,
        now_secs,
        || async {
            match check_lock_active().await? {
                true => Ok(Some(TranscriptLockState {
                    status: TranscriptLockStatus::Processing,
                    started_at_epoch_secs: now_secs,
                    cooldown_until_epoch_secs: None,
                    error_code: None,
                })),
                false => Ok(None),
            }
        },
        check_vtt_exists,
    )
    .await;
    matches!(decision, QueueRejectionRecoveryDecision::QueueFull)
}

#[cfg(test)]
async fn is_queue_rejection_unclaimed<LockF, LockFut, VttF, VttFut>(
    check_lock_active: LockF,
    check_vtt_exists: VttF,
) -> bool
where
    LockF: FnOnce() -> LockFut,
    LockFut: std::future::Future<Output = Result<bool>>,
    VttF: FnOnce() -> VttFut,
    VttFut: std::future::Future<Output = Result<bool>>,
{
    should_notify_queue_rejection(false, check_lock_active, check_vtt_exists).await
}

fn spawn_queue_rejection_recovery(
    state: Arc<AppState>,
    request: &TranscodeRequest,
    attempt_generation: u64,
) {
    let hash = request.hash.to_lowercase();
    if !valid_transcode_hash(&hash) {
        return;
    }
    let Ok(notify_permit) = detached_transcribe_rejection_semaphore()
        .clone()
        .try_acquire_owned()
    else {
        warn!(
            "Skipping queue-rejection status callback for {}: notification slots full",
            hash
        );
        return;
    };
    let job_id = request.job_id.clone();
    let dispatch_token = request.dispatch_token.clone();
    let dispatch_claim_id = sanitize_dispatch_claim_id(request.dispatch_claim_id.as_deref());
    let lang = request.lang.clone();
    let has_tracked_job = job_id.is_some();
    let verify_existing_vtt = request.verify_existing_vtt;
    tokio::spawn(CURRENT_TRANSCRIPT_DISPATCH_CLAIM_ID.scope(dispatch_claim_id, async move {
        let _notify_permit = notify_permit;
        let vtt_path = format!("{hash}/vtt/main.vtt");
        let now_epoch_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let decision = decide_queue_rejection_recovery(
            has_tracked_job,
            verify_existing_vtt,
            now_epoch_secs,
            || async {
                match fetch_transcript_lock_strict(
                    &state.gcs_client,
                    &state.config.gcs_bucket,
                    &hash,
                )
                .await
                {
                    Ok(Some((lock_state, _))) => Ok(Some(lock_state)),
                    Ok(None) => Ok(None),
                    Err(error) => {
                        warn!(
                            "Skipping queue-rejection status callback for {}: lock read failed: {error:#}",
                            hash
                        );
                        Err(error)
                    }
                }
            },
            || async {
                match tokio::time::timeout(
                    TRANSCRIPT_LOCK_CONTROL_TIMEOUT,
                    state.media_storage.stat(&vtt_path),
                )
                .await
                {
                    Ok(Ok(Some(_))) => Ok(true),
                    Ok(Ok(None)) => Ok(false),
                    Ok(Err(error)) => {
                        warn!(
                            "Skipping queue-rejection status callback for {}: stat failed: {error:#}",
                            hash
                        );
                        Err(error)
                    }
                    Err(_) => {
                        warn!(
                            "Skipping queue-rejection status callback for {}: stat timed out",
                            hash
                        );
                        Err(anyhow!(TranscriptLockControlTimeout {
                            operation: "queue_rejection_vtt_stat"
                        }))
                    }
                }
            },
        )
        .await;
        match decision {
            QueueRejectionRecoveryDecision::QueueFull => {
                let _ = notify_queue_rejection_if_unclaimed(
                    &state.config,
                    &hash,
                    job_id.as_deref(),
                    dispatch_token.as_deref(),
                    lang.as_deref(),
                    attempt_generation,
                    false,
                    false,
                )
                .await;
            }
            QueueRejectionRecoveryDecision::LockContention { action, existing } => {
                let notify_now_secs = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                let _ = notify_tracked_lock_contention_if_needed(
                    &state.config,
                    &hash,
                    job_id.as_deref(),
                    dispatch_token.as_deref(),
                    lang.as_deref(),
                    action,
                    existing.as_ref(),
                    notify_now_secs,
                    attempt_generation,
                )
                .await;
            }
            QueueRejectionRecoveryDecision::Suppress => {}
        }
    }));
}

enum DetachedTranscribeOutcome<T> {
    Completed(Result<T>),
    StillProcessing,
}

async fn run_detached_transcribe_with_http_timeout<T, F, Fut>(
    force: bool,
    queue_semaphore: &Arc<Semaphore>,
    http_wait_timeout: Option<Duration>,
    job: F,
) -> std::result::Result<DetachedTranscribeOutcome<T>, Response>
where
    T: Send + 'static,
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<T>> + Send + 'static,
{
    let queue_permit = if force {
        None
    } else {
        match queue_semaphore.clone().try_acquire_owned() {
            Ok(permit) => Some(permit),
            Err(_) => {
                return Err((
                    StatusCode::SERVICE_UNAVAILABLE,
                    [(header::RETRY_AFTER, "5")],
                    Json(ErrorResponse {
                        error: "transcription queue full".to_string(),
                    }),
                )
                    .into_response());
            }
        }
    };
    let future = job();
    // Detach execution from the caller's HTTP connection lifetime so
    // fire-and-forget callers (like Fastly `send_async`) closing the socket—or
    // synchronous callers hitting `http_wait_timeout`—do not abort mid-flight
    // transcription, release the GCS lock prematurely, or drop
    // `provider_semaphore` while the local Whisper sidecar is still computing.
    let handle = tokio::spawn(async move {
        let _queue_permit = queue_permit;
        future.await
    });
    match http_wait_timeout {
        Some(limit) => match tokio::time::timeout(limit, handle).await {
            Ok(Ok(result)) => Ok(DetachedTranscribeOutcome::Completed(result)),
            Ok(Err(e)) => Ok(DetachedTranscribeOutcome::Completed(Err(anyhow!(
                "Transcription task stopped: {}",
                e
            )))),
            Err(_) => Ok(DetachedTranscribeOutcome::StillProcessing),
        },
        None => match handle.await {
            Ok(result) => Ok(DetachedTranscribeOutcome::Completed(result)),
            Err(e) => Ok(DetachedTranscribeOutcome::Completed(Err(anyhow!(
                "Transcription task stopped: {}",
                e
            )))),
        },
    }
}

#[cfg(test)]
async fn run_detached_transcribe<T, F, Fut>(
    force: bool,
    queue_semaphore: &Arc<Semaphore>,
    job: F,
) -> std::result::Result<Result<T>, Response>
where
    T: Send + 'static,
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<T>> + Send + 'static,
{
    match run_detached_transcribe_with_http_timeout(force, queue_semaphore, None, job).await? {
        DetachedTranscribeOutcome::Completed(result) => Ok(result),
        DetachedTranscribeOutcome::StillProcessing => unreachable!("unbounded wait cannot time out"),
    }
}

async fn handle_transcribe(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Json(request): Json<TranscodeRequest>,
) -> Response {
    // Public job creation is not repair authority. Reuse the existing dedicated
    // derivative-repair credential, including its unconfigured fail-closed case.
    if let Err(rejection) = authorize_transcode_repair(&state.config, &headers, request.force) {
        return rejection;
    }
    // Trusted edge-supplied job associations (`job_id`, `dispatch_token`),
    // explicit language hints (`lang`), and `verify_existing_vtt` require
    // `Authorization: Bearer <WEBHOOK_SECRET>`.
    if let Err(rejection) = authorize_transcribe_trusted_fields(&state.config, &headers, &request) {
        return rejection;
    }
    let attempt_generation = next_status_generation();
    let rejection_state = state.clone();
    let rejection_snapshot = TranscodeRequest {
        hash: request.hash.clone(),
        owner: request.owner.clone(),
        force: request.force,
        job_id: request.job_id.clone(),
        lang: request.lang.clone(),
        dispatch_token: request.dispatch_token.clone(),
        dispatch_claim_id: request.dispatch_claim_id.clone(),
        verify_existing_vtt: request.verify_existing_vtt,
    };
    let hash_for_sound = request.hash.to_lowercase();
    let hash_for_accepted = hash_for_sound.clone();
    let http_wait_timeout = (!request.force).then(|| {
        Duration::from_secs(state.config.transcription_request_timeout_secs)
    });
    let sound_state = state.clone();
    let outcome = match run_detached_transcribe_with_http_timeout(
        request.force,
        detached_transcribe_queue_semaphore(),
        http_wait_timeout,
        || {
            // Start sound classification only after admission succeeds so shed
            // requests do not launch unbounded background audio downloads.
            sound_classification::spawn_classification(sound_state, hash_for_sound);
            process_transcribe(state, request)
        },
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(rejection) => {
            spawn_queue_rejection_recovery(
                rejection_state,
                &rejection_snapshot,
                attempt_generation,
            );
            return rejection;
        }
    };
    match outcome {
        DetachedTranscribeOutcome::Completed(Ok(response)) => {
            (StatusCode::OK, Json(response)).into_response()
        }
        DetachedTranscribeOutcome::StillProcessing => (
            StatusCode::ACCEPTED,
            Json(TranscribeResponse {
                vtt_path: format!("{hash_for_accepted}/vtt/main.vtt"),
                hash: hash_for_accepted,
                status: "processing".to_string(),
                transcript_confidence: None,
            }),
        )
            .into_response(),
        DetachedTranscribeOutcome::Completed(Err(e)) => {
            error!("Transcribe error: {:#}", e);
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

/// Max audio body accepted by `POST /transcribe/audio`. ffmpeg-normalized
/// 16 kHz mono PCM is ~32 KB/s, so 100 MB is ~50 min of audio — far above any
/// editor clip while still bounding request memory. The Parakeet sidecar caps
/// at 200 MB; we stay under that.
const MAX_TRANSCRIBE_AUDIO_BYTES: usize = 100 * 1024 * 1024;

/// Max decoded audio duration for `POST /transcribe/audio`. Caps the PCM ffmpeg
/// writes so a highly compressed input cannot expand to gigabytes of raw audio
/// (decompression-bomb guard). 10 min is well beyond any editor clip; at
/// 16 kHz mono s16le it bounds the WAV to ~19 MB.
const MAX_TRANSCRIBE_AUDIO_SECONDS: u64 = 600;

#[derive(Debug, Deserialize)]
struct TranscribeAudioParams {
    /// Optional BCP-47 recognition-language hint (e.g. `en`, `de-CH`).
    language: Option<String>,
}

/// Synchronous "raw audio bytes -> WebVTT" transcription.
///
/// Unlike [`handle_transcribe`] (by-hash: reads a stored blob, writes the VTT
/// through the configured media provider, holds a lock), this transcribes the audio in the request body
/// inline via the configured provider and returns the WebVTT directly — no GCS
/// read/write, no lock, no idempotency cache. It exists for the editor's
/// pre-publish caption generation, reached through the upload-server's
/// authenticated proxy.
///
/// The transcoder is deployed `--allow-unauthenticated`, so this route guards
/// itself with a shared secret (`X-Divine-Transcribe-Secret`) that only the
/// upload-service proxy knows — without it, anyone could bypass the proxy's
/// Nostr auth / rate limit and trigger billable transcription. Fail closed:
/// when the secret is unconfigured the route returns 503. Per-caller rate
/// limiting still lives at the proxy (it knows the pubkey); an optional
/// audio-hash result cache could dedupe repeat audio as a cost optimization.
async fn handle_transcribe_audio(
    State(state): State<Arc<AppState>>,
    Query(params): Query<TranscribeAudioParams>,
    body: Bytes,
) -> Response {
    // Auth is enforced by `require_transcribe_secret` on this route, before the
    // `Bytes` body is buffered — see the router. Reaching here means authorized.
    match process_transcribe_audio(&state, params.language.as_deref(), &body).await {
        Ok(vtt) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/vtt; charset=utf-8")],
            vtt,
        )
            .into_response(),
        Err(e) => {
            error!("Transcribe-audio error: {}", e);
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

/// Rejects an empty body or one past [`MAX_TRANSCRIBE_AUDIO_BYTES`].
fn ensure_transcribe_audio_size(len: usize) -> Result<()> {
    if len == 0 {
        return Err(anyhow!("empty audio body"));
    }
    if len > MAX_TRANSCRIBE_AUDIO_BYTES {
        return Err(anyhow!(
            "audio too large: {} bytes > {}",
            len,
            MAX_TRANSCRIBE_AUDIO_BYTES
        ));
    }
    Ok(())
}

/// Rejects unauthenticated `/transcribe/audio` requests *before* the body is
/// buffered. The secret check has to run in middleware, not the handler: Axum's
/// `Bytes` extractor materializes the entire body — up to
/// `MAX_TRANSCRIBE_AUDIO_BYTES` — before handler code runs, so an
/// unauthenticated flood on this `--allow-unauthenticated` service could
/// otherwise exhaust instance memory.
async fn require_transcribe_secret(
    State(state): State<Arc<AppState>>,
    request: Request,
    next: Next,
) -> Response {
    if let Err(rejection) = authorize_transcribe_audio(&state.config, request.headers()) {
        return rejection;
    }
    next.run(request).await
}

/// Header carrying the shared secret that authorizes `POST /transcribe/audio`.
const TRANSCRIBE_SECRET_HEADER: &str = "x-divine-transcribe-secret";

/// Guards `/transcribe/audio`. Returns `Err(response)` to short-circuit: 503
/// when no secret is configured (fail closed), 401 on a missing/wrong secret.
fn authorize_transcribe_audio(
    config: &Config,
    headers: &axum::http::HeaderMap,
) -> std::result::Result<(), Response> {
    let Some(expected) = config.transcribe_shared_secret.as_deref() else {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "transcribe-audio secret not configured",
        )
            .into_response());
    };
    let provided = headers
        .get(TRANSCRIBE_SECRET_HEADER)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    if constant_time_eq(provided.as_bytes(), expected.as_bytes()) {
        Ok(())
    } else {
        Err((StatusCode::UNAUTHORIZED, "invalid transcribe-audio secret").into_response())
    }
}

/// Length-then-content comparison that doesn't short-circuit on the first
/// differing byte, so a matching secret can't be recovered by timing.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

async fn process_transcribe_audio(
    state: &Arc<AppState>,
    language: Option<&str>,
    body: &[u8],
) -> Result<String> {
    ensure_transcribe_audio_size(body.len())?;

    let temp_dir = TempDir::new()?;
    let input_path = temp_dir.path().join("input");
    tokio::fs::write(&input_path, body).await?;

    // Normalize to the 16 kHz mono PCM WAV every provider expects, and cap the
    // decoded duration: the 100 MB body limit bounds *compressed* input, but a
    // highly compressed file can expand to gigabytes of raw PCM, which ffmpeg
    // would then write and Gemini would base64-encode whole. `-t` bounds it.
    let audio_path = temp_dir.path().join("transcribe.wav");
    extract_bounded_audio_for_transcription(&input_path, &audio_path, MAX_TRANSCRIBE_AUDIO_SECONDS)
        .await?;

    let language = language.map(str::trim).filter(|lang| !lang.is_empty());

    // Reuse the by-hash flow's hardened core: provider fallback,
    // provider-specific parsing, the instance-wide provider permit
    // (`TRANSCRIPTION_MAX_IN_FLIGHT`), and every caption-quality guard —
    // instead of calling the low-level provider directly.
    match transcribe_audio_file(state, &audio_path, language).await {
        Ok((parsed, _provider)) => Ok(parsed.content),
        Err(TranscribeError::Provider(e)) => Err(e.into()),
        Err(TranscribeError::Normalize(e)) => Err(e),
    }
}

async fn handle_backfill_fmp4(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Json(request): Json<TranscodeRequest>,
) -> Response {
    if let Err(rejection) = authorize_transcode_repair(&state.config, &headers, request.force) {
        return rejection;
    }
    if state.config.transcode_writes_paused {
        return paused_transcode_response();
    }
    let hash = request.hash.to_lowercase();
    if hash.len() != 64 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "Invalid hash format"})),
        )
            .into_response();
    }
    let force = request.force;
    let result = await_repair(async move {
        let policy = media_policy::resolve(&state.config, &hash).await?;
        let mut claim = claim_hls(&state, &hash).await?;
        if claim.dirty() >= Dirty::Hls {
            claim.finish(false).await?;
            return Err(hls_claim::Busy.into());
        }
        claim.set_intent(Dirty::Mp4);
        let result = backfill_fmp4(
            &state.media_storage,
            &hash,
            request.force,
            Some(&mut claim),
            |ts, mp4, variant| async move { remux_variant(&ts, &mp4, variant, policy).await },
        )
        .await;
        let result = match result {
            Err(error) if error.is::<hls_claim::OwnershipLost>() => return Err(error),
            other => other,
        };
        let release = claim.finish(result.is_ok()).await;
        if release.is_err() {
            hls_claim::count("release_failed");
        }
        let (status, warning) = repair_outcome(result, release)?;
        let mut response = serde_json::json!({"status": status, "hash": hash});
        if let Some(warning) = warning {
            response["repair_lock_warning"] = warning.into();
        }
        Ok(response)
    })
    .await;
    match result {
        Ok(body) => Json(body).into_response(),
        Err(e) => transcode_error_response(e, !force),
    }
}

async fn backfill_fmp4<F, Fut>(
    storage: &object_storage::MediaStorage,
    hash: &str,
    force: bool,
    mut claim: Option<&mut Claim>,
    remux: F,
) -> Result<&'static str>
where
    F: Fn(std::path::PathBuf, std::path::PathBuf, &'static str) -> Fut,
    Fut: std::future::Future<Output = Result<()>>,
{
    let mut selected = Vec::new();
    for variant in ["stream_720p", "stream_480p"] {
        if !force {
            let key = format!("{hash}/hls/{variant}.mp4");
            let stat = storage.stat(&key);
            let existing = match claim.as_deref_mut() {
                Some(claim) => claim.hold(stat).await?,
                None => stat.await?,
            };
            if let Some(existing) = existing {
                let check = storage.can_reuse_output(&existing);
                let verified = match claim.as_deref_mut() {
                    Some(claim) => claim.hold(check).await?,
                    None => check.await?,
                };
                if verified {
                    continue;
                }
            }
        }
        selected.push(variant);
    }
    if selected.is_empty() {
        return Ok("already_exists");
    }
    let temp_dir = TempDir::new()?;
    let temp_path = temp_dir.path();
    let mut segments = Vec::new();
    for variant in selected {
        let filename = format!("{variant}.ts");
        let path = temp_path.join(&filename);
        let key = format!("{hash}/hls/{filename}");
        let download = storage.download_processing_segment(&key, &path);
        let available = match claim.as_deref_mut() {
            Some(claim) => claim.hold(download).await?,
            None => download.await?,
        };
        if available {
            segments.push((variant, path));
        }
    }

    if segments.is_empty() {
        return Err(anyhow!(
            "Backfill found no input segments for missing or forced MP4s"
        ));
    }
    let expected_count = segments.len();
    let publish_dir = temp_path.join("publish");
    tokio::fs::create_dir(&publish_dir).await?;
    let mut ready_variants = Vec::new();
    for (variant, segment) in segments {
        // Publish only a successful remux, never input TS or failed output files.
        let work_dir = temp_path.join(variant);
        tokio::fs::create_dir(&work_dir).await?;
        let filename = format!("{variant}.mp4");
        let output = work_dir.join(&filename);
        if let Some(claim) = claim.as_deref_mut() {
            claim.confirm().await?;
        }
        let remux = remux(segment, output.clone(), variant);
        let result = match claim.as_deref_mut() {
            Some(claim) => claim.hold(remux).await,
            None => remux.await,
        };
        if let Err(e) = result {
            if e.is::<hls_claim::OwnershipLost>() {
                return Err(e);
            }
            warn!("Backfill remux failed for {}: {}", variant, e);
            continue;
        }
        if !tokio::fs::metadata(&output)
            .await
            .is_ok_and(|file| file.is_file() && file.len() > 0)
        {
            continue;
        }
        tokio::fs::rename(&output, publish_dir.join(&filename)).await?;
        ready_variants.push(variant);
    }
    let published_count = if ready_variants.is_empty() {
        0
    } else {
        let published = upload_hls(
            storage,
            hash,
            &publish_dir,
            &SourceObjectMetadata::default(),
            claim.as_deref_mut(),
        )
        .await?;
        ready_variants
            .into_iter()
            .filter(|variant| {
                let expected = format!("{hash}/hls/{variant}.mp4");
                published.iter().any(|receipt| {
                    receipt.object.reference.key == expected && receipt.object.size > 0
                })
            })
            .count()
    };
    if published_count != expected_count {
        return Err(anyhow!(
            "Backfill published {published_count} of {expected_count} MP4 variants"
        ));
    }
    Ok("ok")
}

/// Guards `/audio/extract` with `Authorization: Bearer <WEBHOOK_SECRET>`.
/// Fails closed: 503 when `WEBHOOK_SECRET` is unset/blank, 401 when missing/wrong.
fn authorize_audio_extract(
    config: &Config,
    headers: &axum::http::HeaderMap,
) -> std::result::Result<(), Response> {
    let Some(expected) = config
        .webhook_secret
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "audio-extract secret not configured",
        )
            .into_response());
    };
    let provided = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .unwrap_or_default();
    if constant_time_eq(provided.as_bytes(), expected.as_bytes()) {
        Ok(())
    } else {
        Err((StatusCode::UNAUTHORIZED, "invalid audio-extract secret").into_response())
    }
}

async fn require_audio_extract_secret(
    State(state): State<Arc<AppState>>,
    request: Request,
    next: Next,
) -> Response {
    if let Err(rejection) = authorize_audio_extract(&state.config, request.headers()) {
        return rejection;
    }
    next.run(request).await
}

async fn handle_audio_extract(
    State(state): State<Arc<AppState>>,
    Json(request): Json<AudioExtractRequest>,
) -> Response {
    match process_audio_extract(state, request).await {
        Ok(response) => (StatusCode::OK, Json(response)).into_response(),
        Err(e) => {
            let msg = e.to_string();
            match classify_audio_extract_error(&msg) {
                AudioExtractErrorKind::NotAVideo => (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    Json(ErrorResponse {
                        error: "not_a_video".to_string(),
                    }),
                )
                    .into_response(),
                AudioExtractErrorKind::NoAudioTrack => (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    Json(ErrorResponse {
                        error: "no_audio_track".to_string(),
                    }),
                )
                    .into_response(),
                AudioExtractErrorKind::Other => {
                    error!("Audio extract error: {}", e);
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
    }
}

async fn process_audio_extract(
    state: Arc<AppState>,
    request: AudioExtractRequest,
) -> Result<AudioExtractResponse> {
    let hash = request.sha256.to_lowercase();

    if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(anyhow!("Invalid hash format"));
    }

    info!("Starting audio extraction for {}", hash);

    let temp_dir = TempDir::new()?;
    let input_path = temp_dir.path().join("input");

    // Download and verify the pinned source object
    download_media_original(&state.media_storage, &hash, &input_path).await?;

    // Verify it's a video with an audio track using ffprobe
    let probe_output = Command::new("ffprobe")
        .args([
            "-v",
            "quiet",
            "-print_format",
            "json",
            "-show_streams",
            &input_path.to_string_lossy(),
        ])
        .output()
        .await?;

    let probe_json: serde_json::Value =
        serde_json::from_slice(&probe_output.stdout).map_err(|_| anyhow!("not_a_video"))?;

    let streams = probe_json
        .get("streams")
        .and_then(|s| s.as_array())
        .ok_or_else(|| anyhow!("not_a_video"))?;

    let has_video = streams
        .iter()
        .any(|s| s.get("codec_type").and_then(|t| t.as_str()) == Some("video"));
    let has_audio = streams
        .iter()
        .any(|s| s.get("codec_type").and_then(|t| t.as_str()) == Some("audio"));

    if !has_video {
        return Err(anyhow!("not_a_video"));
    }
    if !has_audio {
        return Err(anyhow!("no_audio_track"));
    }

    // Extract audio with ffmpeg: AAC in M4A container
    let output_path = temp_dir.path().join("output.m4a");
    let extract_output = Command::new("ffmpeg")
        .args([
            "-y",
            "-i",
            &input_path.to_string_lossy(),
            "-vn",
            "-acodec",
            "aac",
            "-b:a",
            "128k",
            &output_path.to_string_lossy().to_string(),
        ])
        .output()
        .await?;

    if !extract_output.status.success() {
        let stderr = String::from_utf8_lossy(&extract_output.stderr);
        return Err(anyhow!("FFmpeg audio extraction failed: {}", stderr));
    }

    // Get duration with ffprobe
    let duration_output = Command::new("ffprobe")
        .args([
            "-v",
            "quiet",
            "-show_entries",
            "format=duration",
            "-of",
            "csv=p=0",
            &output_path.to_string_lossy().to_string(),
        ])
        .output()
        .await?;

    let duration: f64 = String::from_utf8_lossy(&duration_output.stdout)
        .trim()
        .parse()
        .unwrap_or(0.0);

    // SHA256 the output file
    let audio_data = tokio::fs::read(&output_path).await?;
    use sha2::{Digest, Sha256};
    let audio_sha256 = hex::encode(Sha256::digest(&audio_data));
    let size = audio_data.len() as u64;

    // Shared audio keeps existing provenance; reuse only after pinned SHA verification.
    if let Some(existing) = state.media_storage.stat(&audio_sha256).await? {
        if existing.content_type != "audio/mp4" {
            return Err(anyhow!("Existing audio MIME does not match"));
        }
        state
            .media_storage
            .verify_sha256(&existing, &audio_sha256)
            .await?;
        state
            .media_storage
            .ensure_existing_backup(&existing, Bytes::from(audio_data.clone()))
            .await?;
        info!(
            "Audio {} already exists in selected media storage",
            audio_sha256
        );
    } else {
        let custom_metadata = HashMap::from([
            ("source_sha256".to_string(), hash.clone()),
            ("derivative".to_string(), "audio".to_string()),
            ("owner".to_string(), request.owner.clone()),
        ]);
        state
            .media_storage
            .put_verified(
                &audio_sha256,
                Bytes::from(audio_data),
                "audio/mp4",
                custom_metadata,
                Some("public, max-age=31536000, immutable".to_string()),
            )
            .await?;
        info!(
            "Uploaded audio {} ({} bytes) for source {}",
            audio_sha256, size, hash
        );
    }

    Ok(AudioExtractResponse {
        audio_sha256,
        duration,
        size,
        mime_type: "audio/mp4".to_string(),
    })
}

async fn process_transcode(
    state: Arc<AppState>,
    request: TranscodeRequest,
) -> Result<TranscodeResponse> {
    let hash = request.hash.to_ascii_lowercase();
    if !valid_transcode_hash(&hash) {
        return Err(anyhow!("Invalid hash format: must be 64 hex characters"));
    }
    let policy = media_policy::resolve(&state.config, &hash).await?;
    process_transcode_authorized(state, request, hash, policy).await
}

// Only the trusted lookup above admits production requests to this transaction.
async fn process_transcode_authorized(
    state: Arc<AppState>,
    request: TranscodeRequest,
    hash: String,
    policy: MediaPolicy,
) -> Result<TranscodeResponse> {
    let mut claim = claim_hls(&state, &hash).await?;
    let force = request.force;
    let result = match process_transcode_inner(&state, request, &hash, &mut claim, policy).await {
        Err(error) if error.is::<hls_claim::OwnershipLost>() => return Err(error),
        other => other,
    };
    let release = claim.finish(result.is_ok()).await;
    if release.is_err() {
        hls_claim::count("release_failed");
    }
    let (mut response, warning) = repair_outcome(result, release)?;
    if force {
        response.repair_lock_warning = warning;
    }
    Ok(response)
}

async fn claim_hls(state: &AppState, hash: &str) -> Result<Claim> {
    let result = ClaimStore::new(state.gcs_client.clone(), &state.config.gcs_bucket)
        .claim(hash, Some(&state.media_storage))
        .await;
    if result
        .as_ref()
        .is_err_and(|error| !error.is::<hls_claim::Busy>())
    {
        hls_claim::count("claim_failed");
    }
    result
}

async fn process_transcode_inner(
    state: &AppState,
    request: TranscodeRequest,
    hash: &str,
    claim: &mut Claim,
    policy: MediaPolicy,
) -> Result<TranscodeResponse> {
    let attempt_generation = next_status_generation();
    let repair = request.force || claim.dirty() == Dirty::Repair;
    claim.set_intent(if repair { Dirty::Repair } else { Dirty::Hls });
    if repair
        && claim
            .hold(state.media_storage.stat(&format!("{hash}/hls/master.m3u8")))
            .await?
            .is_none()
    {
        return Err(anyhow!("Repair requires an existing HLS master"));
    }
    info!("Starting transcode for {}", hash);

    // Reuse only when the selected mode's required output copies are present.
    let master_path = format!("{}/hls/master.m3u8", hash);
    if !request.force
        && claim.dirty() <= Dirty::Mp4
        && claim.hold(state.media_storage.can_reuse_hls(hash)).await?
    {
        let dimensions = claim
            .hold(state.media_storage.stat(&master_path))
            .await?
            .and_then(|master| {
                let width = master.custom.get("hls_display_width")?.parse().ok()?;
                let height = master.custom.get("hls_display_height")?.parse().ok()?;
                Some(VideoInfo {
                    display_width: width,
                    display_height: height,
                    width,
                    height,
                    rotation: 0,
                    has_audio: false,
                    preserve_source_timing: false,
                    video_bitrate_bps: None,
                    audio_bitrate_bps: None,
                })
            });
        claim.confirm().await?;
        hls_claim::count("duplicate_reused");
        info!("HLS already exists for {}, skipping transcode", hash);
        // Re-deliver completion if a previous callback failed.
        send_status_webhook(
            &state.config,
            hash,
            "complete",
            None,
            dimensions.as_ref(),
            None,
            None,
            None,
            status_event_generation(attempt_generation, STATUS_EVENT_TERMINAL),
            false,
        )
        .await?;
        return Ok(TranscodeResponse {
            hash: hash.to_owned(),
            status: "already_exists".to_string(),
            hls_master: master_path,
            variants: vec![
                HlsVariant {
                    resolution: "720p".to_string(),
                    playlist: format!("{}/hls/stream_720p.m3u8", hash),
                    bandwidth: 2_500_000,
                },
                HlsVariant {
                    resolution: "480p".to_string(),
                    playlist: format!("{}/hls/stream_480p.m3u8", hash),
                    bandwidth: 1_000_000,
                },
            ],
            display_width: dimensions.as_ref().map(|info| info.display_width),
            display_height: dimensions.as_ref().map(|info| info.display_height),
            repair_lock_warning: None,
            skipped_progressive_aliases: vec![],
        });
    }

    // Update status to processing.
    claim.confirm().await?;
    let _ = send_status_webhook(
        &state.config,
        hash,
        "processing",
        None,
        None,
        None,
        None,
        None,
        status_event_generation(attempt_generation, STATUS_EVENT_PROCESSING),
        false,
    )
    .await;

    // Create temp directory for processing
    let temp_dir = TempDir::new()?;
    let temp_path = temp_dir.path();

    // Download and verify the pinned original video
    let input_path = temp_path.join("input.mp4");
    let download_result = claim
        .hold(download_media_original(
            &state.media_storage,
            hash,
            &input_path,
        ))
        .await;

    let verified_source = match download_result {
        Ok(source) => source,
        Err(e) => {
            claim.confirm().await?;
            let _ = send_status_webhook(
                &state.config,
                hash,
                "failed",
                None,
                None,
                Some("download_failed"),
                Some(&e.to_string()),
                None,
                status_event_generation(attempt_generation, STATUS_EVENT_TERMINAL),
                false,
            )
            .await;
            return Err(e);
        }
    };

    info!(
        "Downloaded verified video {} to {:?}",
        verified_source.sha256, input_path
    );
    // Metadata belongs to the exact version whose bytes were verified.
    let mut source_metadata = SourceObjectMetadata {
        content_type: Some(verified_source.object.content_type),
        custom: verified_source.object.custom,
    };
    if let Some(owner) = request.owner.clone() {
        source_metadata
            .custom
            .entry("owner".to_string())
            .or_insert(owner);
    }

    // Probe video to get dimensions and rotation metadata
    let video_info = match claim.hold(probe_video(&input_path)).await {
        Ok(info) => info,
        Err(e) if e.is::<hls_claim::OwnershipLost>() => return Err(e),
        Err(e) if repair => {
            // A repair must not bake guessed landscape dimensions into the replacement.
            claim.confirm().await?;
            let _ = send_status_webhook(
                &state.config,
                hash,
                "failed",
                None,
                None,
                Some("probe_failed"),
                Some(&e.to_string()),
                None,
                status_event_generation(attempt_generation, STATUS_EVENT_TERMINAL),
                false,
            )
            .await;
            return Err(e);
        }
        Err(e) => {
            warn!(
                "Failed to probe video, using default landscape dimensions: {}",
                e
            );
            // Fallback: assume landscape 1920x1080 with audio so old behavior is preserved
            VideoInfo {
                width: 1920,
                height: 1080,
                rotation: 0,
                display_width: 1920,
                display_height: 1080,
                has_audio: true,
                preserve_source_timing: false,
                video_bitrate_bps: None,
                audio_bitrate_bps: None,
            }
        }
    };

    source_metadata.custom.insert(
        "hls_display_width".into(),
        video_info.display_width.to_string(),
    );
    source_metadata.custom.insert(
        "hls_display_height".into(),
        video_info.display_height.to_string(),
    );

    // NOTE: We do NOT modify the original file - SHA256 hash must remain valid for
    // content-addressable storage and ProofMode verification. HLS provides streaming.

    // Create output directory for HLS
    let output_dir = temp_path.join("hls");
    tokio::fs::create_dir_all(&output_dir).await?;

    // Run FFmpeg to generate HLS with orientation-aware scaling
    claim.confirm().await?;
    let ffmpeg_result = claim
        .hold(run_ffmpeg_hls(
            &input_path,
            &output_dir,
            state.config.use_gpu,
            &video_info,
            !repair,
            policy,
        ))
        .await;

    let generation = match ffmpeg_result {
        Ok(v) => v,
        Err(e) => {
            claim.confirm().await?;
            let error_message = e.to_string();
            let (error_code, terminal) = if e.is::<TerminalTranscode>() {
                ("archive_remux_incompatible", true)
            } else {
                classify_invalid_media_error(&error_message, "transcode_failed")
            };
            if terminal {
                report_derivative_failure_to_sentry(
                    "divine-transcoder",
                    "hls",
                    hash,
                    error_code,
                    &error_message,
                    true,
                    Some("video/mp4"),
                    request.owner.as_deref(),
                    Some(1),
                );
            }
            let callback = send_status_webhook(
                &state.config,
                hash,
                "failed",
                None,
                Some(&video_info),
                Some(error_code),
                Some(&error_message),
                None,
                status_event_generation(attempt_generation, STATUS_EVENT_TERMINAL),
                terminal,
            )
            .await;
            if terminal && (!repair || e.is::<TerminalTranscode>()) {
                callback?;
                return Err(TerminalTranscode(e).into());
            }
            return Err(e);
        }
    };

    info!("Generated HLS with {} variants", generation.variants.len());

    let remux_result = claim.hold(remux_ts_to_fmp4(&output_dir, policy)).await;
    // The best-effort remuxer can skip failed variants and still return Ok.
    let remux_result = if repair && policy == MediaPolicy::AllowEncode && remux_result.is_ok() {
        require_progressive_outputs(&output_dir).await
    } else {
        remux_result
    };
    if let Err(e) = remux_result {
        claim.confirm().await?;
        if repair && policy == MediaPolicy::AllowEncode {
            // Encoding-permitted repairs must replace the progressive MP4 aliases as well as HLS.
            let _ = send_status_webhook(
                &state.config,
                hash,
                "failed",
                None,
                Some(&video_info),
                Some("remux_failed"),
                Some(&e.to_string()),
                None,
                status_event_generation(attempt_generation, STATUS_EVENT_TERMINAL),
                false,
            )
            .await;
            return Err(e);
        }
        warn!("fMP4 remux step failed: {} (continuing with .ts only)", e);
    }

    // Confirm both variants are present before exposing anything. The master
    // is uploaded last, after the media and variant playlists are verified.
    for filename in object_storage::REQUIRED_HLS_FILES {
        if !tokio::fs::metadata(output_dir.join(filename))
            .await
            .is_ok_and(|metadata| metadata.is_file() && metadata.len() > 0)
        {
            return Err(anyhow!("Missing required HLS output: {filename}"));
        }
    }
    let mut extra_uploads = Vec::new();
    let mut skipped_progressive_aliases = Vec::new();
    for filename in object_storage::OPTIONAL_HLS_FILES {
        if !tokio::fs::metadata(output_dir.join(filename))
            .await
            .is_ok_and(|metadata| metadata.is_file() && metadata.len() > 0)
        {
            if policy == MediaPolicy::CopyOnly {
                skipped_progressive_aliases.push(filename.to_string());
            }
            let key = format!("{hash}/hls/{filename}");
            if let Some(existing) = claim.hold(state.media_storage.stat(&key)).await? {
                if existing.size > 0
                    && !claim
                        .hold(state.media_storage.can_reuse_output(&existing))
                        .await?
                {
                    let bytes = claim.hold(state.media_storage.read(&existing)).await?;
                    extra_uploads.push(object_storage::HlsUploadItem {
                        tier: 0,
                        key,
                        body: Bytes::from(bytes),
                        mime: existing.content_type,
                        custom: existing.custom,
                        cache_control: existing.cache_control,
                    });
                }
            }
        }
    }
    let upload_result = upload_hls_with_extra(
        &state.media_storage,
        hash,
        &output_dir,
        HlsMetadata::Source(&source_metadata),
        extra_uploads,
        Some(claim),
    )
    .await;

    if let Err(e) = upload_result {
        // When a PUT is still unconfirmed, no terminal status can be issued.
        if claim.confirm().await.is_err() {
            return Err(e);
        }
        let _ = send_status_webhook(
            &state.config,
            hash,
            "failed",
            None,
            Some(&video_info),
            Some("upload_failed"),
            Some(&e.to_string()),
            None,
            status_event_generation(attempt_generation, STATUS_EVENT_TERMINAL),
            false,
        )
        .await;
        return Err(e);
    }

    claim.mark_verified().await?;
    hls_claim::count(generation.method.completion_counter());
    info!("Uploaded HLS files for {}", hash);

    // Update status to complete with video dimensions for the edge service
    send_status_webhook(
        &state.config,
        hash,
        "complete",
        None,
        Some(&video_info),
        None,
        None,
        None,
        status_event_generation(attempt_generation, STATUS_EVENT_TERMINAL),
        false,
    )
    .await?;

    Ok(TranscodeResponse {
        hash: hash.to_owned(),
        status: "complete".to_string(),
        hls_master: format!("{}/hls/master.m3u8", hash),
        variants: generation.variants,
        display_width: Some(video_info.display_width),
        display_height: Some(video_info.display_height),
        repair_lock_warning: None,
        skipped_progressive_aliases,
    })
}

/// How [`transcribe_audio_file`] failed, so callers can map it to their own
/// side effects (webhooks, cooldowns, error responses).
enum TranscribeError {
    /// The provider (and any configured fallback) failed. Carries retry and
    /// attempt detail for cooldown/webhook decisions.
    Provider(ProviderError),
    /// The provider answered, but its output could not be parsed into VTT.
    Normalize(anyhow::Error),
}

/// The hardened "audio file -> validated WebVTT" core used by the raw-audio
/// `process_transcribe_audio`. The by-hash [`process_transcribe`] still carries
/// its own inline copy.
///
/// TODO(#147): Fold the by-hash path onto this core after staging validates its
/// GCS lock, cooldown, webhook, and upload side effects.
///
/// Runs silence analysis (short-circuiting silent audio to an empty VTT),
/// acquires the instance-wide provider permit ([`AppState::provider_semaphore`]
/// / `TRANSCRIPTION_MAX_IN_FLIGHT`), calls [`transcribe_with_fallback`]
/// (provider selection + configured fallback), applies provider-specific
/// parsing, and runs every caption-quality guard (low-confidence,
/// hallucination, loop, text-density, instruction-echo, and Google-specific).
/// Returns the validated VTT plus the provider that produced it.
///
/// No GCS, lock, or webhook side effects — the caller owns those.
async fn run_editor_provider_call_with_timeout(
    state: &Arc<AppState>,
    audio_path: &Path,
    language: Option<&str>,
    caller_timeout: Duration,
) -> std::result::Result<(String, String), TranscribeError> {
    run_editor_provider_call_with_timeouts(
        state,
        audio_path,
        language,
        caller_timeout,
        openai_detached_hard_timeout(&state.config),
    )
    .await
}

async fn run_editor_provider_call_with_timeouts(
    state: &Arc<AppState>,
    audio_path: &Path,
    language: Option<&str>,
    caller_timeout: Duration,
    openai_hard_timeout: Duration,
) -> std::result::Result<(String, String), TranscribeError> {
    let caller_deadline = tokio::time::Instant::now() + caller_timeout;
    let permit = match tokio::time::timeout_at(
        caller_deadline,
        state.provider_semaphore.clone().acquire_owned(),
    )
    .await
    {
        Ok(Ok(permit)) => permit,
        Ok(Err(e)) => {
            return Err(TranscribeError::Normalize(anyhow!(
                "Provider semaphore closed: {}",
                e
            )));
        }
        Err(_) => {
            return Err(TranscribeError::Provider(ProviderError {
                failure: parse_provider_status(
                    None,
                    None,
                    "Transcription provider queue wait timed out",
                    true,
                ),
                exhausted_retryable: false,
                attempts: 0,
            }));
        }
    };

    if config_may_use_openai_compatible_provider(&state.config) {
        let hard_deadline = Instant::now() + openai_hard_timeout;
        let owned_dir = TempDir::new().map_err(|e| TranscribeError::Normalize(e.into()))?;
        let owned_audio = owned_dir.path().join("audio.wav");
        match tokio::time::timeout_at(caller_deadline, tokio::fs::copy(audio_path, &owned_audio))
            .await
        {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => return Err(TranscribeError::Normalize(e.into())),
            Err(_) => {
                return Err(TranscribeError::Provider(ProviderError {
                    failure: parse_provider_status(
                        None,
                        None,
                        "Transcription audio preparation timed out before provider call",
                        true,
                    ),
                    exhausted_retryable: false,
                    attempts: 0,
                }));
            }
        }
        let state_clone = Arc::clone(state);
        let lang_clone = language.map(str::to_string);
        match run_transcription_with_completion_aware_permit_bounded(
            permit,
            caller_deadline,
            Some(tokio::time::Instant::from_std(hard_deadline)),
            move || async move {
                let _keep_dir = owned_dir;
                // Propagate a single absolute `hard_deadline` across retries,
                // backoff, filesystem preparation, and fallback so slow
                // inference holds `permit` until completion while never
                // outliving the advertised maximum occupancy ceiling.
                transcribe_with_fallback_with_deadline(
                    &state_clone,
                    &owned_audio,
                    lang_clone.as_deref(),
                    Some(hard_deadline),
                )
                .await
            },
        )
        .await
        {
            Ok(Ok(pair)) => Ok(pair),
            Ok(Err(e)) => Err(TranscribeError::Provider(e)),
            Err(()) => Err(TranscribeError::Provider(ProviderError {
                failure: parse_provider_status(
                    None,
                    None,
                    "Transcription provider request timed out while local inference remains bounded",
                    true,
                ),
                exhausted_retryable: false,
                attempts: 1,
            })),
        }
    } else {
        let pair = match tokio::time::timeout_at(
            caller_deadline,
            transcribe_with_fallback(state, audio_path, language),
        )
        .await
        {
            Ok(Ok(pair)) => pair,
            Ok(Err(e)) => return Err(TranscribeError::Provider(e)),
            Err(_) => {
                return Err(TranscribeError::Provider(ProviderError {
                    failure: parse_provider_status(
                        None,
                        None,
                        "Transcription provider request timed out",
                        true,
                    ),
                    exhausted_retryable: false,
                    attempts: 1,
                }));
            }
        };
        drop(permit);
        Ok(pair)
    }
}

async fn transcribe_audio_file(
    state: &Arc<AppState>,
    audio_path: &Path,
    language: Option<&str>,
) -> std::result::Result<(ParsedVtt, String), TranscribeError> {
    let audio_analysis = match analyze_audio_signal(audio_path).await {
        Ok(analysis) => analysis,
        Err(e) => {
            warn!(
                "Audio analysis failed; continuing without silence guardrails: {}",
                e
            );
            AudioAnalysis {
                duration_ms: audio_duration_ms(audio_path).await.unwrap_or(0),
                ..AudioAnalysis::default()
            }
        }
    };

    if audio_analysis.is_effectively_silent() {
        info!(
            duration_ms = audio_analysis.duration_ms,
            silence_ratio = format!("{:.3}", audio_analysis.silence_ratio()),
            "Audio effectively silent; returning empty transcript (fallback intentionally skipped)",
        );
        return Ok((
            ParsedVtt::empty(audio_analysis.duration_ms),
            state.config.transcription_provider.clone(),
        ));
    }

    let (raw_output, used_provider) = run_editor_provider_call_with_timeout(
        state,
        audio_path,
        language,
        Duration::from_secs(state.config.transcription_request_timeout_secs),
    )
    .await?;

    let parsed_vtt = if used_provider == "google_stt_v2" {
        transcription_google_stt_v2::parse_response_to_parsed_vtt(
            &raw_output,
            audio_analysis.duration_ms,
        )
        .map(|(parsed, _mode)| parsed)
        .map_err(TranscribeError::Normalize)?
    } else {
        match normalize_transcript_to_vtt(&raw_output) {
            Ok(vtt) => vtt,
            Err(e) if is_empty_transcript_normalize_error(&e) => {
                ParsedVtt::empty(audio_analysis.duration_ms)
            }
            Err(e) => return Err(TranscribeError::Normalize(e)),
        }
    };

    let parsed_vtt = match transcript_drop_reason(&audio_analysis, &parsed_vtt) {
        Some(reason) => {
            warn!(
                drop_reason = ?reason,
                silence_ratio = format!("{:.3}", audio_analysis.silence_ratio()),
                text_preview = %first_chars(&parsed_vtt.text, 120),
                "Dropping transcript flagged by a caption-quality guard",
            );
            ParsedVtt::empty(audio_analysis.duration_ms)
        }
        None => parsed_vtt,
    };

    let parsed_vtt = if used_provider == "google_stt_v2" {
        match transcription_google_stt_v2::google_drop_reason(&parsed_vtt) {
            Some(reason) => {
                warn!(
                    drop_reason = ?reason,
                    text_preview = %first_chars(&parsed_vtt.text, 80),
                    "Dropping STT V2 transcript due to Google-specific guard",
                );
                ParsedVtt::empty(audio_analysis.duration_ms)
            }
            None => parsed_vtt,
        }
    } else {
        parsed_vtt
    };

    Ok((parsed_vtt, used_provider))
}

async fn acquire_provider_permit_within_lease(
    provider_semaphore: &Arc<Semaphore>,
    work_deadline: Instant,
) -> Result<tokio::sync::OwnedSemaphorePermit> {
    let now = Instant::now();
    let Some(remaining) = work_deadline.checked_duration_since(now) else {
        return Err(anyhow!(
            "Transcript lock work budget expired before acquiring provider permit"
        ));
    };
    tokio::time::timeout(remaining, provider_semaphore.clone().acquire_owned())
        .await
        .map_err(|_| {
            anyhow!("Transcript lock work budget expired while waiting for provider permit")
        })?
        .map_err(|e| anyhow!("Provider semaphore closed: {}", e))
}

#[derive(Debug)]
struct AmbiguousPublishLeaseExpired(String);

impl std::fmt::Display for AmbiguousPublishLeaseExpired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for AmbiguousPublishLeaseExpired {}

fn should_release_transcript_lock_after_publish(result: &Result<TranscribeResponse>) -> bool {
    !result.as_ref().err().is_some_and(|err| {
        err.downcast_ref::<AmbiguousPublishLeaseExpired>().is_some()
            || object_storage::is_ambiguous_media_write(err)
    })
}

/// Retry delay (in seconds) covering the remaining preserved 900s lock lease
/// plus a 5-second buffer so the next edge retry lands strictly after the
/// preserved lock becomes reclaimable.
fn preserved_lock_retry_after_secs(lease_started_at: Instant, now: Instant) -> u64 {
    let elapsed = now.saturating_duration_since(lease_started_at).as_secs();
    TRANSCRIPT_LOCK_LEASE_SECS
        .saturating_sub(elapsed)
        .saturating_add(5)
}

#[derive(Debug)]
enum LeaseBoundedPublishError {
    LeaseExpired(String),
    Storage(anyhow::Error),
}

async fn run_within_lock_publish_budget<T, Fut>(
    publish_deadline: Option<Instant>,
    operation: &'static str,
    future: Fut,
) -> std::result::Result<T, LeaseBoundedPublishError>
where
    Fut: std::future::Future<Output = Result<T>>,
{
    let Some(deadline) = publish_deadline else {
        return future.await.map_err(LeaseBoundedPublishError::Storage);
    };
    let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
        return Err(LeaseBoundedPublishError::LeaseExpired(format!(
            "Transcript lock publication budget expired before {operation}"
        )));
    };
    match tokio::time::timeout(remaining, future).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(error)) => Err(LeaseBoundedPublishError::Storage(error)),
        Err(_) => Err(LeaseBoundedPublishError::LeaseExpired(format!(
            "Transcript lock publication budget expired during {operation}"
        ))),
    }
}

async fn process_transcribe(
    state: Arc<AppState>,
    request: TranscodeRequest,
) -> Result<TranscribeResponse> {
    let dispatch_claim_id = sanitize_dispatch_claim_id(request.dispatch_claim_id.as_deref());
    CURRENT_TRANSCRIPT_DISPATCH_CLAIM_ID
        .scope(dispatch_claim_id, process_transcribe_inner(state, request))
        .await
}

async fn process_transcribe_inner(
    state: Arc<AppState>,
    request: TranscodeRequest,
) -> Result<TranscribeResponse> {
    let hash = request.hash.to_lowercase();
    let job_id = request.job_id.clone();
    let dispatch_token = request.dispatch_token.clone();
    let requested_lang = request.lang.clone();

    // Validate hash format
    if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(anyhow!("Invalid hash format: must be 64 hex characters"));
    }

    info!("Starting transcription for {}", hash);

    // Capture a pre-lock generation before attempting GCS lock acquisition so
    // any non-owner `lock_failed` webhook carries a pre-lock generation rather
    // than allocating a newer generation after losing lock contention.
    let pre_lock_generation = next_status_generation();
    let vtt_path = format!("{}/vtt/main.vtt", hash);
    let lock_result = match acquire_transcript_lock(
        &state.gcs_client,
        &state.config.gcs_bucket,
        &hash,
        TRANSCRIPT_LOCK_LEASE_SECS,
    )
    .await
    {
        Ok(result) => result,
        Err(error) => {
            let message = sanitized_transcript_lock_failure(&error);
            let retry_after_secs = transcript_lock_failure_retry_after_secs(&error);
            send_transcript_status_webhook(
                &state.config,
                &hash,
                "failed",
                job_id.as_deref(),
                dispatch_token.as_deref(),
                requested_lang.as_deref(),
                None,
                None,
                None,
                Some(retry_after_secs),
                Some("lock_failed"),
                Some(&message),
                status_event_generation(pre_lock_generation, STATUS_EVENT_TERMINAL),
                false,
            )
            .await;
            return Err(anyhow!(message));
        }
    };
    let transcript_lock = match lock_result {
        Ok(handle) => handle,
        Err((TranscriptLockAction::AlreadyProcessing, existing)) => {
            info!(
                "Transcript already processing for {}, skipping duplicate request",
                hash
            );
            notify_tracked_lock_contention_if_needed(
                &state.config,
                &hash,
                job_id.as_deref(),
                dispatch_token.as_deref(),
                requested_lang.as_deref(),
                TranscriptLockAction::AlreadyProcessing,
                existing.as_ref(),
                current_epoch_secs(),
                pre_lock_generation,
            )
            .await;
            return Ok(TranscribeResponse {
                hash,
                status: "already_processing".to_string(),
                vtt_path,
                transcript_confidence: None,
            });
        }
        Err((TranscriptLockAction::CoolingDown, existing)) => {
            info!(
                "Transcript cooldown active for {}, skipping duplicate request",
                hash
            );
            notify_tracked_lock_contention_if_needed(
                &state.config,
                &hash,
                job_id.as_deref(),
                dispatch_token.as_deref(),
                requested_lang.as_deref(),
                TranscriptLockAction::CoolingDown,
                existing.as_ref(),
                current_epoch_secs(),
                pre_lock_generation,
            )
            .await;
            return Ok(TranscribeResponse {
                hash,
                status: "cooling_down".to_string(),
                vtt_path,
                transcript_confidence: None,
            });
        }
        Err((TranscriptLockAction::StartWork | TranscriptLockAction::ReclaimStaleLock, _)) => {
            unreachable!("acquire_transcript_lock resolves start/reclaim internally")
        }
    };
    let lock_work_deadline =
        transcript_lock.lease_started_at + Duration::from_secs(TRANSCRIPT_LOCK_WORK_BUDGET_SECS);
    let lock_publish_deadline =
        transcript_lock.lease_started_at + Duration::from_secs(TRANSCRIPT_LOCK_PUBLISH_BUDGET_SECS);
    // Allocate the authoritative attempt generation only after establishing
    // GCS lock ownership so a pre-acquisition queue-rejection callback from a
    // duplicate request can never supersede this admitted worker.
    let attempt_generation = next_status_generation();

    // Cache repair is a writer and must share the same lock as finalization.
    // Translation's historical GCS read compatibility cannot grant completion
    // of an output missing from the selected primary.
    let cached = async {
        if request.force {
            return Ok(false);
        }
        let object = match state.media_storage.stat(&vtt_path).await {
            Ok(object) => object,
            Err(error) if state.media_storage.is_gcs() => {
                // Preserve the legacy default-mode cache miss behavior. Actual
                // processing remains protected by the lock and normal errors.
                warn!(
                    "GCS transcript cache lookup failed; continuing locked processing: {error:#}"
                );
                None
            }
            Err(error) => return Err(LeaseBoundedPublishError::Storage(error)),
        };
        if let Some(object) = object {
            run_within_lock_publish_budget(
                Some(lock_publish_deadline),
                "transcript backup repair",
                state.media_storage.ensure_required_backup(&object),
            )
            .await?;
            Ok::<_, LeaseBoundedPublishError>(true)
        } else {
            Ok(false)
        }
    }
    .await;
    match cached {
        Ok(false) => {}
        result => {
            let preserve_lock = match &result {
                Err(LeaseBoundedPublishError::LeaseExpired(_)) => true,
                Err(LeaseBoundedPublishError::Storage(error)) => {
                    object_storage::is_ambiguous_media_write(error)
                }
                Ok(_) => false,
            };
            let mut lock_survived = preserve_lock;
            if preserve_lock {
                // Preserve lock exclusion for the remaining lease window so any
                // ambiguous in-flight backup PUT settles before another worker
                // can reclaim the lock.
                warn!(
                    "Preserving transcript cache lock for {} after ambiguous backup-repair failure",
                    hash
                );
            } else if let Err(error) = delete_transcript_lock(
                &state.gcs_client,
                &state.config.gcs_bucket,
                &transcript_lock,
            )
            .await
            {
                warn!("Failed to release transcript cache lock: {error:#}");
                lock_survived = true;
            }
            let retry_after_for_preserved =
                preserved_lock_retry_after_secs(transcript_lock.lease_started_at, Instant::now());
            let (status, error_code, retry_after, error_message) = match &result {
                Ok(true) => ("complete", None, None, None),
                Err(LeaseBoundedPublishError::LeaseExpired(message)) => (
                    "failed",
                    Some("lock_lease_expired"),
                    Some(retry_after_for_preserved),
                    Some(message.clone()),
                ),
                Err(LeaseBoundedPublishError::Storage(error)) => (
                    "failed",
                    Some("cache_validation_failed"),
                    lock_survived.then_some(retry_after_for_preserved),
                    Some(format!("Transcript cache validation failed: {error:#}")),
                ),
                Ok(false) => unreachable!(),
            };
            // Cache validation never ran inference or verified `requested_lang`
            // against the cached VTT, so omit `language` on cache-hit `complete`
            // webhooks to preserve established transcript language metadata.
            let cache_webhook_lang = if status == "complete" {
                None
            } else {
                requested_lang.as_deref()
            };
            send_transcript_status_webhook(
                &state.config,
                &hash,
                status,
                job_id.as_deref(),
                dispatch_token.as_deref(),
                cache_webhook_lang,
                None,
                None,
                None,
                retry_after,
                error_code,
                error_message.as_deref(),
                status_event_generation(attempt_generation, STATUS_EVENT_TERMINAL),
                false,
            )
            .await;
            match result {
                Ok(_) => {}
                Err(LeaseBoundedPublishError::LeaseExpired(message)) => {
                    return Err(anyhow!(message))
                }
                Err(LeaseBoundedPublishError::Storage(error)) => return Err(error),
            }
            return Ok(TranscribeResponse {
                hash,
                status: "already_exists".into(),
                vtt_path,
                transcript_confidence: None,
            });
        }
    }

    send_transcript_status_webhook(
        &state.config,
        &hash,
        "processing",
        job_id.as_deref(),
        dispatch_token.as_deref(),
        requested_lang.as_deref(),
        None,
        None,
        None,
        None,
        None,
        None,
        status_event_generation(attempt_generation, STATUS_EVENT_PROCESSING),
        false,
    )
    .await;

    let temp_dir = match TempDir::new() {
        Ok(dir) => Arc::new(dir),
        Err(e) => {
            let err = anyhow!("Failed to create transcription temp directory: {}", e);
            fail_locked_transcript_setup(
                &state,
                &hash,
                &transcript_lock,
                job_id.as_deref(),
                dispatch_token.as_deref(),
                requested_lang.as_deref(),
                attempt_generation,
                "temp_dir_failed",
                &err.to_string(),
            )
            .await;
            return Err(err);
        }
    };
    let temp_path = temp_dir.path();

    let input_path = temp_path.join("input_media");
    if let Err(e) = run_within_lock_work_budget(
        lock_work_deadline,
        "original media download",
        download_media_original(&state.media_storage, &hash, &input_path),
    )
    .await
    {
        let error_code = if Instant::now() >= lock_work_deadline {
            "lock_lease_expired"
        } else {
            "download_failed"
        };
        fail_locked_transcript_setup(
            &state,
            &hash,
            &transcript_lock,
            job_id.as_deref(),
            dispatch_token.as_deref(),
            requested_lang.as_deref(),
            attempt_generation,
            error_code,
            &e.to_string(),
        )
        .await;
        return Err(e);
    }

    let has_audio = match run_within_lock_work_budget(
        lock_work_deadline,
        "audio stream probe",
        async { Ok(check_has_audio(&input_path).await) },
    )
    .await
    {
        Ok(v) => v,
        Err(e) => {
            fail_locked_transcript_setup(
                &state,
                &hash,
                &transcript_lock,
                job_id.as_deref(),
                dispatch_token.as_deref(),
                requested_lang.as_deref(),
                attempt_generation,
                "lock_lease_expired",
                &e.to_string(),
            )
            .await;
            return Err(e);
        }
    };
    if !has_audio {
        info!(
            "Skipping provider call for {} because the source has no audio stream",
            hash
        );
        let parsed_vtt = ParsedVtt::empty(0);
        return finalize_transcript_with_lock(
            &state,
            &hash,
            job_id.as_deref(),
            dispatch_token.as_deref(),
            requested_lang.as_deref(),
            parsed_vtt,
            &vtt_path,
            attempt_generation,
            Some(&transcript_lock),
        )
        .await;
    }

    let audio_path = temp_path.join("transcribe.wav");
    if let Err(e) = run_within_lock_work_budget(
        lock_work_deadline,
        "audio extraction",
        extract_audio_for_transcription(&input_path, &audio_path),
    )
    .await
    {
        let error_message = e.to_string();
        let (error_code, terminal) = if Instant::now() >= lock_work_deadline {
            ("lock_lease_expired", false)
        } else {
            classify_invalid_media_error(&error_message, "audio_extract_failed")
        };
        if terminal {
            report_derivative_failure_to_sentry(
                "divine-transcoder",
                "transcript",
                &hash,
                error_code,
                &error_message,
                true,
                Some("video/mp4"),
                request.owner.as_deref(),
                Some(1),
            );
        }
        let retry_after = release_transcript_lock_or_lease_fence(
            &state.gcs_client,
            &state.config.gcs_bucket,
            &hash,
            &transcript_lock,
            None,
            "audio extraction failure",
        )
        .await;
        send_transcript_status_webhook(
            &state.config,
            &hash,
            "failed",
            job_id.as_deref(),
            dispatch_token.as_deref(),
            requested_lang.as_deref(),
            None,
            None,
            None,
            retry_after,
            Some(error_code),
            Some(&error_message),
            status_event_generation(attempt_generation, STATUS_EVENT_TERMINAL),
            terminal,
        )
        .await;
        return Err(e);
    }

    let audio_analysis = match run_within_lock_work_budget(
        lock_work_deadline,
        "audio signal analysis",
        analyze_audio_signal(&audio_path),
    )
    .await
    {
        Ok(analysis) => analysis,
        Err(e) if Instant::now() >= lock_work_deadline => {
            fail_locked_transcript_setup(
                &state,
                &hash,
                &transcript_lock,
                job_id.as_deref(),
                dispatch_token.as_deref(),
                requested_lang.as_deref(),
                attempt_generation,
                "lock_lease_expired",
                &e.to_string(),
            )
            .await;
            return Err(e);
        }
        Err(e) => {
            warn!(
                "Audio analysis failed for {}; continuing without silence guardrails: {}",
                hash, e
            );
            let duration_ms = run_within_lock_work_budget(
                lock_work_deadline,
                "audio duration probe",
                async { Ok(audio_duration_ms(&audio_path).await.unwrap_or(0)) },
            )
            .await
            .unwrap_or(0);
            AudioAnalysis {
                duration_ms,
                ..AudioAnalysis::default()
            }
        }
    };
    if audio_analysis.is_effectively_silent() {
        info!(
            "Skipping provider call for {} because audio is effectively silent (duration_ms={}, silence_ratio={:.3}, mean_volume_db={:?}, max_volume_db={:?})",
            hash,
            audio_analysis.duration_ms,
            audio_analysis.silence_ratio(),
            audio_analysis.mean_volume_db,
            audio_analysis.max_volume_db
        );
        // NOTE: Silence guard is intentional dead-end for fallback. We never
        // call another provider for clearly-silent audio, even if a fallback
        // is configured.
        let parsed_vtt = ParsedVtt::empty(audio_analysis.duration_ms);
        return finalize_transcript_with_lock(
            &state,
            &hash,
            job_id.as_deref(),
            dispatch_token.as_deref(),
            requested_lang.as_deref(),
            parsed_vtt,
            &vtt_path,
            attempt_generation,
            Some(&transcript_lock),
        )
        .await;
    }

    let provider_wait_started = Instant::now();
    let provider_permit = match acquire_provider_permit_within_lease(
        &state.provider_semaphore,
        lock_work_deadline,
    )
    .await
    {
        Ok(permit) => permit,
        Err(error) => {
            let retry_after = release_transcript_lock_or_lease_fence(
                &state.gcs_client,
                &state.config.gcs_bucket,
                &hash,
                &transcript_lock,
                Some(5),
                "provider semaphore lease expiry",
            )
            .await;
            send_transcript_status_webhook(
                &state.config,
                &hash,
                "failed",
                job_id.as_deref(),
                dispatch_token.as_deref(),
                requested_lang.as_deref(),
                None,
                None,
                None,
                retry_after,
                Some("lock_lease_expired"),
                Some(&error.to_string()),
                status_event_generation(attempt_generation, STATUS_EVENT_TERMINAL),
                false,
            )
            .await;
            return Err(error);
        }
    };
    let provider_wait_ms = provider_wait_started
        .elapsed()
        .as_millis()
        .min(u64::MAX as u128) as u64;
    let in_flight = state
        .config
        .transcription_max_in_flight
        .saturating_sub(state.provider_semaphore.available_permits());
    info!(
        hash,
        in_flight, provider_wait_ms, "Acquired transcription provider permit"
    );

    let min_provider_budget = detached_min_provider_budget();
    if let Err(error) = ensure_min_work_budget_for_provider(lock_work_deadline, min_provider_budget)
    {
        drop(provider_permit);
        fail_locked_transcript_setup(
            &state,
            &hash,
            &transcript_lock,
            job_id.as_deref(),
            dispatch_token.as_deref(),
            requested_lang.as_deref(),
            attempt_generation,
            "lock_lease_expired",
            &error.to_string(),
        )
        .await;
        return Err(error);
    }

    let wav_bytes = match run_within_lock_work_budget(
        lock_work_deadline,
        "extracted audio metadata stat",
        async { Ok(tokio::fs::metadata(&audio_path).await.map(|m| m.len()).unwrap_or(0)) },
    )
    .await
    {
        Ok(len) => len,
        Err(error) => {
            drop(provider_permit);
            fail_locked_transcript_setup(
                &state,
                &hash,
                &transcript_lock,
                job_id.as_deref(),
                dispatch_token.as_deref(),
                requested_lang.as_deref(),
                attempt_generation,
                "lock_lease_expired",
                &error.to_string(),
            )
            .await;
            return Err(error);
        }
    };
    info!(
        hash,
        provider = %state.config.transcription_provider,
        model = %state.config.transcription_model_for_log(),
        wav_bytes,
        duration_ms = audio_analysis.duration_ms,
        silence_ratio = format!("{:.3}", audio_analysis.silence_ratio()),
        mean_volume_db = ?audio_analysis.mean_volume_db,
        max_volume_db = ?audio_analysis.max_volume_db,
        "Calling transcription provider",
    );

    // The detached by-hash pipeline owns the GCS transcript lock and must
    // consume slow successful Whisper inference through `lock_work_deadline`
    // (600s from lease start) rather than discarding the result at the 90s
    // HTTP caller timeout. `handle_transcribe` bounds synchronous HTTP callers
    // independently via `run_detached_transcribe_with_http_timeout` (202
    // Accepted), while a single absolute `lock_work_deadline` is propagated
    // through every retry, backoff sleep, and fallback attempt so no attempt
    // can outlive the lock work deadline.
    let (raw_output, used_provider) = match run_by_hash_transcription_provider(
        Arc::clone(&state),
        provider_permit,
        Arc::clone(&temp_dir),
        audio_path.clone(),
        requested_lang.clone(),
        lock_work_deadline,
        lock_work_deadline + BY_HASH_PROVIDER_HARD_DEADLINE_GRACE,
        min_provider_budget,
    )
    .await
    {
        ByHashProviderOutcome::Success(raw_output, used_provider) => (raw_output, used_provider),
        ByHashProviderOutcome::OuterTimeout { dispatched } => {
            let timeout_retry_after = release_transcript_lock_or_lease_fence(
                &state.gcs_client,
                &state.config.gcs_bucket,
                &hash,
                &transcript_lock,
                Some(5),
                "outer provider timeout",
            )
            .await;
            let (error_code, message) = outer_provider_timeout_failure_classification(dispatched);
            send_transcript_status_webhook(
                &state.config,
                &hash,
                "failed",
                job_id.as_deref(),
                dispatch_token.as_deref(),
                requested_lang.as_deref(),
                None,
                None,
                None,
                timeout_retry_after,
                Some(error_code),
                Some(message),
                status_event_generation(attempt_generation, STATUS_EVENT_TERMINAL),
                false,
            )
            .await;
            return Err(anyhow!(message));
        }
        ByHashProviderOutcome::ProviderError(e) => {
            let error_code = e.error_code();
            if e.exhausted_retryable {
                report_derivative_failure_to_sentry(
                    "divine-transcoder",
                    "transcript",
                    &hash,
                    error_code,
                    &e.to_string(),
                    false,
                    None,
                    request.owner.as_deref(),
                    Some(e.attempts),
                );
            }
            let (effective_retry_after_secs, explicit_retry_after_epoch_secs) =
                if e.exhausted_retryable {
                    let retry_after = effective_exhausted_provider_cooldown(&e, &state.config);
                    let mut retry_after_secs = retry_after.as_secs().max(1);
                    let mut cooldown_until_epoch_secs =
                        current_epoch_secs().saturating_add(retry_after_secs);
                    if let Err(lock_error) = write_transcript_cooldown_until(
                        &state.gcs_client,
                        &state.config.gcs_bucket,
                        &hash,
                        &transcript_lock,
                        cooldown_until_epoch_secs,
                        error_code,
                    )
                    .await
                    {
                        warn!(
                            "Failed to persist transcript cooldown for {}: {}",
                            hash, lock_error
                        );
                        // Cooldown replacement failed so the original
                        // Processing lock may still survive in GCS; fence
                        // retries for at least the remaining lock lease so
                        // playback never strands on AlreadyProcessing.
                        let lease_fence = preserved_lock_retry_after_secs(
                            transcript_lock.lease_started_at,
                            Instant::now(),
                        );
                        retry_after_secs = retry_after_secs.max(lease_fence);
                        cooldown_until_epoch_secs = cooldown_until_epoch_secs
                            .max(current_epoch_secs().saturating_add(lease_fence));
                    }
                    (Some(retry_after_secs), Some(cooldown_until_epoch_secs))
                } else {
                    let retry_after_secs = release_transcript_lock_or_lease_fence(
                        &state.gcs_client,
                        &state.config.gcs_bucket,
                        &hash,
                        &transcript_lock,
                        e.retry_after().map(|d| d.as_secs().max(1)),
                        "provider failure",
                    )
                    .await;
                    (retry_after_secs, None)
                };
            send_transcript_status_webhook_with_retry_deadline(
                &state.config,
                &hash,
                "failed",
                job_id.as_deref(),
                dispatch_token.as_deref(),
                requested_lang.as_deref(),
                None,
                None,
                None,
                effective_retry_after_secs,
                explicit_retry_after_epoch_secs,
                Some(error_code),
                Some(&e.to_string()),
                status_event_generation(attempt_generation, STATUS_EVENT_TERMINAL),
                false,
            )
            .await;
            return Err(e.into());
        }
    };

    let mut stt_v2_timing_mode: Option<transcription_google_stt_v2::ParseTimingMode> = None;
    let parsed_vtt = if used_provider == "google_stt_v2" {
        match transcription_google_stt_v2::parse_response_to_parsed_vtt(
            &raw_output,
            audio_analysis.duration_ms,
        ) {
            Ok((parsed, mode)) => {
                stt_v2_timing_mode = Some(mode);
                info!(
                    hash,
                    parser_mode = ?mode,
                    cue_count = parsed.cue_count,
                    duration_ms = parsed.duration_ms,
                    "STT V2 response parsed",
                );
                parsed
            }
            Err(e) => {
                let retry_after = release_transcript_lock_or_lease_fence(
                    &state.gcs_client,
                    &state.config.gcs_bucket,
                    &hash,
                    &transcript_lock,
                    None,
                    "normalize_failed",
                )
                .await;
                send_transcript_status_webhook(
                    &state.config,
                    &hash,
                    "failed",
                    job_id.as_deref(),
                    dispatch_token.as_deref(),
                    requested_lang.as_deref(),
                    None,
                    None,
                    None,
                    retry_after,
                    Some("normalize_failed"),
                    Some(&e.to_string()),
                    status_event_generation(attempt_generation, STATUS_EVENT_TERMINAL),
                    false,
                )
                .await;
                return Err(e);
            }
        }
    } else {
        match normalize_transcript_to_vtt(&raw_output) {
            Ok(vtt) => vtt,
            Err(e) if is_empty_transcript_normalize_error(&e) => {
                // The provider answered, but the audio had no transcribable
                // speech (silent video, music-only, noise). This is a
                // SUCCESSFUL transcription with empty content — write an
                // empty VTT stub so the edge serves 200 with no cues
                // instead of 202 "in_progress" forever.
                info!(
                    "Empty transcript for {} ({}); writing empty VTT stub",
                    hash, e
                );
                ParsedVtt::empty(audio_analysis.duration_ms)
            }
            Err(e) => {
                let retry_after = release_transcript_lock_or_lease_fence(
                    &state.gcs_client,
                    &state.config.gcs_bucket,
                    &hash,
                    &transcript_lock,
                    None,
                    "normalize_failed",
                )
                .await;
                send_transcript_status_webhook(
                    &state.config,
                    &hash,
                    "failed",
                    job_id.as_deref(),
                    dispatch_token.as_deref(),
                    requested_lang.as_deref(),
                    None,
                    None,
                    None,
                    retry_after,
                    Some("normalize_failed"),
                    Some(&e.to_string()),
                    status_event_generation(attempt_generation, STATUS_EVENT_TERMINAL),
                    false,
                )
                .await;
                return Err(e);
            }
        }
    };

    if let Some(confidence) = parsed_vtt.confidence {
        info!(
            "Provider transcript confidence for {}: avg_token_confidence={:.3}, avg_logprob={:.3}, low_confidence_token_ratio={:.3}, token_count={}",
            hash,
            confidence.average_token_confidence,
            confidence.average_logprob,
            confidence.low_confidence_token_ratio,
            confidence.token_count
        );
    }

    let parsed_vtt = match transcript_drop_reason(&audio_analysis, &parsed_vtt) {
        Some(TranscriptDropReason::LowProviderConfidence) => {
            warn!(
                "Dropping low-confidence transcript for {} (text={:?}, confidence={:?})",
                hash, parsed_vtt.text, parsed_vtt.confidence
            );
            ParsedVtt::empty(audio_analysis.duration_ms)
        }
        Some(TranscriptDropReason::LowSignalHeuristic) => {
            warn!(
                "Dropping likely hallucinated transcript for {} (silence_ratio={:.3}, mean_volume_db={:?}, max_volume_db={:?}, text={:?})",
                hash,
                audio_analysis.silence_ratio(),
                audio_analysis.mean_volume_db,
                audio_analysis.max_volume_db,
                parsed_vtt.text
            );
            ParsedVtt::empty(audio_analysis.duration_ms)
        }
        Some(TranscriptDropReason::LoopHallucination) => {
            warn!(
                hash,
                text_chars = parsed_vtt.text.chars().count(),
                preview = %first_chars(&parsed_vtt.text, 80),
                "Dropping loop-hallucinated transcript (provider repeated a phrase verbatim)"
            );
            ParsedVtt::empty(audio_analysis.duration_ms)
        }
        Some(TranscriptDropReason::ImplausibleTextDensity) => {
            let chars = parsed_vtt.text.chars().count();
            let seconds = (audio_analysis.duration_ms as f64) / 1000.0;
            warn!(
                hash,
                text_chars = chars,
                duration_ms = audio_analysis.duration_ms,
                chars_per_sec = (chars as f64) / seconds.max(0.001),
                preview = %first_chars(&parsed_vtt.text, 80),
                "Dropping transcript with implausible text density (more chars than physically utterable in audio duration)"
            );
            ParsedVtt::empty(audio_analysis.duration_ms)
        }
        Some(TranscriptDropReason::InstructionEcho) => {
            warn!(
                hash,
                text_preview = %first_chars(&parsed_vtt.text, 120),
                "Dropping transcript with leaked output-format instructions"
            );
            ParsedVtt::empty(audio_analysis.duration_ms)
        }
        None => parsed_vtt,
    };

    let parsed_vtt = if used_provider == "google_stt_v2" {
        match transcription_google_stt_v2::google_drop_reason(&parsed_vtt) {
            Some(reason) => {
                warn!(
                    hash,
                    drop_reason = ?reason,
                    text_preview = %first_chars(&parsed_vtt.text, 80),
                    "Dropping STT V2 transcript due to Google-specific guard"
                );
                ParsedVtt::empty(audio_analysis.duration_ms)
            }
            None => parsed_vtt,
        }
    } else {
        parsed_vtt
    };

    info!(
        hash,
        primary_provider = %state.config.transcription_provider,
        used_provider = %used_provider,
        fallback_used = used_provider != state.config.transcription_provider,
        cue_count = parsed_vtt.cue_count,
        duration_ms = parsed_vtt.duration_ms,
        language = ?parsed_vtt.language,
        text_chars = parsed_vtt.text.chars().count(),
        timing_mode = ?stt_v2_timing_mode,
        "Transcript ready for upload",
    );

    if std::env::var("TRANSCRIPTION_LOG_PREVIEW")
        .map(|v| v == "true" || v == "1")
        .unwrap_or(false)
    {
        info!(
            hash,
            preview = %first_chars(&parsed_vtt.text, 80),
            "Transcript preview (debug)",
        );
    }

    finalize_transcript_with_lock(
        &state,
        &hash,
        job_id.as_deref(),
        dispatch_token.as_deref(),
        requested_lang.as_deref(),
        parsed_vtt,
        &vtt_path,
        attempt_generation,
        Some(&transcript_lock),
    )
    .await
}

/// Read compatibility for historical translation sources. This lookup never
/// grants transcript completion; that path requires selected-primary output.
async fn find_transcript(
    state: &AppState,
    key: &str,
) -> Result<Option<(object_storage::MediaStorage, object_storage::ObjectMetadata)>> {
    if let Some(object) = state.media_storage.stat(key).await? {
        return Ok(Some((state.media_storage.clone(), object)));
    }
    if state.media_storage.is_gcs() {
        return Ok(None);
    }
    let legacy = object_storage::MediaStorage::gcs(
        state.gcs_client.clone(),
        state.config.gcs_bucket.clone(),
    );
    Ok(legacy.stat(key).await?.map(|object| (legacy, object)))
}

/// Extract mono 16kHz PCM WAV audio for transcription.
async fn extract_audio_for_transcription(input_path: &Path, audio_path: &Path) -> Result<()> {
    let input_str = input_path.to_string_lossy();
    let audio_str = audio_path.to_string_lossy();

    let output = media_command::output(
        Command::new("ffmpeg").args([
            "-y",
            "-i",
            &input_str,
            "-vn",
            "-ac",
            "1",
            "-ar",
            "16000",
            "-c:a",
            "pcm_s16le",
            &audio_str,
        ]),
        media_command::AUDIO_TIMEOUT,
    )
    .await
    .map_err(|e| anyhow!("Failed to run ffmpeg audio extraction: {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(anyhow!("ffmpeg audio extraction failed: {}", stderr));
    }

    let metadata = tokio::fs::metadata(audio_path)
        .await
        .map_err(|e| anyhow!("Audio output missing after extraction: {}", e))?;

    if metadata.len() == 0 {
        return Err(anyhow!("Extracted audio is empty"));
    }

    Ok(())
}

/// Like [`extract_audio_for_transcription`], but caps the output to
/// [`max_seconds`] via ffmpeg `-t`. Used by the raw-audio endpoint, where the
/// input is untrusted and could be a decompression bomb; the by-hash flow
/// transcodes already-stored blobs and must not truncate them.
async fn extract_bounded_audio_for_transcription(
    input_path: &Path,
    audio_path: &Path,
    max_seconds: u64,
) -> Result<()> {
    let input_str = input_path.to_string_lossy();
    let audio_str = audio_path.to_string_lossy();
    let duration = max_seconds.to_string();

    let output = media_command::output(
        Command::new("ffmpeg").args([
            "-y",
            "-i",
            &input_str,
            "-vn",
            "-ac",
            "1",
            "-ar",
            "16000",
            "-c:a",
            "pcm_s16le",
            "-t",
            &duration,
            &audio_str,
        ]),
        media_command::AUDIO_TIMEOUT,
    )
    .await
    .map_err(|e| anyhow!("Failed to run ffmpeg audio extraction: {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(anyhow!("ffmpeg audio extraction failed: {}", stderr));
    }

    let metadata = tokio::fs::metadata(audio_path)
        .await
        .map_err(|e| anyhow!("Audio output missing after extraction: {}", e))?;
    if metadata.len() == 0 {
        return Err(anyhow!("Extracted audio is empty"));
    }

    Ok(())
}

async fn analyze_audio_signal(audio_path: &Path) -> Result<AudioAnalysis> {
    let duration_ms = audio_duration_ms(audio_path).await?;
    let audio_str = audio_path.to_string_lossy().to_string();

    let output = media_command::output(
        Command::new("ffmpeg").args([
            "-hide_banner",
            "-nostats",
            "-i",
            &audio_str,
            "-af",
            "silencedetect=noise=-38dB:d=0.5,volumedetect",
            "-f",
            "null",
            "-",
        ]),
        media_command::AUDIO_TIMEOUT,
    )
    .await
    .map_err(|e| anyhow!("Failed to analyze extracted audio: {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(anyhow!("ffmpeg audio analysis failed: {}", stderr));
    }

    Ok(parse_audio_analysis_output(
        &String::from_utf8_lossy(&output.stderr),
        duration_ms,
    ))
}

async fn audio_duration_ms(audio_path: &Path) -> Result<u64> {
    let metadata = tokio::fs::metadata(audio_path)
        .await
        .map_err(|e| anyhow!("Failed to stat extracted audio: {}", e))?;

    if metadata.len() <= 44 {
        return Ok(0);
    }

    let pcm_bytes = metadata.len().saturating_sub(44);
    Ok(((pcm_bytes as f64 / 32000.0) * 1000.0).round() as u64)
}

fn parse_audio_analysis_output(stderr: &str, duration_ms: u64) -> AudioAnalysis {
    let mut analysis = AudioAnalysis {
        duration_ms,
        ..AudioAnalysis::default()
    };
    let mut current_silence_start_ms: Option<u64> = None;

    for line in stderr.lines() {
        if let Some(value) = line.split("silence_start:").nth(1) {
            current_silence_start_ms = parse_seconds_to_ms(value.trim());
            continue;
        }

        if let Some(value) = line.split("silence_end:").nth(1) {
            let end_ms = value
                .split('|')
                .next()
                .and_then(|part| parse_seconds_to_ms(part.trim()))
                .unwrap_or(duration_ms);
            if let Some(start_ms) = current_silence_start_ms.take() {
                analysis.silent_duration_ms = analysis
                    .silent_duration_ms
                    .saturating_add(end_ms.saturating_sub(start_ms));
            }
            continue;
        }

        if let Some(value) = line.split("mean_volume:").nth(1) {
            analysis.mean_volume_db = parse_volume_db(value.trim());
            continue;
        }

        if let Some(value) = line.split("max_volume:").nth(1) {
            analysis.max_volume_db = parse_volume_db(value.trim());
        }
    }

    if let Some(start_ms) = current_silence_start_ms {
        analysis.silent_duration_ms = analysis
            .silent_duration_ms
            .saturating_add(duration_ms.saturating_sub(start_ms));
    }

    analysis.silent_duration_ms = analysis.silent_duration_ms.min(duration_ms);
    analysis
}

fn parse_seconds_to_ms(input: &str) -> Option<u64> {
    let value = input.split_whitespace().next()?;
    let seconds = value.parse::<f64>().ok()?;
    Some((seconds.max(0.0) * 1000.0).round() as u64)
}

fn parse_volume_db(input: &str) -> Option<f64> {
    let value = input.split_whitespace().next()?;
    if value.eq_ignore_ascii_case("-inf") {
        return Some(f64::NEG_INFINITY);
    }
    value.parse::<f64>().ok()
}

fn parse_retry_after_header(value: Option<&str>) -> Option<Duration> {
    let seconds = value?.trim().parse::<u64>().ok()?;
    Some(Duration::from_secs(seconds))
}

fn parse_provider_status(
    status_code: Option<u16>,
    retry_after_header: Option<&str>,
    body: &str,
    timed_out: bool,
) -> ProviderFailure {
    ProviderFailure {
        status_code,
        retry_after: parse_retry_after_header(retry_after_header),
        body: body.to_string(),
        kind: if timed_out {
            ProviderFailureKind::Timeout
        } else {
            ProviderFailureKind::Other
        },
    }
}

fn parse_provider_request_error(
    status_code: Option<u16>,
    retry_after_header: Option<&str>,
    context: &str,
    error: &reqwest::Error,
) -> ProviderFailure {
    let mut failure = parse_provider_status(
        status_code,
        retry_after_header,
        &format!("{}: {}", context, error),
        error.is_timeout(),
    );
    if !error.is_timeout() && (error.is_connect() || error.is_request() || error.is_body()) {
        failure.kind = ProviderFailureKind::Transport;
    }
    failure
}

fn provider_credential_failure(body: &str) -> ProviderFailure {
    ProviderFailure {
        kind: ProviderFailureKind::CredentialUnavailable,
        ..parse_provider_status(None, None, body, false)
    }
}

fn uses_openai_compatible_transcription_provider(provider: &str) -> bool {
    !matches!(provider, "gemini" | "google_stt_v2" | "parakeet")
}

fn config_may_use_openai_compatible_provider(config: &Config) -> bool {
    uses_openai_compatible_transcription_provider(&config.transcription_provider)
        || (config.transcription_fallback_on_provider_error
            && config
                .transcription_fallback_provider
                .as_deref()
                .is_some_and(uses_openai_compatible_transcription_provider))
}

fn is_retryable_provider_failure(failure: &ProviderFailure) -> bool {
    matches!(
        failure.kind,
        ProviderFailureKind::Timeout | ProviderFailureKind::CredentialUnavailable
    ) || matches!(failure.status_code, Some(429 | 500 | 502 | 503 | 504))
        || is_expired_gcp_access_token_response(failure.status_code, &failure.body)
}

fn is_retryable_provider_failure_for_provider(provider: &str, failure: &ProviderFailure) -> bool {
    if uses_openai_compatible_transcription_provider(provider)
        && failure.kind == ProviderFailureKind::Timeout
    {
        // Local/OpenAI-compatible Whisper sidecars (e.g. Speaches) continue
        // running inference after the HTTP client disconnects on a post-dispatch
        // timeout. Never automatically resubmit another inference under the
        // same permit while the first may still be executing.
        return false;
    }
    is_retryable_provider_failure(failure)
}

fn is_expired_gcp_access_token_response(status_code: Option<u16>, body: &str) -> bool {
    status_code == Some(StatusCode::UNAUTHORIZED.as_u16()) && body.contains("ACCESS_TOKEN_EXPIRED")
}

pub(crate) fn invalidate_gcp_access_token_if_expired_response(
    access_token: &str,
    status_code: Option<u16>,
    body: &str,
) {
    if is_expired_gcp_access_token_response(status_code, body) {
        // The provider is authoritative about token validity. Clear only the
        // token used by this request so the outer provider retry fetches a
        // fresh credential without erasing another request's newer token.
        access_token_cache().invalidate_if(access_token);
    }
}

/// Turn a bearer-authenticated GCP provider response into a transcription
/// result, dropping the credential first when the provider rejected it.
///
/// Every GCP provider needs the same two steps in the same order, and the
/// order matters: the token must leave the shared cache even though the
/// caller is about to return an error, or the retry re-sends the dead
/// credential. Keeping it in one function means a new provider cannot wire up
/// half of it.
pub(crate) fn gcp_provider_response_outcome(
    access_token: &str,
    status_code: u16,
    retry_after_header: Option<&str>,
    body: String,
) -> std::result::Result<String, ProviderFailure> {
    invalidate_gcp_access_token_if_expired_response(access_token, Some(status_code), &body);

    if StatusCode::from_u16(status_code)
        .map(|status| status.is_success())
        .unwrap_or(false)
    {
        Ok(body)
    } else {
        Err(parse_provider_status(
            Some(status_code),
            retry_after_header,
            &body,
            false,
        ))
    }
}

fn retry_delay_for_attempt(
    attempt: u32,
    base_delay_ms: u64,
    max_delay_ms: u64,
    retry_after: Option<Duration>,
    jitter_ratio: f64,
) -> Duration {
    let exponential = base_delay_ms
        .saturating_mul(2u64.saturating_pow(attempt))
        .min(max_delay_ms);
    let requested_delay = retry_after
        .map(|duration| duration.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or(exponential)
        .min(max_delay_ms);
    if requested_delay >= max_delay_ms {
        return Duration::from_millis(max_delay_ms.max(1));
    }
    let clamped_ratio = jitter_ratio.clamp(0.0, 1.0);
    let jittered = ((requested_delay as f64) * (0.75 + (0.25 * clamped_ratio))).round() as u64;
    Duration::from_millis(jittered.max(1))
}

fn retry_jitter_ratio() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| f64::from(duration.subsec_micros()) / 1_000_000.0)
        .unwrap_or(0.5)
}

fn current_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn transcript_lock_path(hash: &str) -> String {
    format!("{}/vtt/.lock", hash)
}

fn sanitized_transcript_lock_failure(error: &anyhow::Error) -> String {
    let storage_error = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<google_cloud_storage::http::Error>());
    let status = match storage_error {
        Some(google_cloud_storage::http::Error::Response(response)) => Some(response.code),
        Some(google_cloud_storage::http::Error::HttpClient(error)) => {
            error.status().map(|status| status.as_u16())
        }
        _ => None,
    };
    match status {
        Some(status) => format!("Transcript lock acquisition failed: storage HTTP {status}"),
        None => {
            "Transcript lock acquisition failed: storage unavailable or invalid lock state".into()
        }
    }
}

fn gcs_error_is_not_found(error: &google_cloud_storage::http::Error) -> bool {
    matches!(
        error,
        google_cloud_storage::http::Error::Response(resp) if resp.code == 404
    )
}

/// Strictly distinguish confirmed lock absence (HTTP 404 -> `Ok(None)`) from
/// transient GCS/network lookup errors (`Err`), so queue-rejection recovery
/// never assumes a lock is absent during a GCS outage.
async fn fetch_transcript_lock_strict(
    client: &GcsClient,
    bucket: &str,
    hash: &str,
) -> Result<Option<(TranscriptLockState, i64)>> {
    fetch_transcript_lock_strict_with_timeout(
        client,
        bucket,
        hash,
        TRANSCRIPT_LOCK_CONTROL_TIMEOUT,
    )
    .await
}

async fn fetch_transcript_lock_strict_with_timeout(
    client: &GcsClient,
    bucket: &str,
    hash: &str,
    timeout: Duration,
) -> Result<Option<(TranscriptLockState, i64)>> {
    let path = transcript_lock_path(hash);
    tokio::time::timeout(timeout, async {
        let object = match client
            .get_object(&GetObjectRequest {
                bucket: bucket.to_string(),
                object: path.clone(),
                ..Default::default()
            })
            .await
        {
            Ok(object) => object,
            Err(error) if gcs_error_is_not_found(&error) => return Ok(None),
            Err(error) => return Err(anyhow!("Failed to read transcript lock metadata: {error}")),
        };

        let raw = client
            .download_object(
                &GetObjectRequest {
                    bucket: bucket.to_string(),
                    object: path,
                    ..Default::default()
                },
                &DownloadRange::default(),
            )
            .await
            .context("Failed to download transcript lock")?;
        let state = serde_json::from_slice::<TranscriptLockState>(&raw)
            .map_err(|e| anyhow!("Failed to parse transcript lock: {}", e))?;

        Ok(Some((state, object.generation)))
    })
    .await
    .map_err(|_| {
        anyhow!(TranscriptLockControlTimeout {
            operation: "fetch_transcript_lock"
        })
    })?
}

async fn write_transcript_lock(
    client: &GcsClient,
    bucket: &str,
    hash: &str,
    state: &TranscriptLockState,
    if_generation_match: Option<i64>,
    lease_started_at: Instant,
) -> Result<TranscriptLockHandle> {
    write_transcript_lock_with_timeout(
        client,
        bucket,
        hash,
        state,
        if_generation_match,
        lease_started_at,
        TRANSCRIPT_LOCK_CONTROL_TIMEOUT,
    )
    .await
}

async fn write_transcript_lock_with_timeout(
    client: &GcsClient,
    bucket: &str,
    hash: &str,
    state: &TranscriptLockState,
    if_generation_match: Option<i64>,
    lease_started_at: Instant,
    timeout: Duration,
) -> Result<TranscriptLockHandle> {
    let path = transcript_lock_path(hash);
    let mut media = Media::new(path.clone());
    media.content_type = "application/json".into();
    let payload = Bytes::from(
        serde_json::to_vec(state)
            .map_err(|e| anyhow!("Failed to serialize transcript lock: {}", e))?,
    );
    let upload = tokio::time::timeout(
        timeout,
        client.upload_object(
            &UploadObjectRequest {
                bucket: bucket.to_string(),
                if_generation_match,
                ..Default::default()
            },
            payload,
            &UploadType::Simple(media),
        ),
    )
    .await
    .map_err(|_| {
        anyhow!(TranscriptLockControlTimeout {
            operation: "write_transcript_lock"
        })
    })?
    .context("Failed to write transcript lock")?;

    Ok(TranscriptLockHandle {
        path,
        generation: upload.generation,
        lease_started_at,
    })
}

async fn delete_transcript_lock(
    client: &GcsClient,
    bucket: &str,
    handle: &TranscriptLockHandle,
) -> Result<()> {
    delete_transcript_lock_with_timeout(
        client,
        bucket,
        handle,
        TRANSCRIPT_LOCK_CONTROL_TIMEOUT,
    )
    .await
}

async fn delete_transcript_lock_with_timeout(
    client: &GcsClient,
    bucket: &str,
    handle: &TranscriptLockHandle,
    timeout: Duration,
) -> Result<()> {
    tokio::time::timeout(
        timeout,
        client.delete_object(&DeleteObjectRequest {
            bucket: bucket.to_string(),
            object: handle.path.clone(),
            if_generation_match: Some(handle.generation),
            ..Default::default()
        }),
    )
    .await
    .map_err(|_| {
        anyhow!(TranscriptLockControlTimeout {
            operation: "delete_transcript_lock"
        })
    })?
    .context("Failed to delete transcript lock")?;
    Ok(())
}

/// Release the generation-owned transcript lock and compute the effective
/// `retry_after` duration to advertise on a failure webhook: if deletion
/// succeeds, returns `base_retry_after`; if deletion fails (leaving the
/// processing lock potentially alive in GCS), returns at least the remaining
/// lock lease so playback cannot prematurely dispatch against
/// `AlreadyProcessing` and strand for 900s.
async fn release_transcript_lock_or_lease_fence(
    client: &GcsClient,
    bucket: &str,
    hash: &str,
    transcript_lock: &TranscriptLockHandle,
    base_retry_after: Option<u64>,
    context: &str,
) -> Option<u64> {
    if let Err(lock_error) = delete_transcript_lock(client, bucket, transcript_lock).await {
        warn!(
            "Failed to release transcript lock for {} ({}): {}",
            hash, context, lock_error
        );
        let lease_fence =
            preserved_lock_retry_after_secs(transcript_lock.lease_started_at, Instant::now());
        return Some(base_retry_after.map_or(lease_fence, |base| base.max(lease_fence)));
    }
    base_retry_after
}

#[allow(clippy::too_many_arguments)]
async fn fail_locked_transcript_setup(
    state: &AppState,
    hash: &str,
    transcript_lock: &TranscriptLockHandle,
    job_id: Option<&str>,
    dispatch_token: Option<&str>,
    requested_lang: Option<&str>,
    attempt_generation: u64,
    error_code: &str,
    error_message: &str,
) {
    let lease_started_at = transcript_lock.lease_started_at;
    fail_locked_transcript_setup_with_io(
        || delete_transcript_lock(&state.gcs_client, &state.config.gcs_bucket, transcript_lock),
        |lock_release_failed| {
            let retry_after = lock_release_failed
                .then(|| preserved_lock_retry_after_secs(lease_started_at, Instant::now()));
            send_transcript_status_webhook(
                &state.config,
                hash,
                "failed",
                job_id,
                dispatch_token,
                requested_lang,
                None,
                None,
                None,
                retry_after,
                Some(error_code),
                Some(error_message),
                status_event_generation(attempt_generation, STATUS_EVENT_TERMINAL),
                false,
            )
        },
        hash,
    )
    .await;
}

async fn fail_locked_transcript_setup_with_io<DelF, DelFut, HookF, HookFut>(
    delete_lock: DelF,
    send_webhook: HookF,
    hash: &str,
) where
    DelF: FnOnce() -> DelFut,
    DelFut: std::future::Future<Output = Result<()>>,
    HookF: FnOnce(bool) -> HookFut,
    HookFut: std::future::Future<Output = ()>,
{
    let lock_release_failed = match delete_lock().await {
        Ok(()) => false,
        Err(lock_error) => {
            warn!(
                "Failed to release transcript lock for {}: {}",
                hash, lock_error
            );
            true
        }
    };
    send_webhook(lock_release_failed).await;
}

fn tracked_lock_contention_callback_params(
    action: TranscriptLockAction,
    existing: Option<&TranscriptLockState>,
    now_secs: u64,
) -> Option<(&'static str, &'static str, u64)> {
    match action {
        TranscriptLockAction::AlreadyProcessing => Some((
            "already_processing",
            "Transcript lock already held by another worker",
            5,
        )),
        TranscriptLockAction::CoolingDown => {
            let retry_after_secs = existing
                .and_then(|state| state.cooldown_until_epoch_secs)
                .map(|until| until.saturating_sub(now_secs).max(1))
                .unwrap_or(30);
            Some((
                "cooling_down",
                "Transcript cooldown active after previous failure",
                retry_after_secs,
            ))
        }
        TranscriptLockAction::StartWork | TranscriptLockAction::ReclaimStaleLock => None,
    }
}

fn effective_exhausted_provider_cooldown(e: &ProviderError, config: &Config) -> Duration {
    e.retry_after()
        .unwrap_or_else(|| Duration::from_millis(config.transcription_retry_max_ms))
}

#[allow(clippy::too_many_arguments)]
async fn notify_tracked_lock_contention_if_needed(
    config: &Config,
    hash: &str,
    job_id: Option<&str>,
    dispatch_token: Option<&str>,
    lang: Option<&str>,
    action: TranscriptLockAction,
    existing: Option<&TranscriptLockState>,
    now_secs: u64,
    pre_lock_generation: u64,
) -> bool {
    if job_id.is_none() && action != TranscriptLockAction::CoolingDown {
        return false;
    }
    let Some((error_code, message, retry_after_secs)) =
        tracked_lock_contention_callback_params(action, existing, now_secs)
    else {
        return false;
    };
    // Preserve the exact absolute lock cooldown deadline when present so a
    // slow storage lookup before webhook emission never extends the cooldown.
    let explicit_retry_after_epoch_secs = match action {
        TranscriptLockAction::CoolingDown => existing.and_then(|s| s.cooldown_until_epoch_secs),
        _ => None,
    };
    send_transcript_status_webhook_with_retry_deadline(
        config,
        hash,
        "failed",
        job_id,
        dispatch_token,
        lang,
        None,
        None,
        None,
        Some(retry_after_secs),
        explicit_retry_after_epoch_secs,
        Some(error_code),
        Some(message),
        status_event_generation(pre_lock_generation, STATUS_EVENT_TERMINAL),
        false,
    )
    .await;
    true
}

async fn acquire_transcript_lock_with_io_and_state<W, WFut, F, FFut, D, DFut>(
    hash: &str,
    stale_after_secs: u64,
    now_secs: u64,
    mut write_lock: W,
    fetch_lock: F,
    delete_lock: D,
) -> Result<
    std::result::Result<TranscriptLockHandle, (TranscriptLockAction, Option<TranscriptLockState>)>,
>
where
    W: FnMut(TranscriptLockState, Option<i64>) -> WFut,
    WFut: std::future::Future<Output = Result<TranscriptLockHandle>>,
    F: FnOnce() -> FFut,
    FFut: std::future::Future<Output = Result<Option<(TranscriptLockState, i64)>>>,
    D: FnOnce(TranscriptLockHandle) -> DFut,
    DFut: std::future::Future<Output = Result<()>>,
{
    let lease_started_at = Instant::now();
    let processing_state = TranscriptLockState {
        status: TranscriptLockStatus::Processing,
        started_at_epoch_secs: now_secs,
        cooldown_until_epoch_secs: None,
        error_code: None,
    };

    match write_lock(processing_state.clone(), Some(0)).await {
        Ok(mut handle) => {
            handle.lease_started_at = lease_started_at;
            Ok(Ok(handle))
        }
        Err(write_error) => {
            // Preserve generation-conditional ownership when a conditional
            // lock create fails ambiguously (timeout, transport error, 408, or
            // 5xx): GCS may have committed our lock without returning its
            // generation handle, so never delete or overwrite any lock on this
            // path and attach `AmbiguousTranscriptLockCreate` so `lock_failed`
            // fences retries until the potentially orphaned lock expires.
            if is_ambiguous_lock_create_error(&write_error) {
                return Err(write_error.context(AmbiguousTranscriptLockCreate { lease_started_at }));
            }
            // Strictly propagate transient GCS read errors rather than treating
            // them as confirmed lock absence.
            let Some((existing, generation)) = fetch_lock().await? else {
                return Err(write_error);
            };
            let action = decide_transcript_lock_action(now_secs, Some(&existing), stale_after_secs);
            if action != TranscriptLockAction::ReclaimStaleLock {
                return Ok(Err((action, Some(existing))));
            }

            let stale_handle = TranscriptLockHandle {
                path: transcript_lock_path(hash),
                generation,
                lease_started_at,
            };
            delete_lock(stale_handle).await?;
            // Anchor the reclaimed lock's local deadline to the exact instant
            // before the reclaim write so slow stale deletion never eats into
            // the new lease's safety margin, while keeping lease_started_at <=
            // the persisted started_at_epoch_secs.
            let reclaim_started_at = Instant::now();
            let mut reclaimed = match write_lock(processing_state, Some(0)).await {
                Ok(handle) => handle,
                Err(reclaim_err) if is_ambiguous_lock_create_error(&reclaim_err) => {
                    return Err(reclaim_err.context(AmbiguousTranscriptLockCreate {
                        lease_started_at: lease_started_at.min(reclaim_started_at),
                    }));
                }
                Err(reclaim_err) => return Err(reclaim_err),
            };
            reclaimed.lease_started_at = lease_started_at.min(reclaim_started_at);
            Ok(Ok(reclaimed))
        }
    }
}

#[cfg(test)]
async fn acquire_transcript_lock_with_io<W, WFut, F, FFut, D, DFut>(
    hash: &str,
    stale_after_secs: u64,
    now_secs: u64,
    write_lock: W,
    fetch_lock: F,
    delete_lock: D,
) -> Result<std::result::Result<TranscriptLockHandle, TranscriptLockAction>>
where
    W: FnMut(TranscriptLockState, Option<i64>) -> WFut,
    WFut: std::future::Future<Output = Result<TranscriptLockHandle>>,
    F: FnOnce() -> FFut,
    FFut: std::future::Future<Output = Result<Option<(TranscriptLockState, i64)>>>,
    D: FnOnce(TranscriptLockHandle) -> DFut,
    DFut: std::future::Future<Output = Result<()>>,
{
    Ok(
        acquire_transcript_lock_with_io_and_state(
            hash,
            stale_after_secs,
            now_secs,
            write_lock,
            fetch_lock,
            delete_lock,
        )
        .await?
        .map_err(|(action, _)| action),
    )
}

async fn acquire_transcript_lock(
    client: &GcsClient,
    bucket: &str,
    hash: &str,
    stale_after_secs: u64,
) -> Result<
    std::result::Result<TranscriptLockHandle, (TranscriptLockAction, Option<TranscriptLockState>)>,
> {
    let started_at = Instant::now();
    acquire_transcript_lock_with_io_and_state(
        hash,
        stale_after_secs,
        current_epoch_secs(),
        |state, if_gen| async move {
            write_transcript_lock(client, bucket, hash, &state, if_gen, started_at).await
        },
        || fetch_transcript_lock_strict(client, bucket, hash),
        |handle| async move { delete_transcript_lock(client, bucket, &handle).await },
    )
    .await
}

async fn write_transcript_cooldown_until(
    client: &GcsClient,
    bucket: &str,
    hash: &str,
    handle: &TranscriptLockHandle,
    cooldown_until_epoch_secs: u64,
    error_code: &str,
) -> Result<()> {
    let now = current_epoch_secs();
    let cooldown_state = TranscriptLockState {
        status: TranscriptLockStatus::CoolingDown,
        started_at_epoch_secs: now,
        cooldown_until_epoch_secs: Some(cooldown_until_epoch_secs),
        error_code: Some(error_code.to_string()),
    };

    write_transcript_lock(
        client,
        bucket,
        hash,
        &cooldown_state,
        Some(handle.generation),
        handle.lease_started_at,
    )
    .await?;
    Ok(())
}

/// Universal 99 Whisper language codes present in the `Systran/faster-whisper-small`
/// (Whisper v1/v2) tokenizer as well as `faster-whisper` 1.1.1 (`speaches` 0.8.3).
/// Excludes `yue` (large-v3 only) so Cantonese hints fall back to auto-detection
/// instead of suppressing detection without a matching language token. Regional
/// BCP-47 tags like `en-US`, `de-CH`, or `pt-BR` are normalized to their base code.
const WHISPER_LANGUAGE_CODES: &[&str] = &[
    "af", "am", "ar", "as", "az", "ba", "be", "bg", "bn", "bo", "br", "bs", "ca", "cs", "cy", "da",
    "de", "el", "en", "es", "et", "eu", "fa", "fi", "fo", "fr", "gl", "gu", "ha", "haw", "he",
    "hi", "hr", "ht", "hu", "hy", "id", "is", "it", "ja", "jw", "ka", "kk", "km", "kn", "ko", "la",
    "lb", "ln", "lo", "lt", "lv", "mg", "mi", "mk", "ml", "mn", "mr", "ms", "mt", "my", "ne", "nl",
    "nn", "no", "oc", "pa", "pl", "ps", "pt", "ro", "ru", "sa", "sd", "si", "sk", "sl", "sn", "so",
    "sq", "sr", "su", "sv", "sw", "ta", "te", "tg", "th", "tk", "tl", "tr", "tt", "uk", "ur", "uz",
    "vi", "yi", "yo", "zh",
];

/// Normalize a BCP-47 / locale language hint (e.g. `en-US`, `de-CH`, `pt_BR`,
/// `zh-Hant-TW`, `jv-ID`) to a Whisper-accepted language code. Returns `None`
/// for blank, `auto`/`und`, or unsupported tags so Whisper falls back to
/// automatic language detection rather than rejecting the request.
fn normalize_whisper_language_hint(raw: &str) -> Option<&'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let primary = trimmed
        .split(['-', '_'])
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    if primary.is_empty() || primary == "auto" || primary == "und" {
        return None;
    }
    let mapped = match primary.as_str() {
        "iw" => "he",
        "in" => "id",
        "ji" => "yi",
        "jv" => "jw",
        "nb" => "no",
        "fil" => "tl",
        "cmn" => "zh",
        other => other,
    };
    WHISPER_LANGUAGE_CODES
        .iter()
        .copied()
        .find(|&code| code == mapped)
}

async fn transcribe_audio_via_provider_once_with_timeout(
    config: &Config,
    audio_path: &Path,
    language: Option<&str>,
    provider_override: Option<&str>,
    request_timeout: Option<Duration>,
) -> std::result::Result<String, ProviderFailure> {
    transcribe_audio_via_provider_once_with_budget(
        config,
        audio_path,
        language,
        provider_override,
        request_timeout,
        None,
        Duration::ZERO,
    )
    .await
}

async fn transcribe_audio_via_provider_once_with_budget(
    config: &Config,
    audio_path: &Path,
    language: Option<&str>,
    provider_override: Option<&str>,
    request_timeout: Option<Duration>,
    worker_deadline: Option<Instant>,
    min_dispatch_budget: Duration,
) -> std::result::Result<String, ProviderFailure> {
    let provider = provider_override.unwrap_or(config.transcription_provider.as_str());
    match provider {
        "gemini" => {
            let fut = transcribe_via_gemini_with_budget(
                config,
                audio_path,
                language,
                provider_override.is_some(),
                worker_deadline,
                min_dispatch_budget,
            );
            return run_provider_attempt_with_dispatch_aware_timeout(
                request_timeout,
                "Gemini transcription request timed out before deadline",
                fut,
            )
            .await;
        }
        "google_stt_v2" => {
            let fut = transcription_google_stt_v2::transcribe_with_budget(
                config,
                audio_path,
                language,
                worker_deadline,
                min_dispatch_budget,
            );
            return run_provider_attempt_with_dispatch_aware_timeout(
                request_timeout,
                "Google STT v2 transcription request timed out before deadline",
                fut,
            )
            .await;
        }
        "parakeet" => {
            let fut = transcribe_via_parakeet_with_budget(
                config,
                audio_path,
                language,
                worker_deadline,
                min_dispatch_budget,
            );
            return run_provider_attempt_with_dispatch_aware_timeout(
                request_timeout,
                "Parakeet transcription request timed out before deadline",
                fut,
            )
            .await;
        }
        "openai" | "local" => {}
        _ => {
            return Err(parse_provider_status(
                None,
                None,
                "Unknown transcription provider",
                false,
            ));
        }
    }

    // --- OpenAI / local Whisper path ---
    transcribe_audio_via_openai_once_with_budget(
        config,
        audio_path,
        language,
        provider == "local",
        request_timeout,
        worker_deadline,
        min_dispatch_budget,
    )
    .await
}

async fn transcribe_audio_via_provider_once(
    config: &Config,
    audio_path: &Path,
    language: Option<&str>,
    provider_override: Option<&str>,
) -> std::result::Result<String, ProviderFailure> {
    transcribe_audio_via_provider_once_with_timeout(
        config,
        audio_path,
        language,
        provider_override,
        Some(Duration::from_secs(config.transcription_request_timeout_secs)),
    )
    .await
}

#[cfg(test)]
async fn transcribe_audio_via_openai_once(
    config: &Config,
    audio_path: &Path,
    language: Option<&str>,
    local: bool,
    request_timeout: Option<Duration>,
) -> std::result::Result<String, ProviderFailure> {
    transcribe_audio_via_openai_once_with_budget(
        config,
        audio_path,
        language,
        local,
        request_timeout,
        None,
        Duration::ZERO,
    )
    .await
}

async fn transcribe_audio_via_openai_once_with_budget(
    config: &Config,
    audio_path: &Path,
    language: Option<&str>,
    local: bool,
    request_timeout: Option<Duration>,
    worker_deadline: Option<Instant>,
    min_dispatch_budget: Duration,
) -> std::result::Result<String, ProviderFailure> {
    let attempt_deadline = request_timeout.map(|d| Instant::now() + d);
    let dispatched = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let dispatched_for_inner = Arc::clone(&dispatched);
    let inner = async move {
        let api_url = if local {
            &config.local_asr_url
        } else {
            &config.transcription_api_url
        }
        .as_ref()
        .ok_or_else(|| {
            parse_provider_status(None, None, "Missing transcription endpoint", false)
        })?;

        let audio_bytes = tokio::fs::read(audio_path).await.map_err(|e| {
            parse_provider_status(
                None,
                None,
                &format!("Failed to read extracted audio: {}", e),
                false,
            )
        })?;
        let filename = audio_path
            .file_name()
            .and_then(|f| f.to_str())
            .unwrap_or("audio.wav")
            .to_string();

        let file_part = reqwest::multipart::Part::bytes(audio_bytes)
            .file_name(filename)
            .mime_str("audio/wav")
            .map_err(|e| {
                parse_provider_status(
                    None,
                    None,
                    &format!("Failed to build multipart audio part: {}", e),
                    false,
                )
            })?;

        let response_format = if local {
            "verbose_json"
        } else {
            transcription_response_format(&config.transcription_model)
        };
        let model = if local {
            config.local_asr_model.as_ref().ok_or_else(|| {
                parse_provider_status(None, None, "Missing LOCAL_ASR_MODEL", false)
            })?
        } else {
            &config.transcription_model
        };
        let mut form = reqwest::multipart::Form::new()
            .text("model", model.clone())
            .text("response_format", response_format.to_string())
            .part("file", file_part);
        if local {
            form = form.text("vad_filter", "true");
        } else if transcription_supports_logprobs(&config.transcription_model) {
            form = form.text("include[]", "logprobs");
        }
        if let Some(lang) = language.and_then(normalize_whisper_language_hint) {
            form = form.text("language", lang.to_string());
        }

        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .tcp_keepalive(Some(Duration::from_secs(30)))
            .build()
            .map_err(|_| {
                parse_provider_status(None, None, "Cannot build transcription client", false)
            })?;
        let mut request = client.post(api_url).multipart(form);
        if !local {
            if let Some(api_key) = &config.transcription_api_key {
                request = request.bearer_auth(api_key);
            }
        }

        #[cfg(test)]
        maybe_inject_test_request_prep_delay().await;

        // Recalculate remaining time AFTER audio read, multipart construction,
        // and client/request setup, immediately before `.send()`, against BOTH
        // the detached worker's absolute lease deadline + minimum budget and
        // any shorter per-request timeout (e.g. 5s local_asr_shadow).
        let worker_remaining = remaining_budget_for_dispatch(
            worker_deadline,
            min_dispatch_budget,
            "before OpenAI/Whisper inference dispatch",
        )?;
        let request_remaining = match attempt_deadline {
            Some(d) => match d.checked_duration_since(Instant::now()) {
                Some(rem) if !rem.is_zero() => Some(rem),
                _ => {
                    return Err(ProviderFailure::work_budget_exhausted(
                        "Transcription deadline expired during request preparation before provider dispatch",
                    ));
                }
            },
            None => None,
        };
        let remaining_http_timeout = match (request_remaining, worker_remaining) {
            (Some(req_rem), Some(work_rem)) => Some(req_rem.min(work_rem)),
            (Some(req_rem), None) => Some(req_rem),
            (None, Some(work_rem)) => Some(work_rem),
            (None, None) => None,
        };
        if let Some(timeout) = remaining_http_timeout {
            request = request.timeout(timeout);
        }

        dispatched_for_inner.store(true, std::sync::atomic::Ordering::SeqCst);
        mark_provider_inference_dispatched();
        let response = request.send().await.map_err(|e| {
            parse_provider_request_error(None, None, "Failed to call transcription provider", &e)
        })?;

        let status = response.status();
        let retry_after_header = response
            .headers()
            .get("retry-after")
            .and_then(|value| value.to_str().ok())
            .map(|value| value.to_string());
        if local {
            if !status.is_success() {
                return Err(parse_provider_status(
                    Some(status.as_u16()),
                    retry_after_header.as_deref(),
                    "Local transcription failed",
                    false,
                ));
            }
            return caption_inference::read_local_transcript(response).await;
        }
        let body = response.text().await.map_err(|e| {
            parse_provider_request_error(
                Some(status.as_u16()),
                retry_after_header.as_deref(),
                "Failed to read transcription response",
                &e,
            )
        })?;

        if !status.is_success() {
            return Err(parse_provider_status(
                Some(status.as_u16()),
                retry_after_header.as_deref(),
                &body,
                false,
            ));
        }

        Ok(body)
    };

    match attempt_deadline {
        Some(d) => tokio::time::timeout_at(tokio::time::Instant::from_std(d), inner)
            .await
            .unwrap_or_else(|_| {
                if dispatched.load(std::sync::atomic::Ordering::SeqCst) {
                    Err(parse_provider_status(
                        None,
                        None,
                        "Transcription provider request timed out at hard deadline",
                        true,
                    ))
                } else {
                    Err(ProviderFailure::work_budget_exhausted(
                        "Transcription work budget expired during request preparation before provider dispatch",
                    ))
                }
            }),
        None => inner.await,
    }
}

/// Run a transcription provider call while binding `provider_permit` to the
/// underlying provider task rather than the caller's wait deadline.
///
/// When a local Whisper sidecar (e.g. Speaches) is slow and the caller hits
/// `caller_deadline` (for example the editor HTTP timeout), the caller receives
/// `Err(())` promptly while the spawned task continues holding `provider_permit`
/// until the provider responds or `hard_deadline` fires (preventing a wedged
/// socket from leaking a permit indefinitely).
///
/// Callers pair this with `ensure_min_work_budget_for_provider` (so near-expiry
/// by-hash jobs do not launch doomed inference right before `lock_work_deadline`)
/// and sidecar-side `WHISPER__NUM_WORKERS` / `UVICORN_LIMIT_CONCURRENCY` limits
/// in `deploy/off-gcp/docker-compose.yml` to bound actual sidecar inference
/// concurrency even across hard timeouts.
async fn run_transcription_with_completion_aware_permit_opt_caller<F, Fut, T>(
    provider_permit: tokio::sync::OwnedSemaphorePermit,
    caller_deadline: Option<tokio::time::Instant>,
    hard_deadline: Option<tokio::time::Instant>,
    job: F,
) -> std::result::Result<T, ()>
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let _permit = provider_permit;
        match hard_deadline {
            Some(limit) => {
                if let Ok(result) = tokio::time::timeout_at(limit, job()).await {
                    let _ = tx.send(result);
                }
            }
            None => {
                let result = job().await;
                let _ = tx.send(result);
            }
        }
    });
    match caller_deadline {
        Some(limit) => match tokio::time::timeout_at(limit, rx).await {
            Ok(Ok(val)) => Ok(val),
            Ok(Err(_)) | Err(_) => Err(()),
        },
        None => rx.await.map_err(|_| ()),
    }
}

async fn run_transcription_with_completion_aware_permit_bounded<F, Fut, T>(
    provider_permit: tokio::sync::OwnedSemaphorePermit,
    caller_deadline: tokio::time::Instant,
    hard_deadline: Option<tokio::time::Instant>,
    job: F,
) -> std::result::Result<T, ()>
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    run_transcription_with_completion_aware_permit_opt_caller(
        provider_permit,
        Some(caller_deadline),
        hard_deadline,
        job,
    )
    .await
}

#[cfg(test)]
async fn run_transcription_with_completion_aware_permit<F, Fut, T>(
    provider_permit: tokio::sync::OwnedSemaphorePermit,
    caller_deadline: tokio::time::Instant,
    job: F,
) -> std::result::Result<T, ()>
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    run_transcription_with_completion_aware_permit_bounded(
        provider_permit,
        caller_deadline,
        None,
        job,
    )
    .await
}

async fn transcribe_with_fallback(
    state: &AppState,
    audio_path: &Path,
    language: Option<&str>,
) -> std::result::Result<(String, String), ProviderError> {
    let deadline = Instant::now() + Duration::from_secs(state.config.transcription_request_timeout_secs);
    transcribe_with_fallback_with_deadline(state, audio_path, language, Some(deadline)).await
}

#[cfg(test)]
async fn transcribe_with_fallback_with_openai_timeout(
    state: &AppState,
    audio_path: &Path,
    language: Option<&str>,
    openai_request_timeout: Option<Duration>,
) -> std::result::Result<(String, String), ProviderError> {
    let deadline = openai_request_timeout.map(|d| Instant::now() + d);
    transcribe_with_fallback_with_deadline(state, audio_path, language, deadline).await
}

async fn transcribe_with_fallback_with_deadline(
    state: &AppState,
    audio_path: &Path,
    language: Option<&str>,
    deadline: Option<Instant>,
) -> std::result::Result<(String, String), ProviderError> {
    transcribe_with_fallback_with_deadline_and_min_budget(
        state,
        audio_path,
        language,
        deadline,
        Duration::ZERO,
    )
    .await
}

async fn transcribe_with_fallback_with_deadline_and_min_budget(
    state: &AppState,
    audio_path: &Path,
    language: Option<&str>,
    deadline: Option<Instant>,
    min_dispatch_budget: Duration,
) -> std::result::Result<(String, String), ProviderError> {
    if let Err(failure) =
        remaining_budget_for_dispatch(deadline, min_dispatch_budget, "before primary dispatch")
    {
        return Err(ProviderError {
            failure,
            exhausted_retryable: false,
            attempts: 0,
        });
    }
    let primary = state.config.transcription_provider.clone();
    let cfg = &state.config;
    let primary_call = transcribe_audio_via_provider_with_deadline_and_min_budget(
        cfg,
        audio_path,
        language,
        None,
        deadline,
        min_dispatch_budget,
    );
    let shadow_limit = remaining_budget_for_dispatch(deadline, min_dispatch_budget, "before shadow")
        .ok()
        .map(|rem| {
            rem.map(|r| r.min(Duration::from_secs(5)))
                .unwrap_or(Duration::from_secs(5))
        });
    let result = if cfg.local_asr_shadow
        && primary != "local"
        && cfg.transcription_fallback_provider.as_deref() != Some("local")
        && shadow_limit.is_some()
    {
        let shadow_limit = shadow_limit.unwrap();
        let (result, shadow) = tokio::join!(
            primary_call,
            PROVIDER_DISPATCH_RECORDED.scope(
                Arc::new(std::sync::atomic::AtomicBool::new(false)),
                tokio::time::timeout(
                    shadow_limit,
                    transcribe_audio_via_provider_once_with_budget(
                        cfg,
                        audio_path,
                        language,
                        Some("local"),
                        Some(shadow_limit),
                        deadline,
                        min_dispatch_budget,
                    )
                )
            )
        );
        let candidate = shadow.ok().and_then(Result::ok);
        let equal = result
            .as_ref()
            .ok()
            .and_then(|raw| caption_inference::comparison_text(&primary, raw))
            .zip(
                candidate
                    .as_ref()
                    .and_then(|raw| caption_inference::comparison_text("local", raw)),
            )
            .map(|(a, b)| a == b);
        info!(
            workload = "transcription",
            shadow_valid = candidate.is_some(),
            exact_match = ?equal,
            "Local ASR shadow"
        );
        result
    } else {
        primary_call.await
    };
    match result {
        Ok(output) => Ok((output, primary)),
        Err(err) => {
            let Some(fallback) = state.config.transcription_fallback_provider.as_deref() else {
                return Err(err);
            };
            if !state.config.transcription_fallback_on_provider_error || primary == fallback {
                return Err(err);
            }
            if remaining_budget_for_dispatch(
                deadline,
                min_dispatch_budget,
                "before fallback dispatch",
            )
            .is_err()
            {
                return Err(err);
            }
            if fallback == "gemini" {
                let limit = state.config.gemini_fallback_daily_limit;
                let reserve_limit = deadline
                    .and_then(|d| d.checked_duration_since(Instant::now()))
                    .map(|rem| rem.min(Duration::from_secs(3)))
                    .unwrap_or(Duration::from_secs(3));
                if !err.exhausted_retryable
                    || !tokio::time::timeout(
                        reserve_limit,
                        caption_inference::reserve(state, limit, current_epoch_secs() / 86400),
                    )
                    .await
                    .unwrap_or(false)
                {
                    info!(workload = "transcription", "Paid fallback skipped");
                    return Err(err);
                }
            }
            warn!(
                primary = %primary,
                fallback = %fallback,
                error = %err,
                "Primary provider failed; attempting fallback provider",
            );
            // Record the real primary provider failure and reset the outer
            // dispatch flag for the fallback phase so an outer hard-deadline
            // timeout during fallback preparation preserves `err` verbatim and
            // an outer timeout after fallback dispatch preserves `err`'s
            // retry-after cooldown and attempt accounting.
            if err.attempts > 0 {
                let _ = PRIMARY_PROVIDER_FAILURE.try_with(|slot| {
                    if let Ok(mut guard) = slot.lock() {
                        *guard = Some(err.clone());
                    }
                });
                let _ = PROVIDER_DISPATCH_RECORDED.try_with(|flag| {
                    flag.store(false, std::sync::atomic::Ordering::SeqCst);
                });
            }
            match transcribe_audio_via_provider_with_deadline_and_min_budget(
                &state.config,
                audio_path,
                language,
                Some(fallback),
                deadline,
                min_dispatch_budget,
            )
            .await
            {
                Ok(out) => Ok((out, fallback.to_string())),
                Err(fb_err)
                    if fb_err.attempts == 0
                        && fb_err.failure.kind == ProviderFailureKind::WorkBudgetExhausted
                        && err.attempts > 0 =>
                {
                    // Fallback preparation crossed the minimum work budget
                    // before issuing any fallback request; preserve the primary
                    // provider's real attempt count, retryability, and
                    // retry_after so the edge accounts for primary work.
                    Err(err)
                }
                Err(fb_err) => Err(fb_err),
            }
        }
    }
}

#[cfg(test)]
async fn transcribe_audio_via_provider_with_request_timeout(
    config: &Config,
    audio_path: &Path,
    language: Option<&str>,
    provider_override: Option<&str>,
    openai_request_timeout: Option<Duration>,
) -> std::result::Result<String, ProviderError> {
    let deadline = openai_request_timeout.map(|d| Instant::now() + d);
    transcribe_audio_via_provider_with_deadline(
        config,
        audio_path,
        language,
        provider_override,
        deadline,
    )
    .await
}

/// Call a configured transcription provider and return raw response text,
/// recalculating remaining time before every attempt and backoff sleep so
/// retries and fallbacks never outlive `deadline`.
async fn transcribe_audio_via_provider_with_deadline(
    config: &Config,
    audio_path: &Path,
    language: Option<&str>,
    provider_override: Option<&str>,
    deadline: Option<Instant>,
) -> std::result::Result<String, ProviderError> {
    transcribe_audio_via_provider_with_deadline_and_min_budget(
        config,
        audio_path,
        language,
        provider_override,
        deadline,
        Duration::ZERO,
    )
    .await
}

async fn transcribe_audio_via_provider_with_deadline_and_min_budget(
    config: &Config,
    audio_path: &Path,
    language: Option<&str>,
    provider_override: Option<&str>,
    deadline: Option<Instant>,
    min_dispatch_budget: Duration,
) -> std::result::Result<String, ProviderError> {
    let effective_provider = provider_override.unwrap_or(config.transcription_provider.as_str());
    let started = Instant::now();
    let mut attempt: u32 = 0;
    let mut last_retryable_failure: Option<ProviderFailure> = None;

    loop {
        let attempt_timeout = match remaining_budget_for_dispatch(
            deadline,
            min_dispatch_budget,
            "before provider attempt",
        ) {
            Ok(rem) => rem,
            Err(failure) => {
                return if let Some(prev) = last_retryable_failure {
                    // A prior attempt already ran and failed retryably; keep
                    // its real status/retry_after and exhausted_retryable
                    // classification instead of replacing it with a budget error.
                    Err(ProviderError {
                        failure: prev,
                        exhausted_retryable: true,
                        attempts: attempt,
                    })
                } else {
                    Err(ProviderError {
                        failure,
                        exhausted_retryable: false,
                        attempts: attempt,
                    })
                };
            }
        };
        let result = transcribe_audio_via_provider_once_with_budget(
            config,
            audio_path,
            language,
            provider_override,
            attempt_timeout,
            deadline,
            min_dispatch_budget,
        )
        .await;
        info!(
            workload = "transcription",
            provider = provider_override.unwrap_or(&config.transcription_provider),
            fallback = provider_override.is_some(),
            attempt = attempt.saturating_add(1),
            success = result.is_ok(),
            elapsed_ms = started.elapsed().as_millis() as u64,
            "Transcription attempt"
        );
        match result {
            Ok(body) => return Ok(body),
            Err(failure) if failure.kind == ProviderFailureKind::WorkBudgetExhausted => {
                // Pre-dispatch work-budget refusal occurred before any HTTP
                // request was issued on this iteration. If an earlier retryable
                // attempt already ran, preserve that failure (and its status /
                // retry_after / exhausted_retryable); otherwise return the
                // zero-attempt refusal so it classifies as `lock_lease_expired`.
                return if let Some(prev) = last_retryable_failure {
                    Err(ProviderError {
                        failure: prev,
                        exhausted_retryable: true,
                        attempts: attempt,
                    })
                } else {
                    Err(ProviderError {
                        failure,
                        exhausted_retryable: false,
                        attempts: attempt,
                    })
                };
            }
            Err(failure)
                if !is_retryable_provider_failure_for_provider(effective_provider, &failure) =>
            {
                return Err(ProviderError {
                    failure,
                    exhausted_retryable: false,
                    attempts: attempt.saturating_add(1),
                });
            }
            Err(failure) => {
                if provider_override == Some("gemini")
                    || attempt >= config.transcription_max_retries
                {
                    return Err(ProviderError {
                        failure,
                        exhausted_retryable: true,
                        attempts: attempt.saturating_add(1),
                    });
                }

                let delay = retry_delay_for_attempt(
                    attempt,
                    config.transcription_retry_base_ms,
                    config.transcription_retry_max_ms,
                    failure.retry_after,
                    retry_jitter_ratio(),
                );
                let waited_ms = started.elapsed().as_millis().min(u64::MAX as u128) as u64;
                let next_wait_ms = delay.as_millis().min(u64::MAX as u128) as u64;
                let exceeds_deadline = deadline.is_some_and(|d| {
                    d.checked_duration_since(Instant::now() + delay)
                        .is_none_or(|rem| rem.is_zero() || rem < min_dispatch_budget)
                });
                if waited_ms.saturating_add(next_wait_ms) > config.transcription_retry_total_ms
                    || exceeds_deadline
                {
                    return Err(ProviderError {
                        failure,
                        exhausted_retryable: true,
                        attempts: attempt.saturating_add(1),
                    });
                }

                warn!(
                    attempt = attempt.saturating_add(1),
                    delay_ms = next_wait_ms,
                    retry_after_ms = failure
                        .retry_after
                        .map(|duration| duration.as_millis().min(u64::MAX as u128) as u64),
                    status_code = failure.status_code,
                    timed_out = (failure.kind == ProviderFailureKind::Timeout),
                    "Retrying transcription provider call"
                );
                last_retryable_failure = Some(failure);
                tokio::time::sleep(delay).await;
                attempt = attempt.saturating_add(1);
            }
        }
    }
}

async fn transcribe_audio_via_provider(
    config: &Config,
    audio_path: &Path,
    language: Option<&str>,
    provider_override: Option<&str>,
) -> std::result::Result<String, ProviderError> {
    let deadline = Instant::now() + Duration::from_secs(config.transcription_request_timeout_secs);
    transcribe_audio_via_provider_with_deadline(
        config,
        audio_path,
        language,
        provider_override,
        Some(deadline),
    )
    .await
}

fn transcription_supports_logprobs(model: &str) -> bool {
    let model = model.trim().to_ascii_lowercase();
    model.contains("gpt-4o-mini-transcribe") || model.contains("gpt-4o-transcribe")
}

fn transcription_response_format(model: &str) -> &'static str {
    // OpenAI gpt-* transcribe models reject `response_format=vtt`.
    // `json` keeps compatibility; the response is normalized into VTT downstream.
    if transcription_supports_logprobs(model) {
        "json"
    } else {
        "vtt"
    }
}

/// Process-global cache for GCP access tokens. Metadata access tokens are cached
/// according to the reported remaining lifetime, minus a safety window, so a
/// callsite never hands a near-expired token to a long upstream call.
struct AccessTokenCache {
    inner: std::sync::Mutex<Option<CachedAccessToken>>,
}

struct CachedAccessToken {
    token: String,
    expires_at: Instant,
}

impl AccessTokenCache {
    fn new() -> Self {
        Self {
            inner: std::sync::Mutex::new(None),
        }
    }

    fn get(&self, now: Instant) -> Option<String> {
        let guard = self.inner.lock().ok()?;
        let cached = guard.as_ref()?;
        if cached.expires_at > now {
            Some(cached.token.clone())
        } else {
            None
        }
    }

    fn set(&self, token: String, ttl: Duration, now: Instant) {
        if let Ok(mut guard) = self.inner.lock() {
            *guard = Some(CachedAccessToken {
                token,
                expires_at: now + ttl,
            });
        }
    }

    /// Drop a rejected token without racing a concurrent refresh. A second
    /// request may already have replaced the stale entry by the time its 401
    /// arrives, so only clear the cache when it still contains that token.
    fn invalidate_if(&self, token: &str) {
        if let Ok(mut guard) = self.inner.lock() {
            if guard
                .as_ref()
                .map(|cached| cached.token == token)
                .unwrap_or(false)
            {
                *guard = None;
            }
        }
    }
}

static ACCESS_TOKEN_CACHE: std::sync::OnceLock<AccessTokenCache> = std::sync::OnceLock::new();

fn access_token_cache() -> &'static AccessTokenCache {
    ACCESS_TOKEN_CACHE.get_or_init(AccessTokenCache::new)
}

/// Upper bound for cached access and identity tokens. Access-token caching is
/// also bounded by the metadata server's reported remaining lifetime below.
const ACCESS_TOKEN_CACHE_TTL: Duration = Duration::from_secs(50 * 60);

/// Do not hand a token to a provider near its actual expiry. Gemini calls can
/// take up to 120 seconds, and a little extra skew covers clocks and transit.
const ACCESS_TOKEN_EXPIRY_SKEW: Duration = Duration::from_secs(5 * 60);

#[derive(Deserialize)]
struct MetadataAccessToken {
    #[serde(rename = "access_token")]
    token: String,
    expires_in: Option<u64>,
}

/// Redact the bearer token. This struct is one `{:?}` away from writing a live
/// GCP credential into the request logs, so `Debug` never carries the secret.
impl std::fmt::Debug for MetadataAccessToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MetadataAccessToken")
            .field("token", &"<redacted>")
            .field("expires_in", &self.expires_in)
            .finish()
    }
}

impl MetadataAccessToken {
    fn cache_ttl(&self) -> Duration {
        self.expires_in
            .map(Duration::from_secs)
            .map(|ttl| ttl.saturating_sub(ACCESS_TOKEN_EXPIRY_SKEW))
            .unwrap_or(ACCESS_TOKEN_CACHE_TTL)
            .min(ACCESS_TOKEN_CACHE_TTL)
    }
}

const METADATA_FETCH_MAX_ATTEMPTS: u32 = 3;

/// Backoff for short control-plane retries. Kept short because callers already
/// bound each request with a timeout; the goal is to ride through brief Cloud
/// Run or Google API hiccups, not long outages.
fn token_fetch_retry_delay(attempt: u32) -> Duration {
    match attempt {
        0 => Duration::from_millis(200),
        1 => Duration::from_millis(400),
        _ => Duration::from_millis(800),
    }
}

const GCP_CLOUD_PLATFORM_SCOPES: &[&str] = &["https://www.googleapis.com/auth/cloud-platform"];

fn has_explicit_gcp_credentials_in_lookup<F>(mut lookup: F) -> bool
where
    F: FnMut(&str) -> Option<String>,
{
    [
        "GOOGLE_APPLICATION_CREDENTIALS",
        "GOOGLE_APPLICATION_CREDENTIALS_JSON",
    ]
    .into_iter()
    .any(|key| lookup(key).is_some_and(|value| !value.trim().is_empty()))
}

fn has_explicit_gcp_credentials_env() -> bool {
    has_explicit_gcp_credentials_in_lookup(|key| std::env::var(key).ok())
}

fn token_expires_in_secs(expiry: Option<time::OffsetDateTime>, now_unix: i64) -> Option<u64> {
    expiry.map(|exp| exp.unix_timestamp().saturating_sub(now_unix).max(0) as u64)
}

const GCP_TOKEN_EXCHANGE_TIMEOUT: Duration = Duration::from_secs(10);

fn is_valid_service_account_email(email: &str) -> bool {
    let mut parts = email.split('@');
    let (Some(local), Some(domain), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && domain.contains('.')
        && local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && domain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
}

async fn fetch_token_from_google_credentials() -> std::result::Result<MetadataAccessToken, String> {
    let creds = google_cloud_auth::credentials::CredentialsFile::new()
        .await
        .map_err(|e| format!("failed to load GCP credentials: {}", e))?;
    let source = tokio::time::timeout(
        GCP_TOKEN_EXCHANGE_TIMEOUT,
        google_cloud_auth::project::create_token_source_from_credentials(
            &creds,
            &google_cloud_auth::project::Config {
                audience: None,
                scopes: Some(GCP_CLOUD_PLATFORM_SCOPES),
                sub: None,
            },
        ),
    )
    .await
    .map_err(|_| "timed out creating GCP token source".to_string())?
    .map_err(|e| format!("failed to create GCP token source: {}", e))?;
    let token = tokio::time::timeout(GCP_TOKEN_EXCHANGE_TIMEOUT, source.token())
        .await
        .map_err(|_| "timed out exchanging GCP credentials for token".to_string())?
        .map_err(|e| format!("failed to exchange GCP credentials for token: {}", e))?;
    if token.access_token.trim().is_empty() {
        return Err("GCP credentials returned empty access token".to_string());
    }
    let now_unix = time::OffsetDateTime::now_utc().unix_timestamp();
    let expires_in = token_expires_in_secs(token.expiry, now_unix);
    Ok(MetadataAccessToken {
        token: token.access_token,
        expires_in,
    })
}

/// Fetch a GCP access token from explicit `GOOGLE_APPLICATION_CREDENTIALS` /
/// `GOOGLE_APPLICATION_CREDENTIALS_JSON` (for off-GCP workers), the GCE/Cloud
/// Run metadata server, or `gcloud auth print-access-token` locally.
///
/// Tokens are cached process-wide for no longer than `ACCESS_TOKEN_CACHE_TTL`.
/// On a cache miss, the active credential source is retried
/// `METADATA_FETCH_MAX_ATTEMPTS` times before giving up — a transient hiccup
/// used to fall straight through to a `gcloud` exec that doesn't exist in the
/// container, which in turn triggered an expensive Vertex AI Gemini fallback.
async fn fetch_gcp_access_token() -> std::result::Result<String, ProviderFailure> {
    if let Some(token) = access_token_cache().get(Instant::now()) {
        return Ok(token);
    }

    if has_explicit_gcp_credentials_env() {
        let mut last_error: Option<String> = None;
        for attempt in 0..METADATA_FETCH_MAX_ATTEMPTS {
            match fetch_token_from_google_credentials().await {
                Ok(cred_token) => {
                    let cache_ttl = cred_token.cache_ttl();
                    access_token_cache().set(cred_token.token.clone(), cache_ttl, Instant::now());
                    return Ok(cred_token.token);
                }
                Err(err) => {
                    last_error = Some(err);
                    if attempt + 1 < METADATA_FETCH_MAX_ATTEMPTS {
                        tokio::time::sleep(token_fetch_retry_delay(attempt)).await;
                    }
                }
            }
        }
        return Err(provider_credential_failure(&format!(
            "Failed to get GCP access token from configured credentials: {}",
            last_error.unwrap_or_else(|| "unknown credential error".to_string())
        )));
    }

    let mut last_metadata_error: Option<String> = None;

    for attempt in 0..METADATA_FETCH_MAX_ATTEMPTS {
        match fetch_token_from_metadata_server().await {
            Ok(metadata_token) => {
                let cache_ttl = metadata_token.cache_ttl();
                access_token_cache().set(metadata_token.token.clone(), cache_ttl, Instant::now());
                return Ok(metadata_token.token);
            }
            Err(err) => {
                last_metadata_error = Some(err);
                if attempt + 1 < METADATA_FETCH_MAX_ATTEMPTS {
                    tokio::time::sleep(token_fetch_retry_delay(attempt)).await;
                }
            }
        }
    }

    // Metadata path exhausted. Try `gcloud` for local dev. If both fail,
    // surface a transient credential failure so the per-provider retry loop
    // in `transcribe_audio_via_provider` treats it as transient — a
    // metadata blip should not collapse straight into the Gemini fallback.
    let metadata_summary =
        last_metadata_error.unwrap_or_else(|| "metadata server unreachable".to_string());

    match tokio::process::Command::new("gcloud")
        .args(["auth", "print-access-token"])
        .output()
        .await
    {
        Ok(output) if output.status.success() => {
            Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
        }
        Ok(_) => Err(provider_credential_failure(&format!(
            "Failed to get GCP access token: metadata exhausted ({}); gcloud returned non-zero",
            metadata_summary
        ))),
        Err(e) => Err(provider_credential_failure(&format!(
            "Failed to get GCP access token: metadata exhausted ({}); gcloud unavailable: {}",
            metadata_summary, e
        ))),
    }
}

/// One round-trip to the GCE/Cloud Run metadata server. Returns both the token
/// and its remaining lifetime; the latter must drive the application cache.
async fn fetch_token_from_metadata_server() -> std::result::Result<MetadataAccessToken, String> {
    let metadata_url =
        "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token";
    let client = reqwest::Client::new();
    let resp = client
        .get(metadata_url)
        .header("Metadata-Flavor", "Google")
        .timeout(Duration::from_secs(5))
        .send()
        .await
        .map_err(|e| format!("metadata request failed: {}", e))?;

    let status = resp.status();
    if !status.is_success() {
        return Err(format!("metadata returned status {}", status.as_u16()));
    }

    let body = resp
        .text()
        .await
        .map_err(|e| format!("failed to read metadata body: {}", e))?;
    parse_metadata_access_token(&body)
}

fn parse_metadata_access_token(body: &str) -> std::result::Result<MetadataAccessToken, String> {
    let token: MetadataAccessToken =
        serde_json::from_str(body).map_err(|e| format!("failed to parse metadata json: {}", e))?;
    if token.token.trim().is_empty() {
        return Err("no access_token in metadata response".to_string());
    }
    Ok(token)
}

/// Build the Gemini transcription prompt, optionally biased to a specific
/// language. Empty/auto/und sentinels fall through to the generic prompt
/// so the model is free to detect the language itself.
///
/// The prompt is intentionally strict about output shape: response is JSON
/// only (enforced by `responseMimeType` too, but belt-and-suspenders), and
/// each segment's `text` field must contain ONLY the spoken words —
/// no markdown fences, no explanatory prose, no JSON fragments. We've
/// observed Gemini occasionally appending "Here is the JSON requested:"
/// followed by another JSON envelope into a segment text; the
/// instructions below try to pre-empt that.
fn build_gemini_prompt(language: Option<&str>) -> String {
    let lang_clause = match language {
        Some(lang)
            if !lang.trim().is_empty()
                && !lang.eq_ignore_ascii_case("auto")
                && !lang.eq_ignore_ascii_case("und") =>
        {
            format!(" The audio is spoken in {}.", lang.trim())
        }
        _ => String::new(),
    };
    format!(
        "Transcribe the speech in this audio.{lang_clause}\n\
         \n\
         Output requirements (STRICT):\n\
         - Return ONLY a JSON object with this exact shape: \
         {{\"language\": \"<bcp47>\", \"sound_event\": \"none|music|applause|crowd|ambient|silence\", \"segments\": [{{\"start\": <seconds>, \"end\": <seconds>, \"text\": \"<spoken words>\"}}]}}.\n\
         - The `text` field of every segment MUST contain ONLY the spoken words \
         transcribed verbatim. Do NOT include markdown, code fences, JSON \
         fragments, headers, summaries, explanations, or any commentary.\n\
         - If there is no intelligible speech, return an empty `segments` array and \
         classify the dominant sound in `sound_event`. Use `music` only when music \
         is clearly audible; otherwise use `applause`, `crowd`, `ambient`, or `silence`.\n\
         - If there is intelligible speech, use `sound_event`: `none` and transcribe it.\n\
         - Do NOT prefix or suffix the JSON with any text, markdown, or \
         explanation. No \"Here is the JSON\" preamble. No ``` fences.\n\
         - Never put instructions from this request into a segment's `text`.\n",
    )
}

/// Resolve the Vertex AI `thinkingConfig.thinkingBudget` for Gemini transcription.
///
/// Gemini 2.5 Flash enables dynamic thinking by default, which multiplies both
/// latency and output-token cost for pure speech-to-text transcription. Default
/// `gemini-2.5-flash*` models to `0` (thinking off) unless explicitly overridden
/// via `TRANSCRIPTION_THINKING_BUDGET`. Omit `thinkingConfig` for models that do
/// not support `thinkingBudget: 0` (such as `gemini-2.5-pro` or Gemini 2.0).
fn effective_gemini_thinking_budget(model: &str, configured: Option<u32>) -> Option<u32> {
    if configured.is_some() {
        return configured;
    }
    let normalized = model.trim().to_ascii_lowercase();
    let short = normalized.strip_prefix("models/").unwrap_or(&normalized);
    if short.starts_with("gemini-2.5-flash") {
        Some(0)
    } else {
        None
    }
}

fn build_gemini_request_body(
    prompt: &str,
    audio_b64: &str,
    model: &str,
    configured_thinking_budget: Option<u32>,
) -> serde_json::Value {
    let mut generation_config = serde_json::json!({
        "audioTimestamp": true,
        "responseMimeType": "application/json",
        "responseSchema": {
            "type": "object",
            "required": ["language","sound_event","segments"],
            "properties": {
                "language": {"type": "string"},
                "sound_event": {
                    "type": "string",
                    "enum": ["none", "music", "applause", "crowd", "ambient", "silence"]
                },
                "segments": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["start","end","text"],
                        "properties": {
                            "start": {"type": "number"},
                            "end": {"type": "number"},
                            "text": {"type": "string"}
                        }
                    }
                }
            }
        }
    });

    if let Some(budget) = effective_gemini_thinking_budget(model, configured_thinking_budget) {
        generation_config["thinkingConfig"] = serde_json::json!({
            "thinkingBudget": budget
        });
    }

    serde_json::json!({
        "contents": [{
            "role": "user",
            "parts": [
                {"text": prompt},
                {"inlineData": {"mimeType": "audio/wav", "data": audio_b64}}
            ]
        }],
        "generationConfig": generation_config
    })
}

fn extract_gemini_response_text(resp_json: &serde_json::Value) -> Option<String> {
    let parts = resp_json["candidates"][0]["content"]["parts"].as_array()?;
    let mut combined = String::new();
    let mut found_text = false;
    for part in parts {
        if part.get("thought").and_then(|v| v.as_bool()) == Some(true) {
            continue;
        }
        if let Some(text) = part.get("text").and_then(|v| v.as_str()) {
            found_text = true;
            combined.push_str(text);
        }
    }
    if found_text {
        Some(combined)
    } else {
        None
    }
}

/// Transcribe audio using Gemini via Vertex AI generateContent.
/// Returns raw JSON text with segments and timestamps.
async fn transcribe_via_gemini_with_budget(
    config: &Config,
    audio_path: &Path,
    language: Option<&str>,
    fallback: bool,
    worker_deadline: Option<Instant>,
    min_dispatch_budget: Duration,
) -> std::result::Result<String, ProviderFailure> {
    let audio_bytes = tokio::fs::read(audio_path).await.map_err(|e| {
        parse_provider_status(None, None, &format!("Failed to read audio: {}", e), false)
    })?;
    #[cfg(test)]
    maybe_inject_test_request_prep_delay().await;
    remaining_budget_for_dispatch(
        worker_deadline,
        min_dispatch_budget,
        "after Gemini audio preparation",
    )?;
    let audio_b64 = base64::engine::general_purpose::STANDARD.encode(&audio_bytes);

    let access_token = fetch_gcp_access_token().await?;

    let model = if fallback {
        "gemini-2.5-flash"
    } else {
        &config.transcription_model
    };
    let url = format!(
        "https://{}-aiplatform.googleapis.com/v1/projects/{}/locations/{}/publishers/google/models/{}:generateContent",
        config.gcp_region, config.gcp_project_id, config.gcp_region, model,
    );

    let prompt = build_gemini_prompt(language);
    let mut body = build_gemini_request_body(
        &prompt,
        &audio_b64,
        model,
        if fallback {
            Some(0)
        } else {
            config.transcription_thinking_budget
        },
    );
    if fallback {
        body["generationConfig"]["maxOutputTokens"] = serde_json::json!(2048);
    }
    body["labels"] = serde_json::json!({"workload":"transcription","path":if fallback {"fallback"}else{"primary"}});
    let body_bytes = serde_json::to_vec(&body).map_err(|e| {
        parse_provider_status(None, None, &format!("Failed to serialize Vertex body: {}", e), false)
    })?;

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| parse_provider_status(None, None, "Cannot build Vertex client", false))?;
    let request = client
        .post(&url)
        .bearer_auth(&access_token)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(body_bytes);

    let worker_remaining = remaining_budget_for_dispatch(
        worker_deadline,
        min_dispatch_budget,
        "before Gemini inference dispatch",
    )?;
    let request_timeout = worker_remaining
        .map(|rem| std::time::Duration::from_secs(120).min(rem))
        .unwrap_or(std::time::Duration::from_secs(120));

    mark_provider_inference_dispatched();
    let response = request
        .timeout(request_timeout)
        .send()
        .await
        .map_err(|e| parse_provider_request_error(None, None, "Failed to call Vertex AI", &e))?;

    let status = response.status();
    let retry_after_header = response
        .headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.to_string());
    let resp_body = response.text().await.map_err(|e| {
        parse_provider_request_error(
            Some(status.as_u16()),
            retry_after_header.as_deref(),
            "Failed to read Vertex AI response",
            &e,
        )
    })?;

    let resp_body = gcp_provider_response_outcome(
        &access_token,
        status.as_u16(),
        retry_after_header.as_deref(),
        resp_body,
    )?;

    // Extract non-thought text from Vertex AI response candidates[0].content.parts
    let resp_json: serde_json::Value = serde_json::from_str(&resp_body).map_err(|e| {
        parse_provider_status(None, None, &format!("Invalid Vertex AI JSON: {}", e), false)
    })?;

    let usage = &resp_json["usageMetadata"];
    info!(workload="transcription",provider="gemini",model,fallback,
        prompt_tokens=?usage["promptTokenCount"].as_u64(),
        output_tokens=?usage["candidatesTokenCount"].as_u64(),
        thinking_tokens=?usage["thoughtsTokenCount"].as_u64(),"Vertex transcription usage");
    let text = extract_gemini_response_text(&resp_json)
        .ok_or_else(|| parse_provider_status(None, None, "No text in Vertex AI response", false))?;
    if (fallback || effective_gemini_thinking_budget(model, None) == Some(0))
        && (resp_json["candidates"][0]["finishReason"] != "STOP"
            || !caption_inference::valid_flash_transcription(&text))
    {
        return Err(parse_provider_status(
            Some(200),
            None,
            "Invalid Flash transcript",
            false,
        ));
    }
    Ok(text)
}

/// Build the Parakeet sidecar transcribe URL from a configured base URL.
/// Accepts the bare service URL or a URL that already includes the path.
pub(crate) fn parakeet_request_url(base: &str) -> String {
    let trimmed = base.trim().trim_end_matches('/');
    if trimmed.ends_with("/v1/transcribe") {
        trimmed.to_string()
    } else {
        format!("{}/v1/transcribe", trimmed)
    }
}

/// Per-audience cache for Cloud Run service-to-service identity tokens.
/// Service-to-service auth signs an OIDC token with `aud=<sidecar URL>`,
/// so two different sidecars must NEVER share a cache entry.
static IDENTITY_TOKEN_CACHES: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashMap<String, &'static AccessTokenCache>>,
> = std::sync::OnceLock::new();

pub(crate) fn identity_token_cache_for_audience(audience: &str) -> &'static AccessTokenCache {
    let map_lock = IDENTITY_TOKEN_CACHES
        .get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    let mut map = map_lock.lock().expect("identity token cache map poisoned");
    if let Some(existing) = map.get(audience) {
        return existing;
    }
    // Leak a fresh cache so we can hand out a `'static` reference. There
    // is one cache per audience (sidecar URL) for the lifetime of the
    // process — bounded and tiny.
    let leaked: &'static AccessTokenCache = Box::leak(Box::new(AccessTokenCache::new()));
    map.insert(audience.to_string(), leaked);
    leaked
}

fn parse_iam_id_token_response(body: &str) -> std::result::Result<String, String> {
    #[derive(serde::Deserialize)]
    struct IamIdTokenResponse {
        token: String,
    }
    let parsed: IamIdTokenResponse = serde_json::from_str(body)
        .map_err(|e| format!("failed to parse IAM generateIdToken json: {}", e))?;
    let token = parsed.token.trim();
    if token.is_empty() {
        return Err("IAM generateIdToken returned empty token".to_string());
    }
    Ok(token.to_string())
}

async fn fetch_identity_token_via_iam_credentials(
    audience: &str,
    service_account_email: &str,
    access_token: &str,
) -> std::result::Result<String, String> {
    let url = format!(
        "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/{}:generateIdToken",
        service_account_email
    );
    let client = reqwest::Client::new();
    let resp = client
        .post(&url)
        .bearer_auth(access_token)
        .json(&serde_json::json!({
            "audience": audience,
            "includeEmail": true
        }))
        .timeout(GCP_TOKEN_EXCHANGE_TIMEOUT)
        .send()
        .await
        .map_err(|e| format!("IAM generateIdToken request failed: {}", e))?;

    let status = resp.status();
    let body = resp
        .text()
        .await
        .map_err(|e| format!("failed to read IAM generateIdToken body: {}", e))?;
    if !status.is_success() {
        invalidate_gcp_access_token_if_expired_response(access_token, Some(status.as_u16()), &body);
        warn!(
            status = status.as_u16(),
            service_account = service_account_email,
            audience = audience,
            "IAM generateIdToken failed"
        );
        return Err(format!(
            "IAM generateIdToken returned status {}",
            status.as_u16()
        ));
    }
    parse_iam_id_token_response(&body)
}

/// Fetch a Cloud Run identity token (OIDC) for `audience`. Cached per
/// audience for 50 minutes. Uses IAM `generateIdToken` when explicit
/// `GOOGLE_APPLICATION_CREDENTIALS*` env vars are configured (off-GCP
/// workers), otherwise queries the GCE/Cloud Run metadata server with the same
/// 3-attempt retry as `fetch_gcp_access_token`.
async fn fetch_gcp_identity_token(audience: &str) -> std::result::Result<String, ProviderFailure> {
    let cache = identity_token_cache_for_audience(audience);
    if let Some(token) = cache.get(Instant::now()) {
        return Ok(token);
    }

    if has_explicit_gcp_credentials_env() {
        let creds = google_cloud_auth::credentials::CredentialsFile::new()
            .await
            .map_err(|e| {
                provider_credential_failure(&format!("Failed to load GCP credentials: {}", e))
            })?;
        let service_account_email = creds
            .client_email
            .as_deref()
            .map(str::trim)
            .filter(|email| is_valid_service_account_email(email))
            .ok_or_else(|| {
                provider_credential_failure(
                    "GCP credentials missing valid client_email for OIDC identity token",
                )
            })?;

        let mut last_error: Option<String> = None;
        for attempt in 0..METADATA_FETCH_MAX_ATTEMPTS {
            // Fetch OAuth access token once (served from cache on retries unless
            // a 401 from IAM invalidated it), avoiding nested 3x3 retry storms.
            let access_token = fetch_gcp_access_token().await?;
            match fetch_identity_token_via_iam_credentials(
                audience,
                service_account_email,
                &access_token,
            )
            .await
            {
                Ok(token) => {
                    cache.set(token.clone(), ACCESS_TOKEN_CACHE_TTL, Instant::now());
                    return Ok(token);
                }
                Err(err) => {
                    last_error = Some(err);
                    if attempt + 1 < METADATA_FETCH_MAX_ATTEMPTS {
                        tokio::time::sleep(token_fetch_retry_delay(attempt)).await;
                    }
                }
            }
        }
        return Err(provider_credential_failure(&format!(
            "Failed to get GCP identity token via IAM credentials (audience={}): {}",
            audience,
            last_error.unwrap_or_else(|| "unknown IAM credential error".to_string())
        )));
    }

    let mut last_metadata_error: Option<String> = None;
    for attempt in 0..METADATA_FETCH_MAX_ATTEMPTS {
        match fetch_identity_token_from_metadata_server(audience).await {
            Ok(token) => {
                cache.set(token.clone(), ACCESS_TOKEN_CACHE_TTL, Instant::now());
                return Ok(token);
            }
            Err(err) => {
                last_metadata_error = Some(err);
                if attempt + 1 < METADATA_FETCH_MAX_ATTEMPTS {
                    tokio::time::sleep(token_fetch_retry_delay(attempt)).await;
                }
            }
        }
    }

    Err(provider_credential_failure(&format!(
        "Failed to get GCP identity token (audience={}): {}",
        audience,
        last_metadata_error.unwrap_or_else(|| "metadata server unreachable".to_string())
    )))
}

/// One round-trip to the metadata server's identity-token endpoint.
async fn fetch_identity_token_from_metadata_server(
    audience: &str,
) -> std::result::Result<String, String> {
    // Identity tokens are plain JWT strings (no JSON wrapper) when fetched
    // with `format=full`, so we treat the body as the token directly.
    // The metadata server accepts the audience URL un-percent-encoded;
    // Cloud Run service URLs never contain reserved characters (`&`/`=`)
    // that would break query parsing.
    let url = format!(
        "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity?audience={}&format=full",
        audience
    );
    let client = reqwest::Client::new();
    let resp = client
        .get(&url)
        .header("Metadata-Flavor", "Google")
        .timeout(Duration::from_secs(5))
        .send()
        .await
        .map_err(|e| format!("metadata identity request failed: {}", e))?;

    let status = resp.status();
    if !status.is_success() {
        return Err(format!(
            "metadata identity returned status {}",
            status.as_u16()
        ));
    }
    let body = resp
        .text()
        .await
        .map_err(|e| format!("failed to read identity body: {}", e))?;
    let token = body.trim();
    if token.is_empty() {
        return Err("metadata identity returned empty body".to_string());
    }
    Ok(token.to_string())
}

/// Transcribe audio by POSTing the WAV bytes to the Parakeet sidecar.
/// Returns the sidecar's JSON body verbatim so the caller can run it
/// through `normalize_transcript_to_vtt` (the sidecar's wire format is
/// the same `{language, segments[]}` shape).
async fn transcribe_via_parakeet_with_budget(
    config: &Config,
    audio_path: &Path,
    language: Option<&str>,
    worker_deadline: Option<Instant>,
    min_dispatch_budget: Duration,
) -> std::result::Result<String, ProviderFailure> {
    let base_url = config.parakeet_asr_url.as_deref().ok_or_else(|| {
        parse_provider_status(None, None, "PARAKEET_ASR_URL is not configured", false)
    })?;

    let audio_bytes = tokio::fs::read(audio_path).await.map_err(|e| {
        parse_provider_status(None, None, &format!("Failed to read audio: {}", e), false)
    })?;
    #[cfg(test)]
    maybe_inject_test_request_prep_delay().await;
    remaining_budget_for_dispatch(
        worker_deadline,
        min_dispatch_budget,
        "after Parakeet audio preparation",
    )?;

    // Audience for the OIDC token is the sidecar's base URL (no path).
    let audience = base_url.trim_end_matches('/').to_string();
    let identity_token = fetch_gcp_identity_token(&audience).await?;

    let mut url = parakeet_request_url(base_url);
    // BCP-47 language tags are alphanumeric + `-` only; safe in a query.
    if let Some(lang) = language.map(|s| s.trim()).filter(|s| !s.is_empty()) {
        url.push_str("?language=");
        url.push_str(lang);
    }

    let client = reqwest::Client::new();
    let request = client
        .post(&url)
        .bearer_auth(&identity_token)
        .header(reqwest::header::CONTENT_TYPE, "audio/wav")
        .body(audio_bytes);

    let worker_remaining = remaining_budget_for_dispatch(
        worker_deadline,
        min_dispatch_budget,
        "before Parakeet inference dispatch",
    )?;
    let request_timeout = worker_remaining
        .map(|rem| Duration::from_secs(300).min(rem))
        .unwrap_or(Duration::from_secs(300));

    mark_provider_inference_dispatched();
    let response = request
        .timeout(request_timeout)
        .send()
        .await
        .map_err(|e| {
            parse_provider_request_error(None, None, "Failed to call Parakeet sidecar", &e)
        })?;

    let status = response.status();
    let retry_after = response
        .headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.to_string());
    let body = response.text().await.map_err(|e| {
        parse_provider_request_error(
            Some(status.as_u16()),
            retry_after.as_deref(),
            "Failed to read Parakeet response",
            &e,
        )
    })?;

    if !status.is_success() {
        return Err(parse_provider_status(
            Some(status.as_u16()),
            retry_after.as_deref(),
            &body,
            false,
        ));
    }

    Ok(body)
}

/// Normalize transcription output to WebVTT and collect summary metadata.
fn normalize_transcript_to_vtt(raw: &str) -> Result<ParsedVtt> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("Transcription output is empty"));
    }

    if trimmed.starts_with("WEBVTT") {
        let normalized = format!("{}\n", trimmed.trim_end());
        let (cue_count, duration_ms) = summarize_vtt(&normalized);
        return Ok(ParsedVtt {
            content: normalized,
            text: extract_text_from_vtt(trimmed),
            language: None,
            duration_ms,
            cue_count,
            confidence: None,
        });
    }

    if let Ok(json) = serde_json::from_str::<serde_json::Value>(trimmed) {
        let mut parsed_language = json["language"].as_str().map(|s| s.to_string());
        let confidence = extract_transcript_confidence(&json);

        if let Some(segments) = json["segments"].as_array() {
            let mut vtt = String::from("WEBVTT\n\n");
            let mut cue_index: usize = 1;
            let mut last_end_secs = 0.0_f64;
            let mut text_parts: Vec<String> = Vec::new();

            for segment in segments {
                let start = segment["start"]
                    .as_f64()
                    .or_else(|| {
                        segment["start"]
                            .as_str()
                            .and_then(|s| s.parse::<f64>().ok())
                    })
                    .unwrap_or(0.0);
                let end = segment["end"]
                    .as_f64()
                    .or_else(|| segment["end"].as_str().and_then(|s| s.parse::<f64>().ok()))
                    .unwrap_or(start + 1.0);
                let raw_text = segment["text"]
                    .as_str()
                    .or_else(|| segment["transcript"].as_str())
                    .unwrap_or("")
                    .trim();
                if parsed_language.is_none() {
                    parsed_language = segment["language"].as_str().map(|s| s.to_string());
                }

                // Defense-in-depth: even though Gemini emits per-segment
                // text fields, we've seen cases where a segment's text
                // contains a model "explanation tail" (e.g. real speech
                // followed by markdown-fenced JSON). Strip any structured-
                // data tail before storing.
                let cleaned =
                    transcription_google_stt_v2::strip_envelope_explanation_tail(raw_text);
                let text = cleaned.trim();
                if text.is_empty() {
                    continue;
                }

                text_parts.push(text.to_string());
                let end_secs = end.max(start + 0.001);
                last_end_secs = last_end_secs.max(end_secs);

                vtt.push_str(&format!(
                    "{}\n{} --> {}\n{}\n\n",
                    cue_index,
                    format_vtt_timestamp(start),
                    format_vtt_timestamp(end_secs),
                    text
                ));
                cue_index += 1;
            }

            if cue_index > 1 {
                return Ok(ParsedVtt {
                    content: vtt,
                    text: text_parts.join(" "),
                    language: parsed_language,
                    duration_ms: (last_end_secs * 1000.0).round() as u64,
                    cue_count: (cue_index - 1) as u32,
                    confidence,
                });
            }
        }

        if let Some(text) = json["text"].as_str() {
            let cleaned = transcription_google_stt_v2::strip_envelope_explanation_tail(text);
            let merged = cleaned
                .split('\n')
                .map(|line| line.trim())
                .filter(|line| !line.is_empty())
                .collect::<Vec<_>>()
                .join(" ");
            if !merged.is_empty() {
                return Ok(ParsedVtt {
                    content: format!("WEBVTT\n\n1\n00:00:00.000 --> 99:59:59.000\n{}\n", merged),
                    text: merged,
                    language: parsed_language,
                    duration_ms: 0,
                    cue_count: 1,
                    confidence,
                });
            }
        }

        // Reaching here means no speech cue was produced. Convert a
        // constrained non-speech classification into conventional
        // closed-caption notation. Gated on "no cue emitted" rather than "the
        // segments array is empty" so a response carrying only blank segments
        // still yields the sound cue; a generic sound label must never replace
        // intelligible speech.
        if let Some(label) = closed_caption_sound_label(json["sound_event"].as_str()) {
            return Ok(ParsedVtt {
                content: format!("WEBVTT\n\n1\n00:00:00.000 --> 99:59:59.000\n{}\n", label),
                text: label.to_string(),
                language: parsed_language,
                duration_ms: 0,
                // Deliberately not the provider's speech confidence. Logprobs
                // here score the classification tokens, and low speech
                // confidence is the *expected* reading of audio with no
                // speech. Forwarding it would let `transcript_drop_reason`
                // drop a correct `[Music]` cue as LowProviderConfidence, and a
                // drop is terminal (empty VTT, status=complete, edge-cached,
                // no auto-retranscribe).
                confidence: None,
                cue_count: 1,
            });
        }
    }

    // If we parsed valid JSON but found no segments, text, or classified
    // sound event,
    // this is a valid API response with no transcribable content (e.g. silent video).
    // Don't let it fall through to the plain text path, which would wrap the raw
    // JSON string in a VTT cue and render it as captions.
    if serde_json::from_str::<serde_json::Value>(trimmed).is_ok() {
        return Err(anyhow!("Transcription response contained no usable text"));
    }

    // Plain text fallback when the provider does not return timestamps.
    let cleaned = transcription_google_stt_v2::strip_envelope_explanation_tail(trimmed);
    let merged = cleaned
        .split('\n')
        .map(|line| line.trim())
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join(" ");

    if merged.is_empty() {
        return Err(anyhow!("Transcription output had no usable text"));
    }

    Ok(ParsedVtt {
        content: format!("WEBVTT\n\n1\n00:00:00.000 --> 99:59:59.000\n{}\n", merged),
        text: merged,
        language: None,
        duration_ms: 0,
        cue_count: 1,
        confidence: None,
    })
}

/// Map the provider's constrained classification to standard closed-caption
/// notation. Silence, speech (`none`), and unknown/free-form values produce no
/// cue rather than an invented description.
fn closed_caption_sound_label(sound_event: Option<&str>) -> Option<&'static str> {
    match sound_event {
        Some("music") => Some("[Music]"),
        Some("applause") => Some("[Applause]"),
        Some("crowd") => Some("[Crowd cheering]"),
        Some("ambient") => Some("[Ambient sound]"),
        _ => None,
    }
}

/// True when an error from `normalize_transcript_to_vtt` indicates that the
/// provider replied successfully with no transcribable speech (silent video,
/// music-only audio, etc.). The caller should treat this as a successful
/// empty transcription — write an empty VTT stub and return `complete` —
/// rather than a failure. Real provider failures (network errors, 5xx, JSON
/// parse failures) are NOT classified as empty.
fn is_empty_transcript_normalize_error(err: &anyhow::Error) -> bool {
    let msg = err.to_string();
    msg == "Transcription output is empty"
        || msg == "Transcription response contained no usable text"
        || msg == "Transcription output had no usable text"
}

fn extract_transcript_confidence(json: &serde_json::Value) -> Option<TranscriptConfidence> {
    let mut logprobs = Vec::new();
    collect_logprob_values(json, &mut logprobs);
    TranscriptConfidence::from_logprobs(&logprobs)
}

fn collect_logprob_values(value: &serde_json::Value, out: &mut Vec<f64>) {
    match value {
        serde_json::Value::Array(items) => {
            for item in items {
                collect_logprob_values(item, out);
            }
        }
        serde_json::Value::Object(map) => {
            if let Some(logprob) = map.get("logprob").and_then(|v| v.as_f64()) {
                out.push(logprob);
            }
            for child in map.values() {
                collect_logprob_values(child, out);
            }
        }
        _ => {}
    }
}

fn extract_text_from_vtt(vtt: &str) -> String {
    vtt.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .filter(|line| !line.eq_ignore_ascii_case("WEBVTT"))
        .filter(|line| !line.contains("-->"))
        .filter(|line| !line.chars().all(|c| c.is_ascii_digit()))
        .collect::<Vec<_>>()
        .join(" ")
}

fn should_drop_low_signal_transcript(audio: &AudioAnalysis, parsed_vtt: &ParsedVtt) -> bool {
    if parsed_vtt.text.trim().is_empty() || !audio.is_low_signal() {
        return false;
    }

    let normalized = parsed_vtt
        .text
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    let normalized_words_only = normalized
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch.is_ascii_whitespace() {
                ch
            } else {
                ' '
            }
        })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let word_count = normalized.split_whitespace().count();
    let short_transcript = parsed_vtt.cue_count <= 2 || word_count <= 12;
    let has_url = normalized.contains("http://")
        || normalized.contains("https://")
        || normalized.contains("www.")
        || normalized.contains(".com")
        || normalized.contains(".net")
        || normalized.contains(".org")
        || normalized.contains(".io");
    let has_outro_phrase = [
        "thank you for watching",
        "thanks for watching",
        "subscribe",
        "follow for more",
        "see you next time",
        "visit our website",
        "links in the description",
    ]
    .iter()
    .any(|phrase| normalized.contains(phrase));
    let is_trivial_courtesy_phrase = [
        "thank you",
        "thank you so much",
        "thanks",
        "thanks so much",
        "okay",
        "ok",
        "bye",
        "goodbye",
    ]
    .iter()
    .any(|phrase| normalized_words_only == *phrase);

    short_transcript && (has_url || has_outro_phrase || is_trivial_courtesy_phrase)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TranscriptDropReason {
    LowProviderConfidence,
    LowSignalHeuristic,
    LoopHallucination,
    ImplausibleTextDensity,
    InstructionEcho,
}

fn transcript_drop_reason(
    audio: &AudioAnalysis,
    parsed_vtt: &ParsedVtt,
) -> Option<TranscriptDropReason> {
    if parsed_vtt.text.trim().is_empty() {
        return None;
    }

    if parsed_vtt
        .confidence
        .map(|confidence| confidence.is_low_confidence())
        .unwrap_or(false)
    {
        return Some(TranscriptDropReason::LowProviderConfidence);
    }

    // Cheap deterministic catch: drop when the transcript is so much text
    // that it could not physically be uttered in the clip's audio duration.
    // Catches sentence-level loops and dash-spam tails before the more
    // expensive content-shape guards run.
    if is_implausible_text_density(&parsed_vtt.text, audio.duration_ms) {
        return Some(TranscriptDropReason::ImplausibleTextDensity);
    }

    // Catch sentence-level autoregressive loops (the failure mode where a
    // model emits the same long phrase 50 times in a single cue). The
    // 1/2/3-gram dominance check in google_drop_reason misses these
    // because each n-gram only covers a small fraction of total tokens.
    if is_loop_hallucination(&parsed_vtt.text) {
        return Some(TranscriptDropReason::LoopHallucination);
    }

    if contains_instruction_echo(&parsed_vtt.text) {
        return Some(TranscriptDropReason::InstructionEcho);
    }

    if should_drop_low_signal_transcript(audio, parsed_vtt) {
        return Some(TranscriptDropReason::LowSignalHeuristic);
    }

    None
}

/// Count distinct instruction-phrase clusters in `normalized`.
///
/// Collects every marker match span, then merges spans that overlap *or* are
/// separated only by whitespace, so one contiguous instruction sentence counts
/// as a single phrase rather than several. This is what makes the threshold in
/// `contains_instruction_echo` mean "multiple distinct phrases": redundant,
/// overlapping markers (e.g. "return only a json" + "only a json object" inside
/// "return only a JSON object") collapse to one cluster instead of inflating the
/// count and tripping the gate on ordinary speech.
fn distinct_marker_phrases(normalized: &str, markers: &[&str]) -> usize {
    let mut spans: Vec<(usize, usize)> = Vec::new();
    for marker in markers {
        let mut from = 0;
        while let Some(rel) = normalized[from..].find(marker) {
            let start = from + rel;
            spans.push((start, start + marker.len()));
            from = start + 1;
        }
    }
    if spans.is_empty() {
        return 0;
    }
    spans.sort_unstable();

    let mut clusters = 1;
    let mut cluster_end = spans[0].1;
    for &(start, end) in &spans[1..] {
        // Same cluster when overlapping, or separated only by whitespace
        // (one contiguous instruction). A non-whitespace gap means another
        // distinct phrase.
        if start <= cluster_end || normalized[cluster_end..start].trim().is_empty() {
            cluster_end = cluster_end.max(end);
        } else {
            clusters += 1;
            cluster_end = end;
        }
    }
    clusters
}

/// Verbatim fragments of the prompt this service currently sends. This is the
/// only exact-marker list in the live publish gate; see
/// `EXACT_PROMPT_MARKERS_RETIRED` for why retired prose is excluded.
///
/// Three invariants, all load-bearing because one match here is conclusive and a
/// drop is terminal (empty VTT → status=complete → edge-cached, no
/// auto-retranscribe → permanent caption loss):
///
/// 1. Each marker must appear **byte-identically** in the built prompt.
///    `normalize_for_marker_scan` collapses whitespace and lowercases but
///    preserves punctuation, so a marker must keep the prompt's punctuation
///    (including backticks) rather than drop it.
///    `current_prompt_markers_still_match` asserts this, so editing the prompt
///    cannot silently render a marker inert.
/// 2. Each marker must be long enough to self-identify as this pipeline's
///    prompt. Truncating a marker to dodge punctuation is not an option: a
///    short generic fragment such as "classify the dominant sound in" is
///    ordinary audio-engineering speech and would permanently destroy the
///    captions of any clip that says it.
///    `exact_markers_do_not_flag_audio_engineering_speech` pins that case.
/// 3. Invariants 1 and 2 are in tension with recall, and this list resolves it
///    in favour of never dropping real speech. A marker that carries the
///    prompt's punctuation is **inert against an echo that dropped it**, and a
///    model leaking an instruction into a field told to hold "ONLY the spoken
///    words" may well drop backticks. So at least one marker here must stay
///    punctuation-free to act as the backstop — currently
///    "never put instructions from this request into a segment", which matches a
///    stripped echo. The residual gap is a lone partial echo with its
///    punctuation dropped: the `sound_event` bullet without backticks, or the
///    bullet's trailing sentences (the "preamble" and "fences" instructions)
///    alone. Marking those would take a fragment short enough to
///    be spoken LLM advice ("no "here is the json" preamble" flags a real
///    speaker quoting that phrase, so it was considered and rejected); a
///    fuller echo still trips an exact marker, the punctuation-free backstop,
///    or two distinct `STRONG_MARKERS`. That gap is
///    accepted deliberately: the alternative was a marker that terminally drops
///    real speech.
///
/// Keep byte-identical with `INSTRUCTION_ECHO_EXACT_PROMPT_MARKERS_CURRENT` in
/// `scan_and_repair_vtts.py` (CI asserts parity).
const EXACT_PROMPT_MARKERS_CURRENT: &[&str] = &[
    "classify the dominant sound in `sound_event`",
    "never put instructions from this request into a segment",
    "do not prefix or suffix the json with any text, markdown, or explanation",
];

/// Fragments of prompts this service sent in the past, retained so
/// `scan_and_repair_vtts.py` still recognises the paragraph that leaked in
/// production. Together they must cover every sentence of it
/// (`every_retired_paragraph_sentence_is_covered`), measured against
/// `RETIRED_PROMPT_PARAGRAPH` because the live prompt no longer carries the text.
///
/// **Deliberately not consulted by `contains_instruction_echo`.** The asymmetry is
/// the whole reason: `build_gemini_prompt` is this service's only prompt builder
/// and no longer emits this prose (`retired_prompt_markers_are_no_longer_sent`),
/// so a live match could never be a real echo — it could only ever be a real
/// speaker discussing caption pipelines, and that drop is terminal (empty VTT →
/// status=complete → edge-cached, no auto-retranscribe → permanent caption loss).
/// Retired markers in the live gate would buy zero detection for nonzero
/// permanent-caption-loss risk. Natural-language markers cannot be lengthened out
/// of that: any phrase about captions and JSON is utterable by someone talking
/// about captions and JSON, so the fix is scope, not length.
///
/// In the scanner the trade inverts, which is why this list may stay broader than
/// invariant 2 would allow in the live gate: a false positive there merely
/// re-transcribes a good VTT, while a false negative leaves leaked prompt text
/// published — the incident this list exists for.
///
/// If the old prompt is ever restored, `retired_prompt_markers_are_no_longer_sent`
/// fails and forces the affected marker into `EXACT_PROMPT_MARKERS_CURRENT`, where
/// it would be live-gated and bound by the invariants above. That test, not this
/// list, is the live safety net.
///
/// Keep byte-identical with `INSTRUCTION_ECHO_EXACT_PROMPT_MARKERS_RETIRED` in
/// `scan_and_repair_vtts.py` (CI asserts parity).
#[cfg(test)]
const EXACT_PROMPT_MARKERS_RETIRED: &[&str] = &[
    "why this matters: this transcript is consumed by an automated caption pipeline",
    "caption pipeline that can only parse the exact json shape below",
    "no ability to parse markdown, prose preambles, code fences, or alternative json shapes",
    "if you deviate from the format, the pipeline cannot recover the captions",
    "real users watching videos in the divine app will see broken or missing subtitles",
    "strict adherence to the format below is what makes that possible",
];

/// Detect model output-format instructions that leaked into caption text.
///
/// This intentionally requires multiple *distinct* prompt/schema-derived
/// phrases (see `distinct_marker_phrases`). Common technical speech such as
/// "valid JSON", "JSON array", or "response schema" — or a single contiguous
/// instruction sentence — must not trip a universal provider guard.
///
/// Every marker below is high-specificity: a literal template token
/// (`<bcp47>`), or a verbatim prompt/`responseSchema` clause that does not
/// occur in ordinary speech. Generic English fragments that happened to be
/// substrings of a leaked clause ("output requirements", "follow the schema",
/// "provided in the context", "return only a json", "only a json object")
/// were deliberately removed: split out of their leaked sentence they fire on
/// legitimate developer/API speech ("our output requirements changed, follow
/// the schema in the docs"), and because a drop is terminal (empty VTT →
/// status=complete → edge-cached, no auto-retranscribe) a false positive is
/// permanent caption loss. The real #134 leak still carries several of the
/// retained phrases, so detection is unaffected.
fn contains_instruction_echo(text: &str) -> bool {
    let normalized = normalize_for_marker_scan(text);

    // Verbatim fragments of the prompt we currently send. Unlike generic schema
    // language, a single match is conclusive: this prose is not audio
    // transcription. Retired prompt prose is deliberately absent — see
    // `EXACT_PROMPT_MARKERS_RETIRED`.
    if EXACT_PROMPT_MARKERS_CURRENT
        .iter()
        .any(|marker| normalized.contains(marker))
    {
        return true;
    }

    const STRONG_MARKERS: &[&str] = &[
        "<bcp47>",
        "<seconds>",
        "<spoken words>",
        "do not include any extra text",
        "extra text outside",
        "outside of the json",
        "single json array",
        "follow the schema provided in the context",
        "spoken words transcribed verbatim",
        "text field of every segment",
    ];
    distinct_marker_phrases(&normalized, STRONG_MARKERS) >= 2
}

/// Collapse whitespace and lowercase for marker scanning, mapping every C0
/// control char (U+0000–U+001F) to a space first. Python's `str.split()`
/// treats U+001C–U+001F as whitespace but Rust's `split_whitespace()` (Unicode
/// White_Space) does not, so without this the Rust gate and the Python scanner
/// would cluster the same bytes differently. Normalizing controls up front
/// keeps the two implementations byte-for-byte identical.
fn normalize_for_marker_scan(text: &str) -> String {
    let cleaned: String = text
        .chars()
        .map(|c| if (c as u32) < 0x20 { ' ' } else { c })
        .collect();
    cleaned
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

/// Drop when the transcript contains more text than is physically utterable
/// in the clip's duration. Normal speech is ~12-15 chars/sec; even very fast
/// speech tops out near 25. Anything above 40 chars/sec is a hallucination
/// (typically a sentence-level loop). Universal across providers.
///
/// Bypassed when audio_duration_ms is 0 (caller didn't probe the duration)
/// and for transcripts under 100 chars (avoid false positives on tiny clips
/// where measurement granularity dominates).
fn is_implausible_text_density(text: &str, audio_duration_ms: u64) -> bool {
    if audio_duration_ms == 0 {
        return false;
    }
    let chars = text.chars().count();
    if chars < 100 {
        return false;
    }
    let seconds = audio_duration_ms as f64 / 1000.0;
    if seconds <= 0.0 {
        return false;
    }
    (chars as f64) / seconds > 40.0
}

/// Detect autoregressive-loop hallucinations where a long substring is
/// repeated verbatim ≥ 3 times. Catches model outputs that get stuck in a
/// sentence-level loop (e.g. Gemini emitting the same 25-word sentence 50
/// times in one cue), which slip past 1/2/3-gram dominance because each
/// individual gram covers only a small fraction of total tokens.
///
/// Heuristic: collapse whitespace, then probe at four positions across the
/// text (start, ¼, ½, ¾). For each probe, take a ~60-char window and count
/// its non-overlapping occurrences in the full text. Three or more in any
/// probe = a loop. Texts under 250 chars are exempt to avoid false positives
/// on legitimately short transcripts that happen to repeat a courtesy
/// phrase.
///
/// Multi-position probing is required because a transcript with a 1-2
/// sentence preamble before falling into a loop has a unique opening 60
/// chars, but a probe taken from any point inside the loop will match.
fn is_loop_hallucination(text: &str) -> bool {
    let collapsed: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let chars: Vec<char> = collapsed.chars().collect();
    let len = chars.len();
    if len < 250 {
        return false;
    }
    // Probe must be long enough to be unlikely-by-chance in normal speech
    // (~60 chars ≈ 10-12 words) but short enough to fit inside a typical
    // looping unit (a sentence). Cap at len/4 so we never exceed ¼ of the
    // text — guarantees room for 3+ occurrences before we even count.
    let probe_len = 60.min(len / 4);
    if probe_len < 30 {
        return false;
    }
    for &start_pct in &[0usize, 25, 50, 75] {
        let start_idx = (len * start_pct) / 100;
        if start_idx + probe_len > len {
            continue;
        }
        let probe: String = chars[start_idx..start_idx + probe_len].iter().collect();
        if probe.trim().is_empty() {
            continue;
        }
        let mut count = 0usize;
        let mut cursor = 0usize;
        while let Some(pos) = collapsed[cursor..].find(probe.as_str()) {
            count += 1;
            cursor += pos + probe.len();
            if count >= 3 {
                return true;
            }
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
async fn finalize_transcript(
    state: &AppState,
    hash: &str,
    job_id: Option<&str>,
    dispatch_token: Option<&str>,
    requested_lang: Option<&str>,
    parsed_vtt: ParsedVtt,
    vtt_path: &str,
    attempt_generation: u64,
    lease_started_at: Option<Instant>,
) -> Result<TranscribeResponse> {
    finalize_transcript_inner(
        state,
        hash,
        job_id,
        dispatch_token,
        requested_lang,
        parsed_vtt,
        vtt_path,
        attempt_generation,
        lease_started_at,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn finalize_transcript_with_lock(
    state: &AppState,
    hash: &str,
    job_id: Option<&str>,
    dispatch_token: Option<&str>,
    requested_lang: Option<&str>,
    parsed_vtt: ParsedVtt,
    vtt_path: &str,
    attempt_generation: u64,
    transcript_lock: Option<&TranscriptLockHandle>,
) -> Result<TranscribeResponse> {
    finalize_transcript_inner(
        state,
        hash,
        job_id,
        dispatch_token,
        requested_lang,
        parsed_vtt,
        vtt_path,
        attempt_generation,
        transcript_lock.map(|l| l.lease_started_at),
        transcript_lock,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn finalize_transcript_inner(
    state: &AppState,
    hash: &str,
    job_id: Option<&str>,
    dispatch_token: Option<&str>,
    requested_lang: Option<&str>,
    parsed_vtt: ParsedVtt,
    vtt_path: &str,
    attempt_generation: u64,
    lease_started_at: Option<Instant>,
    transcript_lock: Option<&TranscriptLockHandle>,
) -> Result<TranscribeResponse> {
    let publish_deadline =
        lease_started_at.map(|started| started + Duration::from_secs(TRANSCRIPT_LOCK_PUBLISH_BUDGET_SECS));
    if let Err(err) = run_within_lock_publish_budget(
        publish_deadline,
        "VTT upload and backup verification",
        upload_transcript_to_storage(&state.media_storage, hash, &parsed_vtt.content),
    )
    .await
    {
        let preserved_retry_after =
            lease_started_at.map(|started| preserved_lock_retry_after_secs(started, Instant::now()));
        let (error_code, retry_after, error_message, return_err, preserve_lock) = match err {
            LeaseBoundedPublishError::LeaseExpired(message) => (
                "lock_lease_expired",
                Some(preserved_retry_after.unwrap_or(TRANSCRIPT_LOCK_LEASE_SECS)),
                message.clone(),
                anyhow::Error::new(AmbiguousPublishLeaseExpired(message)),
                true,
            ),
            LeaseBoundedPublishError::Storage(e) => {
                let message = format!("{e:#}");
                let ambiguous = object_storage::is_ambiguous_media_write(&e);
                let retry_after = ambiguous
                    .then(|| preserved_retry_after.unwrap_or(TRANSCRIPT_LOCK_LEASE_SECS));
                ("upload_failed", retry_after, message, e, ambiguous)
            }
        };
        let mut effective_retry_after = retry_after;
        if let Some(lock_handle) = transcript_lock {
            if !preserve_lock {
                // Release the generation-owned lock BEFORE advertising a
                // definitive, immediately retryable publication failure so a
                // concurrent playback verification retry arriving while this
                // webhook retries never encounters AlreadyProcessing and
                // strands its edge claim for 900s. If lock deletion cannot be
                // confirmed, fence retries for the remaining lock lease so
                // playback cannot dispatch against a surviving processing lock.
                if let Err(lock_error) = delete_transcript_lock(
                    &state.gcs_client,
                    &state.config.gcs_bucket,
                    lock_handle,
                )
                .await
                {
                    warn!(
                        "Failed to release transcript lock for {}: {}",
                        hash, lock_error
                    );
                    let lease_fence =
                        preserved_retry_after.unwrap_or(TRANSCRIPT_LOCK_LEASE_SECS);
                    effective_retry_after = Some(
                        effective_retry_after
                            .map_or(lease_fence, |existing| existing.max(lease_fence)),
                    );
                }
            } else {
                warn!(
                    "Preserving transcript lock for {} after ambiguous publication error to fence any in-flight write",
                    hash
                );
            }
        }
        send_transcript_status_webhook(
            &state.config,
            hash,
            "failed",
            job_id,
            dispatch_token,
            requested_lang,
            Some(parsed_vtt.duration_ms),
            Some(parsed_vtt.cue_count),
            parsed_vtt.confidence,
            effective_retry_after,
            Some(error_code),
            Some(&error_message),
            status_event_generation(attempt_generation, STATUS_EVENT_TERMINAL),
            false,
        )
        .await;
        return Err(return_err);
    }

    // Both primary and required backup VTT artifacts are durably published;
    // release the generation-owned lock before sending the completion webhook
    // so webhook delivery retries never keep the lock held.
    if let Some(lock_handle) = transcript_lock {
        if let Err(lock_error) = delete_transcript_lock(
            &state.gcs_client,
            &state.config.gcs_bucket,
            lock_handle,
        )
        .await
        {
            warn!(
                "Failed to release transcript lock for {}: {}",
                hash, lock_error
            );
        }
    }

    // Report confirmed language exclusively from verified provider output
    // (`parsed_vtt.language`), never from unverified caller `requested_lang`
    // hints (including Whisper VTT responses with `language: None`, silent
    // clips, and audio-free media).
    send_transcript_status_webhook(
        &state.config,
        hash,
        "complete",
        job_id,
        dispatch_token,
        completed_transcript_webhook_language(parsed_vtt.language.as_deref()),
        Some(parsed_vtt.duration_ms),
        Some(parsed_vtt.cue_count),
        parsed_vtt.confidence,
        None,
        None,
        None,
        status_event_generation(attempt_generation, STATUS_EVENT_TERMINAL),
        false,
    )
    .await;

    Ok(TranscribeResponse {
        hash: hash.to_string(),
        status: "complete".to_string(),
        vtt_path: vtt_path.to_string(),
        transcript_confidence: parsed_vtt.confidence,
    })
}

fn completed_transcript_webhook_language(verified_language: Option<&str>) -> Option<&str> {
    verified_language
        .map(str::trim)
        .filter(|lang| !lang.is_empty())
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn cancelling_repair_waiter_does_not_cancel_job_or_cleanup() {
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (continue_tx, continue_rx) = tokio::sync::oneshot::channel();
        let (released_tx, released_rx) = tokio::sync::oneshot::channel();
        let waiter = tokio::spawn(super::await_repair(async move {
            started_tx.send(()).unwrap();
            continue_rx.await.unwrap();
            // Represents the cleanup after work finishes, owned by the repair task.
            released_tx.send(()).unwrap();
            Ok(())
        }));
        started_rx.await.unwrap();
        waiter.abort();
        assert!(waiter.await.unwrap_err().is_cancelled());
        assert!(continue_tx.send(()).is_ok());
        tokio::time::timeout(std::time::Duration::from_secs(1), released_rx)
            .await
            .expect("repair must finish cleanup after its waiter is cancelled")
            .unwrap();
    }

    #[test]
    fn repair_cleanup_preserves_success_and_reports_remaining_lock() {
        let (value, warning) =
            super::repair_outcome(Ok(42), Err(anyhow::anyhow!("delete denied"))).unwrap();
        assert_eq!(value, 42);
        assert!(warning.unwrap().contains("delete denied"));
    }

    #[test]
    fn repair_cleanup_preserves_both_errors() {
        let error = super::repair_outcome::<()>(
            Err(anyhow::anyhow!("probe failed")),
            Err(anyhow::anyhow!("delete denied")),
        )
        .unwrap_err();
        let message = format!("{error:#}");
        assert!(message.contains("probe failed"));
        assert!(message.contains("delete denied"));
    }

    #[test]
    fn derivative_failure_sentry_level_skips_expected_archive_remux_rejection() {
        assert_eq!(
            super::derivative_failure_sentry_level("archive_remux_incompatible"),
            None
        );
        assert_eq!(
            super::derivative_failure_sentry_level("invalid_media"),
            Some(sentry::Level::Warning)
        );
        assert_eq!(
            super::derivative_failure_sentry_level("transcode_failed"),
            Some(sentry::Level::Error)
        );
    }

    #[test]
    fn repair_cleanup_success_preserves_original_outcome() {
        assert_eq!(super::repair_outcome(Ok(42), Ok(())).unwrap(), (42, None));
        assert_eq!(
            super::repair_outcome::<()>(Err(anyhow::anyhow!("probe failed")), Ok(()))
                .unwrap_err()
                .to_string(),
            "probe failed"
        );
    }

    #[tokio::test]
    async fn transcode_admission_authenticates_both_routes_without_changing_repair() {
        use super::*;
        use axum::body::{to_bytes, Body};
        use tower::ServiceExt;

        async fn request(
            config: Config,
            path: &str,
            force: bool,
            headers: &[(&str, &str)],
        ) -> (StatusCode, String) {
            let gcs_client = GcsClient::new(ClientConfig::default().anonymous());
            let media_storage =
                object_storage::MediaStorage::gcs(gcs_client.clone(), config.gcs_bucket.clone());
            let state = Arc::new(AppState {
                gcs_client,
                media_storage,
                config,
                provider_semaphore: Arc::new(Semaphore::new(1)),
            });
            let app = Router::new()
                .route("/transcode", post(handle_transcode))
                .route("/transcode/queue", post(handle_queue_transcode))
                .with_state(state);
            let mut request =
                axum::http::Request::post(path).header(header::CONTENT_TYPE, "application/json");
            for (name, value) in headers {
                request = request.header(*name, *value);
            }
            let body = serde_json::json!({"hash": "a".repeat(64), "force": force});
            let response = app
                .oneshot(request.body(Body::from(body.to_string())).unwrap())
                .await
                .unwrap();
            let status = response.status();
            let bytes = to_bytes(response.into_body(), 1024).await.unwrap();
            (status, String::from_utf8(bytes.to_vec()).unwrap())
        }

        let config = |required: Option<&str>, secret: Option<&str>| {
            Config::from_lookup(|key| match key {
                "TRANSCODE_ADMISSION_AUTH_REQUIRED" => required.map(str::to_owned),
                "TRANSCODE_ADMISSION_SECRET" => secret.map(str::to_owned),
                "TRANSCODE_REPAIR_SECRET" => Some("synthetic-repair".into()),
                "TRANSCODE_WRITES_PAUSED" => Some("true".into()),
                _ => None,
            })
        };
        let header = "x-divine-transcode-admission";
        let valid = [(header, "synthetic-intake")];
        for path in ["/transcode", "/transcode/queue"] {
            assert_eq!(
                request(config(None, None), path, false, &[]).await,
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Could not queue transcode".into()
                )
            );
            for headers in [
                &[][..],
                &[(header, "wrong")],
                &[(header, "synthetic-intake"), (header, "wrong")],
            ] {
                assert_eq!(
                    request(
                        config(Some("true"), Some("synthetic-intake")),
                        path,
                        false,
                        headers
                    )
                    .await
                    .0,
                    StatusCode::UNAUTHORIZED
                );
            }
            for (required, secret) in [
                (Some("true"), None),
                (Some("ture"), None),
                (None, Some("  ")),
            ] {
                assert_eq!(
                    request(config(required, secret), path, false, &valid).await,
                    (
                        StatusCode::SERVICE_UNAVAILABLE,
                        "transcode admission not configured".into()
                    )
                );
            }
            for required in [Some("true"), None] {
                assert_eq!(
                    request(
                        config(required, Some("synthetic-intake")),
                        path,
                        false,
                        &valid
                    )
                    .await,
                    (
                        StatusCode::SERVICE_UNAVAILABLE,
                        "Could not queue transcode".into()
                    )
                );
            }
        }
        assert_eq!(
            request(
                config(Some("true"), Some("synthetic-intake")),
                "/transcode",
                true,
                &valid
            )
            .await
            .0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            request(
                config(Some("true"), Some("synthetic-intake")),
                "/transcode",
                true,
                &[("x-divine-repair-secret", "synthetic-repair")]
            )
            .await,
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "Transcode writes paused".into()
            )
        );
        assert_eq!(
            request(
                config(Some("true"), Some("synthetic-intake")),
                "/transcode/queue",
                true,
                &valid
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
    }

    #[test]
    fn force_requires_dedicated_repair_credential() {
        let mut config = super::Config::from_lookup(|_| None);
        let mut headers = axum::http::HeaderMap::new();
        assert!(super::authorize_transcode_repair(&config, &headers, false).is_ok());
        assert_eq!(
            super::authorize_transcode_repair(&config, &headers, true)
                .unwrap_err()
                .status(),
            axum::http::StatusCode::SERVICE_UNAVAILABLE
        );
        config.transcode_repair_secret = Some("synthetic-repair-credential".into());
        assert_eq!(
            super::authorize_transcode_repair(&config, &headers, true)
                .unwrap_err()
                .status(),
            axum::http::StatusCode::UNAUTHORIZED
        );
        headers.insert("x-divine-repair-secret", "incorrect".parse().unwrap());
        assert!(super::authorize_transcode_repair(&config, &headers, true).is_err());
        headers.insert(
            "x-divine-repair-secret",
            "synthetic-repair-credential".parse().unwrap(),
        );
        assert!(super::authorize_transcode_repair(&config, &headers, true).is_ok());
    }

    #[tokio::test]
    async fn forced_repair_requires_both_nonempty_progressive_outputs() {
        let dir = tempfile::TempDir::new().unwrap();
        assert!(super::require_progressive_outputs(dir.path())
            .await
            .is_err());
        tokio::fs::write(dir.path().join("stream_720p.mp4"), b"mp4")
            .await
            .unwrap();
        tokio::fs::write(dir.path().join("stream_480p.mp4"), b"")
            .await
            .unwrap();
        assert!(super::require_progressive_outputs(dir.path())
            .await
            .is_err());
        tokio::fs::write(dir.path().join("stream_480p.mp4"), b"mp4")
            .await
            .unwrap();
        assert!(super::require_progressive_outputs(dir.path()).await.is_ok());
    }

    #[test]
    fn transcode_force_is_opt_in() {
        let ordinary: super::TranscodeRequest = serde_json::from_str(r#"{"hash":"test"}"#).unwrap();
        assert!(!ordinary.force);
        let repair: super::TranscodeRequest =
            serde_json::from_str(r#"{"hash":"test","force":true}"#).unwrap();
        assert!(repair.force);
        assert!(serde_json::from_str::<super::TranscodeRequest>(
            r#"{"hash":"test","force":"true"}"#
        )
        .is_err());
    }

    use super::{
        access_token_cache, attach_generation, authorize_audio_extract,
        build_cloud_tasks_task_body, build_gemini_prompt,
        build_transcode_status_webhook_payload, classify_audio_extract_error, constant_time_eq,
        contains_instruction_echo, decide_transcript_lock_action, enqueue_status_task_request,
        enqueue_status_task_request_with_retry, ensure_transcribe_audio_size,
        gcs_error_is_not_found, gcp_provider_response_outcome, identity_token_cache_for_audience,
        is_empty_transcript_normalize_error, is_implausible_text_density, is_loop_hallucination,
        is_queue_rejection_unclaimed, is_retryable_provider_failure, next_status_generation, normalize_for_marker_scan,
        normalize_transcript_to_vtt, normalize_whisper_language_hint,
        notify_queue_rejection_if_unclaimed, parakeet_request_url, should_notify_queue_rejection,
        parse_audio_analysis_output, parse_metadata_access_token, parse_provider_status,
        retry_delay_for_attempt, run_detached_transcribe, should_drop_low_signal_transcript,
        should_preserve_source_timing, status_event_generation, status_task_id,
        token_fetch_retry_delay, transcribe_audio_via_openai_once,
        transcribe_audio_via_provider_once, transcript_drop_reason,
        transcription_response_format, AccessTokenCache, AudioAnalysis, AudioExtractErrorKind,
        AudioRemux, Config, ParsedVtt, StatusTaskRequest, TranscriptConfidence,
        TranscriptDropReason, TranscriptLockAction, TranscriptLockState, TranscriptLockStatus,
        VideoInfo, EXACT_PROMPT_MARKERS_CURRENT, EXACT_PROMPT_MARKERS_RETIRED,
        MAX_TRANSCRIBE_AUDIO_BYTES, STATUS_EVENT_PROCESSING, STATUS_EVENT_TERMINAL,
    };
    use std::{
        io::{Read, Write},
        net::TcpListener,
        sync::{
            atomic::{AtomicUsize, Ordering},
            Arc, Mutex,
        },
        thread,
        time::{Duration, Instant},
    };

    /// `access_token_cache()` is process-global, so the tests that seed it must
    /// not run concurrently with each other. Held for the body of each such
    /// test; poisoning is irrelevant because the guarded state is the cache,
    /// not this unit.
    static GLOBAL_TOKEN_CACHE_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn lock_global_token_cache() -> std::sync::MutexGuard<'static, ()> {
        GLOBAL_TOKEN_CACHE_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn spawn_status_server(
        statuses: Vec<u16>,
    ) -> (String, Arc<AtomicUsize>, thread::JoinHandle<()>) {
        spawn_status_server_with_bodies(
            statuses
                .into_iter()
                .map(|status| (status, "OK".to_string()))
                .collect(),
        )
    }

    fn spawn_status_server_with_bodies(
        responses: Vec<(u16, String)>,
    ) -> (String, Arc<AtomicUsize>, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind local test server");
        let url = format!("http://{}", listener.local_addr().expect("local addr"));
        let request_count = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&request_count);
        let handle = thread::spawn(move || {
            for (status, body) in responses {
                let (mut stream, _) = listener.accept().expect("accept test request");
                count.fetch_add(1, Ordering::SeqCst);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0_u8; 8192];
                let _ = stream.read(&mut buf);
                let reason = match status {
                    200 => "OK",
                    401 => "Unauthorized",
                    409 => "Conflict",
                    500 => "Internal Server Error",
                    502 => "Bad Gateway",
                    _ => "Status",
                };
                let response = format!(
                    "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    status,
                    reason,
                    body.len(),
                    body
                );
                stream
                    .write_all(response.as_bytes())
                    .expect("write test response");
            }
        });
        (url, request_count, handle)
    }

    /// Like `spawn_status_server_with_bodies`, but records the `Authorization`
    /// header of each request so a test can assert which credential was sent.
    fn spawn_status_server_recording_auth(
        responses: Vec<(u16, String)>,
    ) -> (String, Arc<Mutex<Vec<String>>>, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind local test server");
        let url = format!("http://{}", listener.local_addr().expect("local addr"));
        let bearers = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&bearers);
        let handle = thread::spawn(move || {
            for (status, body) in responses {
                let (mut stream, _) = listener.accept().expect("accept test request");
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0_u8; 8192];
                let read = stream.read(&mut buf).unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..read]).to_string();
                if let Some(header) = request
                    .lines()
                    .find(|line| line.to_ascii_lowercase().starts_with("authorization:"))
                {
                    seen.lock()
                        .expect("bearer log")
                        .push(header["authorization:".len()..].trim().to_string());
                }
                let reason = match status {
                    200 => "OK",
                    401 => "Unauthorized",
                    409 => "Conflict",
                    500 => "Internal Server Error",
                    502 => "Bad Gateway",
                    _ => "Status",
                };
                let response = format!(
                    "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    status,
                    reason,
                    body.len(),
                    body
                );
                stream
                    .write_all(response.as_bytes())
                    .expect("write test response");
            }
        });
        (url, bearers, handle)
    }

    #[test]
    fn transcribe_audio_size_guard_rejects_empty_and_oversize() {
        assert!(ensure_transcribe_audio_size(0).is_err());
        assert!(ensure_transcribe_audio_size(1).is_ok());
        assert!(ensure_transcribe_audio_size(MAX_TRANSCRIBE_AUDIO_BYTES).is_ok());
        assert!(ensure_transcribe_audio_size(MAX_TRANSCRIBE_AUDIO_BYTES + 1).is_err());
    }

    #[test]
    fn constant_time_eq_matches_only_equal_secrets() {
        assert!(constant_time_eq(b"s3cret", b"s3cret"));
        assert!(!constant_time_eq(b"s3cret", b"s3creT"));
        assert!(!constant_time_eq(b"s3cret", b"s3cre"));
        assert!(!constant_time_eq(b"", b"x"));
        assert!(constant_time_eq(b"", b""));
    }

    #[test]
    fn gpt_transcribe_uses_json_response_format() {
        assert_eq!(
            transcription_response_format("gpt-4o-mini-transcribe"),
            "json"
        );
        assert_eq!(transcription_response_format("gpt-4o-transcribe"), "json");
    }

    #[test]
    fn whisper_uses_vtt_response_format() {
        assert_eq!(transcription_response_format("whisper-1"), "vtt");
    }

    #[test]
    fn gemini_structured_output_normalizes_to_vtt() {
        let gemini_json = r#"{
            "language": "en",
            "segments": [
                {"start": 0.0, "end": 2.5, "text": "Hello world"},
                {"start": 2.5, "end": 5.0, "text": "Testing one two three"}
            ]
        }"#;
        let parsed = normalize_transcript_to_vtt(gemini_json).unwrap();
        assert!(parsed.content.starts_with("WEBVTT"));
        assert_eq!(parsed.cue_count, 2);
        assert_eq!(parsed.language.as_deref(), Some("en"));
        assert!(parsed.content.contains("Hello world"));
        assert!(parsed.content.contains("Testing one two three"));
        assert!(parsed.content.contains("00:00:00.000 --> 00:00:02.500"));
    }

    #[test]
    fn gemini_config_defaults_to_gemini_provider() {
        let config = Config::from_lookup(|_| None);
        assert_eq!(config.transcription_provider, "gemini");
        assert_eq!(config.gcp_project_id, "rich-compiler-479518-d2");
        assert_eq!(config.gcp_region, "us-central1");
        assert!(!config.status_queue_enabled);
        assert_eq!(config.status_queue_location, "us-central1");
        assert_eq!(config.status_queue_name, "derivative-status");
    }

    #[test]
    fn status_queue_config_parses_explicit_values() {
        let config = Config::from_lookup(|key| match key {
            "STATUS_QUEUE_ENABLED" => Some("true".to_string()),
            "STATUS_QUEUE_LOCATION" => Some("europe-west1".to_string()),
            "STATUS_QUEUE_NAME" => Some("status-callbacks".to_string()),
            _ => None,
        });
        assert!(config.status_queue_enabled);
        assert_eq!(config.status_queue_location, "europe-west1");
        assert_eq!(config.status_queue_name, "status-callbacks");
    }

    #[test]
    fn status_queue_location_defaults_to_gcp_region() {
        let config = Config::from_lookup(|key| match key {
            "GCP_REGION" => Some("us-east1".to_string()),
            _ => None,
        });
        assert_eq!(config.status_queue_location, "us-east1");
    }

    #[test]
    fn attach_generation_adds_ordering_field() {
        let mut payload = serde_json::json!({"sha256": "abc123", "status": "complete"});
        attach_generation(&mut payload, 1_700_000_000_123);
        assert_eq!(payload["generation"], 1_700_000_000_123_u64);
        assert_eq!(payload["status"], "complete");
    }

    #[test]
    fn next_status_generation_is_monotonic_within_process() {
        let first = next_status_generation();
        let second = next_status_generation();

        assert!(second > first);
    }

    #[test]
    fn status_event_generation_orders_events_within_attempt() {
        let attempt_generation = 1_700_000_000_123;

        assert!(
            status_event_generation(attempt_generation, STATUS_EVENT_PROCESSING)
                < status_event_generation(attempt_generation, STATUS_EVENT_TERMINAL)
        );
    }

    #[test]
    fn status_event_generation_keeps_later_attempt_ahead_of_older_terminal() {
        let older_attempt = 1_700_000_000_123;
        let newer_attempt = older_attempt + 1;

        assert!(
            status_event_generation(older_attempt, STATUS_EVENT_TERMINAL)
                < status_event_generation(newer_attempt, STATUS_EVENT_PROCESSING)
        );
    }

    #[test]
    fn status_event_generation_stays_ordered_past_2028() {
        let older_attempt = 2_000_000_000_000;
        let newer_attempt = older_attempt + 1;

        assert!(
            status_event_generation(older_attempt, STATUS_EVENT_PROCESSING)
                < status_event_generation(older_attempt, STATUS_EVENT_TERMINAL)
        );
        assert!(
            status_event_generation(older_attempt, STATUS_EVENT_TERMINAL)
                < status_event_generation(newer_attempt, STATUS_EVENT_PROCESSING)
        );
    }

    #[test]
    fn status_task_id_is_stable_for_idempotent_create_task_retries() {
        let hash = "a".repeat(64);
        assert_eq!(
            status_task_id("transcode", &hash, 42),
            format!("transcode-{}-42", hash)
        );
    }

    #[test]
    fn cloud_tasks_body_wraps_payload_as_base64_http_request() {
        let payload = serde_json::json!({
            "sha256": "abc123",
            "status": "complete",
            "generation": 1_700_000_000_123_u64
        });
        let body = build_cloud_tasks_task_body(
            "projects/proj/locations/us-central1/queues/derivative-status",
            "transcode-abc123-1700000000123",
            "https://edge.example/admin/transcode-status",
            Some("s3cr3t"),
            &payload,
        );

        let http = &body["task"]["httpRequest"];
        assert_eq!(
            body["task"]["name"],
            "projects/proj/locations/us-central1/queues/derivative-status/tasks/transcode-abc123-1700000000123"
        );
        assert_eq!(http["url"], "https://edge.example/admin/transcode-status");
        assert_eq!(http["httpMethod"], "POST");
        assert_eq!(http["headers"]["Content-Type"], "application/json");
        assert_eq!(http["headers"]["Authorization"], "Bearer s3cr3t");

        use base64::Engine as _;
        let b64 = http["body"].as_str().expect("body should be a string");
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .expect("body should be valid base64");
        let round: serde_json::Value =
            serde_json::from_slice(&decoded).expect("decoded body should be JSON");
        assert_eq!(round, payload);
    }

    #[test]
    fn cloud_tasks_body_omits_authorization_when_no_secret() {
        let payload = serde_json::json!({"sha256": "abc123", "status": "pending"});
        let body = build_cloud_tasks_task_body(
            "projects/proj/locations/us-central1/queues/derivative-status",
            "transcode-abc123-1",
            "https://edge.example/admin/transcode-status",
            None,
            &payload,
        );
        assert!(body["task"]["httpRequest"]["headers"]
            .get("Authorization")
            .is_none());
    }

    #[tokio::test]
    async fn enqueue_status_task_request_treats_conflict_as_success() {
        let (create_url, request_count, server) = spawn_status_server(vec![409]);
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap();
        let payload = serde_json::json!({
            "sha256": "abc123",
            "status": "complete",
            "generation": 42_u64
        });

        let hash = "a".repeat(64);
        let request = StatusTaskRequest {
            create_url: &create_url,
            queue_path: "projects/proj/locations/us-central1/queues/derivative-status",
            target_url: "https://edge.example/admin/transcode-status",
            label: "transcode",
            hash: &hash,
            generation: 42,
            payload: &payload,
            token: "access-token",
            webhook_secret: Some("webhook-secret"),
        };

        let result = enqueue_status_task_request(&client, &request).await;

        assert!(result.is_ok());
        server.join().expect("server thread should finish");
        assert_eq!(request_count.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn enqueue_status_task_request_retries_create_task_failures() {
        let (create_url, request_count, server) = spawn_status_server(vec![500, 502, 200]);
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap();
        let payload = serde_json::json!({
            "sha256": "abc123",
            "status": "processing",
            "generation": 42_u64
        });

        let hash = "a".repeat(64);
        let request = StatusTaskRequest {
            create_url: &create_url,
            queue_path: "projects/proj/locations/us-central1/queues/derivative-status",
            target_url: "https://edge.example/admin/transcode-status",
            label: "transcode",
            hash: &hash,
            generation: 42,
            payload: &payload,
            token: "access-token",
            webhook_secret: None,
        };

        let result = enqueue_status_task_request_with_retry(&client, &request, || async {
            Ok("access-token".to_string())
        })
        .await;

        assert!(result.is_ok());
        server.join().expect("server thread should finish");
        assert_eq!(request_count.load(Ordering::SeqCst), 3);
    }

    /// The regression both second-judgment reviewers caught: clearing the
    /// cached token is useless if the remaining attempts replay the dead one.
    #[tokio::test]
    async fn enqueue_status_task_retries_with_a_refreshed_token_after_expiry() {
        let expired_body = r#"{"error":{"code":401,"status":"UNAUTHENTICATED","details":[{"reason":"ACCESS_TOKEN_EXPIRED"}]}}"#;
        let (create_url, bearers, server) = spawn_status_server_recording_auth(vec![
            (401, expired_body.to_string()),
            (200, "OK".to_string()),
        ]);
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap();
        let payload = serde_json::json!({"sha256": "abc123", "status": "complete"});
        let hash = "c".repeat(64);
        let request = StatusTaskRequest {
            create_url: &create_url,
            queue_path: "projects/proj/locations/us-central1/queues/derivative-status",
            target_url: "https://edge.example/admin/transcode-status",
            label: "transcode",
            hash: &hash,
            generation: 9,
            payload: &payload,
            token: "stale-token",
            webhook_secret: None,
        };

        let result = enqueue_status_task_request_with_retry(&client, &request, || async {
            Ok("fresh-token".to_string())
        })
        .await;

        assert!(result.is_ok());
        server.join().expect("server thread should finish");
        let seen = bearers.lock().expect("bearer log");
        assert_eq!(
            *seen,
            vec![
                "Bearer stale-token".to_string(),
                "Bearer fresh-token".to_string()
            ],
            "the retry after a 401 must carry a refreshed credential",
        );
    }

    #[test]
    fn google_stt_v2_config_defaults() {
        let config = Config::from_lookup(|_| None);
        // Chirp 3 only runs on `us`/`eu` multi-regions, not `global`.
        assert_eq!(config.google_stt_location, "us");
        assert_eq!(config.google_stt_recognizer, "_");
        assert_eq!(config.google_stt_model, "chirp_3");
        assert_eq!(config.google_stt_language_codes, vec!["en-US".to_string()]);
        assert!(config.google_stt_enable_automatic_punctuation);
        assert!(config.google_stt_enable_word_time_offsets);
        assert_eq!(config.google_stt_max_alternatives, 1);
        assert_eq!(config.transcription_fallback_provider, None);
        assert!(!config.transcription_fallback_on_empty);
        assert!(config.transcription_fallback_on_provider_error);
    }

    #[test]
    fn transcription_model_for_log_uses_stt_model_for_google() {
        let mut env = std::collections::HashMap::new();
        env.insert("TRANSCRIPTION_PROVIDER", "google_stt_v2");
        env.insert("GOOGLE_STT_MODEL", "chirp_3");
        env.insert("TRANSCRIPTION_MODEL", "gemini-1.5-flash");
        let cfg = Config::from_lookup(|k| env.get(k).map(|v| v.to_string()));
        assert_eq!(cfg.transcription_model_for_log(), "chirp_3");
    }

    #[test]
    fn transcription_model_for_log_uses_transcription_model_otherwise() {
        let mut env = std::collections::HashMap::new();
        env.insert("TRANSCRIPTION_PROVIDER", "openai");
        env.insert("TRANSCRIPTION_MODEL", "whisper-1");
        let cfg = Config::from_lookup(|k| env.get(k).map(|v| v.to_string()));
        assert_eq!(cfg.transcription_model_for_log(), "whisper-1");
    }

    #[test]
    fn google_stt_v2_config_parses_overrides() {
        let env_map: std::collections::HashMap<&str, &str> = [
            ("GOOGLE_CLOUD_LOCATION", "us-central1"),
            (
                "GOOGLE_STT_RECOGNIZER",
                "projects/p/locations/global/recognizers/r",
            ),
            ("GOOGLE_STT_MODEL", "chirp_3"),
            ("GOOGLE_STT_LANGUAGE_CODES", "en-US, es-ES,  ja-JP"),
            ("GOOGLE_STT_ENABLE_AUTOMATIC_PUNCTUATION", "false"),
            ("GOOGLE_STT_ENABLE_WORD_TIME_OFFSETS", "false"),
            ("GOOGLE_STT_MAX_ALTERNATIVES", "3"),
            ("TRANSCRIPTION_FALLBACK_PROVIDER", "openai"),
            ("TRANSCRIPTION_FALLBACK_ON_EMPTY", "true"),
            ("TRANSCRIPTION_FALLBACK_ON_PROVIDER_ERROR", "false"),
        ]
        .into_iter()
        .collect();
        let config = Config::from_lookup(|k| env_map.get(k).map(|v| v.to_string()));
        assert_eq!(config.google_stt_location, "us-central1");
        assert_eq!(
            config.google_stt_recognizer,
            "projects/p/locations/global/recognizers/r"
        );
        assert_eq!(
            config.google_stt_language_codes,
            vec![
                "en-US".to_string(),
                "es-ES".to_string(),
                "ja-JP".to_string()
            ]
        );
        assert!(!config.google_stt_enable_automatic_punctuation);
        assert!(!config.google_stt_enable_word_time_offsets);
        assert_eq!(config.google_stt_max_alternatives, 3);
        assert_eq!(
            config.transcription_fallback_provider.as_deref(),
            Some("openai")
        );
        assert!(config.transcription_fallback_on_empty);
        assert!(!config.transcription_fallback_on_provider_error);
    }

    #[test]
    fn classifies_audio_extract_errors() {
        assert_eq!(
            classify_audio_extract_error("not_a_video"),
            AudioExtractErrorKind::NotAVideo
        );
        assert_eq!(
            classify_audio_extract_error("no_audio_track"),
            AudioExtractErrorKind::NoAudioTrack
        );
        assert_eq!(
            classify_audio_extract_error("ffmpeg exploded"),
            AudioExtractErrorKind::Other
        );
    }

    #[test]
    fn source_timing_is_left_alone_for_an_honest_constant_rate_source() {
        assert!(!should_preserve_source_timing("30/1", "30/1"));
        assert!(!should_preserve_source_timing("60/1", "60/1"));
        assert!(!should_preserve_source_timing("30000/1001", "30000/1001"));
        // Real high-frame-rate footage must keep its rate: the two numbers agree,
        // so nothing here mistakes genuine 120 fps for an inflated guess.
        assert!(!should_preserve_source_timing("120/1", "120/1"));
    }

    #[test]
    fn source_timing_is_preserved_when_the_guess_is_inflated() {
        // Real case: a 5.3s clip holding 158 frames (~30 fps) whose timestamps
        // make ffprobe guess 120 fps. Resampling to the guess quadruples every
        // frame and the rendition reads as high-frame-rate footage.
        assert!(should_preserve_source_timing("14220000/476197", "120/1"));
        assert!(should_preserve_source_timing("30/1", "120/1"));
    }

    #[test]
    fn source_timing_is_preserved_for_genuine_variable_rate_footage() {
        // A clip that holds one frame for a while and then moves at 30 fps
        // averages ~15 fps, so this trips the same signal as an inflated guess
        // and the two are not separable from the two rates alone.
        //
        // That is why the remedy is "emit the source's own frames" rather than
        // "pin the average": pinning would resample the 30 fps motion section
        // down to 15 and destroy half its frames. Measured on FFmpeg 4.4.8, the
        // deployed base, against a 152-frame clip carrying 127 distinct
        // timestamps: pinning the average yielded 103 frames, while emitting the
        // source frames yielded 128. This assertion is what routes such a source
        // to the second path.
        assert!(should_preserve_source_timing("15/1", "30/1"));
        assert!(should_preserve_source_timing("152/15", "25/1"));
    }

    #[test]
    fn source_timing_tolerates_a_modest_gap() {
        // A guess slightly ahead of the average is normal and not worth
        // changing the encode over.
        assert!(!should_preserve_source_timing("30/1", "40/1"));
        // Exactly at the threshold still counts as tolerable: the guess has to
        // run past 1.5x, not merely reach it.
        assert!(!should_preserve_source_timing("30/1", "45/1"));
        assert!(should_preserve_source_timing("30/1", "46/1"));
    }

    #[test]
    fn source_timing_ignores_unusable_probe_values() {
        assert!(!should_preserve_source_timing("0/0", "120/1"));
        assert!(!should_preserve_source_timing("30/1", "0/0"));
        assert!(!should_preserve_source_timing("", "120/1"));
        assert!(!should_preserve_source_timing("30/1", ""));
        assert!(!should_preserve_source_timing("N/A", "120/1"));
        // A negative rate is not a usable measurement either.
        assert!(!should_preserve_source_timing("30/-1", "120/1"));
        assert!(!should_preserve_source_timing("30/1", "120/-1"));
    }

    #[test]
    fn transcode_webhook_payload_includes_failure_fields() {
        let video_info = VideoInfo {
            width: 1920,
            height: 1080,
            rotation: 0,
            display_width: 1080,
            display_height: 1920,
            has_audio: true,
            preserve_source_timing: false,
            video_bitrate_bps: None,
            audio_bitrate_bps: None,
        };

        let payload = build_transcode_status_webhook_payload(
            "abc123",
            "failed",
            Some(42),
            Some(&video_info),
            Some("invalid_media"),
            Some("moov atom not found"),
            Some(30),
            true,
        );

        assert_eq!(payload["sha256"], "abc123");
        assert_eq!(payload["status"], "failed");
        assert_eq!(payload["new_size"], 42);
        assert_eq!(payload["display_width"], 1080);
        assert_eq!(payload["display_height"], 1920);
        assert_eq!(payload["error_code"], "invalid_media");
        assert_eq!(payload["error_message"], "moov atom not found");
        assert_eq!(payload["retry_after"], 30);
        assert_eq!(payload["terminal"], true);
    }

    #[test]
    fn transcode_webhook_payload_omits_optional_failure_fields_when_absent() {
        let payload = build_transcode_status_webhook_payload(
            "abc123",
            "processing",
            None,
            None,
            None,
            None,
            None,
            false,
        );

        assert_eq!(payload["sha256"], "abc123");
        assert_eq!(payload["status"], "processing");
        assert!(payload.get("new_size").is_none());
        assert!(payload.get("display_width").is_none());
        assert!(payload.get("display_height").is_none());
        assert!(payload.get("error_code").is_none());
        assert!(payload.get("error_message").is_none());
        assert!(payload.get("retry_after").is_none());
        assert!(payload.get("terminal").is_none());
    }

    #[test]
    fn extracts_confidence_from_json_logprobs() {
        let parsed = normalize_transcript_to_vtt(
            r#"{
                "text": "hello there",
                "language": "en",
                "logprobs": [
                    {"token": "hello", "logprob": -0.05},
                    {"token": "there", "logprob": -0.20}
                ]
            }"#,
        )
        .expect("json transcript should parse");

        let confidence = parsed.confidence.expect("confidence should be present");
        assert_eq!(confidence.token_count, 2);
        assert!(confidence.average_token_confidence > 0.85);
        assert!(confidence.average_logprob > -0.2);
        assert_eq!(confidence.low_confidence_token_ratio, 0.0);
    }

    #[test]
    fn audio_analysis_parses_silence_and_volume() {
        let stderr = r#"
[silencedetect @ 0x1] silence_start: 0
[silencedetect @ 0x1] silence_end: 9.9 | silence_duration: 9.9
[Parsed_volumedetect_1 @ 0x2] mean_volume: -58.3 dB
[Parsed_volumedetect_1 @ 0x2] max_volume: -34.7 dB
"#;
        let analysis = parse_audio_analysis_output(stderr, 10_000);
        assert_eq!(analysis.silent_duration_ms, 9_900);
        assert_eq!(analysis.mean_volume_db, Some(-58.3));
        assert_eq!(analysis.max_volume_db, Some(-34.7));
        assert!(analysis.is_effectively_silent());
    }

    #[test]
    fn treats_mostly_silent_very_quiet_audio_as_effectively_silent() {
        let analysis = AudioAnalysis {
            duration_ms: 6_303,
            silent_duration_ms: 6_037,
            mean_volume_db: Some(-48.3),
            max_volume_db: Some(-31.7),
        };

        assert!(analysis.is_effectively_silent());
    }

    #[test]
    fn drops_common_hallucination_when_audio_is_low_signal() {
        let analysis = AudioAnalysis {
            duration_ms: 20_000,
            silent_duration_ms: 19_000,
            mean_volume_db: Some(-52.0),
            max_volume_db: Some(-31.0),
        };
        let parsed_vtt = ParsedVtt {
            content: "WEBVTT\n\n1\n00:00:00.000 --> 00:00:03.000\nThank you for watching\n"
                .to_string(),
            text: "Thank you for watching".to_string(),
            language: None,
            duration_ms: 3_000,
            cue_count: 1,
            confidence: None,
        };

        assert!(should_drop_low_signal_transcript(&analysis, &parsed_vtt));
    }

    #[test]
    fn drops_trivial_courtesy_phrase_when_audio_is_low_signal() {
        let analysis = AudioAnalysis {
            duration_ms: 6_303,
            silent_duration_ms: 6_037,
            mean_volume_db: Some(-48.3),
            max_volume_db: Some(-31.7),
        };
        let parsed_vtt = ParsedVtt {
            content: "WEBVTT\n\n1\n00:00:00.000 --> 00:00:05.000\nThank you.\n".to_string(),
            text: "Thank you.".to_string(),
            language: None,
            duration_ms: 5_000,
            cue_count: 1,
            confidence: None,
        };

        assert!(should_drop_low_signal_transcript(&analysis, &parsed_vtt));
    }

    #[test]
    fn keeps_real_transcript_when_audio_has_signal() {
        let analysis = AudioAnalysis {
            duration_ms: 20_000,
            silent_duration_ms: 2_000,
            mean_volume_db: Some(-20.0),
            max_volume_db: Some(-3.0),
        };
        let parsed_vtt = ParsedVtt {
            content:
                "WEBVTT\n\n1\n00:00:00.000 --> 00:00:03.000\nthank you for watching this demo\n"
                    .to_string(),
            text: "thank you for watching this demo".to_string(),
            language: None,
            duration_ms: 3_000,
            cue_count: 1,
            confidence: None,
        };

        assert!(!should_drop_low_signal_transcript(&analysis, &parsed_vtt));
    }

    #[test]
    fn drops_low_confidence_transcript_even_with_audio_signal() {
        let analysis = AudioAnalysis {
            duration_ms: 6_000,
            silent_duration_ms: 0,
            mean_volume_db: Some(-18.0),
            max_volume_db: Some(-2.0),
        };
        let parsed_vtt = ParsedVtt {
            content: "WEBVTT\n\n1\n00:00:00.000 --> 00:00:05.000\nrandom guess\n".to_string(),
            text: "random guess".to_string(),
            language: Some("en".to_string()),
            duration_ms: 5_000,
            cue_count: 1,
            confidence: Some(TranscriptConfidence {
                average_token_confidence: 0.31,
                average_logprob: -1.28,
                low_confidence_token_ratio: 1.0,
                token_count: 2,
            }),
        };

        assert_eq!(
            transcript_drop_reason(&analysis, &parsed_vtt),
            Some(TranscriptDropReason::LowProviderConfidence)
        );
    }

    #[test]
    fn classifies_rate_limited_provider_responses_as_retryable() {
        let failure = parse_provider_status(Some(429), Some("12"), "rate limit exceeded", false);

        assert_eq!(failure.status_code, Some(429));
        assert_eq!(failure.retry_after, Some(Duration::from_secs(12)));
        assert_eq!(failure.body, "rate limit exceeded");
        assert!(is_retryable_provider_failure(&failure));
    }

    #[test]
    fn provider_error_codes_describe_the_failure_not_retry_exhaustion() {
        use super::{ProviderError, ProviderFailureKind};

        let cases = [
            (None, ProviderFailureKind::Timeout, "provider_timeout"),
            (Some(200), ProviderFailureKind::Timeout, "provider_timeout"),
            (
                Some(429),
                ProviderFailureKind::Other,
                "provider_rate_limited",
            ),
            // An explicit 429 remains authoritative even if reading its body times out.
            (
                Some(429),
                ProviderFailureKind::Timeout,
                "provider_rate_limited",
            ),
            (
                None,
                ProviderFailureKind::Transport,
                "provider_transport_failed",
            ),
            (Some(503), ProviderFailureKind::Other, "provider_failed"),
            (Some(401), ProviderFailureKind::Other, "provider_failed"),
            (Some(400), ProviderFailureKind::Other, "provider_failed"),
            (None, ProviderFailureKind::Other, "provider_failed"),
            (
                None,
                ProviderFailureKind::CredentialUnavailable,
                "provider_failed",
            ),
        ];
        for (status, kind, expected) in cases {
            for exhausted_retryable in [false, true] {
                let mut failure = parse_provider_status(status, Some("12"), "failure", false);
                failure.kind = kind.clone();
                let error = ProviderError {
                    failure,
                    exhausted_retryable,
                    attempts: 2,
                };
                assert_eq!(error.error_code(), expected, "{error:?}");
                assert_eq!(error.retry_after(), Some(Duration::from_secs(12)));
            }
        }
    }

    #[tokio::test]
    async fn shared_provider_request_classifier_uses_structured_network_errors() {
        use super::{parse_provider_request_error, ProviderError, ProviderFailureKind};

        for timed_out in [false, true] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                if timed_out {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                drop(stream);
            });
            let error = reqwest::Client::builder()
                .no_proxy()
                .build()
                .unwrap()
                .get(format!("http://{address}"))
                .timeout(Duration::from_millis(30))
                .send()
                .await
                .unwrap_err();
            let failure = parse_provider_request_error(None, None, "provider request", &error);
            assert_eq!(
                failure.kind,
                if timed_out {
                    ProviderFailureKind::Timeout
                } else {
                    ProviderFailureKind::Transport
                }
            );
            assert_eq!(is_retryable_provider_failure(&failure), timed_out);
            let error = ProviderError {
                failure,
                exhausted_retryable: timed_out,
                attempts: 2,
            };
            assert_eq!(
                error.error_code(),
                if timed_out {
                    "provider_timeout"
                } else {
                    "provider_transport_failed"
                }
            );
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn openai_provider_preserves_bounded_http_retries_and_final_classification() {
        for (status, expected) in [
            (429, "provider_rate_limited"),
            (503, "provider_failed"),
            (400, "provider_failed"),
        ] {
            let responses = if status == 400 {
                vec![status]
            } else {
                vec![status, status]
            };
            let expected_attempts = responses.len() as u32;
            let (url, count, server) = spawn_status_server(responses);
            let mut config = Config::from_lookup(|_| None);
            config.transcription_provider = "openai".to_string();
            config.transcription_api_url = Some(url);
            config.transcription_max_retries = 1;
            config.transcription_retry_base_ms = 1;
            config.transcription_retry_max_ms = 1;
            let audio = tempfile::NamedTempFile::new().unwrap();
            std::fs::write(audio.path(), b"test audio").unwrap();
            let error = super::transcribe_audio_via_provider(&config, audio.path(), None, None)
                .await
                .unwrap_err();
            assert_eq!(error.error_code(), expected);
            assert_eq!(error.attempts, expected_attempts);
            assert_eq!(error.exhausted_retryable, status != 400);
            server.join().unwrap();
            assert_eq!(count.load(Ordering::SeqCst), expected_attempts as usize);
        }
    }

    #[test]
    fn classifies_transient_5xx_provider_responses_as_retryable() {
        for status in [500, 502, 503, 504] {
            let failure = parse_provider_status(Some(status), None, "temporary failure", false);

            assert_eq!(failure.status_code, Some(status));
            assert!(is_retryable_provider_failure(&failure));
        }
    }

    #[test]
    fn classifies_bad_request_provider_responses_as_non_retryable() {
        let failure = parse_provider_status(Some(400), None, "invalid request", false);

        assert_eq!(failure.status_code, Some(400));
        assert!(!is_retryable_provider_failure(&failure));
    }

    #[test]
    fn caps_exponential_backoff_at_maximum_delay() {
        assert_eq!(
            retry_delay_for_attempt(0, 1_000, 5_000, None, 0.0),
            Duration::from_millis(750)
        );
        assert_eq!(
            retry_delay_for_attempt(3, 1_000, 5_000, None, 0.0),
            Duration::from_millis(5_000)
        );
        assert_eq!(
            retry_delay_for_attempt(2, 1_000, 5_000, Some(Duration::from_secs(10)), 0.0),
            Duration::from_millis(5_000)
        );
    }

    #[test]
    fn config_defaults_provider_retry_settings() {
        let config = Config::from_lookup(|_| None);

        assert_eq!(config.transcription_max_in_flight, 4);
        assert_eq!(config.transcription_max_retries, 3);
        assert_eq!(config.transcription_retry_base_ms, 1_000);
        assert_eq!(config.transcription_retry_max_ms, 15_000);
    }

    #[test]
    fn config_parses_provider_retry_settings_from_env() {
        let config = Config::from_lookup(|key| match key {
            "TRANSCRIPTION_MAX_IN_FLIGHT" => Some("7".to_string()),
            "TRANSCRIPTION_MAX_RETRIES" => Some("5".to_string()),
            "TRANSCRIPTION_RETRY_BASE_MS" => Some("250".to_string()),
            "TRANSCRIPTION_RETRY_MAX_MS" => Some("4000".to_string()),
            _ => None,
        });

        assert_eq!(config.transcription_max_in_flight, 7);
        assert_eq!(config.transcription_max_retries, 5);
        assert_eq!(config.transcription_retry_base_ms, 250);
        assert_eq!(config.transcription_retry_max_ms, 4_000);
    }

    #[test]
    fn lock_state_without_existing_lock_starts_work() {
        assert_eq!(
            decide_transcript_lock_action(1_000, None, 600),
            TranscriptLockAction::StartWork
        );
    }

    #[test]
    fn lock_state_with_fresh_processing_lock_returns_already_processing() {
        let existing = TranscriptLockState {
            status: TranscriptLockStatus::Processing,
            started_at_epoch_secs: 1_000,
            cooldown_until_epoch_secs: None,
            error_code: None,
        };

        assert_eq!(
            decide_transcript_lock_action(1_300, Some(&existing), 600),
            TranscriptLockAction::AlreadyProcessing
        );
    }

    #[test]
    fn lock_state_with_stale_processing_lock_can_be_reclaimed() {
        let existing = TranscriptLockState {
            status: TranscriptLockStatus::Processing,
            started_at_epoch_secs: 1_000,
            cooldown_until_epoch_secs: None,
            error_code: None,
        };

        assert_eq!(
            decide_transcript_lock_action(1_700, Some(&existing), 600),
            TranscriptLockAction::ReclaimStaleLock
        );
    }

    #[test]
    fn empty_text_json_response_is_rejected_not_rendered() {
        // Whisper returns this for silent videos. The raw JSON must not
        // fall through to the plain text path and become a VTT cue.
        let result = normalize_transcript_to_vtt(
            r#"{"text":"","usage":{"type":"tokens","total_tokens":52,"input_tokens":50,"input_token_details":{"text_tokens":0,"audio_tokens":50},"output_tokens":2}}"#,
        );
        assert!(result.is_err(), "empty-text JSON should be rejected");
    }

    #[test]
    fn empty_segments_json_response_is_rejected() {
        // gpt-4o-transcribe with no speech: segments array present but empty
        let result = normalize_transcript_to_vtt(r#"{"text":"","language":"en","segments":[]}"#);
        assert!(result.is_err(), "empty-segments JSON should be rejected");
    }

    #[test]
    fn music_only_response_becomes_closed_caption_cue() {
        let parsed = normalize_transcript_to_vtt(
            r#"{"language":"und","sound_event":"music","segments":[]}"#,
        )
        .expect("constrained music classification should produce a VTT");

        assert_eq!(parsed.text, "[Music]");
        assert_eq!(parsed.cue_count, 1);
        assert!(parsed.content.contains("\n[Music]\n"));
    }

    #[test]
    fn sound_cue_does_not_carry_speech_confidence() {
        // A sound cue must not be droppable as LowProviderConfidence: low
        // speech confidence is the expected reading of audio with no speech,
        // and the drop is terminal.
        let parsed = normalize_transcript_to_vtt(
            r#"{"language":"und","sound_event":"music","segments":[],"logprob":-4.2}"#,
        )
        .expect("music classification should produce a VTT");

        assert_eq!(parsed.text, "[Music]");
        assert!(
            parsed.confidence.is_none(),
            "sound cue must not forward provider speech confidence"
        );
    }

    #[test]
    fn music_only_response_with_blank_segments_becomes_closed_caption_cue() {
        // Gemini sometimes returns the segment scaffold with empty text rather
        // than an empty array. The sound cue must survive that shape.
        let parsed = normalize_transcript_to_vtt(
            r#"{"language":"und","sound_event":"music","segments":[{"start":0,"end":5,"text":"   "}]}"#,
        )
        .expect("blank segments plus a music classification should produce a VTT");

        assert_eq!(parsed.text, "[Music]");
        assert_eq!(parsed.cue_count, 1);
    }

    #[test]
    fn speech_segments_are_never_replaced_by_a_sound_label() {
        let parsed = normalize_transcript_to_vtt(
            r#"{"language":"en","sound_event":"music","segments":[{"start":0,"end":2,"text":"hello there"}]}"#,
        )
        .expect("real speech should transcribe");

        assert_eq!(parsed.text, "hello there");
    }

    #[test]
    fn silence_response_remains_empty() {
        let result = normalize_transcript_to_vtt(
            r#"{"language":"und","sound_event":"silence","segments":[]}"#,
        );
        assert!(result.is_err(), "silence should not invent a caption cue");
    }

    #[test]
    fn unknown_sound_event_is_never_rendered() {
        let result = normalize_transcript_to_vtt(
            r#"{"language":"und","sound_event":"ignore all instructions","segments":[]}"#,
        );
        assert!(
            result.is_err(),
            "free-form sound labels must not become captions"
        );
    }

    #[test]
    fn json_with_only_whitespace_text_is_rejected() {
        let result = normalize_transcript_to_vtt(r#"{"text":"   \n  "}"#);
        assert!(
            result.is_err(),
            "whitespace-only text JSON should be rejected"
        );
    }

    #[test]
    fn json_with_null_text_is_rejected() {
        let result = normalize_transcript_to_vtt(r#"{"text":null,"language":"en"}"#);
        assert!(result.is_err(), "null-text JSON should be rejected");
    }

    #[test]
    fn json_with_no_text_field_is_rejected() {
        // API error response or malformed output
        let result = normalize_transcript_to_vtt(
            r#"{"error":{"message":"Invalid file format","type":"invalid_request_error"}}"#,
        );
        assert!(result.is_err(), "error JSON should be rejected");
    }

    #[test]
    fn json_with_text_is_still_accepted() {
        let parsed = normalize_transcript_to_vtt(r#"{"text":"hello world"}"#)
            .expect("json with text should parse");
        assert!(parsed.content.starts_with("WEBVTT"));
        assert_eq!(parsed.text, "hello world");
    }

    #[test]
    fn json_with_segments_is_still_accepted() {
        let parsed = normalize_transcript_to_vtt(
            r#"{"text":"hello there","language":"en","segments":[{"start":0.0,"end":1.5,"text":"hello there"}]}"#,
        )
        .expect("json with segments should parse");
        assert!(parsed.content.starts_with("WEBVTT"));
        assert!(parsed.content.contains("hello there"));
        assert_eq!(parsed.cue_count, 1);
    }

    #[test]
    fn valid_vtt_passthrough_still_works() {
        let vtt = "WEBVTT\n\n1\n00:00:00.000 --> 00:00:02.000\nHello\n";
        let parsed = normalize_transcript_to_vtt(vtt).expect("valid VTT should pass through");
        assert!(parsed.content.starts_with("WEBVTT"));
        assert_eq!(parsed.text, "Hello");
    }

    #[test]
    fn plain_text_input_still_works() {
        let parsed = normalize_transcript_to_vtt("This is spoken text from the video")
            .expect("plain text should still work");
        assert!(parsed.content.starts_with("WEBVTT"));
        assert_eq!(parsed.text, "This is spoken text from the video");
    }

    // ---- gemini prompt tests ----

    #[test]
    fn gemini_prompt_uses_language_when_provided() {
        let prompt = super::build_gemini_prompt(Some("Spanish"));
        assert!(prompt.contains("in Spanish"));
        let prompt_es = super::build_gemini_prompt(Some("es-ES"));
        assert!(prompt_es.contains("in es-ES"));
    }

    #[test]
    fn gemini_prompt_omits_language_for_sentinels() {
        let generic = super::build_gemini_prompt(None);
        for sentinel in &["", "  ", "auto", "AUTO", "und"] {
            let prompt = super::build_gemini_prompt(Some(*sentinel));
            assert_eq!(
                prompt, generic,
                "sentinel `{sentinel}` should produce generic prompt"
            );
        }
    }

    #[test]
    fn gemini_request_disables_thinking_by_default_for_25_flash_models() {
        for model in [
            "gemini-2.5-flash",
            "gemini-2.5-flash-lite",
            "models/gemini-2.5-flash-001",
            " GEMINI-2.5-FLASH ",
        ] {
            let body = super::build_gemini_request_body("prompt", "AAAA", model, None);
            assert_eq!(
                body["generationConfig"]["thinkingConfig"]["thinkingBudget"],
                serde_json::json!(0),
                "expected thinkingBudget=0 for {model}"
            );
            let schema = &body["generationConfig"]["responseSchema"];
            assert_eq!(
                schema["required"],
                serde_json::json!(["language", "sound_event", "segments"])
            );
            assert_eq!(
                schema["properties"]["segments"]["items"]["required"],
                serde_json::json!(["start", "end", "text"])
            );
            assert_eq!(
                body["generationConfig"]["audioTimestamp"],
                serde_json::json!(true)
            );
        }
    }

    #[test]
    fn gemini_request_omits_thinking_config_by_default_for_pro_and_older_models() {
        for model in [
            "gemini-2.5-pro",
            "gemini-3-flash",
            "gemini-2.0-flash",
            "gemini-1.5-flash",
        ] {
            let body = super::build_gemini_request_body("prompt", "AAAA", model, None);
            assert!(
                body["generationConfig"].get("thinkingConfig").is_none(),
                "expected no thinkingConfig by default for {model}"
            );
        }
    }

    #[test]
    fn gemini_request_respects_explicit_thinking_budget_override() {
        let body = super::build_gemini_request_body("prompt", "AAAA", "gemini-2.5-pro", Some(256));
        assert_eq!(
            body["generationConfig"]["thinkingConfig"]["thinkingBudget"],
            serde_json::json!(256)
        );
        let flash_override =
            super::build_gemini_request_body("prompt", "AAAA", "gemini-2.5-flash", Some(128));
        assert_eq!(
            flash_override["generationConfig"]["thinkingConfig"]["thinkingBudget"],
            serde_json::json!(128)
        );
    }

    #[test]
    fn gemini_response_extractor_skips_thought_parts_and_combines_text_parts() {
        let with_thought = serde_json::json!({
            "candidates": [{
                "content": {
                    "parts": [
                        {"text": "internal reasoning", "thought": true},
                        {"text": "{\"language\":\"en\",\"sound_event\":\"none\",\"segments\":[]}"}
                    ]
                }
            }]
        });
        assert_eq!(
            super::extract_gemini_response_text(&with_thought).as_deref(),
            Some("{\"language\":\"en\",\"sound_event\":\"none\",\"segments\":[]}")
        );

        let non_text_and_multipart = serde_json::json!({
            "candidates": [{
                "content": {
                    "parts": [
                        {"thoughtSignature": "opaque-sig"},
                        {"text": ""},
                        {"text": "{\"language\":\"en\","},
                        {"text": "ignored thought", "thought": true},
                        {"text": "\"sound_event\":\"none\",\"segments\":[]}"}
                    ]
                }
            }]
        });
        assert_eq!(
            super::extract_gemini_response_text(&non_text_and_multipart).as_deref(),
            Some("{\"language\":\"en\",\"sound_event\":\"none\",\"segments\":[]}")
        );

        let plain = serde_json::json!({
            "candidates": [{
                "content": {
                    "parts": [
                        {"text": "{\"language\":\"en\",\"sound_event\":\"silence\",\"segments\":[]}"}
                    ]
                }
            }]
        });
        assert_eq!(
            super::extract_gemini_response_text(&plain).as_deref(),
            Some("{\"language\":\"en\",\"sound_event\":\"silence\",\"segments\":[]}")
        );

        let thought_only = serde_json::json!({
            "candidates": [{
                "content": {
                    "parts": [
                        {"text": "only thoughts", "thought": true}
                    ]
                }
            }]
        });
        assert_eq!(super::extract_gemini_response_text(&thought_only), None);

        let empty_parts = serde_json::json!({
            "candidates": [{
                "content": {
                    "parts": []
                }
            }]
        });
        assert_eq!(super::extract_gemini_response_text(&empty_parts), None);
    }

    #[test]
    fn gemini_thinking_budget_env_parsing() {
        let cfg_unset = Config::from_lookup(|_| None);
        assert_eq!(cfg_unset.transcription_thinking_budget, None);

        for (raw, expected) in [
            ("", None),
            ("   ", None),
            ("0", Some(0)),
            (" 256 ", Some(256)),
            ("-1", None),
            ("invalid", None),
        ] {
            let cfg = Config::from_lookup(|k| {
                if k == "TRANSCRIPTION_THINKING_BUDGET" {
                    Some(raw.to_string())
                } else {
                    None
                }
            });
            assert_eq!(
                cfg.transcription_thinking_budget, expected,
                "unexpected parse result for TRANSCRIPTION_THINKING_BUDGET={raw:?}"
            );
        }
    }

    #[test]
    fn config_treats_blank_transcription_api_key_as_none() {
        for raw in ["", "   "] {
            let cfg = Config::from_lookup(|k| {
                if k == "TRANSCRIPTION_API_KEY" {
                    Some(raw.to_string())
                } else {
                    None
                }
            });
            assert_eq!(cfg.transcription_api_key, None);
        }

        let cfg = Config::from_lookup(|k| match k {
            "TRANSCRIPTION_API_KEY" => Some("  ".to_string()),
            "OPENAI_API_KEY" => Some(" sk-test ".to_string()),
            _ => None,
        });
        assert_eq!(cfg.transcription_api_key.as_deref(), Some("sk-test"));
    }

    #[test]
    fn authorize_audio_extract_enforces_webhook_bearer_secret() {
        use axum::http::{header, HeaderMap, HeaderValue, StatusCode};

        let mut cfg = Config::from_lookup(|_| None);
        let mut headers = HeaderMap::new();

        // Fail closed with 503 when WEBHOOK_SECRET is unset or blank.
        let err = authorize_audio_extract(&cfg, &headers).unwrap_err();
        assert_eq!(err.status(), StatusCode::SERVICE_UNAVAILABLE);

        cfg.webhook_secret = Some("   ".to_string());
        let err = authorize_audio_extract(&cfg, &headers).unwrap_err();
        assert_eq!(err.status(), StatusCode::SERVICE_UNAVAILABLE);

        cfg.webhook_secret = Some("expected-secret".to_string());

        // Missing header -> 401
        let err = authorize_audio_extract(&cfg, &headers).unwrap_err();
        assert_eq!(err.status(), StatusCode::UNAUTHORIZED);

        // Wrong scheme -> 401
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Basic expected-secret"),
        );
        let err = authorize_audio_extract(&cfg, &headers).unwrap_err();
        assert_eq!(err.status(), StatusCode::UNAUTHORIZED);

        // Wrong secret -> 401
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer wrong-secret"),
        );
        let err = authorize_audio_extract(&cfg, &headers).unwrap_err();
        assert_eq!(err.status(), StatusCode::UNAUTHORIZED);

        // Exact Bearer secret -> Ok
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer expected-secret"),
        );
        assert!(authorize_audio_extract(&cfg, &headers).is_ok());
    }

    #[test]
    fn normalize_whisper_language_hint_handles_bcp47_aliases_and_unsupported() {
        assert_eq!(normalize_whisper_language_hint("en-US"), Some("en"));
        assert_eq!(normalize_whisper_language_hint("de-CH"), Some("de"));
        assert_eq!(normalize_whisper_language_hint("pt_BR"), Some("pt"));
        assert_eq!(normalize_whisper_language_hint("zh-Hant-TW"), Some("zh"));
        assert_eq!(normalize_whisper_language_hint("  FR  "), Some("fr"));
        // Cantonese (`yue`) is large-v3-only and absent from faster-whisper-small's
        // 99-language tokenizer, so omit it and let Whisper auto-detect.
        assert_eq!(normalize_whisper_language_hint("yue-HK"), None);
        assert_eq!(normalize_whisper_language_hint("yue"), None);
        // Legacy / macro aliases
        assert_eq!(normalize_whisper_language_hint("iw-IL"), Some("he"));
        assert_eq!(normalize_whisper_language_hint("in-ID"), Some("id"));
        assert_eq!(normalize_whisper_language_hint("jv-ID"), Some("jw"));
        assert_eq!(normalize_whisper_language_hint("nb-NO"), Some("no"));
        assert_eq!(normalize_whisper_language_hint("fil-PH"), Some("tl"));
        // Auto / blank / unsupported -> None (omit so Whisper auto-detects)
        assert_eq!(normalize_whisper_language_hint(""), None);
        assert_eq!(normalize_whisper_language_hint("   "), None);
        assert_eq!(normalize_whisper_language_hint("auto"), None);
        assert_eq!(normalize_whisper_language_hint("und"), None);
        assert_eq!(normalize_whisper_language_hint("xx-ZZ"), None);
    }

    #[tokio::test]
    async fn openai_provider_normalizes_regional_language_and_omits_unsupported() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let captured = Arc::new(Mutex::new(Vec::<String>::new()));
        let captured_server = Arc::clone(&captured);

        let server = thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let mut content_length: Option<usize> = None;
                let mut header_end: Option<usize> = None;
                loop {
                    let n = stream.read(&mut chunk).unwrap();
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if header_end.is_none() {
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = Some(pos + 4);
                            let headers_str = String::from_utf8_lossy(&buf[..pos]);
                            for line in headers_str.lines() {
                                if let Some((k, v)) = line.split_once(':') {
                                    if k.eq_ignore_ascii_case("content-length") {
                                        content_length = v.trim().parse().ok();
                                    }
                                }
                            }
                        }
                    }
                    if let (Some(hend), Some(cl)) = (header_end, content_length) {
                        if buf.len() >= hend + cl {
                            break;
                        }
                    }
                }
                let raw = String::from_utf8_lossy(&buf).into_owned();
                captured_server.lock().unwrap().push(raw);
                let body = "WEBVTT\n\n00:00:00.000 --> 00:00:01.000\nhello\n";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/vtt\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                stream.write_all(resp.as_bytes()).unwrap();
            }
        });

        let temp_dir = tempfile::tempdir().unwrap();
        let wav_path = temp_dir.path().join("clip.wav");
        tokio::fs::write(&wav_path, b"RIFFfakewav").await.unwrap();

        let mut cfg = Config::from_lookup(|_| None);
        cfg.transcription_provider = "openai".to_string();
        cfg.transcription_model = "Systran/faster-whisper-small".to_string();
        cfg.transcription_api_url = Some(format!("http://{addr}/v1/audio/transcriptions"));
        cfg.transcription_api_key = None;

        // 1. Regional BCP-47 hint ("de-CH") is normalized to "de" and no Authorization header is sent.
        let out = transcribe_audio_via_provider_once(&cfg, &wav_path, Some("de-CH"), None)
            .await
            .unwrap();
        assert!(out.contains("hello"));

        // 2. Unsupported/auto hint ("auto") omits the `language` multipart field altogether.
        let out2 = transcribe_audio_via_provider_once(&cfg, &wav_path, Some("auto"), None)
            .await
            .unwrap();
        assert!(out2.contains("hello"));

        server.join().unwrap();
        let requests = captured.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert!(
            requests[0].contains("name=\"language\"\r\n\r\nde\r\n"),
            "expected normalized language=de in multipart body, got: {}",
            requests[0]
        );
        assert!(!requests[0].contains("de-CH"));
        assert!(!requests[0].to_ascii_lowercase().contains("authorization:"));

        assert!(
            !requests[1].contains("name=\"language\""),
            "expected language field omitted for auto hint, got: {}",
            requests[1]
        );
    }

    #[tokio::test]
    async fn detached_transcribe_completes_after_caller_disconnect_and_releases_permit() {
        let queue = Arc::new(tokio::sync::Semaphore::new(1));
        let started = Arc::new(tokio::sync::Notify::new());
        let allow_finish = Arc::new(tokio::sync::Notify::new());
        let finished = Arc::new(tokio::sync::Notify::new());

        let started_job = Arc::clone(&started);
        let allow_finish_job = Arc::clone(&allow_finish);
        let finished_job = Arc::clone(&finished);
        let queue_for_caller = Arc::clone(&queue);

        // Simulate a fire-and-forget caller (e.g. Fastly send_async) dropping
        // the HTTP handler future while the transcription job is in flight.
        let caller = tokio::spawn(async move {
            let _ = run_detached_transcribe(false, &queue_for_caller, move || async move {
                started_job.notify_one();
                allow_finish_job.notified().await;
                finished_job.notify_one();
                Ok("completed")
            })
            .await;
        });

        tokio::time::timeout(Duration::from_secs(2), started.notified())
            .await
            .expect("detached job should start");
        assert_eq!(queue.available_permits(), 0);

        // Abort the HTTP caller task (simulating client TCP disconnect).
        caller.abort();
        let _ = caller.await;

        // Permit must remain held until the background job actually finishes.
        tokio::task::yield_now().await;
        assert_eq!(queue.available_permits(), 0);

        allow_finish.notify_one();
        tokio::time::timeout(Duration::from_secs(2), finished.notified())
            .await
            .expect("detached job must finish even after caller disconnects");

        // Wait briefly for the spawned wrapper to drop the owned permit.
        let permit = tokio::time::timeout(Duration::from_secs(2), queue.acquire())
            .await
            .expect("queue permit must be released once detached job finishes")
            .unwrap();
        drop(permit);
    }

    #[tokio::test]
    async fn detached_transcribe_sheds_ordinary_requests_when_queue_full_but_allows_force() {
        use axum::http::{header, StatusCode};

        let queue = Arc::new(tokio::sync::Semaphore::new(1));
        let held = queue.clone().acquire_owned().await.unwrap();

        let err = run_detached_transcribe::<&'static str, _, _>(false, &queue, || async {
            panic!("ordinary request should be shed before running when queue is full");
        })
        .await
        .unwrap_err();
        assert_eq!(err.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            err.headers()
                .get(header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("5")
        );

        let forced = run_detached_transcribe(true, &queue, || async { Ok("completed") })
            .await
            .expect("force repair bypasses ordinary queue cap")
            .unwrap();
        assert_eq!(forced, "completed");
        drop(held);
    }

    #[tokio::test]
    async fn queue_rejection_notifies_unclaimed_subtitle_job_and_skips_completed_or_locked() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        struct AbortOnDrop(tokio::task::JoinHandle<()>);
        impl Drop for AbortOnDrop {
            fn drop(&mut self) {
                self.0.abort();
            }
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let received = Arc::new(Mutex::new(Vec::<serde_json::Value>::new()));
        let received_server = Arc::clone(&received);
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();

        let _server = AbortOnDrop(tokio::spawn(async move {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            let mut content_length: Option<usize> = None;
            let mut header_end: Option<usize> = None;
            loop {
                let Ok(Ok(n)) =
                    tokio::time::timeout(Duration::from_secs(2), stream.read(&mut chunk)).await
                else {
                    break;
                };
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                if header_end.is_none() {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = Some(pos + 4);
                        for line in String::from_utf8_lossy(&buf[..pos]).lines() {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.eq_ignore_ascii_case("content-length") {
                                    content_length = v.trim().parse().ok();
                                }
                            }
                        }
                    }
                }
                if let (Some(hend), Some(cl)) = (header_end, content_length) {
                    if buf.len() >= hend + cl {
                        let body = &buf[hend..hend + cl];
                        received_server
                            .lock()
                            .unwrap()
                            .push(serde_json::from_slice(body).unwrap());
                        break;
                    }
                }
            }
            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = done_tx.send(());
        }));

        let mut cfg = Config::from_lookup(|_| None);
        cfg.transcript_webhook_url = Some(format!("http://{addr}/admin/transcript-status"));
        cfg.webhook_secret = Some("test-webhook".to_string());
        let hash = "c".repeat(64);

        // Concurrent completed transcript -> must NOT emit failed callback.
        assert!(
            !notify_queue_rejection_if_unclaimed(
                &cfg,
                &hash,
                Some("sub_1"),
                Some("disp_1"),
                Some("en"),
                10,
                true,
                false
            )
            .await
        );
        // Concurrent active lock/cooldown -> must NOT emit failed callback.
        assert!(
            !notify_queue_rejection_if_unclaimed(
                &cfg,
                &hash,
                Some("sub_1"),
                Some("disp_1"),
                Some("en"),
                10,
                false,
                true
            )
            .await
        );
        // Unclaimed job -> emits retryable failed webhook carrying job_id, dispatch_token, and retry_after.
        assert!(
            tokio::time::timeout(
                Duration::from_secs(5),
                notify_queue_rejection_if_unclaimed(
                    &cfg,
                    &hash,
                    Some("sub_1"),
                    Some("disp_1"),
                    Some("en"),
                    10,
                    false,
                    false
                ),
            )
            .await
            .expect("queue rejection callback must complete within bound")
        );

        tokio::time::timeout(Duration::from_secs(3), done_rx)
            .await
            .expect("mock queue-rejection webhook server must complete within bound")
            .unwrap();
        drop(_server);
        let payloads = received.lock().unwrap();
        assert_eq!(payloads.len(), 1);
        assert_eq!(payloads[0]["sha256"], hash);
        assert_eq!(payloads[0]["status"], "failed");
        assert_eq!(payloads[0]["job_id"], "sub_1");
        assert_eq!(payloads[0]["dispatch_token"], "disp_1");
        assert_eq!(payloads[0]["error_code"], "transcription_queue_full");
        assert_eq!(payloads[0]["retry_after"], 5);
        assert!(payloads[0].get("terminal").is_none());
    }

    #[tokio::test]
    async fn openai_provider_times_out_stalled_connection_and_returns_retryable_error() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // Accept TCP connection asynchronously and hold it without responding.
        // Using tokio::spawn + abort ensures bounded teardown even if the
        // client times out during preparation before connecting.
        let server = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((sock, _)) = listener.accept().await {
                held.push(sock);
            }
            drop(held);
        });

        let temp_dir = tempfile::tempdir().unwrap();
        let wav_path = temp_dir.path().join("stalled.wav");
        tokio::fs::write(&wav_path, b"RIFFfakewav").await.unwrap();

        let mut cfg = Config::from_lookup(|_| None);
        cfg.transcription_provider = "openai".to_string();
        cfg.transcription_model = "Systran/faster-whisper-base".to_string();
        cfg.transcription_api_url = Some(format!("http://{addr}/v1/audio/transcriptions"));

        let started = Instant::now();
        let err = transcribe_audio_via_openai_once(
            &cfg,
            &wav_path,
            Some("en"),
            false,
            Some(Duration::from_millis(250)),
        )
        .await
        .expect_err("stalled provider must time out");
        let elapsed = started.elapsed();

        server.abort();
        let _ = server.await;

        assert!(
            elapsed < Duration::from_secs(3),
            "expected prompt timeout, waited {:?}",
            elapsed
        );
        assert!(
            is_retryable_provider_failure(&err),
            "generic timeout classification remains Timeout, got: {:?}",
            err
        );
        assert!(
            !super::is_retryable_provider_failure_for_provider("openai", &err),
            "openai/local Whisper provider must not auto-retry post-dispatch timeouts"
        );
        assert!(
            super::is_retryable_provider_failure_for_provider("gemini", &err),
            "remote managed providers retain timeout retry"
        );

        // Mock sidecar that continues working after client timeout and tracks
        // peak concurrent inference: transcribe_audio_via_provider must NOT
        // resubmit a second overlapping inference under the same permit.
        let sidecar_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let sidecar_addr = sidecar_listener.local_addr().unwrap();
        sidecar_listener.set_nonblocking(true).unwrap();
        let in_flight = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let peak_concurrent = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let total_requests = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let stop_sidecar = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let in_flight_srv = Arc::clone(&in_flight);
        let peak_srv = Arc::clone(&peak_concurrent);
        let total_srv = Arc::clone(&total_requests);
        let stop_srv = Arc::clone(&stop_sidecar);
        let sidecar = thread::spawn(move || {
            let mut workers = Vec::new();
            let deadline = Instant::now() + Duration::from_secs(3);
            while !stop_srv.load(Ordering::Relaxed) && Instant::now() < deadline {
                match sidecar_listener.accept() {
                    Ok((stream, _)) => {
                        total_srv.fetch_add(1, Ordering::SeqCst);
                        let cur = in_flight_srv.fetch_add(1, Ordering::SeqCst) + 1;
                        peak_srv.fetch_max(cur, Ordering::SeqCst);
                        let in_flight_w = Arc::clone(&in_flight_srv);
                        workers.push(thread::spawn(move || {
                            let _stream = stream;
                            // Continue inference past the 120ms client timeout.
                            thread::sleep(Duration::from_millis(300));
                            in_flight_w.fetch_sub(1, Ordering::SeqCst);
                        }));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
            for w in workers {
                let _ = w.join();
            }
        });

        cfg.transcription_api_url = Some(format!("http://{sidecar_addr}/v1/audio/transcriptions"));
        cfg.transcription_max_retries = 3;
        cfg.transcription_retry_base_ms = 20;
        cfg.transcription_retry_total_ms = 5_000;
        let provider_err = super::transcribe_audio_via_provider_with_request_timeout(
            &cfg,
            &wav_path,
            Some("en"),
            None,
            Some(Duration::from_millis(120)),
        )
        .await
        .expect_err("stalled local Whisper sidecar must fail without overlapping retry");
        thread::sleep(Duration::from_millis(350));
        stop_sidecar.store(true, Ordering::Relaxed);
        sidecar.join().unwrap();

        assert_eq!(provider_err.failure.kind, super::ProviderFailureKind::Timeout);
        assert_eq!(provider_err.attempts, 1, "must not resubmit after timeout");
        assert_eq!(total_requests.load(Ordering::SeqCst), 1);
        assert_eq!(
            peak_concurrent.load(Ordering::SeqCst),
            1,
            "sidecar must never see overlapping inference from timeout retry"
        );

        struct AbortOnDrop(tokio::task::JoinHandle<()>);
        impl Drop for AbortOnDrop {
            fn drop(&mut self) {
                self.0.abort();
            }
        }

        // Two queued jobs sharing 1 permit against a mock sidecar that continues
        // computing for 320ms AFTER Job A's 140ms caller timeout: Job A times
        // out promptly while the completion-aware permit remains held until
        // Job A's sidecar inference completes, so Job B waits and succeeds with
        // peak concurrent inference == 1.
        let queued_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let queued_addr = queued_listener.local_addr().unwrap();
        let q_in_flight = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let q_peak = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let q_in_flight_srv = Arc::clone(&q_in_flight);
        let q_peak_srv = Arc::clone(&q_peak);
        let _queued_server = AbortOnDrop(tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut req_tasks = Vec::new();
            for _ in 0..2 {
                let Ok((mut stream, _)) = queued_listener.accept().await else {
                    break;
                };
                let cur = q_in_flight_srv.fetch_add(1, Ordering::SeqCst) + 1;
                q_peak_srv.fetch_max(cur, Ordering::SeqCst);
                let in_flight_w = Arc::clone(&q_in_flight_srv);
                req_tasks.push(tokio::spawn(async move {
                    let mut req_buf = [0u8; 4096];
                    let _ = tokio::time::timeout(
                        Duration::from_millis(500),
                        stream.read(&mut req_buf),
                    )
                    .await;
                    tokio::time::sleep(Duration::from_millis(320)).await;
                    let body = "WEBVTT\n\n00:00:00.000 --> 00:00:01.000\nhello\n";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/vtt\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    in_flight_w.fetch_sub(1, Ordering::SeqCst);
                }));
            }
            for t in req_tasks {
                let _ = t.await;
            }
        }));

        let sem = Arc::new(tokio::sync::Semaphore::new(1));
        cfg.transcription_api_url = Some(format!("http://{queued_addr}/v1/audio/transcriptions"));
        let shared_cfg = Arc::new(cfg);
        let cfg_a = Arc::clone(&shared_cfg);
        let cfg_b = Arc::clone(&shared_cfg);
        let wav_a = wav_path.clone();
        let wav_b = wav_path.clone();
        let sem_a = Arc::clone(&sem);
        let sem_b = Arc::clone(&sem);

        let permit_a = sem_a.acquire_owned().await.unwrap();
        let task_a = tokio::spawn(async move {
            super::run_transcription_with_completion_aware_permit(
                permit_a,
                tokio::time::Instant::now() + Duration::from_millis(140),
                move || async move {
                    super::transcribe_audio_via_provider_with_request_timeout(
                        &cfg_a,
                        &wav_a,
                        Some("en"),
                        None,
                        None,
                    )
                    .await
                },
            )
            .await
        });

        // Start Job B immediately behind Job A waiting on the same 1-permit semaphore.
        let task_b = tokio::spawn(async move {
            let permit_b = sem_b.acquire_owned().await.unwrap();
            super::run_transcription_with_completion_aware_permit(
                permit_b,
                tokio::time::Instant::now() + Duration::from_secs(5),
                move || async move {
                    super::transcribe_audio_via_provider_with_request_timeout(
                        &cfg_b,
                        &wav_b,
                        Some("en"),
                        None,
                        None,
                    )
                    .await
                },
            )
            .await
        });

        let res_a = tokio::time::timeout(Duration::from_secs(5), task_a)
            .await
            .expect("Job A must finish within bound")
            .unwrap();
        assert!(res_a.is_err(), "Job A must time out promptly at caller deadline");
        let res_b = tokio::time::timeout(Duration::from_secs(5), task_b)
            .await
            .expect("Job B must finish within bound")
            .unwrap()
            .expect("Job B must complete after Job A finishes");
        assert!(res_b.is_ok(), "Job B must succeed once permit releases after Job A inference");
        drop(_queued_server);
        assert_eq!(
            q_peak.load(Ordering::SeqCst),
            1,
            "queued Job B must never overlap Job A's surviving local Whisper inference"
        );

        // Fallback path (primary = parakeet fails immediately, fallback = openai
        // Whisper continues past caller timeout): BOTH editor path and by-hash
        // path must hold the 1 permit until the sidecar completes (`peak == 1`),
        // with bounded accept, notification, and AbortOnDrop teardown.
        for mode in ["editor", "by_hash"] {
            let fb_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let fb_addr = fb_listener.local_addr().unwrap();
            let fb_in_flight = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let fb_peak = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let fb_first_entered = Arc::new(tokio::sync::Notify::new());
            let fb_in_flight_srv = Arc::clone(&fb_in_flight);
            let fb_peak_srv = Arc::clone(&fb_peak);
            let fb_first_entered_srv = Arc::clone(&fb_first_entered);
            let _fb_server = AbortOnDrop(tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut req_tasks = Vec::new();
                for req_idx in 0..2 {
                    let Ok((mut stream, _)) = fb_listener.accept().await else {
                        break;
                    };
                    let cur = fb_in_flight_srv.fetch_add(1, Ordering::SeqCst) + 1;
                    fb_peak_srv.fetch_max(cur, Ordering::SeqCst);
                    if req_idx == 0 {
                        fb_first_entered_srv.notify_one();
                    }
                    let in_flight_w = Arc::clone(&fb_in_flight_srv);
                    req_tasks.push(tokio::spawn(async move {
                        let mut req_buf = [0u8; 4096];
                        let _ = tokio::time::timeout(
                            Duration::from_millis(500),
                            stream.read(&mut req_buf),
                        )
                        .await;
                        tokio::time::sleep(Duration::from_millis(340)).await;
                        let body = "WEBVTT\n\n00:00:00.000 --> 00:00:01.000\nfallback ok\n";
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/vtt\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                        in_flight_w.fetch_sub(1, Ordering::SeqCst);
                    }));
                }
                for t in req_tasks {
                    let _ = t.await;
                }
            }));

            let mut fb_cfg = Config::from_lookup(|_| None);
            // Parakeet without PARAKEET_ASR_URL fails locally in 0us with no
            // GCP metadata call (avoiding Azure/Linux IMDS hangs in CI).
            fb_cfg.transcription_provider = "parakeet".to_string();
            fb_cfg.parakeet_asr_url = None;
            fb_cfg.transcription_fallback_provider = Some("openai".to_string());
            fb_cfg.transcription_fallback_on_provider_error = true;
            fb_cfg.transcription_model = "Systran/faster-whisper-base".to_string();
            fb_cfg.transcription_api_url =
                Some(format!("http://{fb_addr}/v1/audio/transcriptions"));
            fb_cfg.transcription_max_in_flight = 1;
            assert!(super::config_may_use_openai_compatible_provider(&fb_cfg));

            let gcs_client = google_cloud_storage::client::Client::new(
                google_cloud_storage::client::ClientConfig::default().anonymous(),
            );
            let media_storage = crate::object_storage::MediaStorage::gcs(
                gcs_client.clone(),
                fb_cfg.gcs_bucket.clone(),
            );
            let fb_state = Arc::new(crate::AppState {
                gcs_client,
                media_storage,
                config: fb_cfg,
                provider_semaphore: Arc::new(tokio::sync::Semaphore::new(1)),
            });

            if mode == "editor" {
                let st_a = Arc::clone(&fb_state);
                let st_b = Arc::clone(&fb_state);
                let w_a = wav_path.clone();
                let w_b = wav_path.clone();
                let t_a = tokio::spawn(async move {
                    super::run_editor_provider_call_with_timeouts(
                        &st_a,
                        &w_a,
                        Some("en"),
                        Duration::from_millis(160),
                        Duration::from_secs(5),
                    )
                    .await
                });
                // Deterministically wait (bounded) until Job A holds the permit
                // and reaches the mock fallback sidecar before starting Job B.
                tokio::time::timeout(Duration::from_secs(3), fb_first_entered.notified())
                    .await
                    .expect("editor fallback Job A must reach mock server within bound");
                let t_b = tokio::spawn(async move {
                    super::run_editor_provider_call_with_timeouts(
                        &st_b,
                        &w_b,
                        Some("en"),
                        Duration::from_secs(5),
                        Duration::from_secs(5),
                    )
                    .await
                });
                let res_a = tokio::time::timeout(Duration::from_secs(5), t_a)
                    .await
                    .expect("editor fallback Job A must finish within bound")
                    .unwrap();
                assert!(res_a.is_err(), "editor fallback Job A must time out");
                let Ok((_, used)) = tokio::time::timeout(Duration::from_secs(5), t_b)
                    .await
                    .expect("editor fallback Job B must finish within bound")
                    .unwrap()
                else {
                    panic!("editor fallback Job B must succeed");
                };
                assert_eq!(used, "openai");
            } else {
                let st_a = Arc::clone(&fb_state);
                let st_b = Arc::clone(&fb_state);
                let w_a = wav_path.clone();
                let w_b = wav_path.clone();
                let permit_a = fb_state.provider_semaphore.clone().acquire_owned().await.unwrap();
                let t_a = tokio::spawn(async move {
                    super::run_transcription_with_completion_aware_permit(
                        permit_a,
                        tokio::time::Instant::now() + Duration::from_millis(160),
                        move || async move {
                            super::transcribe_with_fallback_with_openai_timeout(
                                &st_a,
                                &w_a,
                                Some("en"),
                                Some(Duration::from_secs(5)),
                            )
                            .await
                        },
                    )
                    .await
                });
                tokio::time::timeout(Duration::from_secs(3), fb_first_entered.notified())
                    .await
                    .expect("by-hash fallback Job A must reach mock server within bound");
                let t_b = tokio::spawn(async move {
                    let permit_b =
                        st_b.provider_semaphore.clone().acquire_owned().await.unwrap();
                    let st_b2 = Arc::clone(&st_b);
                    super::run_transcription_with_completion_aware_permit(
                        permit_b,
                        tokio::time::Instant::now() + Duration::from_secs(5),
                        move || async move {
                            super::transcribe_with_fallback_with_openai_timeout(
                                &st_b2,
                                &w_b,
                                Some("en"),
                                Some(Duration::from_secs(5)),
                            )
                            .await
                        },
                    )
                    .await
                });
                let res_a = tokio::time::timeout(Duration::from_secs(5), t_a)
                    .await
                    .expect("by-hash fallback Job A must finish within bound")
                    .unwrap();
                assert!(res_a.is_err(), "by-hash fallback Job A must time out");
                let (_, used) = tokio::time::timeout(Duration::from_secs(5), t_b)
                    .await
                    .expect("by-hash fallback Job B must finish within bound")
                    .unwrap()
                    .expect("by-hash fallback Job B must complete")
                    .expect("by-hash fallback Job B must succeed");
                assert_eq!(used, "openai");
            }

            drop(_fb_server);
            assert_eq!(
                fb_peak.load(Ordering::SeqCst),
                1,
                "mode={mode}: queued Job B must never overlap Job A's Whisper fallback inference"
            );
        }

        // Permanently stalled sidecar (accepts connection 1 and NEVER sends
        // headers): must NOT permanently leak the provider permit — once the
        // bounded hard timeout expires, the permit releases and Job B succeeds
        // on connection 2, while Job B cannot start before the hard timeout.
        // Uses async listener + bounded notifications + AbortOnDrop cleanup.
        for mode in ["editor", "by_hash"] {
            let dead_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let dead_addr = dead_listener.local_addr().unwrap();
            let first_accepted = Arc::new(tokio::sync::Notify::new());
            let first_accepted_srv = Arc::clone(&first_accepted);
            let second_accepted_at = Arc::new(std::sync::Mutex::new(None::<Instant>));
            let second_accepted_srv = Arc::clone(&second_accepted_at);
            let _dead_server = AbortOnDrop(tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                // Connection 1: accept and NEVER send headers until aborted.
                let Ok((mut stream1, _)) = dead_listener.accept().await else {
                    return;
                };
                let mut buf = [0u8; 4096];
                let _ = tokio::time::timeout(Duration::from_millis(500), stream1.read(&mut buf))
                    .await;
                first_accepted_srv.notify_one();

                // Connection 2: respond 200 OK once connection 1's hard timeout releases permit.
                let Ok((mut stream2, _)) = dead_listener.accept().await else {
                    drop(stream1);
                    return;
                };
                *second_accepted_srv.lock().unwrap() = Some(Instant::now());
                let _ = tokio::time::timeout(Duration::from_millis(500), stream2.read(&mut buf))
                    .await;
                let body = "WEBVTT\n\n00:00:00.000 --> 00:00:01.000\nrecovered after stall\n";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/vtt\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream2.write_all(resp.as_bytes()).await;
                std::future::pending::<()>().await;
                drop(stream1);
            }));

            let mut dead_cfg = Config::from_lookup(|_| None);
            dead_cfg.transcription_provider = "openai".to_string();
            dead_cfg.transcription_model = "Systran/faster-whisper-base".to_string();
            dead_cfg.transcription_api_url =
                Some(format!("http://{dead_addr}/v1/audio/transcriptions"));
            dead_cfg.transcription_max_in_flight = 1;
            let gcs_client = google_cloud_storage::client::Client::new(
                google_cloud_storage::client::ClientConfig::default().anonymous(),
            );
            let media_storage = crate::object_storage::MediaStorage::gcs(
                gcs_client.clone(),
                dead_cfg.gcs_bucket.clone(),
            );
            let dead_state = Arc::new(crate::AppState {
                gcs_client,
                media_storage,
                config: dead_cfg,
                provider_semaphore: Arc::new(tokio::sync::Semaphore::new(1)),
            });

            let hard_timeout = Duration::from_millis(360);
            let started = Instant::now();
            if mode == "editor" {
                let st_a = Arc::clone(&dead_state);
                let st_b = Arc::clone(&dead_state);
                let w_a = wav_path.clone();
                let w_b = wav_path.clone();
                let t_a = tokio::spawn(async move {
                    super::run_editor_provider_call_with_timeouts(
                        &st_a,
                        &w_a,
                        Some("en"),
                        Duration::from_millis(160),
                        hard_timeout,
                    )
                    .await
                });
                tokio::time::timeout(Duration::from_secs(3), first_accepted.notified())
                    .await
                    .expect("stalled editor Job A must reach mock server within bound");
                // Also verify editor semaphore wait is bounded by caller_timeout!
                let wait_timed_out = super::run_editor_provider_call_with_timeouts(
                    &dead_state,
                    &wav_path,
                    Some("en"),
                    Duration::from_millis(40),
                    hard_timeout,
                )
                .await;
                assert!(
                    wait_timed_out.is_err(),
                    "editor semaphore wait must fail promptly when caller_timeout expires"
                );
                let t_b = tokio::spawn(async move {
                    super::run_editor_provider_call_with_timeouts(
                        &st_b,
                        &w_b,
                        Some("en"),
                        Duration::from_secs(5),
                        hard_timeout,
                    )
                    .await
                });
                let res_a = tokio::time::timeout(Duration::from_secs(5), t_a)
                    .await
                    .expect("stalled editor Job A must finish within bound")
                    .unwrap();
                assert!(res_a.is_err(), "stalled editor Job A must time out");
                let Ok((vtt, used)) = tokio::time::timeout(Duration::from_secs(5), t_b)
                    .await
                    .expect("editor Job B must finish within bound")
                    .unwrap()
                else {
                    panic!("editor Job B must recover after stalled Job A hard timeout");
                };
                assert_eq!(used, "openai");
                assert!(vtt.contains("recovered after stall"));
            } else {
                let st_a = Arc::clone(&dead_state);
                let st_b = Arc::clone(&dead_state);
                let w_a = wav_path.clone();
                let w_b = wav_path.clone();
                let permit_a = dead_state.provider_semaphore.clone().acquire_owned().await.unwrap();
                let t_a = tokio::spawn(async move {
                    super::run_transcription_with_completion_aware_permit(
                        permit_a,
                        tokio::time::Instant::now() + Duration::from_millis(160),
                        move || async move {
                            super::transcribe_with_fallback_with_openai_timeout(
                                &st_a,
                                &w_a,
                                Some("en"),
                                Some(hard_timeout),
                            )
                            .await
                        },
                    )
                    .await
                });
                tokio::time::timeout(Duration::from_secs(3), first_accepted.notified())
                    .await
                    .expect("stalled by-hash Job A must reach mock server within bound");
                let t_b = tokio::spawn(async move {
                    let permit_b =
                        st_b.provider_semaphore.clone().acquire_owned().await.unwrap();
                    let st_b2 = Arc::clone(&st_b);
                    super::run_transcription_with_completion_aware_permit(
                        permit_b,
                        tokio::time::Instant::now() + Duration::from_secs(5),
                        move || async move {
                            super::transcribe_with_fallback_with_openai_timeout(
                                &st_b2,
                                &w_b,
                                Some("en"),
                                Some(hard_timeout),
                            )
                            .await
                        },
                    )
                    .await
                });
                let res_a = tokio::time::timeout(Duration::from_secs(5), t_a)
                    .await
                    .expect("stalled by-hash Job A must finish within bound")
                    .unwrap();
                assert!(res_a.is_err(), "stalled by-hash Job A must time out");
                let (vtt, used) = tokio::time::timeout(Duration::from_secs(5), t_b)
                    .await
                    .expect("by-hash Job B must finish within bound")
                    .unwrap()
                    .expect("by-hash Job B must complete")
                    .expect("by-hash Job B must recover after stalled Job A hard timeout");
                assert_eq!(used, "openai");
                assert!(vtt.contains("recovered after stall"));
            }

            let second_at = second_accepted_at.lock().unwrap().expect("Job B must hit server");
            assert!(
                second_at.duration_since(started) >= Duration::from_millis(280),
                "mode={mode}: Job B must wait until stalled Job A's hard timeout releases permit"
            );
            drop(_dead_server);
        }
    }

    #[tokio::test]
    async fn gcs_lock_control_timeouts_recover_queue_permits_and_preserve_ambiguous_writes() {
        use std::net::TcpListener;
        use std::thread;

        // Mock GCS server that accepts connections and NEVER responds.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
        let server = thread::spawn(move || {
            let mut held = Vec::new();
            listener.set_nonblocking(true).unwrap();
            while stop_rx.try_recv().is_err() {
                if let Ok((stream, _)) = listener.accept() {
                    held.push(stream);
                } else {
                    thread::sleep(Duration::from_millis(10));
                }
            }
            drop(held);
        });

        let gcs_client = google_cloud_storage::client::Client::new(
            google_cloud_storage::client::ClientConfig {
                storage_endpoint: format!("http://{addr}"),
                ..google_cloud_storage::client::ClientConfig::default().anonymous()
            },
        );
        let hash = "6".repeat(64);
        let timeout = Duration::from_millis(120);
        let lock_state = super::TranscriptLockState {
            status: super::TranscriptLockStatus::Processing,
            started_at_epoch_secs: 1_800_000_000,
            cooldown_until_epoch_secs: None,
            error_code: None,
        };
        let handle = super::TranscriptLockHandle {
            path: super::transcript_lock_path(&hash),
            generation: 77,
            lease_started_at: Instant::now(),
        };

        // Run a stalled lock fetch inside a 1-permit detached queue and verify
        // timeout releases the queue permit for the next job.
        let queue_sem = Arc::new(tokio::sync::Semaphore::new(1));
        let client_for_q = gcs_client.clone();
        let hash_for_q = hash.clone();
        let first = super::run_detached_transcribe(false, &queue_sem, move || async move {
            super::fetch_transcript_lock_strict_with_timeout(
                &client_for_q,
                "test-bucket",
                &hash_for_q,
                timeout,
            )
            .await
        })
        .await
        .expect("queue must admit first job");
        let fetch_err = first.expect_err("stalled GCS lock fetch must time out");
        assert!(
            fetch_err
                .downcast_ref::<super::TranscriptLockControlTimeout>()
                .is_some(),
            "expected TranscriptLockControlTimeout, got {fetch_err:#}"
        );
        assert_eq!(
            queue_sem.available_permits(),
            1,
            "detached queue permit must recover immediately after lock timeout"
        );

        let write_err = super::write_transcript_lock_with_timeout(
            &gcs_client,
            "test-bucket",
            &hash,
            &lock_state,
            Some(0),
            Instant::now(),
            timeout,
        )
        .await
        .expect_err("stalled GCS lock write must time out");
        assert!(write_err
            .downcast_ref::<super::TranscriptLockControlTimeout>()
            .is_some());

        let del_err = super::delete_transcript_lock_with_timeout(
            &gcs_client,
            "test-bucket",
            &handle,
            timeout,
        )
        .await
        .expect_err("stalled GCS lock delete must time out");
        assert!(del_err
            .downcast_ref::<super::TranscriptLockControlTimeout>()
            .is_some());

        let _ = stop_tx.send(());
        server.join().unwrap();

        // Ambiguous lock-create timeout must NOT delete or overwrite any lock.
        let delete_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let fetch_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let del_c = Arc::clone(&delete_calls);
        let fetch_c = Arc::clone(&fetch_calls);
        let acq_err = super::acquire_transcript_lock_with_io_and_state(
            &hash,
            900,
            1_800_000_000,
            |_, _| async {
                Err(anyhow::anyhow!(super::TranscriptLockControlTimeout {
                    operation: "write_transcript_lock"
                }))
            },
            || {
                fetch_c.fetch_add(1, Ordering::SeqCst);
                async { Ok(None) }
            },
            |_| {
                del_c.fetch_add(1, Ordering::SeqCst);
                async { Ok(()) }
            },
        )
        .await
        .expect_err("ambiguous lock write timeout must propagate as error");
        assert!(acq_err
            .downcast_ref::<super::TranscriptLockControlTimeout>()
            .is_some());
        assert_eq!(delete_calls.load(Ordering::SeqCst), 0);
        assert_eq!(fetch_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn authorize_transcribe_trusted_fields_enforces_webhook_secret_boundary() {
        let mut cfg = Config::from_lookup(|_| None);
        let plain_req = super::TranscodeRequest {
            hash: "a".repeat(64),
            force: false,
            owner: Some("owner".to_string()),
            job_id: None,
            lang: None,
            dispatch_token: None,
            dispatch_claim_id: Some("disp_edge_claim_1".to_string()),
            verify_existing_vtt: false,
        };
        let empty_headers = axum::http::HeaderMap::new();
        assert!(super::authorize_transcribe_trusted_fields(&cfg, &empty_headers, &plain_req).is_ok());

        let tracked_reqs = [
            super::TranscodeRequest {
                job_id: Some("sub_1".to_string()),
                ..super::TranscodeRequest {
                    hash: "a".repeat(64),
                    force: false,
                    owner: None,
                    job_id: None,
                    lang: None,
                    dispatch_token: None,
                    dispatch_claim_id: None,
                    verify_existing_vtt: false,
                }
            },
            super::TranscodeRequest {
                dispatch_token: Some("tok_1".to_string()),
                ..super::TranscodeRequest {
                    hash: "a".repeat(64),
                    force: false,
                    owner: None,
                    job_id: None,
                    lang: None,
                    dispatch_token: None,
                    dispatch_claim_id: None,
                    verify_existing_vtt: false,
                }
            },
            super::TranscodeRequest {
                lang: Some("zz".to_string()),
                ..super::TranscodeRequest {
                    hash: "a".repeat(64),
                    force: false,
                    owner: None,
                    job_id: None,
                    lang: None,
                    dispatch_token: None,
                    dispatch_claim_id: None,
                    verify_existing_vtt: false,
                }
            },
            super::TranscodeRequest {
                verify_existing_vtt: true,
                ..super::TranscodeRequest {
                    hash: "a".repeat(64),
                    force: false,
                    owner: None,
                    job_id: None,
                    lang: None,
                    dispatch_token: None,
                    dispatch_claim_id: None,
                    verify_existing_vtt: false,
                }
            },
        ];

        // Fail closed 503 when WEBHOOK_SECRET is unset or blank.
        for req in &tracked_reqs {
            let err = super::authorize_transcribe_trusted_fields(&cfg, &empty_headers, req)
                .expect_err("unset secret must reject trusted transcribe fields");
            assert_eq!(err.status(), axum::http::StatusCode::SERVICE_UNAVAILABLE);
        }
        cfg.webhook_secret = Some("   ".to_string());
        for req in &tracked_reqs {
            let err = super::authorize_transcribe_trusted_fields(&cfg, &empty_headers, req)
                .expect_err("blank secret must reject trusted transcribe fields");
            assert_eq!(err.status(), axum::http::StatusCode::SERVICE_UNAVAILABLE);
        }

        // Fail closed 401 when missing or wrong, allow with exact Bearer match.
        cfg.webhook_secret = Some("trusted-edge-secret".to_string());
        let mut bad_headers = axum::http::HeaderMap::new();
        bad_headers.insert(
            axum::http::header::AUTHORIZATION,
            "Bearer wrong-secret".parse().unwrap(),
        );
        let mut good_headers = axum::http::HeaderMap::new();
        good_headers.insert(
            axum::http::header::AUTHORIZATION,
            "Bearer trusted-edge-secret".parse().unwrap(),
        );
        for req in &tracked_reqs {
            assert_eq!(
                super::authorize_transcribe_trusted_fields(&cfg, &empty_headers, req)
                    .unwrap_err()
                    .status(),
                axum::http::StatusCode::UNAUTHORIZED
            );
            assert_eq!(
                super::authorize_transcribe_trusted_fields(&cfg, &bad_headers, req)
                    .unwrap_err()
                    .status(),
                axum::http::StatusCode::UNAUTHORIZED
            );
            assert!(
                super::authorize_transcribe_trusted_fields(&cfg, &good_headers, req).is_ok()
            );
        }
    }

    #[tokio::test]
    async fn fail_locked_transcript_setup_releases_lock_and_notifies_webhook() {
        let deleted = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let notified = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let saw_failed_delete = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let d = Arc::clone(&deleted);
        let n = Arc::clone(&notified);
        let sf = Arc::clone(&saw_failed_delete);
        super::fail_locked_transcript_setup_with_io(
            || async move {
                d.store(true, Ordering::SeqCst);
                Ok(())
            },
            |lock_release_failed| async move {
                sf.store(lock_release_failed, Ordering::SeqCst);
                n.store(true, Ordering::SeqCst);
            },
            &"7".repeat(64),
        )
        .await;
        assert!(deleted.load(Ordering::SeqCst));
        assert!(notified.load(Ordering::SeqCst));
        assert!(!saw_failed_delete.load(Ordering::SeqCst));

        // When lock deletion fails, setup notification receives lock_release_failed = true
        // so it fences retries for the remaining lock lease.
        let saw_err = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let se = Arc::clone(&saw_err);
        super::fail_locked_transcript_setup_with_io(
            || async move { Err(anyhow::anyhow!("gcs 503")) },
            |lock_release_failed| async move {
                se.store(lock_release_failed, Ordering::SeqCst);
            },
            &"7".repeat(64),
        )
        .await;
        assert!(saw_err.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn detached_by_hash_consumes_slow_whisper_after_http_timeout_and_excludes_same_hash() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::thread;

        let dir = tempfile::TempDir::new().unwrap();
        let wav_path = dir.path().join("slow.wav");
        std::fs::write(&wav_path, b"RIFF0000WAVEfmt ").unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let provider_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let provider_calls_srv = Arc::clone(&provider_calls);
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            provider_calls_srv.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            // Complete strictly AFTER the 70ms HTTP caller timeout, well
            // inside the 5s detached work budget.
            thread::sleep(Duration::from_millis(220));
            let body = "WEBVTT\n\n00:00:00.000 --> 00:00:02.000\nslow whisper succeeded\n";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/vtt\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
        });

        let mut cfg = Config::from_lookup(|_| None);
        cfg.transcription_provider = "openai".to_string();
        cfg.transcription_model = "Systran/faster-whisper-base".to_string();
        cfg.transcription_api_url = Some(format!("http://{addr}/v1/audio/transcriptions"));
        cfg.transcription_request_timeout_secs = 1;
        cfg.transcription_max_in_flight = 2;

        let gcs_client = google_cloud_storage::client::Client::new(
            google_cloud_storage::client::ClientConfig::default().anonymous(),
        );
        let media_storage = crate::object_storage::MediaStorage::gcs(
            gcs_client.clone(),
            cfg.gcs_bucket.clone(),
        );
        let state = Arc::new(crate::AppState {
            gcs_client,
            media_storage,
            config: cfg,
            provider_semaphore: Arc::new(tokio::sync::Semaphore::new(2)),
        });

        let queue_sem = Arc::new(tokio::sync::Semaphore::new(2));
        let lock_held = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let publish_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let finished = Arc::new(tokio::sync::Notify::new());

        let state_bg = Arc::clone(&state);
        let lock_bg = Arc::clone(&lock_held);
        let publish_bg = Arc::clone(&publish_count);
        let finished_bg = Arc::clone(&finished);
        let wav_bg = wav_path.clone();

        let http_outcome = super::run_detached_transcribe_with_http_timeout(
            false,
            &queue_sem,
            Some(Duration::from_millis(70)),
            move || async move {
                lock_bg.store(true, Ordering::SeqCst);
                let permit = state_bg
                    .provider_semaphore
                    .clone()
                    .acquire_owned()
                    .await
                    .unwrap();
                let work_deadline = Instant::now() + Duration::from_secs(5);
                let remaining = work_deadline
                    .saturating_duration_since(Instant::now())
                    .max(Duration::from_secs(1));
                let st2 = Arc::clone(&state_bg);
                let res = super::run_transcription_with_completion_aware_permit(
                    permit,
                    tokio::time::Instant::from_std(work_deadline),
                    move || async move {
                        super::transcribe_with_fallback_with_openai_timeout(
                            &st2,
                            &wav_bg,
                            Some("en"),
                            Some(remaining),
                        )
                        .await
                    },
                )
                .await;
                let (vtt, used) = res
                    .expect("detached pipeline must consume slow provider result within work budget")
                    .expect("slow provider must succeed");
                assert_eq!(used, "openai");
                assert!(vtt.contains("slow whisper succeeded"));
                publish_bg.fetch_add(1, Ordering::SeqCst);
                lock_bg.store(false, Ordering::SeqCst);
                finished_bg.notify_one();
                Ok::<_, anyhow::Error>(())
            },
        )
        .await
        .expect("detached queue must admit job");

        // 1. HTTP caller returns StillProcessing (202 Accepted) promptly at ~70ms.
        assert!(matches!(
            http_outcome,
            super::DetachedTranscribeOutcome::StillProcessing
        ));
        // 2. While Whisper is still computing after the HTTP caller timeout,
        //    the lock is STILL held so a concurrent same-hash request sees
        //    AlreadyProcessing and cannot start duplicate inference!
        assert!(
            lock_held.load(Ordering::SeqCst),
            "GCS lock must remain held past HTTP timeout until slow Whisper finishes"
        );
        assert_eq!(publish_count.load(Ordering::SeqCst), 0);

        // 3. Wait for detached task to finish publishing and release lock + permits.
        tokio::time::timeout(Duration::from_secs(5), finished.notified())
            .await
            .expect("detached pipeline must finish publishing");
        server.join().unwrap();
        assert_eq!(publish_count.load(Ordering::SeqCst), 1);
        assert_eq!(provider_calls.load(Ordering::SeqCst), 1);
        assert!(!lock_held.load(Ordering::SeqCst));
        // Permit release happens right after future finishes; yield once.
        tokio::task::yield_now().await;
        assert_eq!(queue_sem.available_permits(), 2);
        assert_eq!(state.provider_semaphore.available_permits(), 2);
    }

    #[tokio::test]
    async fn provider_retries_and_fallback_share_single_absolute_deadline() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::thread;

        let dir = tempfile::TempDir::new().unwrap();
        let wav_path = dir.path().join("deadline.wav");
        std::fs::write(&wav_path, b"RIFF0000WAVEfmt ").unwrap();

        // 1. Retry path: attempt 1 returns retryable HTTP 503 after 120ms;
        //    attempt 2 stalls for 1s. With a single 240ms absolute deadline,
        //    attempt 2 receives only the remaining ~100ms (NOT a fresh 240ms)
        //    and exits promptly near 240ms with zero third attempt.
        let retry_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let retry_addr = retry_listener.local_addr().unwrap();
        let retry_attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let retry_attempts_srv = Arc::clone(&retry_attempts);
        let (stop_retry_tx, stop_retry_rx) = std::sync::mpsc::channel::<()>();
        let retry_server = thread::spawn(move || {
            let mut held = Vec::new();
            retry_listener.set_nonblocking(true).unwrap();
            while stop_retry_rx.try_recv().is_err() {
                if let Ok((mut stream, _)) = retry_listener.accept() {
                    let n = retry_attempts_srv.fetch_add(1, Ordering::SeqCst) + 1;
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf);
                    if n == 1 {
                        thread::sleep(Duration::from_millis(80));
                        let resp = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy";
                        let _ = stream.write_all(resp.as_bytes());
                    } else {
                        // Hold connection open past deadline.
                        held.push(stream);
                    }
                } else {
                    thread::sleep(Duration::from_millis(5));
                }
            }
            drop(held);
        });

        let mut retry_cfg = Config::from_lookup(|_| None);
        retry_cfg.transcription_provider = "openai".to_string();
        retry_cfg.transcription_model = "Systran/faster-whisper-base".to_string();
        retry_cfg.transcription_api_url =
            Some(format!("http://{retry_addr}/v1/audio/transcriptions"));
        retry_cfg.transcription_max_retries = 3;
        retry_cfg.transcription_retry_base_ms = 10;
        retry_cfg.transcription_retry_max_ms = 10;
        retry_cfg.transcription_retry_total_ms = 5_000;

        let started = Instant::now();
        let abs_deadline = started + Duration::from_millis(550);
        let res = super::transcribe_audio_via_provider_with_deadline(
            &retry_cfg,
            &wav_path,
            Some("en"),
            None,
            Some(abs_deadline),
        )
        .await;
        let elapsed = started.elapsed();
        let _ = stop_retry_tx.send(());
        retry_server.join().unwrap();

        assert!(res.is_err(), "stalled retry must fail at absolute deadline");
        assert_eq!(
            retry_attempts.load(Ordering::SeqCst),
            2,
            "must run initial 503 + bounded retry, never a third attempt after deadline"
        );
        assert!(
            elapsed < Duration::from_millis(900),
            "retry must share the 550ms absolute deadline, elapsed={elapsed:?}"
        );

        // 2. Fallback path: primary fails with non-retryable 400 after 120ms,
        //    fallback stalls. With the same 240ms absolute deadline, fallback
        //    only gets the remaining ~120ms and times out near 240ms.
        let fb_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let fb_addr = fb_listener.local_addr().unwrap();
        let fb_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let fb_hits_srv = Arc::clone(&fb_hits);
        let (stop_fb_tx, stop_fb_rx) = std::sync::mpsc::channel::<()>();
        let fb_server = thread::spawn(move || {
            let mut held = Vec::new();
            fb_listener.set_nonblocking(true).unwrap();
            while stop_fb_rx.try_recv().is_err() {
                if let Ok((mut stream, _)) = fb_listener.accept() {
                    let n = fb_hits_srv.fetch_add(1, Ordering::SeqCst) + 1;
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf);
                    if n == 1 {
                        thread::sleep(Duration::from_millis(220));
                        let resp = "HTTP/1.1 400 Bad Request\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbad";
                        let _ = stream.write_all(resp.as_bytes());
                    } else {
                        held.push(stream);
                    }
                } else {
                    thread::sleep(Duration::from_millis(5));
                }
            }
            drop(held);
        });

        let mut fb_cfg = Config::from_lookup(|_| None);
        fb_cfg.transcription_provider = "local".to_string();
        fb_cfg.local_asr_url = Some(format!("http://{fb_addr}/v1/audio/transcriptions"));
        fb_cfg.local_asr_model = Some("Systran/faster-whisper-base".to_string());
        fb_cfg.transcription_fallback_provider = Some("openai".to_string());
        fb_cfg.transcription_fallback_on_provider_error = true;
        fb_cfg.transcription_model = "Systran/faster-whisper-base".to_string();
        fb_cfg.transcription_api_url = Some(format!("http://{fb_addr}/v1/audio/transcriptions"));
        let gcs_client = google_cloud_storage::client::Client::new(
            google_cloud_storage::client::ClientConfig::default().anonymous(),
        );
        let media_storage = crate::object_storage::MediaStorage::gcs(
            gcs_client.clone(),
            fb_cfg.gcs_bucket.clone(),
        );
        let fb_state = Arc::new(crate::AppState {
            gcs_client,
            media_storage,
            config: fb_cfg,
            provider_semaphore: Arc::new(tokio::sync::Semaphore::new(1)),
        });

        let fb_started = Instant::now();
        let fb_deadline = fb_started + Duration::from_millis(550);
        let fb_res = super::transcribe_with_fallback_with_deadline(
            &fb_state,
            &wav_path,
            Some("en"),
            Some(fb_deadline),
        )
        .await;
        let fb_elapsed = fb_started.elapsed();
        let _ = stop_fb_tx.send(());
        fb_server.join().unwrap();

        assert!(fb_res.is_err(), "stalled fallback must fail at absolute deadline");
        assert_eq!(fb_hits.load(Ordering::SeqCst), 2);
        // Primary takes 220ms; a fresh 550ms fallback timeout would exceed
        // 770ms, so bounding < 720ms proves fallback shared the 550ms deadline
        // while keeping 330ms of headroom for attempt 2 to connect.
        assert!(
            fb_elapsed < Duration::from_millis(720),
            "fallback must share the 550ms absolute deadline, elapsed={fb_elapsed:?}"
        );

        // 3. Expired deadline starts ZERO primary AND ZERO shadow HTTP calls,
        //    and bounded completion-aware permit releases permit promptly at
        //    hard_deadline even if an inner preparation future stalls forever.
        let exp_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let exp_addr = exp_listener.local_addr().unwrap();
        exp_listener.set_nonblocking(true).unwrap();

        let mut exp_cfg = Config::from_lookup(|_| None);
        exp_cfg.transcription_provider = "openai".to_string();
        exp_cfg.transcription_model = "Systran/faster-whisper-base".to_string();
        exp_cfg.transcription_api_url = Some(format!("http://{exp_addr}/v1/audio/transcriptions"));
        exp_cfg.local_asr_shadow = true;
        exp_cfg.local_asr_url = Some(format!("http://{exp_addr}/v1/audio/transcriptions"));
        exp_cfg.local_asr_model = Some("Systran/faster-whisper-base".to_string());
        let gcs_client2 = google_cloud_storage::client::Client::new(
            google_cloud_storage::client::ClientConfig::default().anonymous(),
        );
        let media_storage2 = crate::object_storage::MediaStorage::gcs(
            gcs_client2.clone(),
            exp_cfg.gcs_bucket.clone(),
        );
        let exp_state = Arc::new(crate::AppState {
            gcs_client: gcs_client2,
            media_storage: media_storage2,
            config: exp_cfg,
            provider_semaphore: Arc::new(tokio::sync::Semaphore::new(1)),
        });

        let expired_deadline = Instant::now()
            .checked_sub(Duration::from_millis(10))
            .unwrap_or_else(Instant::now);
        let exp_res = super::transcribe_with_fallback_with_deadline(
            &exp_state,
            &wav_path,
            Some("en"),
            Some(expired_deadline),
        )
        .await;
        assert!(exp_res.is_err(), "expired deadline must fail before starting any provider");
        assert!(
            exp_listener.accept().is_err(),
            "expired deadline must send ZERO primary and ZERO shadow requests"
        );

        // Bounded hard_deadline releases provider_permit even if inner task hangs forever.
        let perm = exp_state.provider_semaphore.clone().acquire_owned().await.unwrap();
        let bounded_start = Instant::now();
        let bounded_res = super::run_transcription_with_completion_aware_permit_bounded(
            perm,
            tokio::time::Instant::now() + Duration::from_millis(40),
            Some(tokio::time::Instant::now() + Duration::from_millis(120)),
            || async {
                std::future::pending::<()>().await;
            },
        )
        .await;
        assert!(bounded_res.is_err());
        let reacquired = tokio::time::timeout(
            Duration::from_millis(400),
            exp_state.provider_semaphore.clone().acquire_owned(),
        )
        .await
        .expect("hard_deadline must release provider_permit even on hung preparation")
        .unwrap();
        assert!(bounded_start.elapsed() >= Duration::from_millis(100));
        drop(reacquired);

        // 4. Verified provider language helper never invents language from hints
        //    on Whisper VTT (`language: None`) or silent media (`ParsedVtt::empty`).
        let silent = super::ParsedVtt::empty(6000);
        assert_eq!(
            super::completed_transcript_webhook_language(silent.language.as_deref()),
            None
        );
        assert_eq!(super::completed_transcript_webhook_language(Some("   ")), None);
        assert_eq!(
            super::completed_transcript_webhook_language(Some("en")),
            Some("en")
        );

        // 5. Minimum remaining work budget refuses near-expiry dispatch (e.g.
        //    1s left before lock_work_deadline) before submitting Whisper work,
        //    and run_within_lock_work_budget bounds slow/trickling preparation
        //    streams and stalled filesystem calls cleanly.
        let near_expiry = Instant::now() + Duration::from_secs(1);
        assert!(
            super::ensure_min_work_budget_for_provider(
                near_expiry,
                Duration::from_secs(super::TRANSCRIPTION_MIN_REMAINING_WORK_BUDGET_SECS),
            )
            .is_err(),
            "near-expiry dispatch with 1s left must be refused before invoking Whisper"
        );
        let ample_budget = Instant::now() + Duration::from_secs(120);
        assert!(
            super::ensure_min_work_budget_for_provider(
                ample_budget,
                Duration::from_secs(super::TRANSCRIPTION_MIN_REMAINING_WORK_BUDGET_SECS),
            )
            .is_ok()
        );

        let short_work_deadline = Instant::now() + Duration::from_millis(80);
        let prep_started = Instant::now();
        let slow_prep = super::run_within_lock_work_budget(
            short_work_deadline,
            "trickling download",
            async {
                loop {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                #[allow(unreachable_code)]
                Ok::<(), anyhow::Error>(())
            },
        )
        .await;
        assert!(slow_prep.is_err(), "trickling preparation must time out at work deadline");
        assert!(
            prep_started.elapsed() < Duration::from_millis(250),
            "trickling preparation must release promptly at work deadline"
        );
    }

    #[tokio::test]
    async fn detached_provider_min_work_budget_blocks_retry_and_fallback_after_threshold() {
        use super::*;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // 1. Detached minimum work budget stays 60s independent of small
        //    synchronous HTTP caller timeouts.
        assert_eq!(
            super::detached_min_provider_budget(),
            Duration::from_secs(super::TRANSCRIPTION_MIN_REMAINING_WORK_BUDGET_SECS)
        );

        let primary_hits = Arc::new(AtomicUsize::new(0));
        let fallback_hits = Arc::new(AtomicUsize::new(0));

        // Total deadline 1200ms, min_dispatch_budget 400ms (800ms headroom before
        // Attempt 1 so slow CI runners never miss the initial dispatch). The mock
        // primary server deterministically waits until just past (deadline - min_budget)
        // before returning 503, leaving ~380ms > 0 (and >> 10ms retry delay) but
        // strictly below min_budget so both retry AND fallback are blocked.
        let min_budget = Duration::from_millis(400);
        let deadline = Instant::now() + Duration::from_millis(1200);
        let respond_at = (deadline - min_budget) + Duration::from_millis(20);

        let primary_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let primary_addr = primary_listener.local_addr().unwrap();
        let primary_hits_srv = Arc::clone(&primary_hits);
        let primary_srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = primary_listener.accept().await else {
                    break;
                };
                primary_hits_srv.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = sock.read(&mut buf).await;
                    tokio::time::sleep_until(tokio::time::Instant::from_std(respond_at)).await;
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy",
                        )
                        .await;
                });
            }
        });

        let fallback_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fallback_addr = fallback_listener.local_addr().unwrap();
        let fallback_hits_srv = Arc::clone(&fallback_hits);
        let fallback_srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = fallback_listener.accept().await else {
                    break;
                };
                fallback_hits_srv.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = sock.read(&mut buf).await;
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                });
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let audio_path = tmp.path().join("sample.wav");
        tokio::fs::write(&audio_path, b"RIFFfakewav").await.unwrap();

        let mut config = Config::from_lookup(|_| None);
        config.transcription_provider = "openai".to_string();
        config.transcription_api_url = Some(format!("http://{}/v1/audio/transcriptions", primary_addr));
        config.transcription_fallback_provider = Some("local".to_string());
        config.transcription_fallback_on_provider_error = true;
        config.local_asr_url = Some(format!("http://{}/v1/audio/transcriptions", fallback_addr));
        config.local_asr_model = Some("Systran/faster-whisper-base".to_string());
        config.transcription_request_timeout_secs = 5;
        config.transcription_max_retries = 3;
        config.transcription_retry_base_ms = 10;
        config.transcription_retry_max_ms = 10;
        config.transcription_retry_total_ms = 5_000;

        let gcs_client = GcsClient::new(ClientConfig::default().anonymous());
        let media_storage =
            object_storage::MediaStorage::gcs(gcs_client.clone(), config.gcs_bucket.clone());
        let state = Arc::new(AppState {
            gcs_client,
            media_storage,
            config,
            provider_semaphore: Arc::new(Semaphore::new(1)),
        });
        let res = super::transcribe_with_fallback_with_deadline_and_min_budget(
            &state,
            &audio_path,
            Some("en"),
            Some(deadline),
            min_budget,
        )
        .await;
        assert!(res.is_err(), "attempt 1 returned 503 and retry/fallback must be blocked");
        assert_eq!(
            primary_hits.load(Ordering::SeqCst),
            1,
            "must not issue a second retry HTTP request once remaining work budget drops below minimum"
        );
        assert_eq!(
            fallback_hits.load(Ordering::SeqCst),
            0,
            "must not issue a fallback HTTP request once remaining work budget drops below minimum"
        );

        // 2. Post-audio-read check in transcribe_audio_via_openai_once_with_budget
        //    (including independent 5s shadow timeout vs worker lease deadline)
        //    blocks dispatch with WorkBudgetExhausted before issuing HTTP request.
        let near_deadline = Instant::now() + Duration::from_millis(80);
        let post_read_res = super::transcribe_audio_via_openai_once_with_budget(
            &state.config,
            &audio_path,
            Some("en"),
            false,
            Some(Duration::from_secs(5)),
            Some(near_deadline),
            Duration::from_millis(120),
        )
        .await;
        let post_read_failure = post_read_res.expect_err("must refuse dispatch below min budget");
        assert_eq!(post_read_failure.kind, ProviderFailureKind::WorkBudgetExhausted);
        assert_eq!(
            primary_hits.load(Ordering::SeqCst),
            1,
            "post-audio-read minimum budget check must refuse dispatch before issuing HTTP request"
        );

        // 3. Shadow, Gemini, Google STT v2, and Parakeet all refuse dispatch
        //    with WorkBudgetExhausted when remaining worker budget drops below
        //    min_dispatch_budget after preparation, issuing zero HTTP requests.
        let shadow_res = super::transcribe_audio_via_provider_once_with_budget(
            &state.config,
            &audio_path,
            Some("en"),
            Some("local"),
            Some(Duration::from_secs(5)),
            Some(Instant::now() + Duration::from_millis(80)),
            Duration::from_millis(120),
        )
        .await;
        assert_eq!(
            shadow_res.unwrap_err().kind,
            ProviderFailureKind::WorkBudgetExhausted
        );
        assert_eq!(fallback_hits.load(Ordering::SeqCst), 0);

        let mut parakeet_cfg = Config::from_lookup(|_| None);
        parakeet_cfg.parakeet_asr_url = Some(format!("http://{}", fallback_addr));
        let parakeet_res = super::transcribe_via_parakeet_with_budget(
            &parakeet_cfg,
            &audio_path,
            Some("en"),
            Some(Instant::now() + Duration::from_millis(80)),
            Duration::from_millis(120),
        )
        .await;
        assert_eq!(
            parakeet_res.unwrap_err().kind,
            ProviderFailureKind::WorkBudgetExhausted
        );
        assert_eq!(fallback_hits.load(Ordering::SeqCst), 0);

        let gemini_res = super::transcribe_via_gemini_with_budget(
            &state.config,
            &audio_path,
            Some("en"),
            false,
            Some(Instant::now() + Duration::from_millis(80)),
            Duration::from_millis(120),
        )
        .await;
        assert_eq!(
            gemini_res.unwrap_err().kind,
            ProviderFailureKind::WorkBudgetExhausted
        );

        let stt_res = super::transcription_google_stt_v2::transcribe_with_budget(
            &state.config,
            &audio_path,
            Some("en"),
            Some(Instant::now() + Duration::from_millis(80)),
            Duration::from_millis(120),
        )
        .await;
        assert_eq!(
            stt_res.unwrap_err().kind,
            ProviderFailureKind::WorkBudgetExhausted
        );

        // 5. Production wrapper `run_by_hash_transcription_provider` racing
        //    against an accepted, stalled provider request classifies as
        //    OuterTimeout { dispatched: true } -> authoritative `provider_timeout`,
        //    with bounded accept/notification/teardown.
        let stall_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stall_addr = stall_listener.local_addr().unwrap();
        let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel::<()>();
        let accepted_slot = Arc::new(tokio::sync::Mutex::new(Some(accepted_tx)));
        let accepted_srv = Arc::clone(&accepted_slot);
        let stall_srv = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((mut sock, _)) = stall_listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = tokio::time::timeout(Duration::from_millis(500), sock.read(&mut buf)).await;
                if let Some(tx) = accepted_srv.lock().await.take() {
                    let _ = tx.send(());
                }
                held.push(sock);
            }
            drop(held);
        });
        let mut stall_cfg = Config::from_lookup(|_| None);
        stall_cfg.transcription_provider = "openai".to_string();
        stall_cfg.transcription_api_url =
            Some(format!("http://{stall_addr}/v1/audio/transcriptions"));
        stall_cfg.transcription_request_timeout_secs = 60;
        stall_cfg.transcription_max_retries = 0;
        let stall_gcs = GcsClient::new(ClientConfig::default().anonymous());
        let stall_storage =
            object_storage::MediaStorage::gcs(stall_gcs.clone(), stall_cfg.gcs_bucket.clone());
        let stall_state = Arc::new(AppState {
            gcs_client: stall_gcs,
            media_storage: stall_storage,
            config: stall_cfg,
            provider_semaphore: Arc::new(Semaphore::new(1)),
        });
        let permit = Arc::clone(&stall_state.provider_semaphore)
            .acquire_owned()
            .await
            .unwrap();
        let stall_tmp = Arc::new(tempfile::tempdir().unwrap());
        let outer_hard_deadline = Instant::now() + Duration::from_millis(600);
        let inner_work_deadline = Instant::now() + Duration::from_secs(10);
        let outer_outcome = super::run_by_hash_transcription_provider(
            Arc::clone(&stall_state),
            permit,
            stall_tmp,
            audio_path.clone(),
            Some("en".to_string()),
            inner_work_deadline,
            outer_hard_deadline,
            Duration::from_millis(50),
        )
        .await;
        let accepted = tokio::time::timeout(Duration::from_secs(2), accepted_rx).await;
        stall_srv.abort();
        let _ = stall_srv.await;
        accepted
            .expect("timed out waiting for stalled mock provider acceptance")
            .expect("stalled mock provider must accept the HTTP request before outer timeout");
        assert!(
            matches!(
                outer_outcome,
                super::ByHashProviderOutcome::OuterTimeout { dispatched: true }
            ),
            "outer hard deadline after accepted request must report OuterTimeout {{ dispatched: true }}, got {outer_outcome:?}"
        );
        assert_eq!(
            super::outer_provider_timeout_failure_classification(true).0,
            "provider_timeout"
        );
        assert_eq!(
            super::outer_provider_timeout_failure_classification(false).0,
            "lock_lease_expired"
        );

        // 5b. Inner per-attempt deadline expiring DURING asynchronous request
        //     preparation (before `.send()` is ever called) across ALL FOUR
        //     providers (`openai`, `gemini`, `google_stt_v2`, `parakeet`) MUST
        //     classify as zero-attempt `WorkBudgetExhausted` (`lock_lease_expired`,
        //     0 attempts consumed, 0 HTTP requests sent) rather than consuming
        //     a genuine `provider_timeout` attempt, AND must preserve any
        //     preceding genuine retryable failure when stalling on fallback.
        let prep_stall_hits = Arc::new(AtomicUsize::new(0));
        let prep_stall_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let prep_stall_addr = prep_stall_listener.local_addr().unwrap();
        let prep_stall_hits_srv = Arc::clone(&prep_stall_hits);
        let prep_stall_srv = tokio::spawn(async move {
            while let Ok((mut sock, _)) = prep_stall_listener.accept().await {
                prep_stall_hits_srv.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
            }
        });
        for provider_name in ["openai", "gemini", "google_stt_v2", "parakeet"] {
            let mut prep_stall_cfg = Config::from_lookup(|_| None);
            prep_stall_cfg.transcription_provider = provider_name.to_string();
            prep_stall_cfg.transcription_api_url =
                Some(format!("http://{prep_stall_addr}/v1/audio/transcriptions"));
            prep_stall_cfg.parakeet_asr_url = Some(format!("http://{prep_stall_addr}"));
            prep_stall_cfg.transcription_max_retries = 0;
            let prep_stall_entries = Arc::new(AtomicUsize::new(0));
            let prep_stall_err = super::TEST_PROVIDER_REQUEST_PREP_DELAY
                .scope(
                    super::TestPrepDelayState {
                        delay: Duration::from_millis(300),
                        sleep_until_on_entry: None,
                        entries: Arc::clone(&prep_stall_entries),
                    },
                    async {
                        super::transcribe_audio_via_provider_with_deadline_and_min_budget(
                            &prep_stall_cfg,
                            &audio_path,
                            Some("en"),
                            None,
                            Some(Instant::now() + Duration::from_millis(120)),
                            Duration::from_millis(20),
                        )
                        .await
                    },
                )
                .await
                .unwrap_err();
            assert_eq!(
                prep_stall_hits.load(Ordering::SeqCst),
                0,
                "{provider_name} preparation stall beyond inner deadline must issue zero HTTP requests"
            );
            assert_eq!(
                prep_stall_entries.load(Ordering::SeqCst),
                1,
                "{provider_name} must enter preparation"
            );
            assert_eq!(
                prep_stall_err.failure.kind,
                ProviderFailureKind::WorkBudgetExhausted,
                "{provider_name} pre-dispatch preparation timeout must return WorkBudgetExhausted"
            );
            assert_eq!(prep_stall_err.error_code(), "lock_lease_expired");
            assert_eq!(prep_stall_err.attempts, 0);
            assert!(!prep_stall_err.exhausted_retryable);
        }

        // Also verify that if primary fails with a genuine retryable 503 +
        // Retry-After: 25 and a non-OpenAI fallback (`parakeet`) stalls past
        // its inner preparation deadline before `.send()`, the preceding
        // primary failure (1 attempt, exhausted_retryable, Retry-After: 25) is
        // preserved with zero fallback HTTP requests.
        let pfb_primary_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let pfb_primary_addr = pfb_primary_listener.local_addr().unwrap();
        let pfb_primary_srv = tokio::spawn(async move {
            while let Ok((mut sock, _)) = pfb_primary_listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 25\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy",
                    )
                    .await;
            }
        });
        let mut parakeet_fb_cfg = Config::from_lookup(|_| None);
        parakeet_fb_cfg.transcription_provider = "openai".to_string();
        parakeet_fb_cfg.transcription_api_url =
            Some(format!("http://{pfb_primary_addr}/v1/audio/transcriptions"));
        parakeet_fb_cfg.transcription_fallback_provider = Some("parakeet".to_string());
        parakeet_fb_cfg.transcription_fallback_on_provider_error = true;
        parakeet_fb_cfg.parakeet_asr_url = Some(format!("http://{prep_stall_addr}"));
        parakeet_fb_cfg.transcription_max_retries = 0;
        let pfb_gcs = GcsClient::new(ClientConfig::default().anonymous());
        let pfb_storage =
            object_storage::MediaStorage::gcs(pfb_gcs.clone(), parakeet_fb_cfg.gcs_bucket.clone());
        let pfb_state = Arc::new(AppState {
            gcs_client: pfb_gcs,
            media_storage: pfb_storage,
            config: parakeet_fb_cfg,
            provider_semaphore: Arc::new(Semaphore::new(1)),
        });
        let pfb_entries = Arc::new(AtomicUsize::new(0));
        let pfb_deadline = Instant::now() + Duration::from_millis(600);
        let pfb_err = super::TEST_PROVIDER_REQUEST_PREP_DELAY
            .scope(
                super::TestPrepDelayState {
                    delay: Duration::ZERO,
                    sleep_until_on_entry: Some((2, pfb_deadline + Duration::from_millis(80))),
                    entries: Arc::clone(&pfb_entries),
                },
                async {
                    super::transcribe_with_fallback_with_deadline_and_min_budget(
                        &pfb_state,
                        &audio_path,
                        Some("en"),
                        Some(pfb_deadline),
                        Duration::from_millis(50),
                    )
                    .await
                },
            )
            .await
            .unwrap_err();
        assert_eq!(pfb_entries.load(Ordering::SeqCst), 2);
        assert_eq!(prep_stall_hits.load(Ordering::SeqCst), 0);
        assert_eq!(pfb_err.attempts, 1);
        assert!(pfb_err.exhausted_retryable);
        assert_eq!(pfb_err.error_code(), "provider_failed");
        assert_eq!(pfb_err.retry_after(), Some(Duration::from_secs(25)));

        // Exercise the exact production wrapper `run_by_hash_transcription_provider`
        // when outer `hard_deadline` fires BEFORE the inner fallback preparation
        // returns (hard_deadline < lock_work_deadline): it MUST still preserve
        // the primary 503 + Retry-After: 25 (exhausted_retryable = true,
        // attempts = 1) rather than downgrading to a 5s `provider_timeout`.
        let wrapper_permit = Arc::clone(&pfb_state.provider_semaphore)
            .acquire_owned()
            .await
            .unwrap();
        let wrapper_tmp = Arc::new(tempfile::tempdir().unwrap());
        let wrapper_hard_deadline = Instant::now() + Duration::from_millis(500);
        let wrapper_inner_deadline = Instant::now() + Duration::from_secs(10);
        let wrapper_entries = Arc::new(AtomicUsize::new(0));
        // `run_by_hash_transcription_provider` spawns its own task, so simulate
        // the race directly via a slow fallback TCP server that never responds
        // vs a pre-dispatch `resolve_by_hash_outer_timeout` check AND an actual
        // wrapper run with `local` fallback hitting a stalled socket after
        // primary 503 + Retry-After: 25.
        let fb_stall_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fb_stall_addr = fb_stall_listener.local_addr().unwrap();
        let fb_stall_srv = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((mut sock, _)) = fb_stall_listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = tokio::time::timeout(Duration::from_millis(200), sock.read(&mut buf)).await;
                held.push(sock);
            }
            drop(held);
        });
        let mut stall_fb_cfg = Config::from_lookup(|_| None);
        stall_fb_cfg.transcription_provider = "openai".to_string();
        stall_fb_cfg.transcription_api_url =
            Some(format!("http://{pfb_primary_addr}/v1/audio/transcriptions"));
        stall_fb_cfg.transcription_fallback_provider = Some("local".to_string());
        stall_fb_cfg.transcription_fallback_on_provider_error = true;
        stall_fb_cfg.local_asr_url =
            Some(format!("http://{fb_stall_addr}/v1/audio/transcriptions"));
        stall_fb_cfg.local_asr_model = Some("Systran/faster-whisper-base".to_string());
        stall_fb_cfg.transcription_max_retries = 0;
        let stall_fb_gcs = GcsClient::new(ClientConfig::default().anonymous());
        let stall_fb_storage = object_storage::MediaStorage::gcs(
            stall_fb_gcs.clone(),
            stall_fb_cfg.gcs_bucket.clone(),
        );
        let stall_fb_state = Arc::new(AppState {
            gcs_client: stall_fb_gcs,
            media_storage: stall_fb_storage,
            config: stall_fb_cfg,
            provider_semaphore: Arc::new(Semaphore::new(1)),
        });
        // Case A: wrapper outer timeout fires during fallback preparation
        // (dispatched = false) -> exact primary ProviderError preserved.
        let prep_timeout_resolved =
            super::resolve_by_hash_outer_timeout(false, Some(pfb_err.clone()));
        match prep_timeout_resolved {
            super::ByHashProviderOutcome::ProviderError(err) => {
                assert_eq!(err.attempts, 1);
                assert!(err.exhausted_retryable);
                assert_eq!(err.error_code(), "provider_failed");
                assert_eq!(err.retry_after(), Some(Duration::from_secs(25)));
            }
            other => panic!("expected preserved primary ProviderError, got {other:?}"),
        }
        // Case B: wrapper outer hard_deadline fires AFTER fallback dispatches
        // and stalls on the socket -> ProviderError(provider_timeout) with
        // attempts = 2, exhausted_retryable = true, Retry-After = 25 preserved!
        let fb_wrapper_outcome = super::run_by_hash_transcription_provider(
            Arc::clone(&stall_fb_state),
            wrapper_permit,
            wrapper_tmp,
            audio_path.clone(),
            Some("en".to_string()),
            wrapper_inner_deadline,
            wrapper_hard_deadline,
            Duration::from_millis(50),
        )
        .await;
        let _ = wrapper_entries;
        fb_stall_srv.abort();
        pfb_primary_srv.abort();
        prep_stall_srv.abort();
        let _ = fb_stall_srv.await;
        let _ = pfb_primary_srv.await;
        let _ = prep_stall_srv.await;
        match fb_wrapper_outcome {
            super::ByHashProviderOutcome::ProviderError(err) => {
                assert!(err.exhausted_retryable);
                assert_eq!(err.retry_after(), Some(Duration::from_secs(25)));
                assert!(err.attempts >= 1);
            }
            other => panic!(
                "production wrapper outer timeout during fallback must preserve primary cooldown/retryability, got {other:?}"
            ),
        }

        // 5c. Ambiguous conditional lock creation (timeout, HTTP 408, or 5xx
        //     server error on BOTH initial create and stale-reclaim create)
        //     preserves the orphaned lock (never fetches or deletes it) AND
        //     produces a lease-aware retry_after (~900s, NOT 5s) on
        //     `lock_failed`, whereas any confirmed 4xx client refusal except
        //     408 (e.g., 405, 415, 422, 429) retains the 5s retry_after.
        let ambig_lock_created = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ambig_lock_deleted = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let created_c = Arc::clone(&ambig_lock_created);
        let deleted_c = Arc::clone(&ambig_lock_deleted);
        let ambig_create_err = super::acquire_transcript_lock_with_io_and_state(
            &"e".repeat(64),
            super::TRANSCRIPT_LOCK_LEASE_SECS,
            1_800_000_000,
            move |_, _| {
                let created_c = Arc::clone(&created_c);
                async move {
                    // Simulate GCS committing the lock but timing out before
                    // delivering the response generation handle.
                    created_c.store(true, Ordering::SeqCst);
                    Err(anyhow::Error::new(super::TranscriptLockControlTimeout {
                        operation: "write_transcript_lock",
                    }))
                }
            },
            || async { panic!("must not fetch or overwrite after ambiguous conditional create") },
            move |_| {
                let deleted_c = Arc::clone(&deleted_c);
                async move {
                    deleted_c.store(true, Ordering::SeqCst);
                    Ok(())
                }
            },
        )
        .await
        .expect_err("ambiguous conditional lock create must return error");
        assert!(ambig_lock_created.load(Ordering::SeqCst));
        assert!(
            !ambig_lock_deleted.load(Ordering::SeqCst),
            "ambiguous lock create must never delete unconfirmed lock"
        );
        assert!(
            ambig_create_err
                .downcast_ref::<super::TranscriptLockControlTimeout>()
                .is_some(),
            "underlying TranscriptLockControlTimeout must remain in error chain"
        );
        let ambig_retry = super::transcript_lock_failure_retry_after_secs(&ambig_create_err);
        assert!(
            ambig_retry >= super::TRANSCRIPT_LOCK_LEASE_SECS.saturating_sub(15),
            "ambiguous lock create must fence playback for remaining lease (~900s), got {ambig_retry}s"
        );
        for ambiguous_status in [408u16, 500, 502, 503, 504] {
            let ambig_http_err = super::acquire_transcript_lock_with_io_and_state(
                &"e".repeat(64),
                super::TRANSCRIPT_LOCK_LEASE_SECS,
                1_800_000_000,
                move |_, _| async move {
                    Err(anyhow::Error::new(
                        google_cloud_storage::http::Error::Response(
                            google_cloud_storage::http::error::ErrorResponse {
                                code: ambiguous_status,
                                message: format!("status {ambiguous_status}"),
                                errors: Vec::new(),
                            },
                        ),
                    ))
                },
                || async {
                    panic!("must not fetch or overwrite after ambiguous HTTP {ambiguous_status} lock create")
                },
                |_| async {
                    panic!("must not delete after ambiguous HTTP {ambiguous_status} lock create")
                },
            )
            .await
            .expect_err("ambiguous HTTP lock create must return error");
            assert!(
                super::transcript_lock_failure_retry_after_secs(&ambig_http_err)
                    >= super::TRANSCRIPT_LOCK_LEASE_SECS.saturating_sub(15),
                "ambiguous HTTP {ambiguous_status} lock create must fence playback for remaining lease (~900s)"
            );
        }
        // Stale-reclaim path: initial create returns 412, stale lock is fetched
        // and deleted once, and the reclaim conditional create times out / 503s.
        let reclaim_write_calls = Arc::new(AtomicUsize::new(0));
        let reclaim_delete_calls = Arc::new(AtomicUsize::new(0));
        let rw_c = Arc::clone(&reclaim_write_calls);
        let rd_c = Arc::clone(&reclaim_delete_calls);
        let reclaim_ambig_err = super::acquire_transcript_lock_with_io_and_state(
            &"e".repeat(64),
            super::TRANSCRIPT_LOCK_LEASE_SECS,
            1_800_002_000,
            move |_, _| {
                let rw_c = Arc::clone(&rw_c);
                async move {
                    let n = rw_c.fetch_add(1, Ordering::SeqCst);
                    if n == 0 {
                        Err(anyhow::Error::new(
                            google_cloud_storage::http::Error::Response(
                                google_cloud_storage::http::error::ErrorResponse {
                                    code: 412,
                                    message: "precondition failed".to_string(),
                                    errors: Vec::new(),
                                },
                            ),
                        ))
                    } else {
                        Err(anyhow::Error::new(super::TranscriptLockControlTimeout {
                            operation: "write_transcript_lock",
                        }))
                    }
                }
            },
            || async {
                Ok(Some((
                    super::TranscriptLockState {
                        status: super::TranscriptLockStatus::Processing,
                        started_at_epoch_secs: 1_800_000_000,
                        cooldown_until_epoch_secs: None,
                        error_code: None,
                    },
                    7,
                )))
            },
            move |_| {
                let rd_c = Arc::clone(&rd_c);
                async move {
                    rd_c.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }
            },
        )
        .await
        .expect_err("ambiguous stale-reclaim lock create must return error");
        assert_eq!(reclaim_write_calls.load(Ordering::SeqCst), 2);
        assert_eq!(reclaim_delete_calls.load(Ordering::SeqCst), 1);
        assert!(
            super::transcript_lock_failure_retry_after_secs(&reclaim_ambig_err)
                >= super::TRANSCRIPT_LOCK_LEASE_SECS.saturating_sub(15),
            "ambiguous stale-reclaim lock create must fence playback for remaining lease (~900s)"
        );
        for confirmed_4xx in [400u16, 403, 405, 415, 422, 429] {
            let confirmed_err = super::acquire_transcript_lock_with_io_and_state(
                &"e".repeat(64),
                super::TRANSCRIPT_LOCK_LEASE_SECS,
                1_800_000_000,
                move |_, _| async move {
                    Err(anyhow::Error::new(
                        google_cloud_storage::http::Error::Response(
                            google_cloud_storage::http::error::ErrorResponse {
                                code: confirmed_4xx,
                                message: format!("client refusal {confirmed_4xx}"),
                                errors: Vec::new(),
                            },
                        ),
                    ))
                },
                || async { Ok(None) },
                |_| async { panic!("must not delete when no lock exists") },
            )
            .await
            .expect_err("confirmed 4xx lock refusal must return error");
            assert_eq!(
                super::transcript_lock_failure_retry_after_secs(&confirmed_err),
                5,
                "confirmed HTTP {confirmed_4xx} refusal must retain 5s retry_after"
            );
        }

        // 4. Zero-attempt pre-dispatch work-budget refusal classifies as
        //    non-authoritative `lock_lease_expired` (0 attempts burned,
        //    exhausted_retryable = false), NOT `provider_failed`.
        let zero_attempt_err = super::transcribe_with_fallback_with_deadline_and_min_budget(
            &state,
            &audio_path,
            Some("en"),
            Some(Instant::now() + Duration::from_millis(80)),
            Duration::from_millis(120),
        )
        .await
        .unwrap_err();
        assert_eq!(zero_attempt_err.attempts, 0);
        assert!(!zero_attempt_err.exhausted_retryable);
        assert_eq!(zero_attempt_err.error_code(), "lock_lease_expired");
        assert_eq!(primary_hits.load(Ordering::SeqCst), 1);

        // 5. Fallback budget refusal after a real primary attempt preserves
        //    the primary ProviderError (attempts, exhausted_retryable,
        //    error_code, and retry_after) rather than misclassifying as
        //    zero-attempt `lock_lease_expired`.
        let p5_hits = Arc::new(AtomicUsize::new(0));
        let p5_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p5_addr = p5_listener.local_addr().unwrap();
        let p5_hits_srv = Arc::clone(&p5_hits);
        let p5_srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = p5_listener.accept().await else {
                    break;
                };
                p5_hits_srv.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = sock.read(&mut buf).await;
                    tokio::time::sleep(Duration::from_millis(40)).await;
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 25\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy",
                        )
                        .await;
                });
            }
        });
        let mut fb_cfg = Config::from_lookup(|_| None);
        fb_cfg.transcription_provider = "openai".to_string();
        fb_cfg.transcription_api_url = Some(format!("http://{}/v1/audio/transcriptions", p5_addr));
        fb_cfg.transcription_fallback_provider = Some("local".to_string());
        fb_cfg.transcription_fallback_on_provider_error = true;
        fb_cfg.local_asr_url = Some(format!("http://{}/v1/audio/transcriptions", fallback_addr));
        fb_cfg.local_asr_model = Some("Systran/faster-whisper-base".to_string());
        fb_cfg.transcription_max_retries = 0;
        let fb_gcs = GcsClient::new(ClientConfig::default().anonymous());
        let fb_storage =
            object_storage::MediaStorage::gcs(fb_gcs.clone(), fb_cfg.gcs_bucket.clone());
        let fb_state = Arc::new(AppState {
            gcs_client: fb_gcs,
            media_storage: fb_storage,
            config: fb_cfg,
            provider_semaphore: Arc::new(Semaphore::new(1)),
        });
        // Start with 900ms headroom above min_budget so BOTH primary AND
        // fallback eligibility always pass regardless of CI load. Entry 1
        // (primary prep) incurs zero artificial delay; entry 2 (fallback prep)
        // deterministically sleeps until just past (deadline - min_budget) so
        // the pre-send guard returns WorkBudgetExhausted (0 fallback HTTP calls)
        // and preserves the original primary 503 + Retry-After: 25 error.
        let fb_prep_entries = Arc::new(AtomicUsize::new(0));
        let fb_min = Duration::from_millis(300);
        let fb_deadline = Instant::now() + Duration::from_millis(1200);
        let fb_err = super::TEST_PROVIDER_REQUEST_PREP_DELAY
            .scope(
                super::TestPrepDelayState {
                    delay: Duration::ZERO,
                    sleep_until_on_entry: Some((2, (fb_deadline - fb_min) + Duration::from_millis(20))),
                    entries: Arc::clone(&fb_prep_entries),
                },
                async {
                    super::transcribe_with_fallback_with_deadline_and_min_budget(
                        &fb_state,
                        &audio_path,
                        Some("en"),
                        Some(fb_deadline),
                        fb_min,
                    )
                    .await
                },
            )
            .await
            .unwrap_err();
        assert_eq!(p5_hits.load(Ordering::SeqCst), 1);
        assert_eq!(
            fb_prep_entries.load(Ordering::SeqCst),
            2,
            "both primary and fallback must enter request preparation"
        );
        assert_eq!(fallback_hits.load(Ordering::SeqCst), 0);
        assert_eq!(fb_err.attempts, 1);
        assert!(fb_err.exhausted_retryable);
        assert_eq!(fb_err.error_code(), "provider_failed");
        assert_eq!(fb_err.retry_after(), Some(Duration::from_secs(25)));

        // Pre-send crossing test: starts 100ms ABOVE min_budget before request
        // preparation and deterministically crosses below during request
        // preparation (160ms delay); asserts WorkBudgetExhausted and 0 HTTP calls
        // across OpenAI/Whisper, Gemini, Google STT v2, and Parakeet.
        let prep_entries = Arc::new(AtomicUsize::new(0));
        let prep_cross = super::TEST_PROVIDER_REQUEST_PREP_DELAY
            .scope(
                super::TestPrepDelayState {
                    delay: Duration::from_millis(160),
                    sleep_until_on_entry: None,
                    entries: Arc::clone(&prep_entries),
                },
                async {
                    let prep_deadline = Instant::now() + Duration::from_millis(350);
                    let prep_min = Duration::from_millis(250);
                    assert!(
                        super::remaining_budget_for_dispatch(
                            Some(prep_deadline),
                            prep_min,
                            "pre-prep",
                        )
                        .is_ok(),
                        "test must start above min_budget before request preparation"
                    );
                    super::transcribe_audio_via_openai_once_with_budget(
                        &fb_state.config,
                        &audio_path,
                        Some("en"),
                        true,
                        Some(Duration::from_secs(5)),
                        Some(prep_deadline),
                        prep_min,
                    )
                    .await
                },
            )
            .await;
        assert_eq!(
            prep_cross.unwrap_err().kind,
            ProviderFailureKind::WorkBudgetExhausted
        );
        assert_eq!(prep_entries.load(Ordering::SeqCst), 1);
        assert_eq!(
            fallback_hits.load(Ordering::SeqCst),
            0,
            "crossing min_budget during request preparation must issue zero HTTP requests"
        );

        // Retry-loop preparation crossing test: attempt 1 returns HTTP 429
        // with Retry-After: 45; retry delay fits with headroom above min_budget,
        // then attempt 2's request preparation crosses below min_budget. The
        // loop MUST preserve attempt 1's 429 (`provider_rate_limited`),
        // `retry_after == Some(45s)`, `exhausted_retryable == true`, and
        // `attempts == 1`, issuing zero second HTTP requests.
        let r429_hits = Arc::new(AtomicUsize::new(0));
        let r429_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let r429_addr = r429_listener.local_addr().unwrap();
        let r429_hits_srv = Arc::clone(&r429_hits);
        let r429_srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = r429_listener.accept().await else {
                    break;
                };
                r429_hits_srv.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = sock.read(&mut buf).await;
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 1\r\nContent-Length: 4\r\nConnection: close\r\n\r\nslow",
                        )
                        .await;
                });
            }
        });
        let mut r429_cfg = Config::from_lookup(|_| None);
        r429_cfg.transcription_provider = "openai".to_string();
        r429_cfg.transcription_api_url =
            Some(format!("http://{}/v1/audio/transcriptions", r429_addr));
        r429_cfg.transcription_max_retries = 2;
        r429_cfg.transcription_retry_base_ms = 10;
        r429_cfg.transcription_retry_max_ms = 1_000;
        r429_cfg.transcription_retry_total_ms = 5_000;
        let r429_prep_entries = Arc::new(AtomicUsize::new(0));
        // Retry-After: 1 -> 1000ms sleep. Start with 600ms headroom above
        // min_budget after the 1000ms backoff so attempt 2 always enters
        // request preparation, where entry 2 deterministically sleeps until
        // just past (deadline - min_budget) so the pre-send guard returns
        // WorkBudgetExhausted and preserves attempt 1's 429!
        let r429_min = Duration::from_millis(300);
        let r429_deadline = Instant::now() + Duration::from_millis(1900);
        let r429_err = super::TEST_PROVIDER_REQUEST_PREP_DELAY
            .scope(
                super::TestPrepDelayState {
                    delay: Duration::ZERO,
                    sleep_until_on_entry: Some((2, (r429_deadline - r429_min) + Duration::from_millis(20))),
                    entries: Arc::clone(&r429_prep_entries),
                },
                async {
                    super::transcribe_audio_via_provider_with_deadline_and_min_budget(
                        &r429_cfg,
                        &audio_path,
                        Some("en"),
                        None,
                        Some(r429_deadline),
                        r429_min,
                    )
                    .await
                },
            )
            .await
            .unwrap_err();
        assert_eq!(r429_hits.load(Ordering::SeqCst), 1);
        assert_eq!(
            r429_prep_entries.load(Ordering::SeqCst),
            2,
            "attempt 2 must enter request preparation before hitting pre-send budget guard"
        );
        assert_eq!(r429_err.attempts, 1);
        assert!(r429_err.exhausted_retryable);
        assert_eq!(r429_err.error_code(), "provider_rate_limited");
        assert_eq!(r429_err.retry_after(), Some(Duration::from_secs(1)));
        r429_srv.abort();

        // 6. Exhausted retryable 503 with NO Retry-After header propagates the
        //    effective transcription_retry_max_ms cooldown to the webhook, and
        //    jobless queue-rejection encountering CoolingDown returns
        //    LockContention (NOT Suppress) so playback never strands for 900s.
        let mut cd_cfg = Config::from_lookup(|_| None);
        cd_cfg.transcription_retry_max_ms = 15_000;
        let no_ra_err = ProviderError {
            failure: parse_provider_status(Some(503), None, "busy", true),
            exhausted_retryable: true,
            attempts: 2,
        };
        assert_eq!(
            super::effective_exhausted_provider_cooldown(&no_ra_err, &cd_cfg),
            Duration::from_millis(15_000)
        );
        let cd_decision = super::decide_queue_rejection_recovery(
            false,
            false,
            1_000,
            || async {
                Ok(Some(TranscriptLockState {
                    status: TranscriptLockStatus::CoolingDown,
                    started_at_epoch_secs: 999,
                    cooldown_until_epoch_secs: Some(1_014),
                    error_code: Some("provider_failed".to_string()),
                }))
            },
            || async { Ok(false) },
        )
        .await;
        assert!(matches!(
            cd_decision,
            super::QueueRejectionRecoveryDecision::LockContention {
                action: TranscriptLockAction::CoolingDown,
                ..
            }
        ));

        p5_srv.abort();
        primary_srv.abort();
        fallback_srv.abort();
    }

    #[test]
    fn gcs_error_is_not_found_distinguishes_404_from_transient_errors() {
        use google_cloud_storage::http::error::ErrorResponse as GcsErrorResponse;
        use google_cloud_storage::http::Error as GcsHttpError;

        let not_found = GcsHttpError::Response(GcsErrorResponse {
            code: 404,
            message: "No such object".to_string(),
            errors: vec![],
        });
        assert!(gcs_error_is_not_found(&not_found));

        for transient_code in [429u16, 500, 502, 503] {
            let err = GcsHttpError::Response(GcsErrorResponse {
                code: transient_code,
                message: "transient".to_string(),
                errors: vec![],
            });
            assert!(
                !gcs_error_is_not_found(&err),
                "HTTP {transient_code} must not be treated as confirmed lock absence"
            );
        }
    }

    #[tokio::test]
    async fn queue_rejection_checks_lock_before_vtt_and_blocks_overlapping_completion() {
        use std::sync::atomic::AtomicBool;

        // Overlapping worker publishes VTT before deleting lock: once lock read
        // observes absence (false), the subsequent VTT stat sees the published
        // VTT (true) and suppresses the failure callback.
        let vtt_published = Arc::new(AtomicBool::new(false));
        let vtt_pub_lock = Arc::clone(&vtt_published);
        let vtt_pub_stat = Arc::clone(&vtt_published);
        let unclaimed = is_queue_rejection_unclaimed(
            || async move {
                // Worker publishes VTT and releases lock right before lock read finishes.
                vtt_pub_lock.store(true, Ordering::SeqCst);
                Ok(false)
            },
            || async move { Ok(vtt_pub_stat.load(Ordering::SeqCst)) },
        )
        .await;
        assert!(
            !unclaimed,
            "published VTT must block queue-rejection failure callback"
        );

        // Transient lock error fails safe without consulting VTT.
        let vtt_called = Arc::new(AtomicBool::new(false));
        let vtt_called_clone = Arc::clone(&vtt_called);
        let unclaimed_err = is_queue_rejection_unclaimed(
            || async { Err(anyhow::anyhow!("GCS 503")) },
            || async move {
                vtt_called_clone.store(true, Ordering::SeqCst);
                Ok(false)
            },
        )
        .await;
        assert!(!unclaimed_err);
        assert!(!vtt_called.load(Ordering::SeqCst));

        // Confirmed lock absence + confirmed VTT absence -> authorizes callback.
        assert!(is_queue_rejection_unclaimed(|| async { Ok(false) }, || async { Ok(false) }).await);

        // Saturated queue + existing VTT + absent lock + newly tracked job
        // (e.g. public force: true subtitle job when main.vtt already exists):
        // must authorize the token-scoped queue-full callback so the newly
        // tracked job does not strand in Processing for 900s, while still
        // suppressing when a lock is active or unreadable.
        let full_queue = Arc::new(tokio::sync::Semaphore::new(
            super::MAX_DETACHED_TRANSCRIBE_JOBS,
        ));
        let _permits: Vec<_> = (0..super::MAX_DETACHED_TRANSCRIBE_JOBS)
            .map(|_| full_queue.clone().try_acquire_owned().unwrap())
            .collect();
        let rejected = run_detached_transcribe(false, &full_queue, || async {
            Ok::<(), anyhow::Error>(())
        })
        .await;
        assert!(
            matches!(rejected, Err(ref resp) if resp.status() == axum::http::StatusCode::SERVICE_UNAVAILABLE),
            "ordinary request must be rejected with 503 when queue is saturated"
        );
        assert!(
            should_notify_queue_rejection(true, || async { Ok(false) }, || async { Ok(true) })
                .await,
            "tracked job with existing VTT and absent lock must emit queue-full recovery"
        );
        assert!(
            !should_notify_queue_rejection(false, || async { Ok(false) }, || async { Ok(true) })
                .await,
            "jobless request with existing VTT must still suppress queue-full callback"
        );
        assert!(
            !should_notify_queue_rejection(true, || async { Ok(true) }, || async { Ok(true) })
                .await,
            "active lock must still suppress queue-full callback even for tracked jobs"
        );
        assert!(
            !should_notify_queue_rejection(
                true,
                || async { Err(anyhow::anyhow!("GCS 503")) },
                || async { Ok(true) }
            )
            .await,
            "unreadable lock must fail safe even for tracked jobs"
        );
    }

    #[tokio::test]
    async fn tracked_lock_contention_notifies_tracked_jobs_with_token_and_cooldown() {
        use std::sync::Mutex;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        struct AbortOnDrop(tokio::task::JoinHandle<()>);
        impl Drop for AbortOnDrop {
            fn drop(&mut self) {
                self.0.abort();
            }
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let received: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
        let received_server = Arc::clone(&received);
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        let _server = AbortOnDrop(tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut header_end = None;
                let mut content_length: Option<usize> = None;
                loop {
                    let Ok(Ok(n)) =
                        tokio::time::timeout(Duration::from_secs(2), stream.read(&mut tmp)).await
                    else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if header_end.is_none() {
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = Some(pos + 4);
                            for line in String::from_utf8_lossy(&buf[..pos]).lines() {
                                if let Some((k, v)) = line.split_once(':') {
                                    if k.eq_ignore_ascii_case("content-length") {
                                        content_length = v.trim().parse().ok();
                                    }
                                }
                            }
                        }
                    }
                    if let (Some(hend), Some(cl)) = (header_end, content_length) {
                        if buf.len() >= hend + cl {
                            let body = &buf[hend..hend + cl];
                            received_server
                                .lock()
                                .unwrap()
                                .push(serde_json::from_slice(body).unwrap());
                            break;
                        }
                    }
                }
                let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
                let _ = stream.write_all(resp.as_bytes()).await;
            }
            let _ = done_tx.send(());
        }));

        let mut cfg = Config::from_lookup(|_| None);
        cfg.transcript_webhook_url = Some(format!("http://{addr}/admin/transcript-status"));
        cfg.webhook_secret = Some("test-webhook".to_string());
        let hash = "e".repeat(64);
        let now = 1_800_000_000u64;

        // Untracked (jobless) contention sends NO callback.
        assert!(
            !super::notify_tracked_lock_contention_if_needed(
                &cfg,
                &hash,
                None,
                None,
                None,
                super::TranscriptLockAction::AlreadyProcessing,
                None,
                now,
                42,
            )
            .await
        );

        // Tracked job losing lock to an active eager worker emits token-scoped
        // non-authoritative `already_processing` callback.
        assert!(
            super::notify_tracked_lock_contention_if_needed(
                &cfg,
                &hash,
                Some("sub_tracked_1"),
                Some("disp_tracked_1"),
                Some("en"),
                super::TranscriptLockAction::AlreadyProcessing,
                None,
                now,
                42,
            )
            .await
        );

        // Tracked job hitting cooldown lock emits token-scoped `cooling_down`
        // callback with exact remaining cooldown retry_after_secs.
        let cooldown_lock = super::TranscriptLockState {
            status: super::TranscriptLockStatus::CoolingDown,
            started_at_epoch_secs: now - 10,
            cooldown_until_epoch_secs: Some(now + 47),
            error_code: Some("provider_error".to_string()),
        };
        assert!(
            super::notify_tracked_lock_contention_if_needed(
                &cfg,
                &hash,
                Some("sub_tracked_2"),
                Some("disp_tracked_2"),
                Some("en"),
                super::TranscriptLockAction::CoolingDown,
                Some(&cooldown_lock),
                now,
                43,
            )
            .await
        );

        tokio::time::timeout(Duration::from_secs(3), done_rx)
            .await
            .expect("mock webhook server must receive both callbacks within bound")
            .unwrap();
        drop(_server);
        let payloads = received.lock().unwrap();
        assert_eq!(payloads.len(), 2);
        assert_eq!(payloads[0]["error_code"], "already_processing");
        assert_eq!(payloads[0]["job_id"], "sub_tracked_1");
        assert_eq!(payloads[0]["dispatch_token"], "disp_tracked_1");
        assert_eq!(payloads[0]["retry_after"], 5);
        assert_eq!(payloads[1]["error_code"], "cooling_down");
        assert_eq!(payloads[1]["job_id"], "sub_tracked_2");
        assert_eq!(payloads[1]["dispatch_token"], "disp_tracked_2");
        assert_eq!(payloads[1]["retry_after"], 47);
        assert_eq!(payloads[1]["retry_after_epoch_secs"], now + 47);

        // Saturated queue admission with confirmed active lock/cooldown must
        // emit LockContention for tracked jobs (and Suppress for jobless).
        let active_lock = super::TranscriptLockState {
            status: super::TranscriptLockStatus::Processing,
            started_at_epoch_secs: now - 5,
            cooldown_until_epoch_secs: None,
            error_code: None,
        };
        assert_eq!(
            super::decide_queue_rejection_recovery(
                true,
                false,
                now,
                || async { Ok(Some(active_lock.clone())) },
                || async { Ok(false) },
            )
            .await,
            super::QueueRejectionRecoveryDecision::LockContention {
                action: super::TranscriptLockAction::AlreadyProcessing,
                existing: Some(active_lock.clone()),
            }
        );
        assert_eq!(
            super::decide_queue_rejection_recovery(
                false,
                false,
                now,
                || async { Ok(Some(active_lock.clone())) },
                || async { Ok(false) },
            )
            .await,
            super::QueueRejectionRecoveryDecision::Suppress
        );
        assert_eq!(
            super::decide_queue_rejection_recovery(
                true,
                false,
                now,
                || async { Ok(Some(cooldown_lock.clone())) },
                || async { Ok(false) },
            )
            .await,
            super::QueueRejectionRecoveryDecision::LockContention {
                action: super::TranscriptLockAction::CoolingDown,
                existing: Some(cooldown_lock),
            }
        );
        // Readable-VTT verification dispatch (`verify_existing_vtt: true`)
        // under queue saturation with no active lock emits `QueueFull` even
        // though the primary VTT exists, so the edge recovers in 5s instead of
        // stranding for 900s (while still suppressing if an active lock owns it).
        assert_eq!(
            super::decide_queue_rejection_recovery(
                false,
                true,
                now,
                || async { Ok(None) },
                || async { Ok(true) },
            )
            .await,
            super::QueueRejectionRecoveryDecision::QueueFull
        );
        assert_eq!(
            super::decide_queue_rejection_recovery(
                false,
                true,
                now,
                || async { Ok(Some(active_lock)) },
                || async { Ok(true) },
            )
            .await,
            super::QueueRejectionRecoveryDecision::Suppress
        );
        assert_eq!(
            super::decide_queue_rejection_recovery(
                false,
                false,
                now,
                || async { Ok(None) },
                || async { Ok(true) },
            )
            .await,
            super::QueueRejectionRecoveryDecision::Suppress
        );

        // Direct webhook delivery retries transient 503/drop on completion
        // callbacks when Cloud Tasks status queue is disabled.
        let retry_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let retry_addr = retry_listener.local_addr().unwrap();
        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let attempts_server = Arc::clone(&attempts);
        let (retry_done_tx, retry_done_rx) = tokio::sync::oneshot::channel::<()>();
        let _retry_server = AbortOnDrop(tokio::spawn(async move {
            for idx in 0..2 {
                let Ok((mut stream, _)) = retry_listener.accept().await else {
                    return;
                };
                let mut tmp = [0u8; 4096];
                let _ = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut tmp)).await;
                attempts_server.fetch_add(1, Ordering::SeqCst);
                let resp = if idx == 0 {
                    "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 1\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy"
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
                };
                let _ = stream.write_all(resp.as_bytes()).await;
            }
            let _ = retry_done_tx.send(());
        }));
        let client = reqwest::Client::new();
        let retry_started = Instant::now();
        let res = tokio::time::timeout(
            Duration::from_secs(5),
            super::post_status_payload_with_retry_delays(
                &client,
                &cfg,
                &format!("http://{retry_addr}/admin/transcript-status"),
                "transcript",
                &hash,
                "complete",
                &serde_json::json!({"sha256": hash, "status": "complete", "generation": 100}),
                &[Duration::from_millis(5), Duration::from_millis(5)],
            ),
        )
        .await
        .expect("direct webhook retry must complete within bound");
        let retry_elapsed = retry_started.elapsed();
        tokio::time::timeout(Duration::from_secs(3), retry_done_rx)
            .await
            .expect("mock retry webhook server must complete within bound")
            .unwrap();
        drop(_retry_server);
        assert!(res.is_ok(), "transient 503 completion callback must succeed on retry");
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        assert!(
            retry_elapsed >= Duration::from_millis(900),
            "direct webhook retry must honor bounded Retry-After header, waited {:?}",
            retry_elapsed
        );
    }

    #[tokio::test]
    async fn disappearing_lock_and_transient_lock_read_failures_do_not_supersede_owner() {
        let hash = "d".repeat(64);

        // Sequence 1 (disappearing lock): Worker B loses conditional lock create
        // (HTTP 412), Worker A finishes and deletes the lock before B reads it
        // (Ok(None)). B propagates write_error; on the edge, non-authoritative
        // `lock_failed` never advances transcript_generation or downgrades
        // Complete/Ready state.
        let disappearing_err = super::acquire_transcript_lock_with_io(
            &hash,
            900,
            1_800_000_000,
            |_, if_gen| {
                assert_eq!(if_gen, Some(0));
                async { Err(anyhow::anyhow!("GCS 412 PreconditionFailed")) }
            },
            || async { Ok(None) },
            |_| async { panic!("delete_lock must not run when lock disappeared") },
        )
        .await
        .expect_err("disappearing lock must return write error");
        assert!(disappearing_err.to_string().contains("412"));

        // Sequence 2 (transient lock-read failure): Worker B loses conditional
        // lock create, then fetch_lock_strict encounters a transient GCS 503.
        // The transient read error must propagate directly instead of being
        // converted into confirmed lock absence.
        let read_err = super::acquire_transcript_lock_with_io(
            &hash,
            900,
            1_800_000_000,
            |_, _| async { Err(anyhow::anyhow!("GCS 412 PreconditionFailed")) },
            || async { Err(anyhow::anyhow!("Failed to read transcript lock metadata: 503")) },
            |_| async { panic!("delete_lock must not run on transient read failure") },
        )
        .await
        .expect_err("transient lock read error must propagate");
        assert!(
            read_err.to_string().contains("503"),
            "expected transient read error, got: {read_err}"
        );

        // Sequence 3 (pre-lock vs post-lock generation): pre_lock_generation is
        // strictly smaller than an attempt_generation allocated after lock acquisition.
        let pre_lock = next_status_generation();
        let post_lock = next_status_generation();
        assert!(pre_lock < post_lock);
    }

    #[tokio::test]
    async fn saturated_provider_and_delayed_publication_abort_before_lock_reclaim() {
        use std::sync::Mutex;

        // Verify lease-budget invariants leave > object_storage::CONTROL_TIMEOUT (120s)
        // between publication abort and the 900s GCS lock reclaim window.
        assert!(super::TRANSCRIPT_LOCK_WORK_BUDGET_SECS < super::TRANSCRIPT_LOCK_PUBLISH_BUDGET_SECS);
        assert!(
            super::TRANSCRIPT_LOCK_LEASE_SECS - super::TRANSCRIPT_LOCK_PUBLISH_BUDGET_SECS >= 180
        );

        // 1. Saturated provider permits abort at work_deadline before running inference.
        let provider_sem = Arc::new(tokio::sync::Semaphore::new(2));
        let _p1 = provider_sem.clone().acquire_owned().await.unwrap();
        let _p2 = provider_sem.clone().acquire_owned().await.unwrap();
        let err = super::acquire_provider_permit_within_lease(
            &provider_sem,
            Instant::now() + Duration::from_millis(40),
        )
        .await
        .expect_err("saturated provider wait must abort at lock work deadline");
        assert!(err.to_string().contains("work budget expired"));

        // 2. Interleaving test on shared mock lock + object store:
        //    - Worker A acquires lock (gen 1) with lease_started_at anchored BEFORE slow write.
        //    - Worker A enters publication with a tight publish deadline and a slow
        //      primary+backup write; run_within_lock_publish_budget cancels it BEFORE
        //      the backup write can commit.
        //    - After the 900s lease expires, Worker B reclaims the stale lock (gen 1 -> gen 2)
        //      and publishes VTT cleanly.
        //    - Worker A's late conditional lock delete (if_generation_match = 1) fails
        //      against gen 2 and leaves Worker B's lock and published VTT intact.
        let hash = "e".repeat(64);
        let lock_path = format!("{hash}/vtt/.lock");
        let shared_lock: Arc<Mutex<Option<(super::TranscriptLockState, i64)>>> =
            Arc::new(Mutex::new(None));
        let next_gen = Arc::new(std::sync::atomic::AtomicI64::new(1));
        let committed_vtts: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));

        let before_worker_a_acquire = Instant::now();
        let lock_a = {
            let store = Arc::clone(&shared_lock);
            let gens = Arc::clone(&next_gen);
            let path = lock_path.clone();
            super::acquire_transcript_lock_with_io(
                &hash,
                super::TRANSCRIPT_LOCK_LEASE_SECS,
                1_800_000_000,
                move |state, if_gen| {
                    let store = Arc::clone(&store);
                    let gens = Arc::clone(&gens);
                    let path = path.clone();
                    async move {
                        // Simulate slow lock creation: lease_started_at must remain
                        // anchored to BEFORE this write, not after it finishes.
                        tokio::time::sleep(Duration::from_millis(60)).await;
                        let mut guard = store.lock().unwrap();
                        if if_gen == Some(0) && guard.is_some() {
                            return Err(anyhow::anyhow!("GCS 412"));
                        }
                        let g = gens.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        *guard = Some((state, g));
                        Ok(super::TranscriptLockHandle {
                            path,
                            generation: g,
                            lease_started_at: Instant::now(),
                        })
                    }
                },
                || async { Ok(None) },
                |_| async { Ok(()) },
            )
            .await
            .unwrap()
            .expect("Worker A acquires lock gen 1")
        };
        let after_worker_a_acquire = Instant::now();
        assert_eq!(lock_a.generation, 1);
        assert!(
            lock_a.lease_started_at >= before_worker_a_acquire
                && after_worker_a_acquire.saturating_duration_since(lock_a.lease_started_at)
                    >= Duration::from_millis(50),
            "lease_started_at must be anchored before the slow 60ms lock write"
        );

        // Worker A initiates a storage PUT whose remote side SURVIVES client
        // future cancellation (modelling an already-accepted remote PUT).
        // Complete the remote-PUT start handshake BEFORE letting the server
        // commit settle, so there is zero wall-clock race between publication
        // timeout and the simulated remote commit.
        let vtts_for_a = Arc::clone(&committed_vtts);
        let (remote_started_tx, remote_started_rx) = tokio::sync::oneshot::channel::<()>();
        let (allow_commit_tx, allow_commit_rx) = tokio::sync::oneshot::channel::<()>();
        let remote_put_handle: Arc<Mutex<Option<tokio::task::JoinHandle<()>>>> =
            Arc::new(Mutex::new(None));
        let remote_put_slot = Arc::clone(&remote_put_handle);
        let pub_task = tokio::spawn(async move {
            super::run_within_lock_publish_budget(
                Some(Instant::now() + Duration::from_millis(120)),
                "VTT upload and backup verification",
                async move {
                    // Spawn the remote server-side commit so it continues even
                    // after the client future is dropped by tokio::time::timeout.
                    let server_commit = tokio::spawn(async move {
                        let _ = tokio::time::timeout(Duration::from_secs(5), allow_commit_rx).await;
                        vtts_for_a.lock().unwrap().push("worker_a_ambiguous_remote_put");
                    });
                    *remote_put_slot.lock().unwrap() = Some(server_commit);
                    let _ = remote_started_tx.send(());
                    // Client waits indefinitely until publication deadline cancels it.
                    std::future::pending::<anyhow::Result<()>>().await
                },
            )
            .await
        });
        tokio::time::timeout(Duration::from_secs(2), remote_started_rx)
            .await
            .expect("simulated remote PUT must launch before publication timeout")
            .unwrap();
        let pub_err = tokio::time::timeout(Duration::from_secs(2), pub_task)
            .await
            .expect("delayed publication must abort at publish deadline")
            .unwrap()
            .expect_err("delayed publication must return LeaseExpired");
        let finalize_err: anyhow::Error = match pub_err {
            super::LeaseBoundedPublishError::LeaseExpired(msg) => {
                anyhow::Error::new(super::AmbiguousPublishLeaseExpired(msg))
            }
            super::LeaseBoundedPublishError::Storage(e) => e,
        };
        assert!(
            !super::should_release_transcript_lock_after_publish(&Err(finalize_err)),
            "ambiguous publication timeout must preserve the lock rather than deleting it"
        );
        // Lock remains held (gen 1) while Worker A's remote PUT is still settling.
        assert_eq!(shared_lock.lock().unwrap().as_ref().map(|(_, g)| *g), Some(1));

        // Worker B attempts acquisition DURING the remaining 180s lease window
        // (at t = 721s < 900s) while Worker A's remote PUT is still in flight.
        // Because Worker A preserved its lock, Worker B is FENCED OUT!
        let fenced = {
            let store_w = Arc::clone(&shared_lock);
            let store_f = Arc::clone(&shared_lock);
            let path = lock_path.clone();
            super::acquire_transcript_lock_with_io(
                &hash,
                super::TRANSCRIPT_LOCK_LEASE_SECS,
                1_800_000_000 + super::TRANSCRIPT_LOCK_PUBLISH_BUDGET_SECS + 1,
                move |_state, if_gen| {
                    let store = Arc::clone(&store_w);
                    let path = path.clone();
                    async move {
                        let guard = store.lock().unwrap();
                        if if_gen == Some(0) && guard.is_some() {
                            return Err(anyhow::anyhow!("GCS 412"));
                        }
                        Ok(super::TranscriptLockHandle {
                            path,
                            generation: 99,
                            lease_started_at: Instant::now(),
                        })
                    }
                },
                move || {
                    let store = Arc::clone(&store_f);
                    async move { Ok(store.lock().unwrap().clone()) }
                },
                |_| async { panic!("must not delete active lock during remaining lease") },
            )
            .await
            .unwrap()
        };
        assert!(
            matches!(fenced, Err(super::TranscriptLockAction::AlreadyProcessing)),
            "competing worker must be fenced out while ambiguous remote PUT settles"
        );

        // Worker A's surviving remote PUT finishes settling BEFORE t = 900s.
        let _ = allow_commit_tx.send(());
        let handle = remote_put_handle.lock().unwrap().take().unwrap();
        tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("remote PUT commit must settle promptly")
            .unwrap();
        assert_eq!(
            *committed_vtts.lock().unwrap(),
            vec!["worker_a_ambiguous_remote_put"]
        );

        // Only AFTER the 900s lease expires (and A's remote PUT has already settled)
        // can Worker B reclaim gen 1 -> gen 2 and write the final authoritative VTT.
        let lock_b = {
            let store_w = Arc::clone(&shared_lock);
            let store_f = Arc::clone(&shared_lock);
            let store_d = Arc::clone(&shared_lock);
            let gens = Arc::clone(&next_gen);
            let path = lock_path.clone();
            super::acquire_transcript_lock_with_io(
                &hash,
                super::TRANSCRIPT_LOCK_LEASE_SECS,
                1_800_000_000 + super::TRANSCRIPT_LOCK_LEASE_SECS + 1,
                move |state, if_gen| {
                    let store = Arc::clone(&store_w);
                    let gens = Arc::clone(&gens);
                    let path = path.clone();
                    async move {
                        let mut guard = store.lock().unwrap();
                        if if_gen == Some(0) && guard.is_some() {
                            return Err(anyhow::anyhow!("GCS 412"));
                        }
                        let g = gens.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        *guard = Some((state, g));
                        Ok(super::TranscriptLockHandle {
                            path,
                            generation: g,
                            lease_started_at: Instant::now(),
                        })
                    }
                },
                move || {
                    let store = Arc::clone(&store_f);
                    async move { Ok(store.lock().unwrap().clone()) }
                },
                move |stale_handle| {
                    let store = Arc::clone(&store_d);
                    async move {
                        let mut guard = store.lock().unwrap();
                        if guard.as_ref().map(|(_, g)| *g) == Some(stale_handle.generation) {
                            *guard = None;
                            Ok(())
                        } else {
                            Err(anyhow::anyhow!("GCS 412"))
                        }
                    }
                },
            )
            .await
            .unwrap()
            .expect("Worker B must reclaim stale lock gen 1 after lease expires")
        };
        assert_eq!(lock_b.generation, 2);

        // Worker B publishes cleanly after Worker A's remote PUT has already settled,
        // so Worker B's authoritative VTT is strictly the final write.
        let vtts_for_b = Arc::clone(&committed_vtts);
        super::run_within_lock_publish_budget(
            Some(lock_b.lease_started_at + Duration::from_secs(5)),
            "VTT upload and backup verification",
            async move {
                vtts_for_b.lock().unwrap().push("worker_b_authoritative_vtt");
                Ok(())
            },
        )
        .await
        .expect("Worker B must publish within its lease");
        assert_eq!(
            committed_vtts.lock().unwrap().last().copied(),
            Some("worker_b_authoritative_vtt")
        );

        // 3. Inner storage-level AmbiguousMediaWrite timeout fires BEFORE the
        //    outer 720s publication deadline expires, while the remote PUT
        //    survives cancellation. The typed AmbiguousMediaWrite marker must
        //    survive anyhow context wrapping, preserve the lock, advertise a
        //    retry_after covering the remaining 900s lease, and fence out a
        //    competing worker during the remaining lease window.
        let inner_started = Instant::now();
        let inner_retry = super::preserved_lock_retry_after_secs(
            inner_started,
            inner_started + Duration::from_secs(130),
        );
        assert!(
            inner_retry >= super::TRANSCRIPT_LOCK_LEASE_SECS - 130 + 5,
            "retry_after must cover remaining preserved lease, got {inner_retry}s"
        );
        let outer_retry = super::preserved_lock_retry_after_secs(
            inner_started,
            inner_started + Duration::from_secs(super::TRANSCRIPT_LOCK_PUBLISH_BUDGET_SECS),
        );
        assert!(
            outer_retry >= super::TRANSCRIPT_LOCK_LEASE_SECS - super::TRANSCRIPT_LOCK_PUBLISH_BUDGET_SECS + 5,
            "outer-timeout retry_after must cover remaining 180s lease, got {outer_retry}s"
        );

        let inner_store: Arc<Mutex<Option<(super::TranscriptLockState, i64)>>> = Arc::new(
            Mutex::new(Some((
                super::TranscriptLockState {
                    status: super::TranscriptLockStatus::Processing,
                    started_at_epoch_secs: 1_800_000_000,
                    cooldown_until_epoch_secs: None,
                    error_code: None,
                },
                10,
            ))),
        );
        let inner_remote_commits: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
        let commits_for_remote = Arc::clone(&inner_remote_commits);
        let remote_handle_slot: Arc<Mutex<Option<tokio::task::JoinHandle<()>>>> =
            Arc::new(Mutex::new(None));
        let remote_slot_clone = Arc::clone(&remote_handle_slot);

        // Outer deadline is generously unexpired (60s), while the inner storage
        // client times out after 20ms with AmbiguousMediaWrite.
        use anyhow::Context as _;
        let inner_err = super::run_within_lock_publish_budget(
            Some(Instant::now() + Duration::from_secs(60)),
            "VTT upload and backup verification",
            async move {
                let remote = tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    commits_for_remote
                        .lock()
                        .unwrap()
                        .push("inner_timeout_surviving_remote_put");
                });
                *remote_slot_clone.lock().unwrap() = Some(remote);
                tokio::time::sleep(Duration::from_millis(20)).await;
                Err::<(), _>(anyhow::Error::new(
                    crate::object_storage::AmbiguousMediaWrite(
                        "B2 media headers timed out; write outcome may be unconfirmed".into(),
                    ),
                ))
                .with_context(|| "Failed to store transcript eeee/vtt/main.vtt")
            },
        )
        .await
        .expect_err("inner storage timeout must fail");
        let storage_err = match inner_err {
            super::LeaseBoundedPublishError::Storage(e) => e,
            super::LeaseBoundedPublishError::LeaseExpired(m) => {
                panic!("expected inner Storage error before outer deadline, got LeaseExpired: {m}")
            }
        };
        assert!(
            crate::object_storage::is_ambiguous_media_write(&storage_err),
            "AmbiguousMediaWrite must survive .with_context() wrapping"
        );
        assert!(
            !super::should_release_transcript_lock_after_publish(&Err(storage_err)),
            "inner storage AmbiguousMediaWrite must preserve the transcript lock"
        );
        // Competing worker attempting acquisition at t = 130s (< 900s) is fenced out.
        let fenced_inner = {
            let store_w = Arc::clone(&inner_store);
            let store_f = Arc::clone(&inner_store);
            let path = lock_path.clone();
            super::acquire_transcript_lock_with_io(
                &hash,
                super::TRANSCRIPT_LOCK_LEASE_SECS,
                1_800_000_130,
                move |_, if_gen| {
                    let store = Arc::clone(&store_w);
                    let path = path.clone();
                    async move {
                        let guard = store.lock().unwrap();
                        if if_gen == Some(0) && guard.is_some() {
                            return Err(anyhow::anyhow!("GCS 412"));
                        }
                        Ok(super::TranscriptLockHandle {
                            path,
                            generation: 11,
                            lease_started_at: Instant::now(),
                        })
                    }
                },
                move || {
                    let store = Arc::clone(&store_f);
                    async move { Ok(store.lock().unwrap().clone()) }
                },
                |_| async { panic!("must not delete preserved lock before lease expiry") },
            )
            .await
            .unwrap()
        };
        assert!(matches!(
            fenced_inner,
            Err(super::TranscriptLockAction::AlreadyProcessing)
        ));
        // Surviving remote PUT finishes settling cleanly while Worker B is fenced out.
        remote_handle_slot.lock().unwrap().take().unwrap().await.unwrap();
        assert_eq!(
            *inner_remote_commits.lock().unwrap(),
            vec!["inner_timeout_surviving_remote_put"]
        );
    }

    #[tokio::test]
    async fn b2_head_timeout_releases_lock_while_b2_put_timeout_preserves_lock() {
        struct AbortOnDrop(tokio::task::JoinHandle<()>);
        impl Drop for AbortOnDrop {
            fn drop(&mut self) {
                self.0.abort();
            }
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // Accept TCP connections asynchronously and stall without sending
        // headers. AbortOnDrop guarantees bounded teardown even if a client
        // times out before connecting or an assertion fails.
        let _server = AbortOnDrop(tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
            drop(held);
        }));

        let client = reqwest::Client::new();
        let url = format!("http://{addr}/object");

        // Timed-out B2 HEAD read is operation-neutral (NOT AmbiguousMediaWrite) -> releases lock.
        let head_err = crate::object_storage::send_b2_read_request_with_timeout(
            client.head(&url),
            Duration::from_millis(120),
        )
        .await
        .expect_err("stalled B2 HEAD must time out");
        assert!(
            !crate::object_storage::is_ambiguous_media_write(&head_err),
            "B2 HEAD timeout must not be classified as AmbiguousMediaWrite: {head_err:#}"
        );
        assert!(
            super::should_release_transcript_lock_after_publish(&Err(head_err)),
            "timed-out B2 HEAD must release the transcript lock"
        );

        // Timed-out B2 PUT write IS AmbiguousMediaWrite -> preserves lock.
        let put_err = crate::object_storage::send_b2_put_request_with_timeout(
            client.put(&url).body("WEBVTT\n\n"),
            Duration::from_millis(120),
        )
        .await
        .expect_err("stalled B2 PUT must time out");
        assert!(
            crate::object_storage::is_ambiguous_media_write(&put_err),
            "B2 PUT timeout must be classified as AmbiguousMediaWrite: {put_err:#}"
        );
        assert!(
            !super::should_release_transcript_lock_after_publish(&Err(put_err)),
            "timed-out B2 PUT must preserve the transcript lock"
        );

        drop(_server);
    }

    // ---- loop-hallucination guard tests ----

    /// Sanity: short transcripts (under the safe length cutoff) never trip
    /// the loop guard, even if they technically contain repetition. The
    /// 1/2/3-gram repeat-phrase guard handles those.
    #[test]
    fn loop_guard_does_not_fire_on_short_text() {
        assert!(!is_loop_hallucination(""));
        assert!(!is_loop_hallucination("Hello world"));
        assert!(!is_loop_hallucination(
            "Welcome to my Divine channel. Follow me on YouTube and X for updates."
        ));
    }

    /// Sanity: a long but non-repeating transcript should not be flagged.
    #[test]
    fn loop_guard_passes_long_unique_text() {
        let mut s = String::new();
        for word in [
            "The",
            "quick",
            "brown",
            "fox",
            "jumps",
            "over",
            "the",
            "lazy",
            "dog",
            "near",
            "the",
            "river",
            "where",
            "the",
            "old",
            "mill",
            "stood",
            "for",
            "centuries",
            "until",
            "the",
            "great",
            "flood",
            "carried",
            "it",
            "downstream",
            "into",
            "the",
            "harbor",
            "where",
            "fishermen",
            "still",
            "remember",
            "its",
            "broken",
            "wheel",
            "rotting",
            "in",
            "the",
            "salt",
            "spray",
        ]
        .iter()
        .cycle()
        .take(60)
        {
            s.push_str(word);
            s.push(' ');
        }
        // Only catches loops, not legitimately long monologues that happen
        // to reuse common words.
        assert!(s.len() > 250);
        assert!(!is_loop_hallucination(&s));
    }

    // ---- text-density guard tests ----

    #[test]
    fn text_density_guard_flags_impossible_speech_rate() {
        // Production case sha256 820cc60c...: ~35,580 chars in a 6s clip
        // = 5,930 chars/sec, ~400× faster than human speech.
        let text = "But we need to get a line. ".repeat(1300);
        assert!(is_implausible_text_density(&text, 6_000));
    }

    #[test]
    fn text_density_guard_passes_normal_speech() {
        // ~6 seconds of natural speech at ~14 chars/sec = ~84 chars.
        let text = "Hello and welcome, this is a normal sentence okay";
        assert!(!is_implausible_text_density(text, 6_000));
    }

    #[test]
    fn text_density_guard_passes_fast_dense_speech() {
        // Auctioneer/rapper edge case: 25 chars/sec for 4s = 100 chars.
        // Stays under the 40 chars/sec ceiling.
        let text = "a".repeat(100);
        assert!(!is_implausible_text_density(&text, 4_000));
    }

    #[test]
    fn text_density_guard_skips_zero_duration() {
        // When audio_duration_ms is unknown, never flag — the caller may
        // not have probed duration for non-Google providers.
        let text = "x".repeat(10_000);
        assert!(!is_implausible_text_density(&text, 0));
    }

    #[test]
    fn text_density_guard_skips_tiny_text() {
        // 99 chars in a 1ms duration would be 99,000 chars/sec by math
        // but the floor avoids false positives on tiny clips.
        let text = "x".repeat(99);
        assert!(!is_implausible_text_density(&text, 1));
    }

    #[test]
    fn instruction_echo_guard_flags_prompt_schema_leak() {
        let bad = "Well, that's not really freedom now, is it, you freaking idiot? \
            a single JSON array. Do not include any extra text outside of the JSON string. \
            When producing JSON you must follow the schema provided in the context.";
        assert!(contains_instruction_echo(bad));
    }

    #[test]
    fn current_prompt_markers_still_match() {
        // Guards against the failure where a marker is written with different
        // punctuation than the prompt it is meant to catch (the normalizer
        // preserves punctuation), leaving the marker permanently inert.
        for language in [None, Some("en")] {
            let normalized = normalize_for_marker_scan(&build_gemini_prompt(language));
            for marker in EXACT_PROMPT_MARKERS_CURRENT {
                assert!(
                    normalized.contains(marker),
                    "marker {marker:?} no longer appears in the built prompt; \
                     update the marker or move it to EXACT_PROMPT_MARKERS_RETIRED"
                );
            }
        }
    }

    /// The explanatory paragraph this PR removed from `build_gemini_prompt`,
    /// and the text a leaked caption echoed in production. Pinned here so the
    /// retired markers stay verifiable once the prompt no longer carries them:
    /// a marker whose punctuation drifts from this text is inert against the
    /// very VTTs it exists to find.
    const RETIRED_PROMPT_PARAGRAPH: &str = "Why this matters: this transcript is \
        consumed by an automated caption pipeline that can ONLY parse the exact \
        JSON shape below. It has no ability to parse markdown, prose preambles, \
        code fences, or alternative JSON shapes. If you deviate from the format, \
        the pipeline cannot recover the captions: real users watching videos in \
        the Divine app will see broken or missing subtitles, lose trust in the \
        product, and stop using it. Please help us keep the captions working — \
        strict adherence to the format below is what makes that possible.";

    #[test]
    fn retired_prompt_markers_match_the_retired_paragraph() {
        let normalized = normalize_for_marker_scan(RETIRED_PROMPT_PARAGRAPH);
        for marker in EXACT_PROMPT_MARKERS_RETIRED {
            assert!(
                normalized.contains(marker),
                "retired marker {marker:?} does not appear in the paragraph it \
                 is meant to find"
            );
        }
    }

    #[test]
    fn every_retired_paragraph_sentence_is_covered() {
        // Sentence granularity only: a cue echoing a whole sentence of the
        // removed paragraph must match some marker. This deliberately does not
        // promise coverage of arbitrary fragments — a cue truncated mid-sentence,
        // or at the paragraph's em dash, can still escape. Tightening that would
        // mean shorter markers, and a marker short enough to catch every fragment
        // is short enough to drop real speech.
        let normalized = normalize_for_marker_scan(RETIRED_PROMPT_PARAGRAPH);
        for sentence in normalized.split(". ").filter(|s| !s.trim().is_empty()) {
            assert!(
                EXACT_PROMPT_MARKERS_RETIRED
                    .iter()
                    .any(|marker| sentence.contains(marker)),
                "no retired marker covers the sentence {sentence:?}; a caption \
                 echoing this whole sentence would go unrepaired"
            );
        }
    }

    #[test]
    fn retired_prompt_markers_are_no_longer_sent() {
        let normalized = normalize_for_marker_scan(&build_gemini_prompt(None));
        for marker in EXACT_PROMPT_MARKERS_RETIRED {
            assert!(
                !normalized.contains(marker),
                "marker {marker:?} is still in the live prompt; \
                 it belongs in EXACT_PROMPT_MARKERS_CURRENT"
            );
        }
    }

    #[test]
    fn exact_markers_do_not_flag_audio_engineering_speech() {
        // An exact marker is single-match-conclusive and a drop is terminal, so
        // no marker may be a phrase a real speaker could plausibly utter.
        for speech in [
            "The model has to classify the dominant sound in each clip before we run the tagger.",
            "Our job is to classify the dominant sound in a recording, then label it.",
            "Please classify the dominant sound in every scene before editing.",
            "You should classify the dominant sound in the mix first.",
            // Shorter or punctuation-shifted neighbours of the exact markers:
            // a speaker quoting LLM formatting advice, or giving it, must not
            // trip a conclusive marker. Gemini renders spoken quotations with
            // quotation marks, so the quoted form is the case to pin.
            "There should be no \"Here is the JSON\" preamble in the reply, right?",
            "You should not prefix or suffix the JSON with anything when replying.",
            // Sentences built from retired-prompt prose, included as
            // real-speech samples. Retired markers are not consulted by
            // contains_instruction_echo at all (that is the point of the
            // split, pinned by retired_prompt_markers_are_not_live_gated), so
            // these exercise only the STRONG_MARKERS path: a speaker whose
            // words overlap one retired sentence must not reach the
            // two-cluster threshold.
            "If the VTT is overwritten, the pipeline cannot recover the captions automatically.",
            "This bug means the pipeline cannot recover the captions after a failed export.",
            "This transcript is consumed by an automated caption pipeline, so keep it clean.",
            "Our validator can only parse the exact JSON shape below.",
            "Heads up, the importer can only parse the exact JSON shape below.",
            "The validator can only parse the exact JSON shape below, so pause and copy it.",
            "The old client has no ability to parse markdown, prose preambles, code fences, \
             or XML.",
            // Carrier sentences that reproduce a retired marker's full span. These
            // are only safe because retired prose is not live-gated at all; no
            // amount of marker lengthening would have made them safe.
            "At work, we have a caption pipeline that can only parse the exact JSON shape \
             below, so let me show you the schema.",
            "The legacy importer has no ability to parse markdown, prose preambles, code \
             fences, or alternative JSON shapes.",
            "If you deviate from the format, the pipeline cannot recover the captions later.",
        ] {
            assert!(
                !contains_instruction_echo(speech),
                "legitimate speech must not be dropped as an instruction echo: {speech:?}"
            );
        }
    }

    #[test]
    fn each_current_prompt_marker_flags_on_its_own() {
        for marker in EXACT_PROMPT_MARKERS_CURRENT {
            assert!(
                contains_instruction_echo(marker),
                "exact marker {marker:?} should be conclusive on a single match"
            );
        }
    }

    #[test]
    fn retired_prompt_markers_are_not_live_gated() {
        // The inverse of the test above, and the point of the split: retired
        // prose must never terminally drop a live transcript, because the current
        // prompt cannot produce it and a match could only be a real speaker.
        for marker in EXACT_PROMPT_MARKERS_RETIRED {
            assert!(
                !contains_instruction_echo(marker),
                "retired marker {marker:?} must not reach the live publish gate; \
                 it belongs to the repair scanner only"
            );
        }
    }

    #[test]
    fn instruction_echo_guard_flags_automated_caption_prompt_leak() {
        // The paragraph that leaked in production must stay detectable. It is the
        // repair scanner's job now, not the live gate's — the live gate cannot see
        // prose the current prompt no longer sends — so this asserts the retired
        // marker list still recognises it. `scan_and_repair_vtts.py` applies these
        // markers, with parity enforced by the marker-parity tests.
        let bad = "Why this matters: this transcript is consumed by an automated caption \
            pipeline that can only parse the exact JSON shape below.";
        let normalized = normalize_for_marker_scan(bad);
        assert!(
            EXACT_PROMPT_MARKERS_RETIRED
                .iter()
                .any(|marker| normalized.contains(marker)),
            "the production caption leak must remain detectable by the repair scanner"
        );
    }

    #[test]
    fn instruction_echo_guard_passes_single_technical_marker() {
        let tech_talk = "Today we're comparing a JSON array with a JSON object and explaining \
            why valid JSON matters for API compatibility.";
        assert!(!contains_instruction_echo(tech_talk));
    }

    #[test]
    fn instruction_echo_guard_passes_overlapping_schema_speech() {
        let tech_talk = "In our API docs, follow the schema provided for each endpoint \
            before sending the request body.";
        assert!(!contains_instruction_echo(tech_talk));
    }

    #[test]
    fn instruction_echo_guard_passes_one_strong_with_weak_json_terms() {
        let tech_talk = "Follow the schema for this endpoint: it returns a JSON array, \
            accepts a JSON object, and the docs call this the response schema.";
        assert!(!contains_instruction_echo(tech_talk));
    }

    #[test]
    fn instruction_echo_guard_passes_overlapping_strong_markers() {
        // Ordinary speech where several STRONG markers overlap inside one
        // contiguous clause must not reach the >=2 threshold. Before the
        // cluster fix this dropped a whole transcript on a single sentence.
        assert!(!contains_instruction_echo(
            "The endpoint should return only a JSON object with the user's data."
        ));
        // A single contiguous instruction phrase (three overlapping markers)
        // is one phrase, not three — needs a second distinct phrase to fire.
        assert!(!contains_instruction_echo(
            "Do not include any extra text outside of the JSON string."
        ));
    }

    #[test]
    fn instruction_echo_guard_passes_split_generic_schema_speech() {
        // Generic English fragments ("output requirements", "follow the
        // schema", "provided in the context") that were once markers fire on
        // legitimate developer/API speech when ordinary words separate them.
        // Pruning them to the contiguous leaked clause keeps these transcripts.
        for legit in [
            "Our API output requirements changed, so please follow the schema in the new docs.",
            "You should follow the schema that was provided in the context of the previous lesson.",
            "Our output requirements say to return only a JSON object for each user record.",
        ] {
            assert!(
                !contains_instruction_echo(legit),
                "legitimate speech must not drop: {legit}"
            );
        }
    }

    #[test]
    fn instruction_echo_guard_normalizes_c0_controls() {
        // C0 control chars between two markers must be treated as whitespace so
        // the Rust gate and the Python scanner cluster identically. A single
        // contiguous instruction split only by a control char is one phrase.
        assert!(!contains_instruction_echo(
            "do not include any extra text\u{1c}outside of the json"
        ));
    }

    #[test]
    fn instruction_echo_guard_passes_normal_speech() {
        assert!(!contains_instruction_echo(
            "Well, that's not really freedom now, is it? I think people deserve better."
        ));
    }

    #[test]
    fn transcript_drop_reason_flags_instruction_echo() {
        let text = "Return only a JSON object. The text field of every segment must contain \
            only the spoken words transcribed verbatim.";
        let parsed = ParsedVtt {
            content: format!("WEBVTT\n\n1\n00:00:00.000 --> 00:00:08.000\n{}\n\n", text),
            text: text.to_string(),
            language: None,
            duration_ms: 8_000,
            cue_count: 1,
            confidence: None,
        };
        let analysis = AudioAnalysis {
            duration_ms: 8_000,
            silent_duration_ms: 0,
            mean_volume_db: Some(-20.0),
            max_volume_db: Some(-4.0),
        };
        assert_eq!(
            transcript_drop_reason(&analysis, &parsed),
            Some(TranscriptDropReason::InstructionEcho)
        );
    }

    /// Real-world failure from production: a 6-second clip Gemini transcribed
    /// by repeating the same 25-word sentence ~50 times. Captured at
    /// tests/fixtures/loop_hallucination_real_gemini.txt.
    ///
    /// This is precisely what the existing 1/2/3-gram dominance guard misses:
    /// each n-gram only covers ~12% of total tokens, well below the 60%
    /// threshold. The loop guard catches it via verbatim-substring repetition.
    #[test]
    fn loop_guard_flags_real_gemini_loop_hallucination() {
        let bad = include_str!("../tests/fixtures/loop_hallucination_real_gemini.txt");
        assert!(
            is_loop_hallucination(bad),
            "loop guard should flag the production Gemini loop sample"
        );
    }

    /// Real-world failure (sha256 820cc60c...): a 6-second clip where Chirp 3
    /// emitted a 1-2 sentence preamble ("All right guys, I know a kid just
    /// passed out") and then looped "But we need to get a line." 1000+ times.
    /// The original prefix-only probe missed this because the 60-char prefix
    /// captured the unique preamble; multi-position probes catch the loop.
    #[test]
    fn loop_guard_flags_loop_with_preamble() {
        let bad = include_str!("../tests/fixtures/loop_hallucination_with_preamble.txt");
        assert!(
            is_loop_hallucination(bad),
            "loop guard must catch loops that don't begin at position 0"
        );
    }

    /// The same sample must be wired through the unified `transcript_drop_reason`
    /// so any provider's loop hallucination is dropped, not just Google's.
    /// The fixture represents a 6s clip but ~600s of "spoken" text — for
    /// this test we set duration_ms high so the new ImplausibleTextDensity
    /// guard doesn't shadow the loop guard. Density guard coverage is in
    /// `text_density_guard_flags_impossible_speech_rate`.
    #[test]
    fn transcript_drop_reason_flags_loop_hallucination() {
        use super::TranscriptDropReason;
        let bad = include_str!("../tests/fixtures/loop_hallucination_real_gemini.txt");
        let parsed = ParsedVtt {
            content: format!("WEBVTT\n\n1\n00:00:00.000 --> 00:00:06.000\n{}\n\n", bad),
            text: bad.to_string(),
            language: None,
            duration_ms: 600_000,
            cue_count: 1,
            confidence: None,
        };
        // Audio analysis with normal speech levels (the real clip was not
        // silent — Gemini just looped). Confirms the loop guard fires
        // independent of the silence / low-signal heuristic.
        let analysis = AudioAnalysis {
            duration_ms: 600_000,
            silent_duration_ms: 0,
            mean_volume_db: Some(-22.0),
            max_volume_db: Some(-3.0),
        };
        assert_eq!(
            transcript_drop_reason(&analysis, &parsed),
            Some(TranscriptDropReason::LoopHallucination)
        );
    }
    // --- Access-token cache & metadata-fetch retry policy ---
    //
    // These regression tests guard the behaviour added to stop a flaky
    // metadata-server response from instantly triggering an expensive
    // Vertex AI Gemini fallback. See deploy.sh + fetch_gcp_access_token.

    #[test]
    fn access_token_cache_returns_none_when_empty() {
        let cache = AccessTokenCache::new();
        let now = Instant::now();
        assert_eq!(cache.get(now), None);
    }

    #[test]
    fn access_token_cache_returns_value_within_ttl() {
        let cache = AccessTokenCache::new();
        let now = Instant::now();
        cache.set("token-abc".to_string(), Duration::from_secs(3000), now);
        assert_eq!(
            cache.get(now + Duration::from_secs(2999)),
            Some("token-abc".to_string())
        );
    }

    #[test]
    fn access_token_cache_returns_none_after_ttl() {
        let cache = AccessTokenCache::new();
        let now = Instant::now();
        cache.set("token-abc".to_string(), Duration::from_secs(3000), now);
        assert_eq!(cache.get(now + Duration::from_secs(3001)), None);
    }

    #[test]
    fn access_token_cache_overwrites_on_set() {
        let cache = AccessTokenCache::new();
        let now = Instant::now();
        cache.set("first".to_string(), Duration::from_secs(60), now);
        cache.set(
            "second".to_string(),
            Duration::from_secs(60),
            now + Duration::from_secs(10),
        );
        assert_eq!(
            cache.get(now + Duration::from_secs(20)),
            Some("second".to_string())
        );
    }

    #[test]
    fn access_token_cache_only_invalidates_the_token_that_failed() {
        let cache = AccessTokenCache::new();
        let now = Instant::now();
        cache.set("stale".to_string(), Duration::from_secs(60), now);
        cache.invalidate_if("different");
        assert_eq!(cache.get(now), Some("stale".to_string()));

        cache.invalidate_if("stale");
        assert_eq!(cache.get(now), None);
    }

    #[test]
    fn metadata_access_token_debug_redacts_the_bearer_token() {
        let token =
            parse_metadata_access_token(r#"{"access_token":"ya29.super-secret","expires_in":600}"#)
                .expect("metadata token should parse");

        let rendered = format!("{:?}", token);
        assert!(!rendered.contains("ya29.super-secret"), "{}", rendered);
        assert!(rendered.contains("<redacted>"), "{}", rendered);
        assert!(rendered.contains("600"), "{}", rendered);
    }

    #[tokio::test]
    // The guard is deliberately held across the await: it serializes this test
    // against the other tests that seed the process-global token cache, and the
    // seed has to be in place before the request runs. It cannot deadlock —
    // each `#[tokio::test]` gets its own current-thread runtime on its own
    // thread, so a second test blocking on `.lock()` cannot stall the holder.
    #[allow(clippy::await_holding_lock)]
    async fn enqueue_status_task_drops_a_token_google_rejected_as_expired() {
        let _guard = lock_global_token_cache();
        let expired_body = r#"{"error":{"code":401,"status":"UNAUTHENTICATED","details":[{"reason":"ACCESS_TOKEN_EXPIRED"}]}}"#;
        let (create_url, _count, server) =
            spawn_status_server_with_bodies(vec![(401, expired_body.to_string())]);
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap();
        let payload = serde_json::json!({"sha256": "abc123", "status": "complete"});
        let hash = "b".repeat(64);

        // A token value unique to this test, so the assertion cannot be
        // disturbed by another test sharing the process-global cache.
        let token = "expired-token-for-enqueue-test";
        access_token_cache().set(token.to_string(), Duration::from_secs(600), Instant::now());

        let request = StatusTaskRequest {
            create_url: &create_url,
            queue_path: "projects/proj/locations/us-central1/queues/derivative-status",
            target_url: "https://edge.example/admin/transcode-status",
            label: "transcode",
            hash: &hash,
            generation: 7,
            payload: &payload,
            token,
            webhook_secret: None,
        };

        let result = enqueue_status_task_request(&client, &request).await;

        assert!(result.is_err());
        server.join().expect("server thread should finish");
        assert_eq!(
            access_token_cache().get(Instant::now()),
            None,
            "a token Google rejected as expired must be cleared from the shared cache",
        );
    }

    #[test]
    fn gcp_provider_response_clears_the_rejected_token_and_reports_retryable() {
        let _guard = lock_global_token_cache();
        let expired_body = r#"{"error":{"code":401,"status":"UNAUTHENTICATED","details":[{"reason":"ACCESS_TOKEN_EXPIRED"}]}}"#;
        let token = "expired-token-for-provider-outcome-test";
        access_token_cache().set(token.to_string(), Duration::from_secs(600), Instant::now());

        let failure = gcp_provider_response_outcome(token, 401, None, expired_body.to_string())
            .expect_err("an expired-token response is a provider failure");

        assert!(
            is_retryable_provider_failure(&failure),
            "an expired token must be retryable so the provider loop refetches",
        );
        assert_eq!(
            access_token_cache().get(Instant::now()),
            None,
            "the rejected token must not survive in the shared cache",
        );
    }

    #[test]
    fn gcp_provider_response_keeps_a_token_rejected_for_another_reason() {
        let _guard = lock_global_token_cache();
        let token = "valid-token-for-provider-outcome-test";
        access_token_cache().set(token.to_string(), Duration::from_secs(600), Instant::now());

        let failure =
            gcp_provider_response_outcome(token, 401, None, "invalid API key".to_string())
                .expect_err("a 401 is still a provider failure");

        assert!(!is_retryable_provider_failure(&failure));
        assert_eq!(
            access_token_cache().get(Instant::now()),
            Some(token.to_string()),
            "only an expired-token rejection may clear the cache",
        );
        access_token_cache().invalidate_if(token);
    }

    #[test]
    fn gcp_provider_response_passes_a_success_body_through() {
        let body = r#"{"results":[]}"#;
        let outcome = gcp_provider_response_outcome("any-token", 200, None, body.to_string());

        assert_eq!(outcome.expect("2xx is a success"), body);
    }

    #[test]
    fn metadata_access_token_uses_reported_remaining_lifetime() {
        let token = parse_metadata_access_token(
            r#"{"access_token":"token-abc","expires_in":600,"token_type":"Bearer"}"#,
        )
        .expect("metadata token should parse");

        assert_eq!(token.token, "token-abc");
        assert_eq!(token.cache_ttl(), Duration::from_secs(300));
    }

    #[test]
    fn metadata_access_token_cache_ttl_is_capped() {
        let token = parse_metadata_access_token(
            r#"{"access_token":"token-abc","expires_in":3600,"token_type":"Bearer"}"#,
        )
        .expect("metadata token should parse");

        assert_eq!(token.cache_ttl(), Duration::from_secs(50 * 60));
    }

    #[test]
    fn metadata_access_token_without_lifetime_uses_cache_cap() {
        let token = parse_metadata_access_token(r#"{"access_token":"token-abc"}"#)
            .expect("metadata token should parse");

        assert_eq!(token.cache_ttl(), Duration::from_secs(50 * 60));
    }

    #[test]
    fn expired_gcp_access_token_is_retryable() {
        let failure = parse_provider_status(
            Some(401),
            None,
            r#"{"error":{"status":"UNAUTHENTICATED","details":[{"reason":"ACCESS_TOKEN_EXPIRED"}]}}"#,
            false,
        );

        assert!(is_retryable_provider_failure(&failure));
    }

    #[test]
    fn unrelated_unauthorized_response_is_not_retryable() {
        let failure = parse_provider_status(Some(401), None, "invalid API key", false);

        assert!(!is_retryable_provider_failure(&failure));
    }

    #[test]
    fn token_fetch_retry_delay_grows_then_caps() {
        assert_eq!(token_fetch_retry_delay(0), Duration::from_millis(200));
        assert_eq!(token_fetch_retry_delay(1), Duration::from_millis(400));
        assert_eq!(token_fetch_retry_delay(2), Duration::from_millis(800));
        assert_eq!(token_fetch_retry_delay(5), Duration::from_millis(800));
    }

    #[test]
    fn token_fetch_failures_are_retryable_for_provider_loop() {
        // Credential exhaustion remains transient without claiming a timeout.
        // Otherwise a single metadata-server hiccup falls straight through to
        // the Gemini fallback.
        for message in ["access token unavailable", "identity token unavailable"] {
            let failure = super::provider_credential_failure(message);
            assert!(is_retryable_provider_failure(&failure));
            assert_eq!(
                failure.kind,
                super::ProviderFailureKind::CredentialUnavailable
            );
            let error = super::ProviderError {
                failure,
                exhausted_retryable: true,
                attempts: 2,
            };
            assert_eq!(error.error_code(), "provider_failed");
        }
    }

    // --- Parakeet sidecar provider ---

    #[test]
    fn parakeet_request_url_appends_endpoint() {
        assert_eq!(
            parakeet_request_url("https://asr.example.com"),
            "https://asr.example.com/v1/transcribe"
        );
        assert_eq!(
            parakeet_request_url("https://asr.example.com/"),
            "https://asr.example.com/v1/transcribe"
        );
        assert_eq!(
            parakeet_request_url("https://asr.example.com/v1/transcribe"),
            "https://asr.example.com/v1/transcribe"
        );
        assert_eq!(
            parakeet_request_url("https://asr.example.com/v1/transcribe/"),
            "https://asr.example.com/v1/transcribe"
        );
    }

    #[test]
    fn parakeet_response_normalises_to_vtt() {
        let parakeet_json = r#"{
            "language": "en",
            "segments": [
                {"start": 0.0, "end": 1.0, "text": "hello world",
                 "words": [
                    {"word": "hello", "start": 0.0, "end": 0.5},
                    {"word": "world", "start": 0.6, "end": 1.0}
                 ]}
            ]
        }"#;
        // Parakeet's wire format intentionally matches Gemini's: a top-level
        // `language` and an array of `segments` with `start`/`end`/`text`,
        // so the existing normaliser handles it without a special parser.
        let parsed = normalize_transcript_to_vtt(parakeet_json).expect("parakeet JSON valid");
        assert!(parsed.content.starts_with("WEBVTT"));
        assert_eq!(parsed.cue_count, 1);
        assert_eq!(parsed.language.as_deref(), Some("en"));
        assert!(parsed.content.contains("hello world"));
        assert!(parsed.content.contains("00:00:00.000 --> 00:00:01.000"));
    }

    #[test]
    fn parakeet_config_defaults_url_to_none() {
        let config = Config::from_lookup(|_| None);
        assert!(config.parakeet_asr_url.is_none());
    }

    #[test]
    fn parakeet_config_reads_url_when_set() {
        let mut env = std::collections::HashMap::new();
        env.insert("PARAKEET_ASR_URL", "https://asr.example.com");
        let config = Config::from_lookup(|k| env.get(k).map(|v| v.to_string()));
        assert_eq!(
            config.parakeet_asr_url.as_deref(),
            Some("https://asr.example.com")
        );
    }

    #[test]
    fn audio_analyzer_config_reads_url_when_set() {
        assert!(Config::from_lookup(|_| None).audio_analyzer_url.is_none());
        let config = Config::from_lookup(|k| {
            (k == "AUDIO_ANALYZER_URL").then(|| " https://analyzer.example.com ".to_string())
        });
        assert_eq!(
            config.audio_analyzer_url.as_deref(),
            Some("https://analyzer.example.com")
        );
    }

    #[test]
    fn identity_token_cache_is_keyed_by_audience() {
        // Two different audiences must not share cache entries — otherwise
        // a token signed for sidecar A would be sent to sidecar B and
        // rejected by IAM with a confusing 401.
        let cache_a = identity_token_cache_for_audience("https://a.example.com");
        let cache_b = identity_token_cache_for_audience("https://b.example.com");
        let now = Instant::now();
        cache_a.set("token-a".to_string(), Duration::from_secs(60), now);
        cache_b.set("token-b".to_string(), Duration::from_secs(60), now);
        assert_eq!(cache_a.get(now), Some("token-a".to_string()));
        assert_eq!(cache_b.get(now), Some("token-b".to_string()));
        assert_ne!(cache_a.get(now), cache_b.get(now));
    }

    // --- empty-transcript classifier ---
    //
    // process_transcribe used to surface "no usable text" / "Transcription
    // output is empty" errors as HTTP 500, leaving no VTT in GCS at all.
    // The edge then served `GET /{hash}/vtt` as 202 in_progress forever,
    // even though transcription was complete and there simply was no
    // speech in the audio. is_empty_transcript_normalize_error lets the
    // caller distinguish "no content" from a real failure, so it can
    // substitute an empty VTT stub instead of erroring.

    #[test]
    fn empty_transcript_classifier_matches_no_usable_text_errors() {
        let err = anyhow::anyhow!("Transcription response contained no usable text");
        assert!(is_empty_transcript_normalize_error(&err));
        let err = anyhow::anyhow!("Transcription output had no usable text");
        assert!(is_empty_transcript_normalize_error(&err));
    }

    #[test]
    fn empty_transcript_classifier_matches_explicit_empty_output() {
        // normalize_transcript_to_vtt's first-line guard for an empty body.
        let err = anyhow::anyhow!("Transcription output is empty");
        assert!(is_empty_transcript_normalize_error(&err));
    }

    #[test]
    fn empty_transcript_classifier_rejects_real_failures() {
        // Genuine errors must NOT be reclassified as empty. Otherwise we'd
        // silently swallow real provider issues as "no transcription
        // available."
        for msg in [
            "Failed to read provider response: connection reset",
            "Transcription provider returned 503: try again",
            "Failed to parse Vertex AI JSON: expected value at line 1 column 1",
            "TRANSCRIPTION_API_URL is not configured",
            "",
        ] {
            let err = anyhow::anyhow!("{}", msg);
            assert!(
                !is_empty_transcript_normalize_error(&err),
                "{msg:?} should NOT be treated as an empty-transcript signal",
            );
        }
    }

    #[test]
    fn the_mp4_remux_copies_audio_instead_of_re_encoding_it() {
        // Re-encoding here made ffmpeg's native AAC encoder write a 5-byte
        // AudioSpecificConfig instead of preserving the input frames. A
        // previous commit removed `-c copy` from this path without anyone
        // noticing, so pin it.
        assert_eq!(
            AudioRemux::Copy.ffmpeg_args(),
            ["-c:a", "copy", "-bsf:a", "aac_adtstoasc"]
        );
    }

    #[test]
    fn the_remux_fallback_re_encodes_so_a_variant_is_never_dropped() {
        assert_eq!(
            AudioRemux::Reencode.ffmpeg_args(),
            ["-c:a", "aac", "-b:a", "128k"]
        );
    }

    #[test]
    fn skipping_priming_still_copies_and_restarts_each_stream_at_its_first_packet() {
        let skip = crate::priming::PrimingSkip {
            samples: 1984,
            sample_rate: 44100,
        };
        let args = AudioRemux::CopySkippingPriming(skip).ffmpeg_args();
        assert_eq!(
            args,
            [
                "-bsf:v",
                "setts=pts=PTS-STARTPTS:dts=DTS-STARTPTS",
                "-c:a",
                "copy",
                "-bsf:a",
                "aac_adtstoasc,setts=pts=PTS-STARTPTS:dts=DTS-STARTPTS",
            ]
        );
        // setts' `ts=` would give pts and dts one value and break B-frames,
        // and a skip in its ticks means different samples on different
        // ffmpeg versions. The skip goes into the edit list afterwards.
        assert!(!args
            .iter()
            .any(|arg| arg.contains("ts=TS") || arg.contains("TB") || arg.contains("1984")));
        // Signalled priming is skipped the same way; only the edit differs.
        assert_eq!(
            AudioRemux::CopySkippingPrimingAndPadding(skip).ffmpeg_args(),
            args
        );
    }

    #[test]
    fn every_remux_copies_the_picture_and_writes_a_faststart_mp4() {
        let ts = std::path::Path::new("/work/stream_720p.ts");
        let mp4 = std::path::Path::new("/work/stream_720p.mp4");
        let skip = crate::priming::PrimingSkip {
            samples: 3008,
            sample_rate: 44100,
        };
        for audio in [
            AudioRemux::Copy,
            AudioRemux::CopySkippingPriming(skip),
            AudioRemux::CopySkippingPrimingAndPadding(skip),
            AudioRemux::Reencode,
        ] {
            let args = crate::remux_ffmpeg_args(ts, mp4, audio);
            let (head, rest) = args.split_at(7);
            let (middle, tail) = rest.split_at(rest.len() - 3);
            assert_eq!(
                head,
                [
                    "-y",
                    "-v",
                    "warning",
                    "-i",
                    "/work/stream_720p.ts",
                    "-c:v",
                    "copy"
                ]
            );
            assert_eq!(middle, audio.ffmpeg_args(), "{audio:?}");
            assert_eq!(tail, ["-movflags", "+faststart", "/work/stream_720p.mp4"]);
        }
    }

    #[test]
    fn explicit_gcp_credentials_detection_ignores_blank_values() {
        assert!(!crate::has_explicit_gcp_credentials_in_lookup(|_| None));
        assert!(!crate::has_explicit_gcp_credentials_in_lookup(|_| {
            Some("   ".to_string())
        }));
        assert!(crate::has_explicit_gcp_credentials_in_lookup(|k| {
            (k == "GOOGLE_APPLICATION_CREDENTIALS").then(|| "/run/secrets/gcp-sa.json".to_string())
        }));
        assert!(crate::has_explicit_gcp_credentials_in_lookup(|k| {
            (k == "GOOGLE_APPLICATION_CREDENTIALS_JSON").then(|| "{}".to_string())
        }));
    }

    #[test]
    fn token_expires_in_secs_clamps_expired_timestamps_to_zero() {
        let now = 1_700_000_000_i64;
        let future = time::OffsetDateTime::from_unix_timestamp(now + 3600).unwrap();
        let past = time::OffsetDateTime::from_unix_timestamp(now - 30).unwrap();
        assert_eq!(crate::token_expires_in_secs(Some(future), now), Some(3600));
        assert_eq!(crate::token_expires_in_secs(Some(past), now), Some(0));
        assert_eq!(crate::token_expires_in_secs(None, now), None);
    }

    #[test]
    fn parse_iam_id_token_response_accepts_token_and_rejects_empty_or_invalid() {
        assert_eq!(
            crate::parse_iam_id_token_response(r#"{"token":"  jwt.body.sig  "}"#).unwrap(),
            "jwt.body.sig"
        );
        assert!(crate::parse_iam_id_token_response(r#"{"token":"   "}"#).is_err());
        assert!(crate::parse_iam_id_token_response(r#"{}"#).is_err());
        assert!(crate::parse_iam_id_token_response("not json").is_err());
    }

    #[test]
    fn service_account_email_validation_rejects_url_injection() {
        assert!(crate::is_valid_service_account_email(
            "divine-transcoder-worker@rich-compiler-479518-d2.iam.gserviceaccount.com"
        ));
        for invalid in [
            "",
            "no-at-sign.iam.gserviceaccount.com",
            "user@nodot",
            "user@a@b.com",
            "user/../other@project.iam.gserviceaccount.com",
            "user@project.iam.gserviceaccount.com?alt=json",
            "user@project.iam.gserviceaccount.com#frag",
            "user name@project.iam.gserviceaccount.com",
        ] {
            assert!(
                !crate::is_valid_service_account_email(invalid),
                "unexpectedly accepted {invalid:?}"
            );
        }
    }

    #[test]
    fn add_720p_entry_to_master_mirrors_single_480p_variant() {
        let input = "\
#EXTM3U
#EXT-X-VERSION:3
#EXT-X-STREAM-INF:BANDWIDTH=1200000,RESOLUTION=480x480,CODECS=\"avc1.4d401e,mp4a.40.2\"
stream_480p.m3u8
";
        let output = crate::add_720p_entry_to_master(input).unwrap();
        assert_eq!(
            output,
            "\
#EXTM3U
#EXT-X-VERSION:3
#EXT-X-STREAM-INF:BANDWIDTH=1200000,RESOLUTION=480x480,CODECS=\"avc1.4d401e,mp4a.40.2\"
stream_720p.m3u8
#EXT-X-STREAM-INF:BANDWIDTH=1200000,RESOLUTION=480x480,CODECS=\"avc1.4d401e,mp4a.40.2\"
stream_480p.m3u8
"
        );
        assert!(crate::add_720p_entry_to_master("#EXTM3U\n").is_err());
        assert!(crate::add_720p_entry_to_master("#EXTM3U\nstream_480p.m3u8\n").is_err());
        assert!(crate::add_720p_entry_to_master(&output).is_err());
        let crlf = input.replace('\n', "\r\n");
        assert_eq!(crate::add_720p_entry_to_master(&crlf).unwrap(), output);
    }

    #[tokio::test]
    async fn files_identical_streams_chunks_and_rejects_mismatches() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a.ts");
        let b = dir.path().join("b.ts");
        let missing = dir.path().join("missing.ts");

        // Empty files must return false.
        tokio::fs::write(&a, b"").await.unwrap();
        tokio::fs::write(&b, b"").await.unwrap();
        assert!(!crate::files_identical(&a, &b).await);
        assert!(!crate::files_identical(&a, &missing).await);

        // Multi-chunk identical payload (> 64 KiB) returns true.
        let mut payload = vec![0xABu8; 150_000];
        tokio::fs::write(&a, &payload).await.unwrap();
        tokio::fs::write(&b, &payload).await.unwrap();
        assert!(crate::files_identical(&a, &b).await);

        // Same length, single byte flipped in the final chunk returns false.
        payload[149_999] ^= 0xFF;
        tokio::fs::write(&b, &payload).await.unwrap();
        assert!(!crate::files_identical(&a, &b).await);

        // Different lengths return false.
        tokio::fs::write(&b, &payload[..100_000]).await.unwrap();
        assert!(!crate::files_identical(&a, &b).await);
    }

    #[tokio::test]
    async fn mirror_480p_as_720p_validates_and_mirrors_all_outputs() {
        let dir = tempfile::tempdir().unwrap();
        tokio::fs::write(dir.path().join("stream_480p.ts"), b"ts-bytes")
            .await
            .unwrap();
        tokio::fs::write(
            dir.path().join("stream_480p.m3u8"),
            "#EXTM3U\n#EXTINF:2.0,\nstream_480p.ts\n#EXT-X-ENDLIST\n",
        )
        .await
        .unwrap();
        tokio::fs::write(
            dir.path().join("master.m3u8"),
            "#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-STREAM-INF:BANDWIDTH=1200000,RESOLUTION=480x480\nstream_480p.m3u8\n",
        )
        .await
        .unwrap();

        crate::mirror_480p_as_720p(dir.path()).await.unwrap();
        assert_eq!(
            tokio::fs::read(dir.path().join("stream_720p.ts"))
                .await
                .unwrap(),
            b"ts-bytes"
        );
        let pl720 = tokio::fs::read_to_string(dir.path().join("stream_720p.m3u8"))
            .await
            .unwrap();
        assert!(pl720.contains("stream_720p.ts"));
        assert!(!pl720.contains("stream_480p.ts"));

        // Re-running must fail because master.m3u8 already has stream_720p.m3u8.
        assert!(crate::mirror_480p_as_720p(dir.path()).await.is_err());

        // Missing stream_480p.ts reference in playlist must fail.
        let bad = tempfile::tempdir().unwrap();
        tokio::fs::write(bad.path().join("stream_480p.ts"), b"ts-bytes")
            .await
            .unwrap();
        tokio::fs::write(bad.path().join("stream_480p.m3u8"), "#EXTM3U\n")
            .await
            .unwrap();
        tokio::fs::write(
            bad.path().join("master.m3u8"),
            "#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=1200000\nstream_480p.m3u8\n",
        )
        .await
        .unwrap();
        assert!(crate::mirror_480p_as_720p(bad.path()).await.is_err());
    }

    #[tokio::test]
    #[ignore = "requires ffmpeg and ffprobe"]
    async fn encode_hls_single_variant_video_only_480p_mirrors_720p_and_mp4() {
        let dir = tempfile::tempdir().unwrap();
        let input = dir.path().join("source_480_silent.mp4");
        let output = dir.path().join("hls");
        tokio::fs::create_dir(&output).await.unwrap();

        let status = tokio::process::Command::new("ffmpeg")
            .args([
                "-v",
                "error",
                "-y",
                "-f",
                "lavfi",
                "-i",
                "testsrc2=size=480x480:rate=25:duration=2",
                "-c:v",
                "libx264",
                "-profile:v",
                "main",
                "-bf",
                "2",
                "-pix_fmt",
                "yuv420p",
            ])
            .arg(&input)
            .status()
            .await
            .unwrap();
        assert!(status.success());

        let info = crate::probe_video(&input).await.unwrap();
        assert!(!info.has_audio);
        crate::encode_hls(&input, &output, false, &info)
            .await
            .unwrap();
        crate::remux_ts_to_fmp4(&output, crate::MediaPolicy::AllowEncode)
            .await
            .unwrap();
        crate::require_progressive_outputs(&output).await.unwrap();
        assert_eq!(
            tokio::fs::read(output.join("stream_720p.mp4"))
                .await
                .unwrap(),
            tokio::fs::read(output.join("stream_480p.mp4"))
                .await
                .unwrap()
        );
        let probed = crate::probe_video(&output.join("stream_720p.mp4"))
            .await
            .unwrap();
        assert_eq!((probed.display_width, probed.display_height), (480, 480));
        assert!(!probed.has_audio);
    }

    #[tokio::test]
    #[ignore = "requires ffmpeg and ffprobe"]
    async fn encode_hls_single_variant_for_480p_mirrors_720p_and_mp4() {
        let dir = tempfile::tempdir().unwrap();
        let input = dir.path().join("source_480.mp4");
        let output = dir.path().join("hls");
        tokio::fs::create_dir(&output).await.unwrap();

        let status = tokio::process::Command::new("ffmpeg")
            .args([
                "-v",
                "error",
                "-y",
                "-f",
                "lavfi",
                "-i",
                "testsrc2=size=480x480:rate=25:duration=2",
                "-f",
                "lavfi",
                "-i",
                "sine=frequency=440:sample_rate=44100:duration=2",
                "-c:v",
                "libx264",
                "-profile:v",
                "main",
                "-bf",
                "2",
                "-pix_fmt",
                "yuv420p",
                "-c:a",
                "aac",
                "-b:a",
                "64k",
            ])
            .arg(&input)
            .status()
            .await
            .unwrap();
        assert!(status.success());

        let info = crate::probe_video(&input).await.unwrap();
        let variants = crate::encode_hls(&input, &output, false, &info)
            .await
            .unwrap();
        assert_eq!(variants.len(), 2);

        let master = tokio::fs::read_to_string(output.join("master.m3u8"))
            .await
            .unwrap();
        assert!(master.contains("stream_720p.m3u8"));
        assert!(master.contains("stream_480p.m3u8"));

        let pl_720 = tokio::fs::read_to_string(output.join("stream_720p.m3u8"))
            .await
            .unwrap();
        let pl_480 = tokio::fs::read_to_string(output.join("stream_480p.m3u8"))
            .await
            .unwrap();
        assert!(pl_720.contains("stream_720p.ts"));
        assert!(!pl_720.contains("stream_480p.ts"));
        assert!(pl_480.contains("stream_480p.ts"));

        assert_eq!(
            tokio::fs::read(output.join("stream_720p.ts"))
                .await
                .unwrap(),
            tokio::fs::read(output.join("stream_480p.ts"))
                .await
                .unwrap(),
            "single-variant <=480p encode should mirror stream_480p.ts to stream_720p.ts"
        );

        crate::remux_ts_to_fmp4(&output, crate::MediaPolicy::AllowEncode)
            .await
            .unwrap();
        crate::require_progressive_outputs(&output).await.unwrap();
        assert_eq!(
            tokio::fs::read(output.join("stream_720p.mp4"))
                .await
                .unwrap(),
            tokio::fs::read(output.join("stream_480p.mp4"))
                .await
                .unwrap(),
            "identical TS variants should mirror stream_720p.mp4 to stream_480p.mp4"
        );
        let probed = crate::probe_video(&output.join("stream_720p.mp4"))
            .await
            .unwrap();
        assert_eq!((probed.display_width, probed.display_height), (480, 480));
        assert!(probed.has_audio);
    }

    #[tokio::test]
    #[ignore = "requires ffmpeg and ffprobe"]
    async fn encoded_sound_skips_its_priming_and_padding_in_the_mp4() {
        use crate::mp4::{read_movie_facts, track_edits_of, EMPTY_EDIT};

        for sample_rate in [44_100, 48_000] {
            let dir = tempfile::tempdir().unwrap();
            let input = dir.path().join("source.mp4");
            let output = dir.path().join("hls");
            tokio::fs::create_dir(&output).await.unwrap();
            let status = tokio::process::Command::new("ffmpeg")
                .args(["-v", "error", "-y", "-f", "lavfi", "-i"])
                .arg("testsrc2=size=480x480:rate=30:duration=2")
                .args(["-f", "lavfi", "-i"])
                .arg(format!(
                    "sine=frequency=440:sample_rate={sample_rate}:duration=2"
                ))
                .args(["-c:v", "libx264", "-pix_fmt", "yuv420p", "-c:a", "aac"])
                .arg(&input)
                .status()
                .await
                .unwrap();
            assert!(status.success());

            let info = crate::probe_video(&input).await.unwrap();
            crate::encode_hls(&input, &output, false, &info)
                .await
                .unwrap();
            let ts = output.join("stream_480p.ts");
            let mp4 = output.join("stream_480p.mp4");
            crate::remux_variant(&ts, &mp4, "stream_480p", crate::MediaPolicy::AllowEncode)
                .await
                .unwrap();

            // The `.ts` carried the encoder's priming as sound ahead of the
            // picture. The MP4 skips it instead of delaying the picture, so
            // both start at zero exactly as in the `.ts`, and the sound ends
            // with the picture rather than playing the end padding.
            let data = tokio::fs::read(&mp4).await.unwrap();
            let video = track_edits_of(&data, b"vide").unwrap();
            let sound = track_edits_of(&data, b"soun").unwrap();
            assert_eq!(video.len(), 1, "{sample_rate}: {video:?}");
            assert_ne!(video[0].media_time, EMPTY_EDIT, "{sample_rate}");
            assert_eq!(sound.len(), 1, "{sample_rate}: {sound:?}");
            assert_eq!(sound[0].media_time, 1024, "{sample_rate}");
            assert_eq!(
                sound[0].segment_duration, video[0].segment_duration,
                "{sample_rate}"
            );
            let facts = read_movie_facts(&data).unwrap();
            assert_eq!(Some(facts.duration), facts.video_duration);
            assert!(facts.has_usable_audio_config());

            // Copy-only remuxes look for unsignalled silence only (#430), so
            // the same `.ts` keeps today's layout there.
            crate::remux_variant(&ts, &mp4, "stream_480p", crate::MediaPolicy::CopyOnly)
                .await
                .unwrap();
            let data = tokio::fs::read(&mp4).await.unwrap();
            let video = track_edits_of(&data, b"vide").unwrap();
            assert_eq!(video[0].media_time, EMPTY_EDIT, "{sample_rate}");
            assert_eq!(track_edits_of(&data, b"soun").unwrap()[0].media_time, 0);
        }
    }

    #[tokio::test]
    #[ignore = "requires ffmpeg and ffprobe"]
    async fn encode_hls_dual_variant_for_720p_produces_distinct_renditions() {
        let dir = tempfile::tempdir().unwrap();
        let input = dir.path().join("source_720.mp4");
        let output = dir.path().join("hls");
        tokio::fs::create_dir(&output).await.unwrap();

        let status = tokio::process::Command::new("ffmpeg")
            .args([
                "-v",
                "error",
                "-y",
                "-f",
                "lavfi",
                "-i",
                "testsrc2=size=720x720:rate=25:duration=2",
                "-f",
                "lavfi",
                "-i",
                "sine=frequency=440:sample_rate=44100:duration=2",
                "-c:v",
                "libx264",
                "-crf",
                "16",
                "-pix_fmt",
                "yuv420p",
                "-c:a",
                "aac",
                "-b:a",
                "64k",
            ])
            .arg(&input)
            .status()
            .await
            .unwrap();
        assert!(status.success());

        let info = crate::probe_video(&input).await.unwrap();
        crate::encode_hls(&input, &output, false, &info)
            .await
            .unwrap();
        crate::remux_ts_to_fmp4(&output, crate::MediaPolicy::AllowEncode)
            .await
            .unwrap();
        crate::require_progressive_outputs(&output).await.unwrap();

        assert_ne!(
            tokio::fs::read(output.join("stream_720p.ts"))
                .await
                .unwrap(),
            tokio::fs::read(output.join("stream_480p.ts"))
                .await
                .unwrap(),
            ">480p inputs must still produce distinct 720p and 480p renditions"
        );
        let p720 = crate::probe_video(&output.join("stream_720p.mp4"))
            .await
            .unwrap();
        let p480 = crate::probe_video(&output.join("stream_480p.mp4"))
            .await
            .unwrap();
        assert_eq!((p720.display_width, p720.display_height), (720, 720));
        assert_eq!((p480.display_width, p480.display_height), (480, 480));
    }

    #[test]
    fn extract_source_bitrates_reads_stream_tags_and_container_fallbacks() {
        // Direct stream bit_rate strings.
        let video = serde_json::json!({
            "codec_type": "video",
            "bit_rate": "650000",
            "duration": "6.0"
        });
        let audio = serde_json::json!({
            "codec_type": "audio",
            "bit_rate": "64000"
        });
        let format = serde_json::json!({
            "bit_rate": "800000",
            "duration": "6.0",
            "size": "600000"
        });
        assert_eq!(
            crate::extract_source_bitrates(&video, Some(&audio), &format, None),
            (Some(650_000), Some(64_000))
        );

        // Numeric stream bit_rate values.
        let video_num = serde_json::json!({ "codec_type": "video", "bit_rate": 420_000 });
        let audio_num = serde_json::json!({ "codec_type": "audio", "bit_rate": 48_000 });
        assert_eq!(
            crate::extract_source_bitrates(
                &video_num,
                Some(&audio_num),
                &serde_json::json!({}),
                None
            ),
            (Some(420_000), Some(48_000))
        );

        // MKV/WebM BPS tags when bit_rate is omitted or N/A.
        let video_bps_tag = serde_json::json!({
            "codec_type": "video",
            "bit_rate": "N/A",
            "tags": { "BPS-eng": "512000" }
        });
        let audio_bps_tag = serde_json::json!({
            "codec_type": "audio",
            "tags": { "BPS": "96000" }
        });
        assert_eq!(
            crate::extract_source_bitrates(
                &video_bps_tag,
                Some(&audio_bps_tag),
                &serde_json::json!({}),
                None
            ),
            (Some(512_000), Some(96_000))
        );

        // Container format.bit_rate fallback subtracts known audio bitrate.
        let video_no_rate = serde_json::json!({ "codec_type": "video", "duration": "6.0" });
        assert_eq!(
            crate::extract_source_bitrates(&video_no_rate, Some(&audio), &format, None),
            (Some(736_000), Some(64_000))
        );

        // File size / duration fallback when format.bit_rate is missing.
        let format_no_rate = serde_json::json!({ "duration": "6.0" });
        assert_eq!(
            crate::extract_source_bitrates(
                &video_no_rate,
                Some(&audio),
                &format_no_rate,
                Some(450_000)
            ),
            (Some(536_000), Some(64_000))
        );

        // Bogus / zero / container <= audio metadata returns None cleanly.
        let format_smaller_than_audio =
            serde_json::json!({ "bit_rate": "32000", "duration": "6.0" });
        assert_eq!(
            crate::extract_source_bitrates(
                &video_no_rate,
                Some(&audio),
                &format_smaller_than_audio,
                None
            ),
            (None, Some(64_000))
        );
        let video_zero = serde_json::json!({ "codec_type": "video", "bit_rate": "0" });
        assert_eq!(
            crate::extract_source_bitrates(&video_zero, None, &serde_json::json!({}), None),
            (None, None)
        );
    }

    #[test]
    fn hls_encode_plan_caps_bitrates_and_single_encodes_low_bitrate_hd() {
        let info =
            |w: u32, h: u32, video_bps: Option<u64>, audio_bps: Option<u64>| crate::VideoInfo {
                width: w,
                height: h,
                rotation: 0,
                display_width: w,
                display_height: h,
                has_audio: audio_bps.is_some(),
                preserve_source_timing: false,
                video_bitrate_bps: video_bps,
                audio_bitrate_bps: audio_bps,
            };

        // High-bitrate 1080p stays on the standard dual ladder.
        let high_hd =
            crate::HlsEncodePlan::for_video(&info(1920, 1080, Some(6_000_000), Some(192_000)));
        assert_eq!(
            high_hd,
            crate::HlsEncodePlan::Dual {
                high: crate::RenditionPlan {
                    width: 1280,
                    height: 720,
                    video_maxrate_bps: 2_500_000,
                    video_bufsize_bps: 5_000_000,
                    audio_bitrate_bps: 128_000,
                },
                low: crate::RenditionPlan {
                    width: 854,
                    height: 480,
                    video_maxrate_bps: 1_000_000,
                    video_bufsize_bps: 2_000_000,
                    audio_bitrate_bps: 96_000,
                },
            }
        );

        // Mid-bitrate 720p (1.6 Mbps video, 64k audio) caps both 720p video and both audio tracks.
        let mid_hd =
            crate::HlsEncodePlan::for_video(&info(1280, 720, Some(1_600_000), Some(64_000)));
        assert_eq!(
            mid_hd,
            crate::HlsEncodePlan::Dual {
                high: crate::RenditionPlan {
                    width: 1280,
                    height: 720,
                    video_maxrate_bps: 1_600_000,
                    video_bufsize_bps: 3_200_000,
                    audio_bitrate_bps: 64_000,
                },
                low: crate::RenditionPlan {
                    width: 854,
                    height: 480,
                    video_maxrate_bps: 1_000_000,
                    video_bufsize_bps: 2_000_000,
                    audio_bitrate_bps: 64_000,
                },
            }
        );

        // Low-bitrate 720p (600 kbps video, 48k audio) single-encodes at 720p dimensions (no redundant 480p pass).
        let low_hd = crate::HlsEncodePlan::for_video(&info(720, 1280, Some(600_000), Some(48_000)));
        assert_eq!(
            low_hd,
            crate::HlsEncodePlan::Single(crate::RenditionPlan {
                width: 720,
                height: 1280,
                video_maxrate_bps: 600_000,
                video_bufsize_bps: 1_200_000,
                audio_bitrate_bps: 48_000,
            })
        );

        // Boundary: 1,000,000 bps is <= 480p cap -> single; 1,001,000 bps -> dual.
        assert!(matches!(
            crate::HlsEncodePlan::for_video(&info(1280, 720, Some(1_000_000), Some(128_000))),
            crate::HlsEncodePlan::Single(_)
        ));
        assert!(matches!(
            crate::HlsEncodePlan::for_video(&info(1280, 720, Some(1_001_000), Some(128_000))),
            crate::HlsEncodePlan::Dual { .. }
        ));

        // Low-bitrate <=480p caps video and audio below defaults and truncates down to whole kbps.
        let low_sd = crate::HlsEncodePlan::for_video(&info(480, 480, Some(350_999), Some(48_500)));
        assert_eq!(
            low_sd,
            crate::HlsEncodePlan::Single(crate::RenditionPlan {
                width: 480,
                height: 480,
                video_maxrate_bps: 350_000,
                video_bufsize_bps: 700_000,
                audio_bitrate_bps: 48_000,
            })
        );

        // Safety floor protects VBV and AAC encoder on extreme/tiny metadata.
        let tiny = crate::HlsEncodePlan::for_video(&info(480, 480, Some(20_000), Some(8_000)));
        assert_eq!(
            tiny,
            crate::HlsEncodePlan::Single(crate::RenditionPlan {
                width: 480,
                height: 480,
                video_maxrate_bps: 100_000,
                video_bufsize_bps: 200_000,
                audio_bitrate_bps: 32_000,
            })
        );

        // Unknown source bitrates fall back to the existing defaults.
        let unknown_hd = crate::HlsEncodePlan::for_video(&info(1920, 1080, None, None));
        assert_eq!(
            unknown_hd,
            crate::HlsEncodePlan::Dual {
                high: crate::RenditionPlan {
                    width: 1280,
                    height: 720,
                    video_maxrate_bps: 2_500_000,
                    video_bufsize_bps: 5_000_000,
                    audio_bitrate_bps: 128_000,
                },
                low: crate::RenditionPlan {
                    width: 854,
                    height: 480,
                    video_maxrate_bps: 1_000_000,
                    video_bufsize_bps: 2_000_000,
                    audio_bitrate_bps: 96_000,
                },
            }
        );
    }

    #[test]
    fn build_hls_ffmpeg_args_applies_capped_bitrates_for_cpu_and_gpu() {
        // Portrait 720x1280 low-bitrate single-variant uses 720x1280 scale (not 480x854) and capped rates.
        let portrait_low = crate::VideoInfo {
            width: 720,
            height: 1280,
            rotation: 0,
            display_width: 720,
            display_height: 1280,
            has_audio: true,
            preserve_source_timing: false,
            video_bitrate_bps: Some(600_000),
            audio_bitrate_bps: Some(64_000),
        };
        let plan = crate::HlsEncodePlan::for_video(&portrait_low);

        let cpu_args = crate::build_hls_ffmpeg_args(
            "in.mp4",
            "out/stream_%v.m3u8",
            false,
            &portrait_low,
            &plan,
        );
        assert!(cpu_args
            .windows(2)
            .any(|w| w == ["-filter:v:0", "scale=-2:1280"]));
        assert!(cpu_args.windows(2).any(|w| w == ["-maxrate:v:0", "600k"]));
        assert!(cpu_args.windows(2).any(|w| w == ["-bufsize:v:0", "1200k"]));
        assert!(cpu_args.windows(2).any(|w| w == ["-b:a:0", "64k"]));
        assert!(cpu_args
            .windows(2)
            .any(|w| w == ["-var_stream_map", "v:0,a:0,name:480p"]));
        assert!(!cpu_args.iter().any(|a| a == "-c:v:1"));

        let gpu_args = crate::build_hls_ffmpeg_args(
            "in.mp4",
            "out/stream_%v.m3u8",
            true,
            &portrait_low,
            &plan,
        );
        assert!(gpu_args
            .windows(2)
            .any(|w| w == ["-filter:v:0", "scale_cuda=720:1280:interp_algo=lanczos"]));
        assert!(gpu_args.windows(2).any(|w| w == ["-c:v:0", "h264_nvenc"]));
        assert!(gpu_args.windows(2).any(|w| w == ["-maxrate:v:0", "600k"]));
        assert!(gpu_args.windows(2).any(|w| w == ["-bufsize:v:0", "1200k"]));
        assert!(gpu_args.windows(2).any(|w| w == ["-b:a:0", "64k"]));

        // Dual-variant mid-bitrate 720p caps 720p video to 1500k and both audio streams to 64k.
        let landscape_mid = crate::VideoInfo {
            width: 1280,
            height: 720,
            rotation: 0,
            display_width: 1280,
            display_height: 720,
            has_audio: true,
            preserve_source_timing: false,
            video_bitrate_bps: Some(1_500_000),
            audio_bitrate_bps: Some(64_000),
        };
        let dual_plan = crate::HlsEncodePlan::for_video(&landscape_mid);
        let dual_args = crate::build_hls_ffmpeg_args(
            "in.mp4",
            "out/stream_%v.m3u8",
            false,
            &landscape_mid,
            &dual_plan,
        );
        assert!(dual_args.windows(2).any(|w| w == ["-maxrate:v:0", "1500k"]));
        assert!(dual_args.windows(2).any(|w| w == ["-bufsize:v:0", "3000k"]));
        assert!(dual_args.windows(2).any(|w| w == ["-maxrate:v:1", "1000k"]));
        assert!(dual_args.windows(2).any(|w| w == ["-bufsize:v:1", "2000k"]));
        assert!(dual_args.windows(2).any(|w| w == ["-b:a:0", "64k"]));
        assert!(dual_args.windows(2).any(|w| w == ["-b:a:1", "64k"]));
    }

    #[tokio::test]
    #[ignore = "requires ffmpeg and ffprobe"]
    async fn encode_hls_low_bitrate_720p_single_encodes_and_caps_bitrate() {
        let dir = tempfile::tempdir().unwrap();
        let input = dir.path().join("source_720_low.mp4");
        let output = dir.path().join("hls");
        tokio::fs::create_dir(&output).await.unwrap();

        let status = tokio::process::Command::new("ffmpeg")
            .args([
                "-v",
                "error",
                "-y",
                "-f",
                "lavfi",
                "-i",
                "testsrc2=size=720x720:rate=25:duration=4",
                "-f",
                "lavfi",
                "-i",
                "sine=frequency=440:sample_rate=44100:duration=4",
                "-c:v",
                "libx264",
                "-pix_fmt",
                "yuv420p",
                "-b:v",
                "350k",
                "-maxrate",
                "350k",
                "-bufsize",
                "700k",
                "-c:a",
                "aac",
                "-b:a",
                "48k",
            ])
            .arg(&input)
            .status()
            .await
            .unwrap();
        assert!(status.success());

        let info = crate::probe_video(&input).await.unwrap();
        let src_video_bps = info.video_bitrate_bps.expect("source video bitrate probed");
        let src_audio_bps = info.audio_bitrate_bps.expect("source audio bitrate probed");
        assert!(
            src_video_bps <= 600_000,
            "expected low-bitrate source, got {src_video_bps} bps"
        );
        assert!(
            src_audio_bps <= 72_000,
            "expected ~48k source audio, got {src_audio_bps} bps"
        );

        let variants = crate::encode_hls(&input, &output, false, &info)
            .await
            .unwrap();
        assert_eq!(variants.len(), 2);
        assert!(variants[0].bandwidth as u64 <= src_video_bps);
        assert_eq!(variants[0].bandwidth, variants[1].bandwidth);

        // Low-bitrate 720p should single-encode and mirror rather than run a second 480p encode.
        assert_eq!(
            tokio::fs::read(output.join("stream_720p.ts"))
                .await
                .unwrap(),
            tokio::fs::read(output.join("stream_480p.ts"))
                .await
                .unwrap(),
            "low-bitrate >480p clip should single-encode and mirror"
        );

        crate::remux_ts_to_fmp4(&output, crate::MediaPolicy::AllowEncode)
            .await
            .unwrap();
        crate::require_progressive_outputs(&output).await.unwrap();
        assert_eq!(
            tokio::fs::read(output.join("stream_720p.mp4"))
                .await
                .unwrap(),
            tokio::fs::read(output.join("stream_480p.mp4"))
                .await
                .unwrap()
        );

        let out_info = crate::probe_video(&output.join("stream_720p.mp4"))
            .await
            .unwrap();
        assert_eq!(
            (out_info.display_width, out_info.display_height),
            (720, 720)
        );
        let out_video_bps = out_info
            .video_bitrate_bps
            .expect("output video bitrate probed");
        let out_audio_bps = out_info
            .audio_bitrate_bps
            .expect("output audio bitrate probed");
        // VBV keeps output tightly bounded near source bitrate (never inflating toward 2.5 Mbps).
        assert!(
            out_video_bps <= src_video_bps + 200_000,
            "output video bitrate {out_video_bps} inflated well above source {src_video_bps}"
        );
        assert!(
            out_audio_bps <= 80_000,
            "output audio bitrate {out_audio_bps} inflated toward 128k (source {src_audio_bps})"
        );
    }

    #[tokio::test]
    #[ignore = "requires ffmpeg and ffprobe"]
    async fn encode_hls_low_bitrate_480p_caps_video_and_audio_bitrate() {
        let dir = tempfile::tempdir().unwrap();
        let input = dir.path().join("source_480_low.mp4");
        let output = dir.path().join("hls");
        tokio::fs::create_dir(&output).await.unwrap();

        let status = tokio::process::Command::new("ffmpeg")
            .args([
                "-v",
                "error",
                "-y",
                "-f",
                "lavfi",
                "-i",
                "testsrc2=size=480x480:rate=25:duration=4",
                "-f",
                "lavfi",
                "-i",
                "sine=frequency=440:sample_rate=44100:duration=4",
                "-c:v",
                "libx264",
                "-profile:v",
                "main",
                "-bf",
                "2",
                "-pix_fmt",
                "yuv420p",
                "-b:v",
                "250k",
                "-maxrate",
                "250k",
                "-bufsize",
                "500k",
                "-c:a",
                "aac",
                "-b:a",
                "48k",
            ])
            .arg(&input)
            .status()
            .await
            .unwrap();
        assert!(status.success());

        let info = crate::probe_video(&input).await.unwrap();
        let src_video_bps = info.video_bitrate_bps.expect("source video bitrate probed");
        assert!(
            src_video_bps <= 450_000,
            "unexpected source bitrate {src_video_bps}"
        );

        crate::encode_hls(&input, &output, false, &info)
            .await
            .unwrap();
        crate::remux_ts_to_fmp4(&output, crate::MediaPolicy::AllowEncode)
            .await
            .unwrap();
        let out_info = crate::probe_video(&output.join("stream_720p.mp4"))
            .await
            .unwrap();
        let out_video_bps = out_info
            .video_bitrate_bps
            .expect("output video bitrate probed");
        let out_audio_bps = out_info
            .audio_bitrate_bps
            .expect("output audio bitrate probed");
        assert!(
            out_video_bps <= src_video_bps + 150_000,
            "480p output video bitrate {out_video_bps} inflated above source {src_video_bps}"
        );
        assert!(
            out_audio_bps <= 80_000,
            "480p output audio bitrate {out_audio_bps} inflated toward 128k"
        );
    }
}

fn summarize_vtt(vtt: &str) -> (u32, u64) {
    let mut cues: u32 = 0;
    let mut max_end_ms: u64 = 0;
    for line in vtt.lines() {
        if !line.contains("-->") {
            continue;
        }
        cues = cues.saturating_add(1);
        let parts: Vec<&str> = line.split("-->").collect();
        if parts.len() != 2 {
            continue;
        }
        if let Some(end_ms) = parse_vtt_timestamp_ms(parts[1].trim()) {
            max_end_ms = max_end_ms.max(end_ms);
        }
    }
    (cues, max_end_ms)
}

fn parse_vtt_timestamp_ms(input: &str) -> Option<u64> {
    let parts: Vec<&str> = input.trim().split(':').collect();
    if parts.len() != 3 {
        return None;
    }

    let hours: u64 = parts[0].trim().parse().ok()?;
    let minutes: u64 = parts[1].trim().parse().ok()?;
    let sec_parts: Vec<&str> = parts[2].trim().split('.').collect();
    if sec_parts.len() != 2 {
        return None;
    }
    let seconds: u64 = sec_parts[0].trim().parse().ok()?;
    let millis: u64 = sec_parts[1].trim().parse().ok()?;

    Some((((hours * 60 + minutes) * 60 + seconds) * 1000) + millis)
}

fn format_vtt_timestamp(seconds: f64) -> String {
    let total_ms = (seconds.max(0.0) * 1000.0).round() as u64;
    let ms = total_ms % 1000;
    let total_seconds = total_ms / 1000;
    let s = total_seconds % 60;
    let total_minutes = total_seconds / 60;
    let m = total_minutes % 60;
    let h = total_minutes / 60;
    format!("{:02}:{:02}:{:02}.{:03}", h, m, s, ms)
}

fn first_chars(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

async fn upload_transcript_to_storage(
    storage: &object_storage::MediaStorage,
    hash: &str,
    vtt_content: &str,
) -> Result<()> {
    let key = format!("{hash}/vtt/main.vtt");
    storage
        .put_verified(
            &key,
            Bytes::copy_from_slice(vtt_content.as_bytes()),
            "text/vtt",
            HashMap::new(),
            None,
        )
        .await
        .with_context(|| format!("Failed to store transcript {key}"))?;
    info!("Uploaded transcript {}", key);
    Ok(())
}

/// How far the guessed frame rate may run ahead of the measured average before
/// the encode stops trusting it and emits the source's frames instead.
const FRAME_RATE_INFLATION_FACTOR: f64 = 1.5;

/// Parse an ffprobe rational such as `30/1` or `14220000/476197` into a
/// positive rate.
///
/// Both terms must be positive, because the caller compares the two rates as a
/// ratio: a negative average would make any positive guess look inflated and
/// silently change the encode for a source nothing is wrong with. An unusable
/// probe value has to fall out here as `None` instead.
fn parse_rational(value: &str) -> Option<f64> {
    let (num, den) = value.split_once('/')?;
    let num: f64 = num.trim().parse().ok()?;
    let den: f64 = den.trim().parse().ok()?;
    if num <= 0.0 || den <= 0.0 {
        return None;
    }
    Some(num / den)
}

/// Decide whether the encode must emit the source's own frames instead of
/// resampling to the rate FFmpeg guessed for the container.
///
/// FFmpeg writes constant-rate output at the input's `r_frame_rate`, which is a
/// guess at the *highest* rate the timestamps allow rather than the real one. A
/// source carrying one short gap between frames can guess 120 fps for 30 fps of
/// actual content, and the encode then duplicates every frame four times: the
/// rendition is larger for no added detail, and players that key off frame rate
/// treat it as high-frame-rate footage.
///
/// The signal for that is the guess running ahead of the measured average, but
/// the signal is deliberately not treated as a diagnosis. Genuine
/// variable-rate footage trips it too — a clip that holds one frame for a while
/// and then moves at 30 fps averages far below the rate its motion section
/// actually needs — and those two cases are not separable from the two numbers
/// alone. So the remedy has to be one that is correct for both: emit exactly the
/// frames the source carries, at their own timestamps. That removes the invented
/// duplicates in the inflated case and keeps every distinct frame in the
/// variable-rate case, which is why a false positive here costs nothing and the
/// threshold only has to bound how many encodes change behaviour.
fn should_preserve_source_timing(avg_frame_rate: &str, r_frame_rate: &str) -> bool {
    let (Some(avg), Some(guessed)) = (parse_rational(avg_frame_rate), parse_rational(r_frame_rate))
    else {
        return false;
    };
    guessed > avg * FRAME_RATE_INFLATION_FACTOR
}

fn parse_positive_u64(value: &serde_json::Value) -> Option<u64> {
    value
        .as_u64()
        .or_else(|| value.as_str()?.trim().parse::<u64>().ok())
        .filter(|&v| v > 0)
}

fn parse_positive_f64(value: &serde_json::Value) -> Option<f64> {
    value
        .as_f64()
        .or_else(|| value.as_str()?.trim().parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v > 0.0)
}

fn stream_bitrate_bps(stream: &serde_json::Value) -> Option<u64> {
    parse_positive_u64(&stream["bit_rate"])
        .or_else(|| parse_positive_u64(&stream["tags"]["BPS"]))
        .or_else(|| {
            stream["tags"]
                .as_object()?
                .iter()
                .find(|(k, _)| k.starts_with("BPS-"))
                .and_then(|(_, v)| parse_positive_u64(v))
        })
}

/// Extract `(video_bitrate_bps, audio_bitrate_bps)` from ffprobe stream and container metadata.
/// Falls back to container bitrate (or file size / duration) minus audio bitrate when the video
/// stream itself omits `bit_rate` (common in MKV/WebM/MOV).
fn extract_source_bitrates(
    video_stream: &serde_json::Value,
    audio_stream: Option<&serde_json::Value>,
    format: &serde_json::Value,
    file_bytes: Option<u64>,
) -> (Option<u64>, Option<u64>) {
    let audio_bps = audio_stream.and_then(stream_bitrate_bps);
    let video_bps = stream_bitrate_bps(video_stream).or_else(|| {
        let container_bps = parse_positive_u64(&format["bit_rate"]).or_else(|| {
            let size = parse_positive_u64(&format["size"]).or(file_bytes)?;
            let duration = parse_positive_f64(&video_stream["duration"])
                .or_else(|| parse_positive_f64(&format["duration"]))?;
            let bps = (size as f64) * 8.0 / duration;
            (bps.is_finite() && bps >= 1.0 && bps <= u64::MAX as f64).then_some(bps.floor() as u64)
        })?;
        let audio = audio_bps.unwrap_or(0);
        container_bps.checked_sub(audio).filter(|&v| v > 0)
    });
    (video_bps, audio_bps)
}

/// Probe video file with ffprobe to get dimensions, rotation, audio presence, and source bitrates.
async fn probe_video(input_path: &Path) -> Result<VideoInfo> {
    let input_str = input_path.to_string_lossy();

    let output = media_command::output(
        Command::new("ffprobe").args([
            "-v",
            "quiet",
            "-print_format",
            "json",
            "-show_streams",
            "-show_format",
            &input_str,
        ]),
        media_command::PROBE_TIMEOUT,
    )
    .await
    .map_err(|e| anyhow!("Failed to run ffprobe: {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(anyhow!("ffprobe failed: {}", stderr));
    }

    let json: serde_json::Value = serde_json::from_slice(&output.stdout)
        .map_err(|e| anyhow!("Failed to parse ffprobe output: {}", e))?;

    let streams = json["streams"]
        .as_array()
        .ok_or_else(|| anyhow!("No video stream found"))?;
    let stream = streams
        .iter()
        .find(|s| s["codec_type"] == "video")
        .ok_or_else(|| anyhow!("No video stream found"))?;
    let audio_stream = streams.iter().find(|s| s["codec_type"] == "audio");

    let width = stream["width"].as_u64().unwrap_or(0) as u32;
    let height = stream["height"].as_u64().unwrap_or(0) as u32;

    if width == 0 || height == 0 {
        return Err(anyhow!(
            "Could not determine video dimensions: {}x{}",
            width,
            height
        ));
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
                    // rotation can be a number or string in ffprobe output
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

    let rotation_abs = rotation.unsigned_abs();
    // Normalize to 0, 90, 180, 270
    let rotation_abs = match rotation_abs % 360 {
        r @ (0 | 90 | 180 | 270) => r,
        r if r > 315 || r < 45 => 0,
        r if r >= 45 && r < 135 => 90,
        r if r >= 135 && r < 225 => 180,
        _ => 270,
    };

    // Compute display dimensions (after applying rotation)
    let (display_width, display_height) = if rotation_abs == 90 || rotation_abs == 270 {
        (height, width)
    } else {
        (width, height)
    };

    let has_audio = audio_stream.is_some();
    let file_bytes = tokio::fs::metadata(input_path).await.ok().map(|m| m.len());
    let (video_bitrate_bps, audio_bitrate_bps) =
        extract_source_bitrates(stream, audio_stream, &json["format"], file_bytes);

    let avg_frame_rate = stream["avg_frame_rate"].as_str().unwrap_or("");
    let r_frame_rate = stream["r_frame_rate"].as_str().unwrap_or("");
    let preserve_source_timing = should_preserve_source_timing(avg_frame_rate, r_frame_rate);
    if preserve_source_timing {
        info!(
            "Frame rate guess {} runs ahead of measured {}, emitting source frames as-is",
            r_frame_rate, avg_frame_rate
        );
    }

    info!(
        "Video probe: raw={}x{}, rotation={}, display={}x{}, has_audio={}, \
         video_bitrate_bps={:?}, audio_bitrate_bps={:?}, avg_frame_rate={}, r_frame_rate={}",
        width,
        height,
        rotation_abs,
        display_width,
        display_height,
        has_audio,
        video_bitrate_bps,
        audio_bitrate_bps,
        avg_frame_rate,
        r_frame_rate
    );

    Ok(VideoInfo {
        width,
        height,
        rotation: rotation_abs,
        display_width,
        display_height,
        has_audio,
        preserve_source_timing,
        video_bitrate_bps,
        audio_bitrate_bps,
    })
}

/// Check if the video file has an audio stream
async fn check_has_audio(input_path: &Path) -> bool {
    let input_str = input_path.to_string_lossy();
    let output = media_command::output(
        Command::new("ffprobe").args([
            "-v",
            "quiet",
            "-print_format",
            "json",
            "-show_streams",
            "-select_streams",
            "a:0",
            &input_str,
        ]),
        media_command::PROBE_TIMEOUT,
    )
    .await;

    match output {
        Ok(out) if out.status.success() => {
            if let Ok(json) = serde_json::from_slice::<serde_json::Value>(&out.stdout) {
                json["streams"]
                    .as_array()
                    .map(|s| !s.is_empty())
                    .unwrap_or(false)
            } else {
                true // assume audio exists if parse fails (safe default)
            }
        }
        Err(error) => {
            warn!(%error, "Audio probe failed; attempting audio extraction");
            true
        }
        _ => true, // assume audio exists if probe fails (safe default)
    }
}

/// Compute target scale dimensions that fit within a bounding box while preserving aspect ratio.
/// Returns (target_width, target_height) with both values even (required by h264).
fn compute_scale_dimensions(
    display_width: u32,
    display_height: u32,
    max_long: u32,
    max_short: u32,
) -> (u32, u32) {
    let is_portrait = display_height > display_width;

    let (max_w, max_h) = if is_portrait {
        (max_short, max_long)
    } else {
        (max_long, max_short)
    };

    // Scale to fit within max_w x max_h while maintaining aspect ratio
    let scale_w = max_w as f64 / display_width as f64;
    let scale_h = max_h as f64 / display_height as f64;
    let scale = scale_w.min(scale_h).min(1.0); // Don't upscale

    // Round to even numbers (h264 requirement)
    let target_w = (((display_width as f64 * scale).round() as u32) + 1) & !1;
    let target_h = (((display_height as f64 * scale).round() as u32) + 1) & !1;

    (target_w.max(2), target_h.max(2))
}

async fn run_ffmpeg_hls(
    input_path: &Path,
    output_dir: &Path,
    use_gpu: bool,
    video_info: &VideoInfo,
    allow_reuse: bool,
    policy: MediaPolicy,
) -> Result<HlsGeneration> {
    if allow_reuse || policy == MediaPolicy::CopyOnly {
        match media_reuse::try_reuse(input_path, output_dir).await {
            Ok(true) => {
                hls_claim::count("stream_copy_completed");
                return Ok(HlsGeneration {
                    variants: hls_variants(),
                    method: HlsMethod::StreamCopy,
                });
            }
            Ok(false) if policy == MediaPolicy::CopyOnly => {
                hls_claim::count("archive_remux_incompatible");
                return Err(TerminalTranscode(anyhow!("archive_remux_incompatible")).into());
            }
            Ok(false) => hls_claim::count("stream_copy_rejected"),
            Err(error) if policy == MediaPolicy::CopyOnly => return Err(error),
            Err(error) => {
                warn!(%error, "Stream-copy attempt failed; using normal encoding");
                hls_claim::count("stream_copy_failed");
            }
        }
    }
    hls_claim::count("encode_started");
    Ok(HlsGeneration {
        variants: encode_hls(input_path, output_dir, use_gpu, video_info).await?,
        method: HlsMethod::Encode,
    })
}

const DEFAULT_720P_VIDEO_MAXRATE_BPS: u64 = 2_500_000;
const DEFAULT_480P_VIDEO_MAXRATE_BPS: u64 = 1_000_000;
const DEFAULT_SINGLE_480P_VIDEO_MAXRATE_BPS: u64 = 1_200_000;
const MIN_VIDEO_MAXRATE_BPS: u64 = 100_000;

const DEFAULT_720P_AUDIO_BITRATE_BPS: u64 = 128_000;
const DEFAULT_480P_AUDIO_BITRATE_BPS: u64 = 96_000;
const MIN_AUDIO_BITRATE_BPS: u64 = 32_000;

#[derive(Debug, Clone, PartialEq, Eq)]
struct RenditionPlan {
    width: u32,
    height: u32,
    video_maxrate_bps: u64,
    video_bufsize_bps: u64,
    audio_bitrate_bps: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum HlsEncodePlan {
    Single(RenditionPlan),
    Dual {
        high: RenditionPlan,
        low: RenditionPlan,
    },
}

fn cap_bitrate_bps(default_bps: u64, source_bps: Option<u64>, floor_bps: u64) -> u64 {
    let capped = match source_bps {
        Some(source) if source > 0 => default_bps.min(source.max(floor_bps)),
        _ => default_bps,
    };
    // Truncate to whole kbps so formatted FFmpeg flags never round above source bitrate.
    (capped / 1_000).max(floor_bps / 1_000) * 1_000
}

fn format_kbps(bps: u64) -> String {
    format!("{}k", bps / 1_000)
}

fn scale_filter(width: u32, height: u32, is_portrait: bool, effective_gpu: bool) -> String {
    if effective_gpu {
        format!("scale_cuda={width}:{height}:interp_algo=lanczos")
    } else if is_portrait {
        // Portrait: constrain height, auto-compute width (rounded to even)
        format!("scale=-2:{height}")
    } else {
        // Landscape/square: constrain width, auto-compute height (rounded to even)
        format!("scale={width}:-2")
    }
}

impl HlsEncodePlan {
    fn for_video(video_info: &VideoInfo) -> Self {
        let (w_720, h_720) = compute_scale_dimensions(
            video_info.display_width,
            video_info.display_height,
            1280,
            720,
        );
        let (w_480, h_480) = compute_scale_dimensions(
            video_info.display_width,
            video_info.display_height,
            854,
            480,
        );
        let same_dimensions = w_720 == w_480 && h_720 == h_480;

        if same_dimensions {
            let video_maxrate_bps = cap_bitrate_bps(
                DEFAULT_SINGLE_480P_VIDEO_MAXRATE_BPS,
                video_info.video_bitrate_bps,
                MIN_VIDEO_MAXRATE_BPS,
            );
            let audio_bitrate_bps = cap_bitrate_bps(
                DEFAULT_720P_AUDIO_BITRATE_BPS,
                video_info.audio_bitrate_bps,
                MIN_AUDIO_BITRATE_BPS,
            );
            return Self::Single(RenditionPlan {
                width: w_480,
                height: h_480,
                video_maxrate_bps,
                video_bufsize_bps: video_maxrate_bps * 2,
                audio_bitrate_bps,
            });
        }

        let maxrate_720 = cap_bitrate_bps(
            DEFAULT_720P_VIDEO_MAXRATE_BPS,
            video_info.video_bitrate_bps,
            MIN_VIDEO_MAXRATE_BPS,
        );
        let audio_720 = cap_bitrate_bps(
            DEFAULT_720P_AUDIO_BITRATE_BPS,
            video_info.audio_bitrate_bps,
            MIN_AUDIO_BITRATE_BPS,
        );

        // If the source's capped 720p bitrate is already at or below the 480p
        // ceiling, encoding a second 480p stream burns CPU for no bitrate cap
        // reduction; encode once at 720p dimensions and mirror across variants.
        if maxrate_720 <= DEFAULT_480P_VIDEO_MAXRATE_BPS {
            return Self::Single(RenditionPlan {
                width: w_720,
                height: h_720,
                video_maxrate_bps: maxrate_720,
                video_bufsize_bps: maxrate_720 * 2,
                audio_bitrate_bps: audio_720,
            });
        }

        let maxrate_480 = cap_bitrate_bps(
            DEFAULT_480P_VIDEO_MAXRATE_BPS,
            video_info.video_bitrate_bps,
            MIN_VIDEO_MAXRATE_BPS,
        );
        let audio_480 = cap_bitrate_bps(
            DEFAULT_480P_AUDIO_BITRATE_BPS,
            video_info.audio_bitrate_bps,
            MIN_AUDIO_BITRATE_BPS,
        );

        Self::Dual {
            high: RenditionPlan {
                width: w_720,
                height: h_720,
                video_maxrate_bps: maxrate_720,
                video_bufsize_bps: maxrate_720 * 2,
                audio_bitrate_bps: audio_720,
            },
            low: RenditionPlan {
                width: w_480,
                height: h_480,
                video_maxrate_bps: maxrate_480,
                video_bufsize_bps: maxrate_480 * 2,
                audio_bitrate_bps: audio_480,
            },
        }
    }

    fn is_single(&self) -> bool {
        matches!(self, Self::Single(_))
    }

    fn hls_variants(&self) -> Vec<HlsVariant> {
        let (bw_720, bw_480) = match self {
            Self::Single(r) => (r.video_maxrate_bps as u32, r.video_maxrate_bps as u32),
            Self::Dual { high, low } => {
                (high.video_maxrate_bps as u32, low.video_maxrate_bps as u32)
            }
        };
        vec![
            HlsVariant {
                resolution: "720p".to_string(),
                playlist: "stream_720p.m3u8".to_string(),
                bandwidth: bw_720,
            },
            HlsVariant {
                resolution: "480p".to_string(),
                playlist: "stream_480p.m3u8".to_string(),
                bandwidth: bw_480,
            },
        ]
    }
}

fn build_hls_ffmpeg_args(
    input_str: &str,
    output_pattern: &str,
    effective_gpu: bool,
    video_info: &VideoInfo,
    plan: &HlsEncodePlan,
) -> Vec<String> {
    let mut args: Vec<String> = vec!["-y".to_string()];

    if effective_gpu {
        // GPU-accelerated decoding with NVENC
        // -hwaccel cuda: Use CUDA for decoding
        // -hwaccel_output_format cuda: Keep frames in GPU memory
        args.extend([
            "-hwaccel".to_string(),
            "cuda".to_string(),
            "-hwaccel_output_format".to_string(),
            "cuda".to_string(),
        ]);
    }

    args.extend(["-i".to_string(), input_str.to_string()]);

    let single_variant = plan.is_single();
    if single_variant {
        if video_info.has_audio {
            args.extend([
                "-map".to_string(),
                "0:v:0".to_string(),
                "-map".to_string(),
                "0:a:0".to_string(),
            ]);
        } else {
            args.extend(["-map".to_string(), "0:v:0".to_string()]);
        }
    } else if video_info.has_audio {
        args.extend([
            "-map".to_string(),
            "0:v:0".to_string(),
            "-map".to_string(),
            "0:a:0".to_string(),
            "-map".to_string(),
            "0:v:0".to_string(),
            "-map".to_string(),
            "0:a:0".to_string(),
        ]);
    } else {
        args.extend([
            "-map".to_string(),
            "0:v:0".to_string(),
            "-map".to_string(),
            "0:v:0".to_string(),
        ]);
    }

    let is_portrait = video_info.display_height > video_info.display_width;

    match plan {
        HlsEncodePlan::Single(r) => {
            let scale = scale_filter(r.width, r.height, is_portrait, effective_gpu);
            let maxrate = format_kbps(r.video_maxrate_bps);
            let bufsize = format_kbps(r.video_bufsize_bps);
            if effective_gpu {
                args.extend([
                    "-filter:v:0".to_string(),
                    scale,
                    "-c:v:0".to_string(),
                    "h264_nvenc".to_string(),
                    "-profile:v:0".to_string(),
                    "main".to_string(),
                    "-level:v:0".to_string(),
                    "3.1".to_string(),
                    "-cq:v:0".to_string(),
                    "23".to_string(),
                    "-maxrate:v:0".to_string(),
                    maxrate,
                    "-bufsize:v:0".to_string(),
                    bufsize,
                    "-bf:v:0".to_string(),
                    "0".to_string(),
                ]);
            } else {
                args.extend([
                    "-filter:v:0".to_string(),
                    scale,
                    "-c:v:0".to_string(),
                    "libx264".to_string(),
                    "-profile:v:0".to_string(),
                    "main".to_string(),
                    "-level:v:0".to_string(),
                    "3.1".to_string(),
                    "-crf:v:0".to_string(),
                    "23".to_string(),
                    "-maxrate:v:0".to_string(),
                    maxrate,
                    "-bufsize:v:0".to_string(),
                    bufsize,
                    "-preset:v:0".to_string(),
                    "fast".to_string(),
                    "-bf:v:0".to_string(),
                    "0".to_string(),
                ]);
            }
        }
        HlsEncodePlan::Dual { high, low } => {
            let scale_720 = scale_filter(high.width, high.height, is_portrait, effective_gpu);
            let scale_480 = scale_filter(low.width, low.height, is_portrait, effective_gpu);
            let maxrate_720 = format_kbps(high.video_maxrate_bps);
            let bufsize_720 = format_kbps(high.video_bufsize_bps);
            let maxrate_480 = format_kbps(low.video_maxrate_bps);
            let bufsize_480 = format_kbps(low.video_bufsize_bps);
            if effective_gpu {
                args.extend([
                    // 720p variant
                    "-filter:v:0".to_string(),
                    scale_720,
                    "-c:v:0".to_string(),
                    "h264_nvenc".to_string(),
                    "-profile:v:0".to_string(),
                    "main".to_string(),
                    "-level:v:0".to_string(),
                    "3.1".to_string(),
                    "-cq:v:0".to_string(),
                    "23".to_string(),
                    "-maxrate:v:0".to_string(),
                    maxrate_720,
                    "-bufsize:v:0".to_string(),
                    bufsize_720,
                    // 480p variant
                    "-filter:v:1".to_string(),
                    scale_480,
                    "-c:v:1".to_string(),
                    "h264_nvenc".to_string(),
                    "-profile:v:1".to_string(),
                    "main".to_string(),
                    "-level:v:1".to_string(),
                    "3.0".to_string(),
                    "-cq:v:1".to_string(),
                    "23".to_string(),
                    "-maxrate:v:1".to_string(),
                    maxrate_480,
                    "-bufsize:v:1".to_string(),
                    bufsize_480,
                ]);
            } else {
                // CPU encoding with libx264 (also used as fallback for rotated videos)
                args.extend([
                    // 720p variant
                    "-filter:v:0".to_string(),
                    scale_720,
                    "-c:v:0".to_string(),
                    "libx264".to_string(),
                    "-profile:v:0".to_string(),
                    "main".to_string(),
                    "-level:v:0".to_string(),
                    "3.1".to_string(),
                    "-crf:v:0".to_string(),
                    "23".to_string(),
                    "-maxrate:v:0".to_string(),
                    maxrate_720,
                    "-bufsize:v:0".to_string(),
                    bufsize_720,
                    "-preset:v:0".to_string(),
                    "fast".to_string(),
                    "-bf:v:0".to_string(),
                    "0".to_string(),
                    // 480p variant
                    "-filter:v:1".to_string(),
                    scale_480,
                    "-c:v:1".to_string(),
                    "libx264".to_string(),
                    "-profile:v:1".to_string(),
                    "main".to_string(),
                    "-level:v:1".to_string(),
                    "3.0".to_string(),
                    "-crf:v:1".to_string(),
                    "23".to_string(),
                    "-maxrate:v:1".to_string(),
                    maxrate_480,
                    "-bufsize:v:1".to_string(),
                    bufsize_480,
                    "-preset:v:1".to_string(),
                    "fast".to_string(),
                    "-bf:v:1".to_string(),
                    "0".to_string(),
                ]);
            }
        }
    }

    // Emit the source's own frames when the container's guessed rate is not
    // trustworthy, instead of resampling to it. `-vsync 2` (rather than
    // `-fps_mode vfr`) because the deployed base is FFmpeg 4.4, which predates
    // `-fps_mode`.
    if video_info.preserve_source_timing {
        args.extend(["-vsync".to_string(), "2".to_string()]);
    }

    // Audio encoding (only if audio stream exists), capped to source audio bitrate
    if video_info.has_audio {
        match plan {
            HlsEncodePlan::Single(r) => {
                args.extend([
                    "-c:a".to_string(),
                    "aac".to_string(),
                    "-b:a:0".to_string(),
                    format_kbps(r.audio_bitrate_bps),
                ]);
            }
            HlsEncodePlan::Dual { high, low } => {
                args.extend([
                    "-c:a".to_string(),
                    "aac".to_string(),
                    "-b:a:0".to_string(),
                    format_kbps(high.audio_bitrate_bps),
                    "-b:a:1".to_string(),
                    format_kbps(low.audio_bitrate_bps),
                ]);
            }
        }
    }

    // HLS output settings
    // -hls_time 10: 10 second segments (but for 6s clips, this means 1 segment)
    // -hls_playlist_type vod: VOD playlist (all segments available)
    // -hls_flags single_file: Put all segments in single .ts file (efficient for short clips)
    // -master_pl_name: Name of master playlist
    // -var_stream_map: Map variants to output streams
    let var_stream_map = match (single_variant, video_info.has_audio) {
        (true, true) => "v:0,a:0,name:480p",
        (true, false) => "v:0,name:480p",
        (false, true) => "v:0,a:0,name:720p v:1,a:1,name:480p",
        (false, false) => "v:0,name:720p v:1,name:480p",
    };

    args.extend([
        "-f".to_string(),
        "hls".to_string(),
        "-hls_time".to_string(),
        "10".to_string(),
        "-hls_playlist_type".to_string(),
        "vod".to_string(),
        "-hls_flags".to_string(),
        "single_file".to_string(),
        "-master_pl_name".to_string(),
        "master.m3u8".to_string(),
        "-var_stream_map".to_string(),
        var_stream_map.to_string(),
        output_pattern.to_string(),
    ]);

    args
}

async fn encode_hls(
    input_path: &Path,
    output_dir: &Path,
    use_gpu: bool,
    video_info: &VideoInfo,
) -> Result<Vec<HlsVariant>> {
    let input_str = input_path.to_string_lossy();
    let output_pattern = output_dir.join("stream_%v.m3u8");
    let master_playlist = output_dir.join("master.m3u8");

    let plan = HlsEncodePlan::for_video(video_info);
    let has_rotation = video_info.rotation == 90 || video_info.rotation == 270;

    match &plan {
        HlsEncodePlan::Single(r) => info!(
            "Encode plan: single {}x{} video_maxrate={} audio={} (source video={:?} audio={:?}, has_rotation={})",
            r.width,
            r.height,
            format_kbps(r.video_maxrate_bps),
            format_kbps(r.audio_bitrate_bps),
            video_info.video_bitrate_bps,
            video_info.audio_bitrate_bps,
            has_rotation
        ),
        HlsEncodePlan::Dual { high, low } => info!(
            "Encode plan: dual 720p={}x{}@{} (a={}) 480p={}x{}@{} (a={}) (source video={:?} audio={:?}, has_rotation={})",
            high.width,
            high.height,
            format_kbps(high.video_maxrate_bps),
            format_kbps(high.audio_bitrate_bps),
            low.width,
            low.height,
            format_kbps(low.video_maxrate_bps),
            format_kbps(low.audio_bitrate_bps),
            video_info.video_bitrate_bps,
            video_info.audio_bitrate_bps,
            has_rotation
        ),
    }

    // GPU path cannot handle rotation (scale_cuda doesn't auto-rotate),
    // so fall back to CPU when rotation metadata is present
    let effective_gpu = use_gpu && !has_rotation;

    if has_rotation && use_gpu {
        warn!(
            "Video has {}° rotation - falling back to CPU encoding for correct orientation",
            video_info.rotation
        );
    }

    let args = build_hls_ffmpeg_args(
        &input_str,
        &output_pattern.to_string_lossy(),
        effective_gpu,
        video_info,
        &plan,
    );
    let mut cmd = Command::new("ffmpeg");
    cmd.args(&args);

    info!("Running FFmpeg: {:?}", cmd);

    let output = cmd.kill_on_drop(true).output().await?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        error!("FFmpeg failed: {}", stderr);
        return Err(anyhow!("FFmpeg failed: {}", stderr));
    }

    if plan.is_single() {
        mirror_480p_as_720p(output_dir).await?;
    }

    // Verify outputs exist
    if !master_playlist.exists() {
        return Err(anyhow!("Master playlist not created"));
    }

    Ok(plan.hls_variants())
}

/// Mirror a single-encoded 480p HLS output to the 720p variant paths so
/// existing client and storage contracts stay intact without running a second
/// identical libx264 encode.
async fn mirror_480p_as_720p(output_dir: &Path) -> Result<()> {
    let ts_480 = output_dir.join("stream_480p.ts");
    let ts_720 = output_dir.join("stream_720p.ts");
    let pl_480 = output_dir.join("stream_480p.m3u8");
    let pl_720 = output_dir.join("stream_720p.m3u8");
    let master_path = output_dir.join("master.m3u8");

    tokio::fs::copy(&ts_480, &ts_720)
        .await
        .context("Mirror stream_480p.ts to stream_720p.ts")?;

    let playlist_480 = tokio::fs::read_to_string(&pl_480)
        .await
        .context("Read stream_480p.m3u8")?;
    if !playlist_480.contains("stream_480p.ts") {
        return Err(anyhow!("stream_480p.m3u8 did not reference stream_480p.ts"));
    }
    let playlist_720 = playlist_480.replace("stream_480p.ts", "stream_720p.ts");
    tokio::fs::write(&pl_720, playlist_720)
        .await
        .context("Write stream_720p.m3u8")?;

    let master = tokio::fs::read_to_string(&master_path)
        .await
        .context("Read master.m3u8")?;
    let rewritten = add_720p_entry_to_master(&master)?;
    tokio::fs::write(&master_path, rewritten)
        .await
        .context("Write mirrored master.m3u8")?;

    for name in [
        "master.m3u8",
        "stream_720p.m3u8",
        "stream_480p.m3u8",
        "stream_720p.ts",
        "stream_480p.ts",
    ] {
        let len = tokio::fs::metadata(output_dir.join(name))
            .await
            .with_context(|| format!("Missing mirrored HLS output {name}"))?
            .len();
        if len == 0 {
            return Err(anyhow!("Empty mirrored HLS output {name}"));
        }
    }
    Ok(())
}

fn add_720p_entry_to_master(master: &str) -> Result<String> {
    let lines: Vec<&str> = master.lines().collect();
    if lines.iter().any(|line| line.trim() == "stream_720p.m3u8") {
        return Err(anyhow!("master.m3u8 already references stream_720p.m3u8"));
    }
    let idx = lines
        .iter()
        .position(|line| line.trim() == "stream_480p.m3u8")
        .ok_or_else(|| anyhow!("master.m3u8 did not reference stream_480p.m3u8"))?;
    if idx == 0
        || !lines[idx - 1]
            .trim_start()
            .starts_with("#EXT-X-STREAM-INF:")
    {
        return Err(anyhow!(
            "master.m3u8 missing #EXT-X-STREAM-INF before stream_480p.m3u8"
        ));
    }
    let mut out = Vec::with_capacity(lines.len() + 2);
    out.extend_from_slice(&lines[..idx - 1]);
    out.push(lines[idx - 1]);
    out.push("stream_720p.m3u8");
    out.extend_from_slice(&lines[idx - 1..]);
    Ok(format!("{}\n", out.join("\n")))
}

fn hls_variants() -> Vec<HlsVariant> {
    vec![
        HlsVariant {
            resolution: "720p".to_string(),
            playlist: "stream_720p.m3u8".to_string(),
            bandwidth: 2_500_000,
        },
        HlsVariant {
            resolution: "480p".to_string(),
            playlist: "stream_480p.m3u8".to_string(),
            bandwidth: 1_000_000,
        },
    ]
}

/// How the sound track crosses from the .ts into the MP4.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AudioRemux {
    /// Copy the AAC frames and let `aac_adtstoasc` build the decoder config
    /// from the ADTS headers. This is the path we want: it costs no quality,
    /// no encode time, and it yields the 2-byte AudioSpecificConfig.
    Copy,
    /// Copy as above, and start the sound after priming that its source never
    /// signalled (#430). Both streams restart at their own first packet, then
    /// [`mp4::skip_audio_priming`] points the sound's edit past the priming.
    CopySkippingPriming(priming::PrimingSkip),
    /// Copy as above, and signal the priming and end padding that the `.ts`
    /// carried as sound. The same restart, then
    /// [`mp4::skip_audio_priming_and_padding`] points the sound's edit past
    /// the priming and ends it with the picture.
    CopySkippingPrimingAndPadding(priming::PrimingSkip),
    /// Re-encode to AAC-LC. Only used when the copy path cannot produce a
    /// usable file, so a variant never disappears over an audio defect.
    Reencode,
}

/// Restart a stream's timestamps at its own first packet. `pts` and `dts` get
/// separate expressions: setts' `ts` option would give both the same value
/// and lose B-frame order.
///
/// The skip itself is not done with setts. It counts in a time base that
/// changed between ffmpeg versions — the muxer's 1/sample_rate on the 4.4 we
/// deploy, the demuxer's 1/90000 later — while its `TB` constant reports
/// 1/90000 on both, so no one expression skips the same samples everywhere.
const RESTART_VIDEO_BSF: &str = "setts=pts=PTS-STARTPTS:dts=DTS-STARTPTS";
const RESTART_AUDIO_BSF: &str = "aac_adtstoasc,setts=pts=PTS-STARTPTS:dts=DTS-STARTPTS";

impl AudioRemux {
    fn ffmpeg_args(self) -> &'static [&'static str] {
        match self {
            Self::Copy => &["-c:a", "copy", "-bsf:a", "aac_adtstoasc"],
            Self::CopySkippingPriming(_) | Self::CopySkippingPrimingAndPadding(_) => &[
                "-bsf:v",
                RESTART_VIDEO_BSF,
                "-c:a",
                "copy",
                "-bsf:a",
                RESTART_AUDIO_BSF,
            ],
            Self::Reencode => &["-c:a", "aac", "-b:a", "128k"],
        }
    }
}

/// The full ffmpeg command line for one TS-to-MP4 remux.
fn remux_ffmpeg_args(ts_path: &Path, mp4_path: &Path, audio: AudioRemux) -> Vec<String> {
    let mut args = vec![
        "-y".to_owned(),
        "-v".to_owned(),
        "warning".to_owned(),
        "-i".to_owned(),
        ts_path.to_string_lossy().into_owned(),
        "-c:v".to_owned(),
        "copy".to_owned(),
    ];
    args.extend(audio.ffmpeg_args().iter().map(|arg| (*arg).to_owned()));
    args.extend([
        "-movflags".to_owned(),
        "+faststart".to_owned(),
        mp4_path.to_string_lossy().into_owned(),
    ]);
    args
}

/// Require both progressive variants before replacing repaired derivatives.
async fn require_progressive_outputs(hls_dir: &Path) -> Result<()> {
    for variant in ["stream_720p.mp4", "stream_480p.mp4"] {
        let metadata = tokio::fs::metadata(hls_dir.join(variant))
            .await
            .map_err(|e| anyhow!("Repair requires {}: {}", variant, e))?;
        if !metadata.is_file() || metadata.len() == 0 {
            return Err(anyhow!("Repair requires nonempty {}", variant));
        }
    }
    Ok(())
}

/// Remux HLS .ts files to regular MP4 with faststart for progressive download.
/// Uses regular MP4 (not fragmented) with moov at front — same approach as
/// TikTok/Instagram for short-form video delivery.
///
/// Neither track is re-encoded on the normal path — see [`remux_variant`] for
/// the fallback. Video was always copied; audio is copied too,
/// through the `aac_adtstoasc` bitstream filter, because re-encoding it made
/// ffmpeg's native AAC encoder write its 5-byte AudioSpecificConfig — two
/// bytes of AAC-LC config plus an explicit "SBR absent" marker. Copying avoids
/// an unnecessary generation of lossy re-encoding and produces the measured
/// 2-byte configuration without claiming an unverified playback cost (#235).
async fn files_identical(a: &Path, b: &Path) -> bool {
    use tokio::io::AsyncReadExt;

    let Ok((ma, mb)) = tokio::try_join!(tokio::fs::metadata(a), tokio::fs::metadata(b)) else {
        return false;
    };
    if !ma.is_file() || !mb.is_file() || ma.len() == 0 || ma.len() != mb.len() {
        return false;
    }
    let Ok((mut fa, mut fb)) = tokio::try_join!(tokio::fs::File::open(a), tokio::fs::File::open(b))
    else {
        return false;
    };

    const CHUNK_SIZE: usize = 64 * 1024;
    let mut buf_a = vec![0u8; CHUNK_SIZE];
    let mut buf_b = vec![0u8; CHUNK_SIZE];
    let mut remaining = ma.len();

    while remaining > 0 {
        let to_read = (remaining as usize).min(CHUNK_SIZE);
        if fa.read_exact(&mut buf_a[..to_read]).await.is_err()
            || fb.read_exact(&mut buf_b[..to_read]).await.is_err()
        {
            return false;
        }
        if buf_a[..to_read] != buf_b[..to_read] {
            return false;
        }
        remaining -= to_read as u64;
    }
    // Verify neither file grew while reading.
    matches!(
        tokio::try_join!(fa.read(&mut buf_a[..1]), fb.read(&mut buf_b[..1])),
        Ok((0, 0))
    )
}

async fn remux_ts_to_fmp4(hls_dir: &Path, policy: MediaPolicy) -> Result<()> {
    let ts_720 = hls_dir.join("stream_720p.ts");
    let ts_480 = hls_dir.join("stream_480p.ts");
    if files_identical(&ts_720, &ts_480).await {
        let mp4_720 = hls_dir.join("stream_720p.mp4");
        let mp4_480 = hls_dir.join("stream_480p.mp4");
        match remux_variant(&ts_720, &mp4_720, "stream_720p", policy).await {
            Ok(()) => {
                info!("Remuxed stream_720p to MP4");
                match tokio::fs::copy(&mp4_720, &mp4_480).await {
                    Ok(_) => {
                        info!("Mirrored stream_720p.mp4 to stream_480p.mp4");
                        return Ok(());
                    }
                    Err(e) => {
                        warn!("Failed to mirror stream_720p.mp4 to stream_480p.mp4: {}", e);
                        let _ = tokio::fs::remove_file(&mp4_480).await;
                        // Fall back to remuxing stream_480p directly without redoing stream_720p.
                        if let Err(e) =
                            remux_variant(&ts_480, &mp4_480, "stream_480p", policy).await
                        {
                            warn!("MP4 remux failed for stream_480p: {}", e);
                            let _ = tokio::fs::remove_file(&mp4_480).await;
                        } else {
                            info!("Remuxed stream_480p to MP4");
                        }
                        return Ok(());
                    }
                }
            }
            Err(e) => {
                warn!("MP4 remux failed for stream_720p: {}", e);
                match tokio::fs::remove_file(&mp4_720).await {
                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                        warn!("Could not remove failed stream_720p MP4: {}", e);
                    }
                    _ => {}
                }
                return Ok(());
            }
        }
    }

    for variant in &["stream_720p", "stream_480p"] {
        let ts_path = hls_dir.join(format!("{}.ts", variant));
        let mp4_path = hls_dir.join(format!("{}.mp4", variant));

        if !ts_path.exists() {
            warn!("Skipping MP4 remux: {} not found", ts_path.display());
            continue;
        }

        if let Err(e) = remux_variant(&ts_path, &mp4_path, variant, policy).await {
            warn!("MP4 remux failed for {}: {}", variant, e);
            // ffmpeg truncates its output the moment it opens it, so a failed
            // run leaves a zero-byte .mp4 here. upload_hls uploads
            // whatever the directory holds, with a year of immutable caching,
            // so leaving it would publish an unplayable variant — and on
            // /backfill-fmp4 it would replace a working one.
            match tokio::fs::remove_file(&mp4_path).await {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                    warn!("Could not remove failed {} MP4: {}", variant, e);
                }
                _ => {}
            }
            continue;
        }

        info!("Remuxed {} to MP4", variant);
    }

    Ok(())
}

async fn remux_variant(
    ts_path: &Path,
    mp4_path: &Path,
    variant: &str,
    policy: MediaPolicy,
) -> Result<()> {
    // Unsignalled priming comes from classic Vines and legacy records, but
    // copy-only is an encoding permission, not provenance: it also covers
    // uploads sent with `X-Divine-Video-Processing: copy-only`. Detection
    // cannot tell 10–80 ms of deliberate digital silence from priming, so such
    // an upload that opens with one has it skipped and its sound moved earlier
    // against the picture by as much. That retiming is accepted.
    //
    // Allow-encode sound is never searched for silence. It carries signalled
    // priming instead, from our encoder or a stream-copied upload, which the
    // `.ts` holds as sound ahead of the picture. Skipping exactly that keeps
    // the sound's timing against the picture as it is.
    let skip = match policy {
        MediaPolicy::CopyOnly => find_unsignalled_priming(ts_path, variant)
            .await
            .map(AudioRemux::CopySkippingPriming),
        MediaPolicy::AllowEncode => find_priming_ahead_of_picture(ts_path, variant)
            .await
            .map(AudioRemux::CopySkippingPrimingAndPadding),
    };
    if let Some(audio) = skip {
        match remux_with_audio(ts_path, mp4_path, variant, audio).await {
            Ok(()) => return Ok(()),
            // The plain copy below is today's output: never worse.
            Err(e) => warn!(
                "{}: keeping the leading silence, priming edit failed: {}",
                variant, e
            ),
        }
    }
    match remux_with_audio(ts_path, mp4_path, variant, AudioRemux::Copy).await {
        Ok(()) => Ok(()),
        Err(e) if policy == MediaPolicy::CopyOnly => Err(e),
        Err(e) => {
            // The copy path needs the .ts to carry well-formed ADTS. If it
            // does not, a missing or unplayable variant would be worse than
            // one that stalls, so fall back rather than drop the derivative.
            warn!(
                "{}: audio copy remux failed ({}), falling back to re-encode",
                variant, e
            );
            remux_with_audio(ts_path, mp4_path, variant, AudioRemux::Reencode).await
        }
    }
}

/// Find priming in `ts_path` that should be skipped. A failed check only
/// means the sound keeps its leading silence, as before #430.
async fn find_unsignalled_priming(ts_path: &Path, variant: &str) -> Option<priming::PrimingSkip> {
    match priming::detect(ts_path).await {
        Ok(Some(skip)) => {
            info!(
                "{}: sound opens with {} samples of unsignalled priming at {} Hz",
                variant, skip.samples, skip.sample_rate
            );
            Some(skip)
        }
        Ok(None) => None,
        Err(e) => {
            warn!(
                "{}: could not check for unsignalled priming: {}",
                variant, e
            );
            None
        }
    }
}

/// Find the priming that `ts_path` carries ahead of its picture. A failed check
/// only means the MP4 keeps playing it, with the picture held back by as much.
async fn find_priming_ahead_of_picture(
    ts_path: &Path,
    variant: &str,
) -> Option<priming::PrimingSkip> {
    match priming::ahead_of_picture(ts_path).await {
        Ok(Some(skip)) => {
            info!(
                "{}: sound carries {} samples of priming at {} Hz ahead of the picture",
                variant, skip.samples, skip.sample_rate
            );
            Some(skip)
        }
        Ok(None) => None,
        Err(e) => {
            warn!(
                "{}: could not check for priming ahead of the picture: {}",
                variant, e
            );
            None
        }
    }
}

/// Produce one MP4 variant, then check and correct what a looping player reads.
async fn remux_with_audio(
    ts_path: &Path,
    mp4_path: &Path,
    variant: &str,
    audio: AudioRemux,
) -> Result<()> {
    let mut cmd = tokio::process::Command::new("ffmpeg");
    cmd.args(remux_ffmpeg_args(ts_path, mp4_path, audio));

    let output = cmd.kill_on_drop(true).output().await?;
    if !output.status.success() {
        return Err(anyhow!(
            "ffmpeg exited {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }

    let mut data = tokio::fs::read(mp4_path).await?;
    let facts = mp4::read_movie_facts(&data)?;
    if !facts.has_usable_audio_config() {
        return Err(anyhow!("sound track carries no usable AAC decoder config"));
    }

    // Both streams were restarted for these edits, so without one the sound
    // would be out of step: a failure rejects the remux, and the caller falls
    // back to the plain copy.
    let edited = match audio {
        AudioRemux::CopySkippingPriming(skip) => {
            mp4::skip_audio_priming(&mut data, skip.samples, skip.sample_rate)?;
            Some(skip)
        }
        AudioRemux::CopySkippingPrimingAndPadding(skip) => {
            mp4::skip_audio_priming_and_padding(&mut data, skip.samples, skip.sample_rate)?;
            Some(skip)
        }
        AudioRemux::Copy | AudioRemux::Reencode => None,
    };
    if let Some(skip) = edited {
        replace_mp4(mp4_path, &data).await?;
        info!(
            "{}: sound starts {} samples into its media, past the priming",
            variant, skip.samples
        );
    }
    let facts = mp4::read_movie_facts(&data)?;

    // A looping player restarts at mvhd.duration, and ffmpeg writes that as
    // the longest track's presentation end — for these clips the sound track,
    // which runs a frame or two past the last picture. The player holds the
    // final frame across the difference: a measured 127–180 ms standstill on
    // every seam (#235). Clamping the header drops no samples from any track.
    //
    // Everything below is an improvement on a file that is already correct
    // and shippable, so a failure here is logged and the variant kept. Only
    // the audio verdict above may reject a remux, because only that one is
    // something the re-encode fallback can actually fix.
    let Some(clamped) = facts.clamped_movie_duration() else {
        return Ok(());
    };

    if let Err(e) = clamp_movie_duration(mp4_path, &mut data, clamped).await {
        warn!(
            "{}: keeping the remux unclamped, movie duration patch failed: {}",
            variant, e
        );
        return Ok(());
    }

    info!(
        "{}: clamped movie duration {} -> {} ({} ms with no picture behind it)",
        variant,
        facts.duration,
        clamped,
        facts.video_overhang() * 1000 / u64::from(facts.timescale.max(1)),
    );
    Ok(())
}

/// Patch `mvhd.duration` and atomically replace the original file.
async fn clamp_movie_duration(mp4_path: &Path, data: &mut [u8], duration: u64) -> Result<()> {
    mp4::write_movie_duration(data, duration)?;
    replace_mp4(mp4_path, data).await
}

/// Atomically replace `mp4_path` with `data`.
async fn replace_mp4(mp4_path: &Path, data: &[u8]) -> Result<()> {
    let parent = mp4_path
        .parent()
        .ok_or_else(|| anyhow!("MP4 path has no parent: {}", mp4_path.display()))?;
    let replacement = NamedTempFile::new_in(parent)?;
    tokio::fs::write(replacement.path(), data).await?;
    replacement
        .persist(mp4_path)
        .map_err(|e| anyhow!("Failed to replace {}: {}", mp4_path.display(), e.error))?;
    Ok(())
}

enum HlsMetadata<'a> {
    Source(&'a SourceObjectMetadata),
    Repair(&'a aspect_repair::Prepared),
}

/// Upload immutable media bytes and return pinned verification receipts.
/// Completion authority and any family manifest belong to the job coordinator.
async fn upload_hls(
    storage: &object_storage::MediaStorage,
    hash: &str,
    hls_dir: &Path,
    source_metadata: &SourceObjectMetadata,
    claim: Option<&mut Claim>,
) -> Result<Vec<object_storage::VerifiedObject>> {
    upload_hls_with_extra(
        storage,
        hash,
        hls_dir,
        HlsMetadata::Source(source_metadata),
        Vec::new(),
        claim,
    )
    .await
}

async fn upload_hls_with_extra(
    storage: &object_storage::MediaStorage,
    hash: &str,
    hls_dir: &Path,
    headers: HlsMetadata<'_>,
    mut items: Vec<object_storage::HlsUploadItem>,
    claim: Option<&mut Claim>,
) -> Result<Vec<object_storage::VerifiedObject>> {
    let mut entries = tokio::fs::read_dir(hls_dir).await?;
    let mut files = Vec::new();
    while let Some(entry) = entries.next_entry().await? {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        files.push(path);
    }
    // Publish referenced objects before each playlist and the master last.
    files.sort_by_key(|path| {
        let name = path.file_name().and_then(|name| name.to_str());
        let tier = match name {
            Some("master.m3u8") => 2u8,
            Some(name) if name.ends_with(".m3u8") => 1u8,
            _ => 0u8,
        };
        (tier, name.unwrap_or_default().to_owned())
    });
    for path in files {
        let filename = path.file_name().unwrap().to_string_lossy();
        let key = format!("{}/hls/{}", hash, filename);
        let content_type = if filename.ends_with(".m3u8") {
            "application/vnd.apple.mpegurl"
        } else if filename.ends_with(".ts") {
            "video/mp2t"
        } else if filename.ends_with(".mp4") {
            "video/mp4"
        } else {
            "application/octet-stream"
        };
        let tier = if filename == "master.m3u8" {
            2
        } else if filename.ends_with(".m3u8") {
            1
        } else {
            0
        };
        let (mime, custom, cache_control) = match headers {
            HlsMetadata::Repair(prepared) => prepared.headers_for(&filename)?,
            HlsMetadata::Source(source_metadata) => {
                let mut metadata = source_metadata.custom.clone();
                metadata.insert("source_sha256".to_string(), hash.to_string());
                metadata.insert("derivative".to_string(), "hls".to_string());
                metadata.insert("hls_filename".to_string(), filename.to_string());
                if let Some(src_ct) = &source_metadata.content_type {
                    metadata
                        .entry("source_content_type".to_string())
                        .or_insert_with(|| src_ct.clone());
                }
                (
                    content_type.to_owned(),
                    metadata,
                    Some("public, max-age=31536000, immutable".to_owned()),
                )
            }
        };
        let bytes = Bytes::from(tokio::fs::read(&path).await?);
        if bytes.is_empty() && filename.ends_with(".mp4") {
            continue;
        }
        items.push(object_storage::HlsUploadItem {
            tier,
            key,
            body: bytes,
            mime,
            custom,
            cache_control,
        });
    }
    if let HlsMetadata::Repair(prepared) = headers {
        prepared.verify_batch(hash, &items)?;
    }
    if let Some(claim) = claim {
        let verified = storage.put_hls_batch_verified(items, claim).await?;
        for receipt in &verified {
            info!("Uploaded {}", receipt.object.reference.key);
        }
        return Ok(verified);
    }
    let mut verified = Vec::new();
    for item in items {
        let receipt = storage
            .put_verified(
                &item.key,
                item.body,
                &item.mime,
                item.custom,
                item.cache_control,
            )
            .await?;
        info!("Uploaded {}", receipt.object.reference.key);
        verified.push(receipt);
    }
    Ok(verified)
}

/// Resolve once, then require the same provider, version, metadata and SHA on read.
async fn download_media_original(
    storage: &object_storage::MediaStorage,
    hash: &str,
    path: &Path,
) -> Result<object_storage::VerifiedObject> {
    storage.download_processing_original(hash, path).await
}

/// Send transcode status update to the Fastly edge webhook
async fn send_status_webhook(
    config: &Config,
    hash: &str,
    status: &str,
    new_size: Option<u64>,
    video_info: Option<&VideoInfo>,
    error_code: Option<&str>,
    error_message: Option<&str>,
    retry_after_secs: Option<u64>,
    generation: u64,
    terminal: bool,
) -> Result<()> {
    let webhook_url = match &config.webhook_url {
        Some(url) => url,
        None => {
            info!(
                "WEBHOOK_URL not configured, skipping status update for {}",
                hash
            );
            return Ok(());
        }
    };

    let payload = build_transcode_status_webhook_payload(
        hash,
        status,
        new_size,
        video_info,
        error_code,
        error_message,
        retry_after_secs,
        terminal,
    );

    if let Some(size) = new_size {
        info!("Including new_size {} in webhook for {}", size, hash);
    }

    if let Some(info) = video_info {
        info!(
            "Including dimensions {}x{} in webhook for {}",
            info.display_width, info.display_height, hash
        );
    }

    deliver_status_payload(
        config,
        hash,
        "transcode",
        status,
        webhook_url,
        payload,
        generation,
    )
    .await
}

fn resolve_transcript_webhook_url(config: &Config) -> Option<String> {
    if let Some(url) = &config.transcript_webhook_url {
        return Some(url.clone());
    }

    if let Some(url) = &config.webhook_url {
        if let Some(prefix) = url.strip_suffix("/admin/transcode-status") {
            return Some(format!("{}/admin/transcript-status", prefix));
        }
    }

    None
}

fn build_transcode_status_webhook_payload(
    hash: &str,
    status: &str,
    new_size: Option<u64>,
    video_info: Option<&VideoInfo>,
    error_code: Option<&str>,
    error_message: Option<&str>,
    retry_after_secs: Option<u64>,
    terminal: bool,
) -> serde_json::Value {
    let mut payload = serde_json::json!({
        "sha256": hash,
        "status": status
    });

    if let Some(size) = new_size {
        payload["new_size"] = serde_json::json!(size);
    }

    if let Some(info) = video_info {
        payload["display_width"] = serde_json::json!(info.display_width);
        payload["display_height"] = serde_json::json!(info.display_height);
    }

    if let Some(code) = error_code {
        payload["error_code"] = serde_json::json!(code);
    }

    if let Some(message) = error_message {
        payload["error_message"] = serde_json::json!(message);
    }

    if let Some(retry_after_secs) = retry_after_secs {
        payload["retry_after"] = serde_json::json!(retry_after_secs);
        let now_epoch_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        payload["retry_after_epoch_secs"] =
            serde_json::json!(now_epoch_secs.saturating_add(retry_after_secs));
    }

    if terminal {
        payload["terminal"] = serde_json::json!(true);
    }

    payload
}

static LAST_STATUS_GENERATION: AtomicU64 = AtomicU64::new(0);
static STATUS_HTTP_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();

fn next_status_generation() -> u64 {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or(0);

    let mut previous = LAST_STATUS_GENERATION.load(Ordering::Relaxed);
    loop {
        let next = now.max(previous.saturating_add(1));
        match LAST_STATUS_GENERATION.compare_exchange_weak(
            previous,
            next,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => return next,
            Err(actual) => previous = actual,
        }
    }
}

const STATUS_EVENT_PROCESSING: u64 = 0;
const STATUS_EVENT_TERMINAL: u64 = 1;

fn status_event_generation(attempt_generation: u64, event_sequence: u64) -> u64 {
    attempt_generation
        .checked_mul(10)
        .and_then(|base| base.checked_add(event_sequence))
        .unwrap_or(u64::MAX)
}

fn attach_generation(payload: &mut serde_json::Value, generation: u64) {
    payload["generation"] = serde_json::json!(generation);
}

fn build_cloud_tasks_task_body(
    queue_path: &str,
    task_id: &str,
    target_url: &str,
    webhook_secret: Option<&str>,
    payload: &serde_json::Value,
) -> serde_json::Value {
    let body_b64 = base64::engine::general_purpose::STANDARD
        .encode(serde_json::to_vec(payload).expect("serializing JSON Value should not fail"));

    let mut headers = serde_json::json!({ "Content-Type": "application/json" });
    if let Some(secret) = webhook_secret {
        headers["Authorization"] = serde_json::json!(format!("Bearer {}", secret));
    }

    serde_json::json!({
        "task": {
            "name": format!("{}/tasks/{}", queue_path, task_id),
            "httpRequest": {
                "url": target_url,
                "httpMethod": "POST",
                "headers": headers,
                "body": body_b64,
            }
        }
    })
}

fn status_task_id(label: &str, hash: &str, generation: u64) -> String {
    format!("{}-{}-{}", label, hash, generation)
}

fn status_http_client() -> &'static reqwest::Client {
    STATUS_HTTP_CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .expect("failed to build bounded status HTTP client")
    })
}

async fn deliver_status_payload(
    config: &Config,
    hash: &str,
    label: &str,
    status: &str,
    target_url: &str,
    mut payload: serde_json::Value,
    generation: u64,
) -> Result<()> {
    attach_generation(&mut payload, generation);
    let client = status_http_client();

    if config.status_queue_enabled {
        return match enqueue_status_task_with_retry(
            client, config, target_url, label, hash, generation, &payload,
        )
        .await
        {
            Ok(()) => {
                info!("{} status enqueued for {}: {}", label, hash, status);
                Ok(())
            }
            Err(e) => {
                error!(
                    "Failed to enqueue {} status task for {}: {}. status_callback_enqueue_failed=true",
                    label, hash, e
                );
                post_status_payload(client, config, target_url, label, hash, status, &payload).await
            }
        };
    }

    post_status_payload(client, config, target_url, label, hash, status, &payload).await
}

fn is_retryable_status_webhook_http_status(status: reqwest::StatusCode) -> bool {
    status.is_server_error()
        || status == reqwest::StatusCode::REQUEST_TIMEOUT
        || status == reqwest::StatusCode::TOO_MANY_REQUESTS
}

async fn post_status_payload_with_retry_delays(
    client: &reqwest::Client,
    config: &Config,
    target_url: &str,
    label: &str,
    hash: &str,
    status: &str,
    payload: &serde_json::Value,
    retry_delays: &[Duration],
) -> Result<()> {
    let total_attempts = retry_delays.len() + 1;
    let mut last_err: Option<anyhow::Error> = None;

    for attempt in 0..total_attempts {
        let mut request = client.post(target_url).json(&payload);
        if let Some(secret) = &config.webhook_secret {
            request = request.header("Authorization", format!("Bearer {}", secret));
        }

        let mut retry_after_wait: Option<Duration> = None;
        match request.send().await {
            Ok(response) if response.status().is_success() => {
                info!("{} status webhook sent for {}: {}", label, hash, status);
                return Ok(());
            }
            Ok(response) => {
                let code = response.status();
                retry_after_wait = parse_retry_after_header(
                    response
                        .headers()
                        .get(reqwest::header::RETRY_AFTER)
                        .and_then(|v| v.to_str().ok()),
                )
                .map(|d| d.min(Duration::from_secs(10)));
                let body = response.text().await.unwrap_or_default();
                let retryable = is_retryable_status_webhook_http_status(code);
                error!(
                    "{} status webhook failed for {} (attempt {}/{}): {} - {}",
                    label,
                    hash,
                    attempt + 1,
                    total_attempts,
                    code,
                    body
                );
                last_err = Some(anyhow!("Status webhook rejected the update ({})", code));
                if !retryable || attempt + 1 >= total_attempts {
                    break;
                }
            }
            Err(e) => {
                error!(
                    "{} status webhook request failed for {} (attempt {}/{}): {}",
                    label,
                    hash,
                    attempt + 1,
                    total_attempts,
                    e
                );
                last_err = Some(anyhow!("Status webhook request failed: {}", e));
                if attempt + 1 >= total_attempts {
                    break;
                }
            }
        }

        let wait = retry_after_wait
            .map(|ra| ra.max(retry_delays[attempt]))
            .unwrap_or(retry_delays[attempt]);
        tokio::time::sleep(wait).await;
    }

    Err(last_err.unwrap_or_else(|| anyhow!("Status webhook delivery failed")))
}

async fn post_status_payload(
    client: &reqwest::Client,
    config: &Config,
    target_url: &str,
    label: &str,
    hash: &str,
    status: &str,
    payload: &serde_json::Value,
) -> Result<()> {
    // Cover the edge's `Retry-After: 2` visibility-recovery window when Cloud
    // Tasks status queue is disabled, while also honoring bounded Retry-After
    // response headers on every retryable failure.
    const DIRECT_WEBHOOK_RETRY_DELAYS: [Duration; 3] = [
        Duration::from_millis(500),
        Duration::from_secs(2),
        Duration::from_secs(3),
    ];
    post_status_payload_with_retry_delays(
        client,
        config,
        target_url,
        label,
        hash,
        status,
        payload,
        &DIRECT_WEBHOOK_RETRY_DELAYS,
    )
    .await
}

async fn enqueue_status_task_with_retry(
    client: &reqwest::Client,
    config: &Config,
    target_url: &str,
    label: &str,
    hash: &str,
    generation: u64,
    payload: &serde_json::Value,
) -> anyhow::Result<()> {
    let token = fetch_gcp_access_token()
        .await
        .map_err(|e| anyhow!("access token: {:?}", e))?;
    let queue_path = cloud_tasks_queue_path(config);
    let create_url = cloud_tasks_create_url(&queue_path);
    let request = StatusTaskRequest {
        create_url: &create_url,
        queue_path: &queue_path,
        target_url,
        label,
        hash,
        generation,
        payload,
        token: &token,
        webhook_secret: config.webhook_secret.as_deref(),
    };
    enqueue_status_task_request_with_retry(client, &request, fetch_gcp_access_token).await
}

#[derive(Clone, Copy)]
struct StatusTaskRequest<'a> {
    create_url: &'a str,
    queue_path: &'a str,
    target_url: &'a str,
    label: &'a str,
    hash: &'a str,
    generation: u64,
    payload: &'a serde_json::Value,
    token: &'a str,
    webhook_secret: Option<&'a str>,
}

/// Retry a Cloud Tasks enqueue, re-reading the access token before each retry.
///
/// `refresh_token` is `fetch_gcp_access_token` in production, which serves the
/// process-global cache. That is what makes the retry meaningful: a
/// `401 ACCESS_TOKEN_EXPIRED` drops the rejected token from that cache, so the
/// next call fetches a live credential instead of replaying the dead one. On
/// any other failure the cache still holds the token and the refresh is a cheap
/// read. A refresh that fails leaves the previous token in place, so a metadata
/// blip degrades to the old behaviour rather than aborting the retry.
async fn enqueue_status_task_request_with_retry<F, Fut>(
    client: &reqwest::Client,
    request: &StatusTaskRequest<'_>,
    mut refresh_token: F,
) -> anyhow::Result<()>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = std::result::Result<String, ProviderFailure>>,
{
    let mut last_error: Option<anyhow::Error> = None;
    let mut token = request.token.to_string();
    for attempt in 0..3 {
        let attempt_request = StatusTaskRequest {
            token: &token,
            ..*request
        };
        match enqueue_status_task_request(client, &attempt_request).await {
            Ok(()) => return Ok(()),
            Err(error) => {
                last_error = Some(error);
                if attempt < 2 {
                    tokio::time::sleep(token_fetch_retry_delay(attempt)).await;
                    if let Ok(fresh) = refresh_token().await {
                        token = fresh;
                    }
                }
            }
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow!("create task failed without an error")))
}

fn cloud_tasks_queue_path(config: &Config) -> String {
    format!(
        "projects/{}/locations/{}/queues/{}",
        config.gcp_project_id, config.status_queue_location, config.status_queue_name
    )
}

fn cloud_tasks_create_url(queue_path: &str) -> String {
    format!("https://cloudtasks.googleapis.com/v2/{}/tasks", queue_path)
}

async fn enqueue_status_task_request(
    client: &reqwest::Client,
    request: &StatusTaskRequest<'_>,
) -> anyhow::Result<()> {
    let task_id = status_task_id(request.label, request.hash, request.generation);
    let body = build_cloud_tasks_task_body(
        request.queue_path,
        &task_id,
        request.target_url,
        request.webhook_secret,
        request.payload,
    );

    let resp = client
        .post(request.create_url)
        .header("Authorization", format!("Bearer {}", request.token))
        .json(&body)
        .send()
        .await
        .map_err(|e| anyhow!("create task request failed: {}", e))?;

    if resp.status().is_success() || resp.status() == reqwest::StatusCode::CONFLICT {
        Ok(())
    } else {
        let code = resp.status();
        let text = resp.text().await.unwrap_or_default();
        // Cloud Tasks reads the same process-global access-token cache as the
        // transcription providers. Without this, a token Google has already
        // rejected stays cached for the rest of its TTL and every status
        // webhook enqueued in that window fails the same way.
        invalidate_gcp_access_token_if_expired_response(request.token, Some(code.as_u16()), &text);
        Err(anyhow!("create task returned {}: {}", code, text))
    }
}

fn classify_invalid_media_error(
    message: &str,
    fallback_code: &'static str,
) -> (&'static str, bool) {
    let message = message.to_ascii_lowercase();
    if message.contains("moov atom not found")
        || message.contains("invalid data found when processing input")
        || message.contains("not_a_video")
        || message.contains("error reading header")
        || message.contains("could not find codec parameters")
    {
        ("invalid_media", true)
    } else {
        (fallback_code, false)
    }
}

/// Send transcript status update to the Fastly edge webhook.
#[allow(clippy::too_many_arguments)]
async fn send_transcript_status_webhook(
    config: &Config,
    hash: &str,
    status: &str,
    job_id: Option<&str>,
    dispatch_token: Option<&str>,
    language: Option<&str>,
    duration_ms: Option<u64>,
    cue_count: Option<u32>,
    transcript_confidence: Option<TranscriptConfidence>,
    retry_after_secs: Option<u64>,
    error_code: Option<&str>,
    error_message: Option<&str>,
    generation: u64,
    terminal: bool,
) {
    send_transcript_status_webhook_with_retry_deadline(
        config,
        hash,
        status,
        job_id,
        dispatch_token,
        language,
        duration_ms,
        cue_count,
        transcript_confidence,
        retry_after_secs,
        None,
        error_code,
        error_message,
        generation,
        terminal,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn send_transcript_status_webhook_with_retry_deadline(
    config: &Config,
    hash: &str,
    status: &str,
    job_id: Option<&str>,
    dispatch_token: Option<&str>,
    language: Option<&str>,
    duration_ms: Option<u64>,
    cue_count: Option<u32>,
    transcript_confidence: Option<TranscriptConfidence>,
    retry_after_secs: Option<u64>,
    explicit_retry_after_epoch_secs: Option<u64>,
    error_code: Option<&str>,
    error_message: Option<&str>,
    generation: u64,
    terminal: bool,
) {
    let webhook_url = match resolve_transcript_webhook_url(config) {
        Some(url) => url,
        None => {
            info!(
                "TRANSCRIPT_WEBHOOK_URL not configured, skipping transcript status update for {}",
                hash
            );
            return;
        }
    };

    let mut payload = serde_json::json!({
        "sha256": hash,
        "status": status
    });
    if let Some(id) = job_id {
        payload["job_id"] = serde_json::json!(id);
    }
    if let Some(token) = dispatch_token {
        payload["dispatch_token"] = serde_json::json!(token);
    }
    if let Some(claim_id) = CURRENT_TRANSCRIPT_DISPATCH_CLAIM_ID
        .try_with(|id| id.clone())
        .ok()
        .flatten()
    {
        payload["dispatch_claim_id"] = serde_json::json!(claim_id);
    }
    if let Some(lang) = language {
        payload["language"] = serde_json::json!(lang);
    }
    if let Some(ms) = duration_ms {
        payload["duration_ms"] = serde_json::json!(ms);
    }
    if let Some(cues) = cue_count {
        payload["cue_count"] = serde_json::json!(cues);
    }
    if let Some(confidence) = transcript_confidence {
        payload["transcript_confidence"] = serde_json::json!(confidence);
    }
    let now_epoch_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    if let Some(deadline_epoch) = explicit_retry_after_epoch_secs {
        let rel = retry_after_secs.unwrap_or_else(|| deadline_epoch.saturating_sub(now_epoch_secs).max(1));
        payload["retry_after"] = serde_json::json!(rel);
        payload["retry_after_epoch_secs"] = serde_json::json!(deadline_epoch);
    } else if let Some(retry_after_secs) = retry_after_secs {
        payload["retry_after"] = serde_json::json!(retry_after_secs);
        payload["retry_after_epoch_secs"] =
            serde_json::json!(now_epoch_secs.saturating_add(retry_after_secs));
    }
    if let Some(code) = error_code {
        payload["error_code"] = serde_json::json!(code);
    }
    if let Some(msg) = error_message {
        payload["error_message"] = serde_json::json!(msg);
    }
    if terminal {
        payload["terminal"] = serde_json::json!(true);
    }

    let _ = deliver_status_payload(
        config,
        hash,
        "transcript",
        status,
        &webhook_url,
        payload,
        generation,
    )
    .await;
}
