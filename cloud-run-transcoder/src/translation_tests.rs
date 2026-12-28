// ABOUTME: Translation lifecycle tests against a local GCS protocol double.
// ABOUTME: Exercises conditional claims, source revisions, failures, and route auth.

use super::*;
use axum::body::{to_bytes, Body};
use std::sync::atomic::AtomicUsize;
use tokio::sync::Mutex;

const SOURCE: &[u8] = b"WEBVTT\n\n00:00:00.000 --> 00:00:01.000\nHello\n";
const PRIVATE_LOCK_ERROR: &str =
    "synthetic-private-provider-body https://provider.invalid/private-lock";
type Objects = Arc<Mutex<HashMap<String, (Vec<u8>, i64)>>>;

struct StorageDouble {
    objects: Objects,
    state: Arc<AppState>,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for StorageDouble {
    fn drop(&mut self) {
        self.server.abort();
    }
}

fn object_response(bucket: &str, path: String, generation: i64, size: usize) -> Response {
    let value = serde_json::json!({
        "kind": "storage#object", "id": path, "name": path, "bucket": bucket,
        "generation": generation.to_string(), "metageneration": "1", "size": size.to_string(),
        "contentType": "text/vtt",
        "selfLink": "http://storage/object", "mediaLink": "http://storage/object?alt=media",
        "etag": "synthetic", "storageClass": "STANDARD", "crc32c": "synthetic", "md5Hash": "synthetic"
    });
    Json(value).into_response()
}

fn parse_gcs_multipart(body: &[u8]) -> Option<(String, Vec<u8>)> {
    let find = |haystack: &[u8], needle: &[u8]| {
        haystack
            .windows(needle.len())
            .position(|window| window == needle)
    };
    let meta_start = find(body, b"\r\n\r\n")? + 4;
    let meta_end = meta_start + find(&body[meta_start..], b"\r\n--")?;
    let meta: serde_json::Value = serde_json::from_slice(&body[meta_start..meta_end]).ok()?;
    let name = meta["name"].as_str()?.to_string();
    let data_start = meta_end + find(&body[meta_end..], b"\r\n\r\n")? + 4;
    let data_end = body.windows(4).rposition(|window| window == b"\r\n--")?;
    Some((name, body[data_start..data_end].to_vec()))
}

async fn storage_request(State(objects): State<Objects>, request: Request) -> Response {
    let method = request.method().clone();
    let url = reqwest::Url::parse(&format!("http://storage{}", request.uri())).unwrap();
    let bucket = url
        .path()
        .split("/b/")
        .nth(1)
        .and_then(|rest| rest.split('/').next())
        .unwrap_or("test")
        .to_string();
    let query: HashMap<_, _> = url.query_pairs().into_owned().collect();
    let body = to_bytes(request.into_body(), 1_000_000).await.unwrap();
    let (path, payload) = if method == Method::POST {
        if query.get("uploadType").map(String::as_str) == Some("multipart") {
            parse_gcs_multipart(&body).expect("valid multipart upload")
        } else {
            (query["name"].clone(), body.to_vec())
        }
    } else {
        let encoded = url.path().split("/o/").nth(1).unwrap();
        let decoded = reqwest::Url::parse(&format!("http://storage/?name={encoded}"))
            .unwrap()
            .query_pairs()
            .next()
            .unwrap()
            .1
            .into_owned();
        (decoded, body.to_vec())
    };
    let mut objects = objects.lock().await;
    let existing = objects.get(&path).cloned();
    let error = |code: u16| {
        (
            StatusCode::from_u16(code).unwrap(),
            Json(serde_json::json!({
                "error": { "code": code, "message": "synthetic storage error", "errors": [] }
            })),
        )
            .into_response()
    };
    if path.ends_with("/vtt/.lock") && objects.contains_key("__fail_transcript_lock") {
        let code = if method == Method::POST { 503 } else { 404 };
        return (
            StatusCode::from_u16(code).unwrap(),
            Json(serde_json::json!({
                "error": { "code": code, "message": PRIVATE_LOCK_ERROR, "errors": [] }
            })),
        )
            .into_response();
    }
    if objects.contains_key("__fail_transcript_lock") {
        objects.insert("__unexpected_non_lock_request".into(), (vec![], 1));
        return error(500);
    }
    if path.ends_with("/vtt/main.vtt")
        && method == Method::GET
        && !query.contains_key("alt")
        && objects.remove("__fail_vtt_metadata_once").is_some()
    {
        return error(503);
    }
    if method == Method::DELETE {
        if objects.contains_key("__fail_lock_delete") {
            return error(503);
        }
        if query
            .get("ifGenerationMatch")
            .is_some_and(|v| Some(v.parse::<i64>().unwrap()) != existing.as_ref().map(|(_, g)| *g))
        {
            return error(412);
        }
        objects.remove(&path);
        return StatusCode::NO_CONTENT.into_response();
    }
    if path.starts_with("forbidden/") {
        return error(403);
    }
    if method == Method::POST {
        let expected: i64 = query
            .get("ifGenerationMatch")
            .map(|v| v.parse().unwrap())
            .unwrap_or(-1);
        let generation = existing
            .as_ref()
            .map(|(_, generation)| *generation)
            .unwrap_or(0);
        if expected >= 0 && expected != generation {
            return error(412);
        }
        let generation = generation + 1;
        let size = payload.len();
        objects.insert(path.clone(), (payload, generation));
        return object_response(&bucket, path, generation, size);
    }
    let Some((body, generation)) = existing else {
        return error(404);
    };
    if query
        .get("generation")
        .is_some_and(|value| value != &generation.to_string())
    {
        return error(404);
    }
    if query.get("alt").map(String::as_str) == Some("media") {
        return Response::new(Body::from(body));
    }
    object_response(&bucket, path, generation, body.len())
}

impl StorageDouble {
    async fn new() -> Self {
        let objects = Objects::default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let app = Router::new()
            .fallback(storage_request)
            .with_state(objects.clone());
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let gcs_client = GcsClient::new(ClientConfig {
            storage_endpoint: endpoint,
            ..ClientConfig::default().anonymous()
        });
        let state = Arc::new(AppState {
            media_storage: object_storage::MediaStorage::gcs(gcs_client.clone(), "test".into()),
            gcs_client,
            config: Config::from_lookup(|key| (key == "GCS_BUCKET").then(|| "test".to_string())),
            provider_semaphore: Arc::new(Semaphore::new(4)),
        });
        Self {
            objects,
            state,
            server,
        }
    }

    async fn source(&self, source: &[u8]) {
        self.objects.lock().await.insert(
            format!("{}/vtt/main.vtt", "a".repeat(64)),
            (source.to_vec(), 1),
        );
    }
}

fn request(source: &[u8]) -> TranslateRequest {
    TranslateRequest {
        hash: "a".repeat(64),
        source_digest: hex::encode(Sha256::digest(source)),
        lang: "pt-BR".into(),
    }
}

fn with_media(
    storage: &StorageDouble,
    media_storage: object_storage::MediaStorage,
) -> Arc<AppState> {
    Arc::new(AppState {
        media_storage,
        gcs_client: storage.state.gcs_client.clone(),
        config: Config::from_lookup(|key| (key == "GCS_BUCKET").then(|| "test".to_string())),
        provider_semaphore: Arc::new(Semaphore::new(4)),
    })
}

fn transcribe_request() -> TranscodeRequest {
    TranscodeRequest {
        hash: "a".repeat(64),
        force: false,
        owner: None,
        job_id: None,
        lang: None,
        dispatch_token: None,
        dispatch_claim_id: None,
        verify_existing_vtt: false,
    }
}

#[tokio::test]
async fn selected_and_legacy_transcripts_reach_translation_and_transcription_dedup() {
    for legacy in [false, true] {
        let storage = StorageDouble::new().await;
        let origin = object_storage::tests::Origin::start().await;
        let media = origin.store();
        if legacy {
            storage.source(SOURCE).await;
        } else {
            upload_transcript_to_storage(
                &media,
                &"a".repeat(64),
                std::str::from_utf8(SOURCE).unwrap(),
            )
            .await
            .unwrap();
        }
        let state = with_media(&storage, media);
        let cached = process_transcribe(state.clone(), transcribe_request()).await;
        if legacy {
            // Translation may read an old GCS transcript, but that read cannot
            // acknowledge output absent from the selected primary. This fixture
            // has no original, so attempted regeneration fails before a provider.
            assert!(cached.is_err());
        } else {
            assert_eq!(cached.unwrap().status, "already_exists");
        }
        let translated =
            process_translate_with(state.clone(), request(SOURCE), |_, texts| async move {
                assert_eq!(texts, ["Hello"]);
                Ok(vec!["Olá".into()])
            })
            .await
            .unwrap();
        assert_eq!(translated.status, "complete");
        // Translated VTT output lands in selected B2 storage; coordination claims stay in GCS.
        let objects = storage.objects.lock().await;
        assert!(!objects.contains_key(&translated.vtt_path));
        assert!(objects.contains_key(&format!("{}.json", translated.vtt_path)));
        assert_eq!(
            objects.contains_key(&format!("{}/vtt/main.vtt", "a".repeat(64))),
            legacy
        );
        drop(objects);
        let stored_vtt = state
            .media_storage
            .stat(&translated.vtt_path)
            .await
            .unwrap()
            .expect("translated VTT must be stored in selected B2 storage");
        assert_eq!(stored_vtt.content_type, "text/vtt");
        let cached_translation =
            process_translate_with(state, request(SOURCE), |_, _| async move {
                panic!("cached B2 translation must not invoke translation provider")
            })
            .await
            .unwrap();
        assert_eq!(cached_translation.status, "already_exists");
        let origin = origin.objects.lock().await;
        assert!(origin.requests.iter().all(|(method, key, _)| {
            key.ends_with("/vtt/main.vtt")
                || key == &translated.vtt_path
                || (legacy && method == "HEAD" && key == &"a".repeat(64))
        }));
        if !legacy {
            assert!(origin
                .requests
                .iter()
                .filter(|(method, _, _)| method == "GET")
                .all(|(_, _, version)| version.is_some()));
        }
    }
}

#[tokio::test]
async fn b2_translation_reconciles_failed_publication_on_poll_retry() {
    for (legacy_input, backups_enabled) in [(true, true), (true, false), (false, false)] {
        let storage = StorageDouble::new().await;
        let origin = object_storage::tests::Origin::start().await;
        let media = if backups_enabled {
            origin.with_gcs_backup(storage.state.gcs_client.clone())
        } else if legacy_input {
            origin.with_gcs_input_only(storage.state.gcs_client.clone())
        } else {
            origin.store()
        };
        upload_transcript_to_storage(&media, &"a".repeat(64), std::str::from_utf8(SOURCE).unwrap())
            .await
            .unwrap();
        let req = request(SOURCE);
        let target_path = translated_vtt_path(&req.hash, &req.source_digest, &req.lang);
        // The primary write is present but the previous job reported a backup failure.
        origin
            .store()
            .put_verified(
                &target_path,
                Bytes::from_static(b"WEBVTT\n\n00:00:00.000 --> 00:00:01.000\nOl\xc3\xa1\n"),
                "text/vtt",
                HashMap::new(),
                None,
            )
            .await
            .unwrap();
        let job_path = format!("{target_path}.json");
        storage.objects.lock().await.insert(
            job_path.clone(),
            (
                serde_json::to_vec(&TranslationJob::Failed {
                    code: "translation_unavailable".into(),
                    retry_at: Some(0),
                })
                .unwrap(),
                1,
            ),
        );
        assert!(!storage.objects.lock().await.contains_key(&target_path));

        let state = with_media(&storage, media);
        let repaired = process_translate_with(state, req, |_, _| async move {
            panic!("publication repair must not call translation provider");
        })
        .await
        .unwrap();
        assert_eq!(repaired.status, "already_exists");
        let objects = storage.objects.lock().await;
        assert_eq!(objects.contains_key(&target_path), backups_enabled);
        assert!(!objects.contains_key(&job_path));
    }
}

#[tokio::test]
async fn selected_transcript_errors_never_use_available_legacy_source() {
    for status in [StatusCode::FORBIDDEN, StatusCode::INTERNAL_SERVER_ERROR] {
        let storage = StorageDouble::new().await;
        storage.source(SOURCE).await;
        let origin = object_storage::tests::Origin::start().await;
        origin.objects.lock().await.fail = Some(status);
        let state = with_media(&storage, origin.store());
        assert!(process_transcribe(state.clone(), transcribe_request())
            .await
            .is_err());
        assert!(
            process_translate_with(state, request(SOURCE), |_, _| async {
                panic!("selected source failure reached translation provider")
            })
            .await
            .is_err()
        );
        assert_eq!(storage.objects.lock().await.len(), 1);
    }
    // Even a 404 from the pinned byte GET is not absence at source selection.
    for status in [
        StatusCode::NOT_FOUND,
        StatusCode::FORBIDDEN,
        StatusCode::INTERNAL_SERVER_ERROR,
    ] {
        let storage = StorageDouble::new().await;
        storage.source(SOURCE).await;
        let origin = object_storage::tests::Origin::start().await;
        let media = origin.store();
        upload_transcript_to_storage(
            &media,
            &"a".repeat(64),
            std::str::from_utf8(SOURCE).unwrap(),
        )
        .await
        .unwrap();
        origin.objects.lock().await.get_status = Some(status);
        assert!(process_translate_with(
            with_media(&storage, media),
            request(SOURCE),
            |_, _| async { panic!("pinned read failure reached translation provider") }
        )
        .await
        .is_err());
        assert_eq!(storage.objects.lock().await.len(), 1);
    }
}

#[tokio::test]
async fn selected_source_digest_and_pinned_revision_control_translation() {
    let storage = StorageDouble::new().await;
    // A matching legacy digest must not override an available selected source.
    storage.source(SOURCE).await;
    let origin = object_storage::tests::Origin::start().await;
    let media = origin.store();
    let key = format!("{}/vtt/main.vtt", "a".repeat(64));
    upload_transcript_to_storage(
        &media,
        &"a".repeat(64),
        std::str::from_utf8(SOURCE).unwrap(),
    )
    .await
    .unwrap();
    let state = with_media(&storage, media.clone());
    let (_, pinned) = find_transcript(&state, &key).await.unwrap().unwrap();
    let revised = "WEBVTT\n\n00:00:00.000 --> 00:00:01.000\nRevised\n";
    upload_transcript_to_storage(&media, &"a".repeat(64), revised)
        .await
        .unwrap();
    assert_eq!(media.read(&pinned).await.unwrap(), SOURCE);
    assert_eq!(
        process_translate_with(state.clone(), request(SOURCE), |_, _| async {
            panic!("stale digest reached translation provider")
        })
        .await
        .unwrap()
        .status,
        "source_changed"
    );
    origin.objects.lock().await.corrupt = true;
    assert_eq!(
        process_translate_with(state.clone(), request(revised.as_bytes()), |_, _| async {
            panic!("corrupt pinned bytes reached translation provider")
        })
        .await
        .unwrap()
        .status,
        "source_changed"
    );
    origin.objects.lock().await.corrupt = false;
    assert_eq!(
        process_translate_with(state, request(revised.as_bytes()), |_, texts| async {
            assert_eq!(texts, ["Revised"]);
            Ok(texts)
        })
        .await
        .unwrap()
        .status,
        "complete"
    );
}

#[tokio::test]
async fn translation_claim_deduplicates_concurrent_workers_and_cached_requests() {
    let storage = StorageDouble::new().await;
    storage.source(SOURCE).await;
    let calls = Arc::new(AtomicUsize::new(0));
    let translate = |_: String, texts: Vec<String>| {
        let calls = calls.clone();
        async move {
            calls.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(80)).await;
            Ok(texts.into_iter().map(|_| "Olá".into()).collect())
        }
    };
    let (one, two) = tokio::join!(
        process_translate_with(storage.state.clone(), request(SOURCE), &translate),
        process_translate_with(storage.state.clone(), request(SOURCE), &translate),
    );
    let statuses = [one.unwrap().status, two.unwrap().status];
    assert!(statuses.contains(&"complete".into()));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        process_translate_with(storage.state.clone(), request(SOURCE), &translate)
            .await
            .unwrap()
            .status,
        "already_exists"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn translation_source_repair_uses_new_artifact_and_rejects_old_request() {
    let storage = StorageDouble::new().await;
    storage.source(SOURCE).await;
    let translate = |_: String, texts: Vec<String>| async move { Ok(texts) };
    let old = process_translate_with(storage.state.clone(), request(SOURCE), translate)
        .await
        .unwrap();
    let repaired = b"WEBVTT\n\n00:00:00.000 --> 00:00:01.000\nCorrected\n";
    storage.source(repaired).await;
    let new = process_translate_with(storage.state.clone(), request(repaired), translate)
        .await
        .unwrap();
    assert_ne!(old.vtt_path, new.vtt_path);
    let objects = storage.objects.lock().await;
    let new_text = String::from_utf8_lossy(&objects[&new.vtt_path].0);
    assert!(new_text.contains("Corrected"));
    assert!(new_text.contains("Machine-translated"));
    assert!(new_text.contains("Target-Language: pt-BR"));
    drop(objects);
    let mut stale = request(SOURCE);
    stale.lang = "es".into(); // No cached artifact: must detect changed source before billing.
    assert_eq!(
        process_translate_with(storage.state.clone(), stale, |_, _| async {
            panic!("stale source reached provider")
        })
        .await
        .unwrap()
        .status,
        "source_changed"
    );
}

#[tokio::test]
async fn translation_provider_failures_expire_and_cool_down() {
    for status in [400, 503] {
        let storage = StorageDouble::new().await;
        storage.source(SOURCE).await;
        let result = process_translate_with(
            storage.state.clone(),
            request(SOURCE),
            move |_, _| async move {
                Err(parse_provider_status(
                    Some(status),
                    None,
                    "synthetic failure",
                    false,
                ))
            },
        )
        .await
        .unwrap();
        assert_eq!(result.status, "failed");
        let objects = storage.objects.lock().await;
        let job: TranslationJob =
            serde_json::from_slice(&objects[&format!("{}.json", result.vtt_path)].0).unwrap();
        assert!(matches!(job, TranslationJob::Failed { retry_at, .. } if retry_at.is_some()));
        assert!(!job.can_start(current_epoch_secs()));
        assert!(job.can_start(current_epoch_secs() + 3600));
        drop(objects);
        process_translate_with(storage.state.clone(), request(SOURCE), |_, _| async {
            panic!("failure retried before allowed")
        })
        .await
        .unwrap();
        // Simulate the cooldown expiring: a repaired provider can complete the same job.
        storage.objects.lock().await.insert(
            format!("{}.json", result.vtt_path),
            (
                serde_json::to_vec(&TranslationJob::Failed {
                    code: "translation_rejected".into(),
                    retry_at: Some(0),
                })
                .unwrap(),
                3,
            ),
        );
        let recovered =
            process_translate_with(storage.state.clone(), request(SOURCE), |_, _| async {
                Ok(vec!["Olá".into()])
            })
            .await
            .unwrap();
        assert_eq!(recovered.status, "complete");
    }
}

#[tokio::test]
async fn translation_missing_source_and_storage_permission_failures_are_distinct() {
    let storage = StorageDouble::new().await;
    let result = process_translate_with(storage.state.clone(), request(SOURCE), |_, _| async {
        panic!("missing source reached provider")
    })
    .await
    .unwrap();
    assert_eq!(result.status, "no_source");
    assert!(storage
        .state
        .media_storage
        .stat("forbidden/object")
        .await
        .is_err());
}

#[test]
fn translation_auth_fails_closed_and_requires_matching_secret() {
    let mut config = Config::from_lookup(|_| None);
    let mut headers = axum::http::HeaderMap::new();
    assert_eq!(
        authorize_translate(&config, &headers).unwrap_err().status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    config.translate_shared_secret = Some("synthetic-secret".into());
    assert_eq!(
        authorize_translate(&config, &headers).unwrap_err().status(),
        StatusCode::UNAUTHORIZED
    );
    headers.insert(TRANSLATE_SECRET_HEADER, "wrong".parse().unwrap());
    assert_eq!(
        authorize_translate(&config, &headers).unwrap_err().status(),
        StatusCode::UNAUTHORIZED
    );
    headers.insert(TRANSLATE_SECRET_HEADER, "synthetic-secret".parse().unwrap());
    assert!(authorize_translate(&config, &headers).is_ok());
}

#[tokio::test]
async fn translation_expired_claim_is_recovered_and_empty_source_is_terminal() {
    let storage = StorageDouble::new().await;
    let source = b"WEBVTT\n\n";
    storage.source(source).await;
    let req = request(source);
    let path = translated_vtt_path(&req.hash, &req.source_digest, &req.lang);
    storage.objects.lock().await.insert(
        format!("{path}.json"),
        (
            br#"{"status":"processing","retry_at":0}"#.to_vec(),
            1,
        ),
    );
    let result = process_translate_with(storage.state.clone(), req, |_, _| async {
        panic!("empty source reached provider")
    })
    .await;
    assert!(result.is_err());
    let objects = storage.objects.lock().await;
    let job: TranslationJob = serde_json::from_slice(&objects[&format!("{path}.json")].0).unwrap();
    assert_eq!(
        job,
        TranslationJob::Failed {
            code: "empty_source".into(),
            retry_at: None
        }
    );
    assert!(!objects.contains_key(&path));
}

#[tokio::test]
async fn translation_partial_provider_response_does_not_store_mixed_languages() {
    let storage = StorageDouble::new().await;
    storage.source(SOURCE).await;
    let req = request(SOURCE);
    let path = translated_vtt_path(&req.hash, &req.source_digest, &req.lang);
    assert!(
        process_translate_with(storage.state.clone(), req, |_, _| async { Ok(Vec::new()) })
            .await
            .is_err()
    );
    assert!(!storage.objects.lock().await.contains_key(&path));
}

#[tokio::test]
async fn translation_route_auth_runs_before_json_extraction() {
    let storage = StorageDouble::new().await;
    let mut config = Config::from_lookup(|_| None);
    config.translate_shared_secret = Some("synthetic-secret".into());
    let state = Arc::new(AppState {
        config,
        gcs_client: storage.state.gcs_client.clone(),
        media_storage: storage.state.media_storage.clone(),
        provider_semaphore: Arc::new(Semaphore::new(1)),
    });
    let app = Router::new()
        .route(
            "/translate",
            post(handle_translate).route_layer(middleware::from_fn_with_state(
                state.clone(),
                require_translate_secret,
            )),
        )
        .with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/translate", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let client = reqwest::Client::new();
    let response = client
        .post(&url)
        .header("Content-Type", "application/json")
        .body("not JSON")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 401);
    let response = client
        .post(&url)
        .header("Content-Type", "application/json")
        .header(TRANSLATE_SECRET_HEADER, "synthetic-secret")
        .body("not JSON")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 400);
    server.abort();
    assert!(storage.objects.lock().await.is_empty());
}

#[tokio::test]
async fn translation_unsupported_language_never_creates_job_or_calls_provider() {
    let storage = StorageDouble::new().await;
    let mut unsupported = request(SOURCE);
    unsupported.lang = "zz".into();
    let error = process_translate_with(storage.state.clone(), unsupported, |_, _| async {
        panic!("unsupported language reached provider")
    })
    .await
    .err()
    .unwrap();
    assert_eq!(error.to_string(), "Invalid target language");
    assert!(storage.objects.lock().await.is_empty());
}

async fn review360_status_state(
    storage: &StorageDouble,
    media: object_storage::MediaStorage,
) -> (
    Arc<AppState>,
    tokio::sync::mpsc::Receiver<serde_json::Value>,
    tokio::task::JoinHandle<()>,
) {
    let (tx, rx) = tokio::sync::mpsc::channel(16);
    let app = Router::new().route(
        "/status",
        axum::routing::post(move |Json(payload): Json<serde_json::Value>| {
            let tx = tx.clone();
            async move {
                tx.send(payload).await.unwrap();
                StatusCode::OK
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/status", listener.local_addr().unwrap());
    let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let config = Config::from_lookup(|key| match key {
        "GCS_BUCKET" => Some("test".into()),
        "TRANSCRIPT_WEBHOOK_URL" => Some(endpoint.clone()),
        _ => None,
    });
    (
        Arc::new(AppState {
            media_storage: media,
            gcs_client: storage.state.gcs_client.clone(),
            config,
            provider_semaphore: Arc::new(Semaphore::new(4)),
        }),
        rx,
        task,
    )
}

#[tokio::test]
async fn review360_cache_lookup_failure_delivers_terminal_status() {
    let storage = StorageDouble::new().await;
    let origin = object_storage::tests::Origin::start().await;
    origin.objects.lock().await.fail = Some(StatusCode::FORBIDDEN);
    let (state, mut rx, task) = review360_status_state(&storage, origin.store()).await;
    assert!(process_transcribe(state, transcribe_request())
        .await
        .is_err());
    task.abort();
    let status = rx.try_recv().expect("cache failure must deliver a terminal webhook even when edge drops the worker HTTP response");
    assert_eq!(status["status"], "failed");
    assert_eq!(status["error_code"], "cache_validation_failed");
    assert!(status["error_message"]
        .as_str()
        .unwrap()
        .contains("metadata response required"));
}

#[tokio::test]
async fn review360_default_gcs_metadata_error_falls_through_to_locked_processing() {
    let storage = StorageDouble::new().await;
    storage.source(SOURCE).await;
    storage
        .objects
        .lock()
        .await
        .insert("__fail_vtt_metadata_once".into(), (vec![], 1));
    let (state, mut rx, task) =
        review360_status_state(&storage, storage.state.media_storage.clone()).await;
    assert!(process_transcribe(state, transcribe_request())
        .await
        .is_err()); // No original in this fixture.
    task.abort();
    let status = rx.try_recv().expect("GCS cache lookup failure must fall through to ordinary processing under the transcript lock");
    assert_eq!(status["status"], "processing");
    assert_eq!(rx.try_recv().unwrap()["status"], "failed");
}

#[tokio::test]
async fn review360_failed_output_status_retains_sanitized_cause_chain() {
    let storage = StorageDouble::new().await;
    let origin = object_storage::tests::Origin::start().await;
    origin.objects.lock().await.fail = Some(StatusCode::FORBIDDEN);
    let (state, mut rx, task) = review360_status_state(&storage, origin.store()).await;
    assert!(finalize_transcript(
        &state,
        &"a".repeat(64),
        None,
        None,
        None,
        ParsedVtt::empty(1),
        &format!("{}/vtt/main.vtt", "a".repeat(64)),
        1,
        None
    )
    .await
    .is_err());
    task.abort();
    let status = rx.try_recv().unwrap();
    assert_eq!(status["status"], "failed");
    assert!(
        status["error_message"].as_str().unwrap().contains("403"),
        "status must preserve the adapter's sanitized provider status cause"
    );
}

#[tokio::test]
async fn definitive_upload_failed_releases_lock_before_webhook_while_ambiguous_preserves_lock() {
    let hash = "a".repeat(64);
    let lock_key = format!("{hash}/vtt/.lock");
    let vtt_path = format!("{hash}/vtt/main.vtt");

    // 1. Definitive publication failure (403 Forbidden) MUST release the
    //    generation-owned lock BEFORE delivering the `upload_failed` webhook
    //    so a concurrent jobless playback verification arriving while webhook
    //    delivery is still open/retrying acquires the lock immediately instead
    //    of hitting AlreadyProcessing and stranding for 900s.
    let storage = StorageDouble::new().await;
    let failing_origin = object_storage::tests::Origin::start().await;
    failing_origin.objects.lock().await.fail = Some(StatusCode::FORBIDDEN);

    struct AbortOnDrop(tokio::task::JoinHandle<()>);
    impl Drop for AbortOnDrop {
        fn drop(&mut self) {
            self.0.abort();
        }
    }

    let (hook_entered_tx, hook_entered_rx) = tokio::sync::oneshot::channel::<serde_json::Value>();
    let (hook_release_tx, hook_release_rx) = tokio::sync::oneshot::channel::<()>();
    let hook_entered = Arc::new(tokio::sync::Mutex::new(Some(hook_entered_tx)));
    let hook_release = Arc::new(tokio::sync::Mutex::new(Some(hook_release_rx)));
    let hook_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hook_addr = hook_listener.local_addr().unwrap();
    let hook_entered_srv = Arc::clone(&hook_entered);
    let hook_release_srv = Arc::clone(&hook_release);
    let hook_app = Router::new().route(
        "/admin/transcript-status",
        axum::routing::post(move |axum::Json(payload): axum::Json<serde_json::Value>| {
            let entered = Arc::clone(&hook_entered_srv);
            let release = Arc::clone(&hook_release_srv);
            async move {
                if let Some(tx) = entered.lock().await.take() {
                    let _ = tx.send(payload);
                }
                if let Some(rx) = release.lock().await.take() {
                    let _ = tokio::time::timeout(Duration::from_secs(5), rx).await;
                }
                StatusCode::OK
            }
        }),
    );
    let _hook_task = AbortOnDrop(tokio::spawn(async move {
        let _ = axum::serve(hook_listener, hook_app).await;
    }));

    let mut state = with_media(&storage, failing_origin.store());
    Arc::get_mut(&mut state).unwrap().config.transcript_webhook_url =
        Some(format!("http://{hook_addr}/admin/transcript-status"));
    Arc::get_mut(&mut state).unwrap().config.webhook_secret = Some("synthetic-secret".into());

    let lock_handle = acquire_transcript_lock(
        &state.gcs_client,
        &state.config.gcs_bucket,
        &hash,
        TRANSCRIPT_LOCK_LEASE_SECS,
    )
    .await
    .unwrap()
    .expect("must acquire initial lock");
    assert!(storage.objects.lock().await.contains_key(&lock_key));

    struct AbortHandleOnDrop(tokio::task::AbortHandle);
    impl Drop for AbortHandleOnDrop {
        fn drop(&mut self) {
            self.0.abort();
        }
    }

    let state_for_finalize = Arc::clone(&state);
    let hash_for_finalize = hash.clone();
    let vtt_for_finalize = vtt_path.clone();
    let mut finalize_task = tokio::spawn(async move {
        finalize_transcript_with_lock(
            &state_for_finalize,
            &hash_for_finalize,
            Some("sub_orig"),
            Some("tok_orig"),
            None,
            ParsedVtt::empty(1),
            &vtt_for_finalize,
            10,
            Some(&lock_handle),
        )
        .await
    });
    let _finalize_guard = AbortHandleOnDrop(finalize_task.abort_handle());

    // Race callback arrival against premature finalizer completion and a hard
    // 5-second bound so a missing callback or early error never hangs the test.
    let webhook_payload = tokio::select! {
        res = tokio::time::timeout(Duration::from_secs(5), hook_entered_rx) => {
            res.expect("timed out waiting for upload_failed webhook")
                .expect("upload_failed webhook sender dropped before delivery")
        }
        fin = &mut finalize_task => {
            let summary = fin.map(|r| r.map(|resp| resp.status));
            panic!("finalize_transcript_with_lock ended before delivering upload_failed webhook: {summary:?}");
        }
    };
    assert_eq!(webhook_payload["status"], "failed");
    assert_eq!(webhook_payload["error_code"], "upload_failed");
    assert!(webhook_payload["retry_after"].is_null());

    // Lock MUST ALREADY be released while the upload_failed webhook is still held open!
    assert!(
        !storage.objects.lock().await.contains_key(&lock_key),
        "definitive upload_failed must release the transcript lock before sending the webhook"
    );

    // Concurrent jobless playback verification arrives DURING the held webhook
    // window against a healthy origin carrying the primary VTT: MUST acquire
    // the lock and complete cleanly (never suppressed as AlreadyProcessing).
    let healthy_origin = object_storage::tests::Origin::start().await;
    let healthy_media = healthy_origin.store();
    upload_transcript_to_storage(
        &healthy_media,
        &hash,
        std::str::from_utf8(SOURCE).unwrap(),
    )
    .await
    .unwrap();
    let (verify_state, mut verify_rx, verify_hook_task) =
        review360_status_state(&storage, healthy_media).await;
    let _verify_hook_guard = AbortOnDrop(verify_hook_task);
    let mut verify_req = transcribe_request();
    verify_req.job_id = None;
    verify_req.dispatch_token = None;
    verify_req.verify_existing_vtt = true;
    let verify_res = tokio::time::timeout(
        Duration::from_secs(5),
        process_transcribe(verify_state, verify_req),
    )
    .await
    .expect("concurrent playback verification must finish within bound")
    .expect("concurrent playback verification must succeed while original upload_failed webhook is open");
    assert_eq!(verify_res.status, "already_exists");
    let verify_status = verify_rx.try_recv().unwrap();
    assert_eq!(verify_status["status"], "complete");
    drop(_verify_hook_guard);

    let _ = hook_release_tx.send(());
    assert!(
        tokio::time::timeout(Duration::from_secs(5), finalize_task)
            .await
            .expect("finalize_transcript_with_lock must complete after releasing webhook")
            .unwrap()
            .is_err()
    );
    drop(_hook_task);

    // 2. Ambiguous publication lease expiry MUST keep the GCS lock in place
    //    while delivering `lock_lease_expired` with a retry_after fence.
    let ambig_storage = StorageDouble::new().await;
    let ambig_origin = object_storage::tests::Origin::start().await;
    let (ambig_state, mut ambig_rx, ambig_hook_task) =
        review360_status_state(&ambig_storage, ambig_origin.store()).await;
    let mut ambig_lock = acquire_transcript_lock(
        &ambig_state.gcs_client,
        &ambig_state.config.gcs_bucket,
        &hash,
        TRANSCRIPT_LOCK_LEASE_SECS,
    )
    .await
    .unwrap()
    .expect("must acquire lock for ambiguous lease expiry test");
    ambig_lock.lease_started_at =
        Instant::now() - Duration::from_secs(TRANSCRIPT_LOCK_PUBLISH_BUDGET_SECS + 5);
    assert!(finalize_transcript_with_lock(
        &ambig_state,
        &hash,
        None,
        None,
        None,
        ParsedVtt::empty(1),
        &vtt_path,
        11,
        Some(&ambig_lock),
    )
    .await
    .is_err());
    ambig_hook_task.abort();
    assert!(
        ambig_storage.objects.lock().await.contains_key(&lock_key),
        "ambiguous publication lease timeout must preserve the transcript lock"
    );
    let ambig_status = ambig_rx.try_recv().unwrap();
    assert_eq!(ambig_status["status"], "failed");
    assert_eq!(ambig_status["error_code"], "lock_lease_expired");
    assert!(ambig_status["retry_after"].as_u64().is_some_and(|s| s >= 1));

    // 3. Definitive upload_failed whose conditional lock DELETE fails (leaving
    //    the processing lock alive in GCS) MUST propagate the remaining lock
    //    lease as a retry_after fence so playback cannot immediately dispatch
    //    and strand in Processing for 900s.
    let del_fail_storage = StorageDouble::new().await;
    let del_fail_origin = object_storage::tests::Origin::start().await;
    del_fail_origin.objects.lock().await.fail = Some(StatusCode::FORBIDDEN);
    let (del_fail_state, mut del_fail_rx, del_fail_hook_task) =
        review360_status_state(&del_fail_storage, del_fail_origin.store()).await;
    let del_fail_lock = acquire_transcript_lock(
        &del_fail_state.gcs_client,
        &del_fail_state.config.gcs_bucket,
        &hash,
        TRANSCRIPT_LOCK_LEASE_SECS,
    )
    .await
    .unwrap()
    .expect("must acquire lock for failed-DELETE fence test");
    del_fail_storage
        .objects
        .lock()
        .await
        .insert("__fail_lock_delete".into(), (vec![], 1));
    assert!(finalize_transcript_with_lock(
        &del_fail_state,
        &hash,
        None,
        None,
        None,
        ParsedVtt::empty(1),
        &vtt_path,
        12,
        Some(&del_fail_lock),
    )
    .await
    .is_err());
    del_fail_hook_task.abort();
    assert!(
        del_fail_storage.objects.lock().await.contains_key(&lock_key),
        "failed DELETE leaves lock surviving in GCS"
    );
    let del_fail_status = del_fail_rx.try_recv().unwrap();
    assert_eq!(del_fail_status["status"], "failed");
    assert_eq!(del_fail_status["error_code"], "upload_failed");
    assert!(
        del_fail_status["retry_after"]
            .as_u64()
            .is_some_and(|s| s >= TRANSCRIPT_LOCK_LEASE_SECS.saturating_sub(15)),
        "failed lock deletion must advertise remaining lease as retry_after fence, got: {:?}",
        del_fail_status
    );

    // 3b. Publication-level confirmed 4xx refusals (405, 415, 422) MUST
    //     release the transcript lock definitively (no lease fence), while
    //     HTTP 408 and 503 MUST classify as AmbiguousMediaWrite and keep the
    //     lock fenced for the remaining lease.
    for (status, expect_ambiguous) in [
        (StatusCode::METHOD_NOT_ALLOWED, false),
        (StatusCode::UNSUPPORTED_MEDIA_TYPE, false),
        (StatusCode::UNPROCESSABLE_ENTITY, false),
        (StatusCode::REQUEST_TIMEOUT, true),
        (StatusCode::SERVICE_UNAVAILABLE, true),
    ] {
        let pub_storage = StorageDouble::new().await;
        let pub_origin = object_storage::tests::Origin::start().await;
        pub_origin.objects.lock().await.fail = Some(status);
        let (pub_state, mut pub_rx, pub_hook_task) =
            review360_status_state(&pub_storage, pub_origin.store()).await;
        let pub_lock = acquire_transcript_lock(
            &pub_state.gcs_client,
            &pub_state.config.gcs_bucket,
            &hash,
            TRANSCRIPT_LOCK_LEASE_SECS,
        )
        .await
        .unwrap()
        .expect("must acquire lock for publication refusal classification test");
        assert!(finalize_transcript_with_lock(
            &pub_state,
            &hash,
            None,
            None,
            None,
            ParsedVtt::empty(1),
            &vtt_path,
            13,
            Some(&pub_lock),
        )
        .await
        .is_err());
        pub_hook_task.abort();
        let lock_kept = pub_storage.objects.lock().await.contains_key(&lock_key);
        assert_eq!(
            lock_kept, expect_ambiguous,
            "HTTP {status} publication failure: lock_kept={lock_kept}, expected {expect_ambiguous}"
        );
        let pub_status = pub_rx.try_recv().unwrap();
        assert_eq!(pub_status["status"], "failed");
        assert_eq!(pub_status["error_code"], "upload_failed");
        if expect_ambiguous {
            assert!(
                pub_status["retry_after"]
                    .as_u64()
                    .is_some_and(|s| s >= TRANSCRIPT_LOCK_LEASE_SECS.saturating_sub(15)),
                "ambiguous HTTP {status} publication must advertise remaining lease fence, got {pub_status:?}"
            );
        } else {
            assert!(
                pub_status.get("retry_after").is_none(),
                "confirmed 4xx HTTP {status} publication refusal must release lock without lease fence, got {pub_status:?}"
            );
        }
    }

    // 4. Consistent remaining-lease fencing across semaphore exhaustion,
    //    cache validation failure, and provider failure (both failed DELETE
    //    and failed cooldown replacement): whenever lock cleanup cannot be
    //    confirmed, `release_transcript_lock_or_lease_fence` / cache validation /
    //    exhausted-provider cooldown replacement advertises >= remaining lease.
    let fence_fail_storage = StorageDouble::new().await;
    let fence_fail_lock = acquire_transcript_lock(
        &fence_fail_storage.state.gcs_client,
        &fence_fail_storage.state.config.gcs_bucket,
        &hash,
        TRANSCRIPT_LOCK_LEASE_SECS,
    )
    .await
    .unwrap()
    .expect("must acquire lock for cleanup-failure fence tests");
    fence_fail_storage
        .objects
        .lock()
        .await
        .insert("__fail_lock_delete".into(), (vec![], 1));

    // 4a. Semaphore exhaustion (base_retry_after = Some(5)) upgrades to >= remaining lease.
    let sem_retry = release_transcript_lock_or_lease_fence(
        &fence_fail_storage.state.gcs_client,
        &fence_fail_storage.state.config.gcs_bucket,
        &hash,
        &fence_fail_lock,
        Some(5),
        "provider semaphore lease expiry",
    )
    .await;
    assert!(
        sem_retry.is_some_and(|s| s >= TRANSCRIPT_LOCK_LEASE_SECS.saturating_sub(15)),
        "failed lock DELETE after semaphore exhaustion must fence for remaining lease, got: {sem_retry:?}"
    );

    // 4b. Non-retryable provider failure (base_retry_after = None) upgrades to >= remaining lease.
    let prov_retry = release_transcript_lock_or_lease_fence(
        &fence_fail_storage.state.gcs_client,
        &fence_fail_storage.state.config.gcs_bucket,
        &hash,
        &fence_fail_lock,
        None,
        "provider failure",
    )
    .await;
    assert!(
        prov_retry.is_some_and(|s| s >= TRANSCRIPT_LOCK_LEASE_SECS.saturating_sub(15)),
        "failed lock DELETE after provider failure must fence for remaining lease, got: {prov_retry:?}"
    );

    // 4c. Cache validation failure (non-ambiguous 403 on VTT stat) with failed
    //     lock DELETE advertises `cache_validation_failed` with >= remaining lease.
    let cache_origin = object_storage::tests::Origin::start().await;
    cache_origin.objects.lock().await.fail = Some(StatusCode::FORBIDDEN);
    let (cache_state, mut cache_rx, cache_hook_task) =
        review360_status_state(&fence_fail_storage, cache_origin.store()).await;
    // Remove previous lock so process_transcribe can acquire its own lock, then
    // keep __fail_lock_delete armed so cleanup fails after 403 cache validation!
    fence_fail_storage.objects.lock().await.remove(&lock_key);
    let mut cache_req = transcribe_request();
    cache_req.job_id = None;
    cache_req.dispatch_token = None;
    assert!(process_transcribe(cache_state, cache_req).await.is_err());
    cache_hook_task.abort();
    assert!(
        fence_fail_storage.objects.lock().await.contains_key(&lock_key),
        "lock must survive failed DELETE on cache_validation_failed"
    );
    let cache_status = cache_rx.try_recv().unwrap();
    assert_eq!(cache_status["status"], "failed");
    assert_eq!(cache_status["error_code"], "cache_validation_failed");
    assert!(
        cache_status["retry_after"]
            .as_u64()
            .is_some_and(|s| s >= TRANSCRIPT_LOCK_LEASE_SECS.saturating_sub(15)),
        "cache_validation_failed with failed lock DELETE must fence for remaining lease, got: {:?}",
        cache_status
    );

    // 4d. When lock DELETE succeeds, normal short retry_after (Some(5) / None) is preserved.
    fence_fail_storage
        .objects
        .lock()
        .await
        .remove("__fail_lock_delete");
    let clean_lock = acquire_transcript_lock(
        &fence_fail_storage.state.gcs_client,
        &fence_fail_storage.state.config.gcs_bucket,
        &"b".repeat(64),
        TRANSCRIPT_LOCK_LEASE_SECS,
    )
    .await
    .unwrap()
    .expect("must acquire clean lock");
    let clean_sem = release_transcript_lock_or_lease_fence(
        &fence_fail_storage.state.gcs_client,
        &fence_fail_storage.state.config.gcs_bucket,
        &"b".repeat(64),
        &clean_lock,
        Some(5),
        "clean semaphore expiry",
    )
    .await;
    assert_eq!(clean_sem, Some(5));
}

#[tokio::test]
async fn review360_force_requires_existing_repair_credential_and_bypasses_selected_cache() {
    for case in ["unconfigured", "wrong", "valid"] {
        let storage = StorageDouble::new().await;
        storage.source(SOURCE).await;
        let mut state = with_media(&storage, storage.state.media_storage.clone());
        if case != "unconfigured" {
            Arc::get_mut(&mut state)
                .unwrap()
                .config
                .transcode_repair_secret = Some("synthetic-repair".into());
        }
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            "x-divine-repair-secret",
            if case == "valid" {
                "synthetic-repair"
            } else {
                "wrong"
            }
            .parse()
            .unwrap(),
        );
        let mut request = transcribe_request();
        request.force = true;
        let app = Router::new()
            .route("/transcribe", axum::routing::post(handle_transcribe))
            .with_state(state);
        let body = serde_json::json!({"hash":request.hash,"force":true});
        use tower::ServiceExt;
        let mut req = axum::http::Request::builder()
            .method("POST")
            .uri("/transcribe")
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        req.headers_mut().extend(headers);
        let response = app.oneshot(req).await.unwrap();
        assert_eq!(response.status(), match case {"unconfigured"=>StatusCode::SERVICE_UNAVAILABLE,"wrong"=>StatusCode::UNAUTHORIZED,_=>StatusCode::INTERNAL_SERVER_ERROR}, "force case {case}; authorized force must attempt regeneration (fixture original is missing), never return cached complete");
    }
}

#[tokio::test]
async fn review360_lock_failure_reports_terminal_job_generation() {
    let storage = StorageDouble::new().await;
    storage.source(SOURCE).await;
    storage
        .objects
        .lock()
        .await
        .insert("__fail_transcript_lock".into(), (vec![], 1));
    let origin = object_storage::tests::Origin::start().await;
    let media = origin.store();
    upload_transcript_to_storage(
        &media,
        &"a".repeat(64),
        std::str::from_utf8(SOURCE).unwrap(),
    )
    .await
    .unwrap();
    origin.objects.lock().await.requests.clear();
    let (state, mut rx, task) = review360_status_state(&storage, media).await;
    let mut request = transcribe_request();
    request.job_id = Some("synthetic-subtitle-job".into());
    request.lang = Some("de-CH".into());
    request.dispatch_claim_id = Some("edge-claim-review360".into());
    let before_attempt = next_status_generation();
    let error = process_transcribe(state, request)
        .await
        .err()
        .expect("lock failure must return an error");
    let after_attempt = next_status_generation();
    task.abort();
    let status = rx
        .try_recv()
        .expect("a failed mandatory lock must not leave the edge job processing forever");
    assert_eq!(status["status"], "failed");
    assert_eq!(status["error_code"], "lock_failed");
    assert_eq!(status["dispatch_claim_id"], "edge-claim-review360");
    assert!(
        status["retry_after"]
            .as_u64()
            .is_some_and(|secs| secs >= TRANSCRIPT_LOCK_LEASE_SECS.saturating_sub(15)),
        "ambiguous HTTP 503 lock create must fence retries for the remaining lock lease (~900s), got {:?}",
        status["retry_after"]
    );
    assert!(
        status["retry_after_epoch_secs"]
            .as_u64()
            .is_some_and(|ts| ts > 1_700_000_000),
        "lock_failed webhook must carry an absolute retry_after_epoch_secs so redeliveries cannot extend cooldowns"
    );
    assert_eq!(status["job_id"], "synthetic-subtitle-job");
    assert_eq!(status["language"], "de-CH");
    assert_eq!(status["sha256"], "a".repeat(64));
    assert_ne!(status["terminal"], true);
    let generation = status["generation"].as_u64().unwrap();
    assert_eq!(generation % 10, STATUS_EVENT_TERMINAL);
    assert!(generation > status_event_generation(before_attempt, STATUS_EVENT_TERMINAL));
    assert!(generation < status_event_generation(after_attempt, STATUS_EVENT_TERMINAL));
    let message = status["error_message"].as_str().unwrap();
    assert_eq!(
        message,
        "Transcript lock acquisition failed: storage HTTP 503"
    );
    assert_eq!(format!("{error:#}"), message);
    assert!(!message.contains(PRIVATE_LOCK_ERROR));
    assert!(!message.contains("provider.invalid"));
    assert!(
        rx.try_recv().is_err(),
        "one failed path emits one terminal status"
    );
    assert_eq!(
        storage.objects.lock().await.len(),
        2,
        "no transcript or lock was written"
    );
    assert!(
        origin.objects.lock().await.requests.is_empty(),
        "no selected cache/media/STT source access"
    );
}

#[tokio::test]
async fn paid_fallback_is_fail_closed_across_workers() {
    let storage = StorageDouble::new().await;
    let state = &storage.state;
    assert!(!crate::caption_inference::reserve(state, 0, 42).await);
    assert!(storage.objects.lock().await.is_empty());
    let claim = || crate::caption_inference::reserve(state, 1, 42);
    let (a, b) = tokio::join!(claim(), claim());
    assert_ne!(a, b);
    assert!(!claim().await);
    assert!(crate::caption_inference::reserve(state, 1, 43).await);
    for (body, _) in storage.objects.lock().await.values_mut() {
        *body = b"invalid".to_vec();
    }
    assert!(!crate::caption_inference::reserve(state, 2, 42).await);
    storage
        .objects
        .lock()
        .await
        .insert("__fail_transcript_lock".into(), (vec![], 1));
    assert!(!crate::caption_inference::reserve(state, 2, 44).await);
}

#[tokio::test]
async fn local_translation_preserves_timing_and_reuses_publication() {
    let mut storage = StorageDouble::new().await;
    storage.source(SOURCE).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "http://{}/v1/chat/completions",
        listener.local_addr().unwrap()
    );
    let cfg = &mut Arc::get_mut(&mut storage.state).unwrap().config;
    cfg.translation_provider = "local".into();
    cfg.local_translation_model = Some("test".into());
    cfg.local_translation_url = Some(url);
    let app = Router::new().route("/v1/chat/completions", axum::routing::post(
        |headers: axum::http::HeaderMap, Json(data): Json<serde_json::Value>| async move {
            assert!(!headers.contains_key("authorization"));
            assert_eq!(data["model"], "test");
            assert_eq!(data["messages"][1]["content"], r#"["Hello"]"#);
            Json(serde_json::json!({"choices":[{"finish_reason":"stop","message":{"content":r#"{"translations":["Olá & oi"]}"#}}]}))
        }));
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let result = process_translate(storage.state.clone(), request(SOURCE))
        .await
        .unwrap();
    server.abort();
    assert_eq!(result.status, "complete");
    let uploaded = storage.objects.lock().await[&result.vtt_path].0.clone();
    let content = String::from_utf8(uploaded).unwrap();
    assert!(content.contains("Machine-translated by local inference"));
    assert!(content.contains("00:00:00.000 --> 00:00:01.000\nOlá &amp; oi"));
    assert_eq!(
        process_translate(storage.state.clone(), request(SOURCE))
            .await
            .unwrap()
            .status,
        "already_exists"
    );
}

#[tokio::test]
async fn asr_shadow_cannot_replace_primary_or_spend_fallback() {
    let mut storage = StorageDouble::new().await;
    let cfg = &mut Arc::get_mut(&mut storage.state).unwrap().config;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    cfg.transcription_provider = "openai".into();
    cfg.transcription_api_url = Some(format!("{url}/primary"));
    cfg.local_asr_shadow = true;
    cfg.local_asr_url = Some(format!("{url}/shadow"));
    cfg.local_asr_model = Some("test".into());
    cfg.transcription_fallback_provider = Some("gemini".into());
    cfg.gemini_fallback_daily_limit = 1;
    let count = Arc::new(AtomicUsize::new(0));
    let calls = count.clone();
    let app = Router::new()
        .route("/primary", axum::routing::post(|| async { "WEBVTT\n\n00:00:00.000 --> 00:00:01.000\nPrimary\n" }))
        .route("/shadow", axum::routing::post(move || async move {
            calls.fetch_add(1, Ordering::Relaxed);
            Json(serde_json::json!({"segments":[{"start":0,"end":1,"text":"Shadow"}]}))
        }));
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let file = tempfile::NamedTempFile::new().unwrap();
    let (result, provider) = transcribe_with_fallback(&storage.state, file.path(), None).await.unwrap();
    server.abort();
    assert_eq!(provider, "openai");
    assert!(result.contains("Primary"));
    assert_eq!(count.load(Ordering::Relaxed), 1);
    assert!(storage.objects.lock().await.is_empty());
}
