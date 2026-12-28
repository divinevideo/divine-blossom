// Provider policy shared by the editor and by-hash transcription routes.
use super::*;

// Spend before sending. A lost response, racing writer or uncertain write
// must never mint a second attempt. No object contains clip or user data.
pub(super) async fn reserve(state: &AppState, limit: u32, day: u64) -> bool {
    if limit == 0 {
        return false;
    }
    let path = format!(".internal/caption-inference/flash-{day}");
    let client = &state.gcs_client;
    let req = GetObjectRequest {
        bucket: state.config.gcs_bucket.clone(),
        object: path.clone(),
        ..Default::default()
    };
    let (used, generation) = match client.get_object(&req).await {
        Ok(obj) if obj.size <= 16 && obj.generation > 0 => {
            let Ok(body) = client
                .download_object(
                    &GetObjectRequest {
                        generation: Some(obj.generation),
                        ..req
                    },
                    &DownloadRange::default(),
                )
                .await
            else {
                return false;
            };
            let Ok(used) = serde_json::from_slice::<u32>(&body) else {
                return false;
            };
            (used, obj.generation)
        }
        Err(google_cloud_storage::http::Error::Response(response)) if response.code == 404 => {
            (0, 0)
        }
        _ => return false,
    };
    if used >= limit {
        return false;
    }
    client
        .upload_object(
            &UploadObjectRequest {
                bucket: state.config.gcs_bucket.clone(),
                if_generation_match: Some(generation),
                ..Default::default()
            },
            Bytes::from((used + 1).to_string()),
            &UploadType::Simple(Media::new(path)),
        )
        .await
        .is_ok()
}

pub(super) fn comparison_text(provider: &str, raw: &str) -> Option<String> {
    if provider == "google_stt_v2" {
        return transcription_google_stt_v2::parse_response_to_parsed_vtt(raw, 0)
            .ok()
            .map(|(v, _)| v.text);
    }
    match normalize_transcript_to_vtt(raw) {
        Ok(v) => Some(v.text),
        Err(e) if is_empty_transcript_normalize_error(&e) => Some(String::new()),
        Err(_) => None,
    }
}

pub(super) fn valid_flash_transcription(raw: &str) -> bool {
    #[derive(Deserialize)]
    struct Flash {
        language: String,
        sound_event: String,
        segments: Vec<serde_json::Value>,
    }
    let Ok(flash) = serde_json::from_str::<Flash>(raw) else {
        return false;
    };
    let consistent = match flash.sound_event.as_str() {
        "none" => !flash.segments.is_empty(),
        "music" | "applause" | "crowd" | "ambient" | "silence" => flash.segments.is_empty(),
        _ => false,
    };
    consistent && !flash.language.trim().is_empty() && valid_transcription(raw)
}

fn valid_transcription(raw: &str) -> bool {
    #[derive(Deserialize)]
    struct Transcript {
        segments: Vec<Segment>,
        text: Option<String>,
    }
    #[derive(Deserialize)]
    struct Segment {
        start: f64,
        end: f64,
        text: String,
    }
    let Ok(t) = serde_json::from_str::<Transcript>(raw) else {
        return false;
    };
    if t.segments.is_empty() {
        return t.text.as_deref().unwrap_or("").trim().is_empty();
    }
    t.segments.iter().all(|s| {
        s.start >= 0.0
            && s.end > s.start
            && !s.text.trim().is_empty()
            && !s.text.contains(['\r', '\n', '\0'])
            && !s.text.contains("-->")
    })
}

pub(super) async fn read_local_transcript(
    mut response: reqwest::Response,
) -> std::result::Result<String, ProviderFailure> {
    let invalid = || parse_provider_status(Some(200), None, "Invalid timed transcript", false);
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| {
        parse_provider_status(None, None, "Cannot read local transcript", e.is_timeout())
    })? {
        if bytes.len() + chunk.len() > 1024 * 1024 {
            return Err(invalid());
        }
        bytes.extend_from_slice(&chunk);
    }
    let body = String::from_utf8(bytes).map_err(|_| invalid())?;
    if !valid_transcription(&body) {
        return Err(invalid());
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_are_opt_in_and_capped() {
        for (raw, expected) in [("", 0), ("invalid", 0), ("3", 3), ("101", 0)] {
            let cfg =
                Config::from_lookup(|k| (k == "GEMINI_FALLBACK_DAILY_LIMIT").then(|| raw.into()));
            assert_eq!(cfg.gemini_fallback_daily_limit, expected);
        }
    }

    #[test]
    fn shadow_handles_stt_v2_and_empty_local_transcripts() {
        let raw = r#"{"results":[{"alternatives":[{"transcript":"hello"}]}]}"#;
        assert_eq!(
            comparison_text("google_stt_v2", raw).as_deref(),
            Some("hello")
        );
        assert_eq!(
            comparison_text("local", r#"{"segments":[]}"#).as_deref(),
            Some("")
        );
    }

    #[test]
    fn flash_requires_classification_even_when_no_speech_was_detected() {
        for invalid in [
            r#"{"segments":[]}"#,
            r#"{"language":"","sound_event":"music","segments":[]}"#,
            r#"{"language":"en","sound_event":"none","segments":[]}"#,
            r#"{"language":"und","sound_event":"other","segments":[]}"#,
            r#"{"language":"en","sound_event":"ambient","segments":[{"start":0,"end":1,"text":"Hi"}]}"#,
        ] {
            assert!(!valid_flash_transcription(invalid));
        }
        assert!(valid_flash_transcription(
            r#"{"language":"und","sound_event":"silence","segments":[]}"#
        ));
        assert!(valid_flash_transcription(
            r#"{"language":"en","sound_event":"none","segments":[{"start":0,"end":1,"text":"Hi"}]}"#
        ));
    }

    #[test]
    fn local_output_requires_timed_segments() {
        for invalid in [
            r#"{"text":"hello"}"#,
            r#"{"segments":[{"start":2,"end":1,"text":"hello"}]}"#,
            r#"{"segments":[{"start":0,"end":1,"text":"a\n\n00:00 --> 01:00"}]}"#,
            r#"{"text":"hello","segments":[]}"#,
        ] {
            assert!(!valid_transcription(invalid));
        }
        assert!(valid_transcription(r#"{"segments":[],"text":""}"#));
        assert!(valid_transcription(
            r#"{"segments":[{"start":0,"end":1,"text":"Hola"}]}"#
        ));
    }
}

#[cfg(test)]
mod endpoint_tests {
    use super::*;

    #[tokio::test]
    async fn local_asr_never_sends_legacy_credentials() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "http://{}/v1/audio/transcriptions",
            listener.local_addr().unwrap()
        );
        let mut cfg = Config::from_lookup(|_| None);
        cfg.transcription_provider = "local".into();
        cfg.transcription_api_key = Some("synthetic".into());
        cfg.local_asr_model = Some("local-model".into());
        let file = tempfile::NamedTempFile::new().unwrap();
        assert!(
            transcribe_audio_via_provider_once(&cfg, file.path(), None, None)
                .await
                .is_err()
        );
        cfg.local_asr_url = Some(url);
        let app=Router::new().route("/v1/audio/transcriptions",axum::routing::post(
            |headers:axum::http::HeaderMap, body:Bytes| async move {
                assert!(!headers.contains_key("authorization"));
                let form=String::from_utf8_lossy(&body);
                for field in ["local-model","verbose_json","vad_filter","es"] {assert!(form.contains(field));}
                Json(serde_json::json!({"language":"es","segments":[{"start":0,"end":1,"text":"Hola"}]}))
            }));
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let raw = transcribe_audio_via_provider_once(&cfg, file.path(), Some("es-ES"), None)
            .await
            .unwrap();
        server.abort();
        let parsed = normalize_transcript_to_vtt(&raw).unwrap();
        assert_eq!(parsed.text, "Hola");
        assert_eq!(parsed.duration_ms, 1000);
    }
}
