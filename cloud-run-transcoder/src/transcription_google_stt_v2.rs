// ABOUTME: Google Cloud Speech-to-Text V2 (Chirp 3) provider.
// ABOUTME: Sync `recognize` REST API → ParsedVtt with word-grouped cues.

use std::path::Path;

use crate::{
    gcp_provider_response_outcome, parse_provider_request_error, parse_provider_status, Config,
    ParsedVtt, ProviderFailure,
};
use base64::Engine as _;

/// STT V2 sync `recognize` is limited to **10 MB OR 1 minute, whichever
/// comes first** (per Google quota docs). Our ffmpeg extraction always
/// emits 16 kHz mono PCM s16le (32 KB/s), so 60 s = 1,920,000 bytes plus
/// the 44-byte WAV header. We cap a touch under that for safety. The byte
/// cap therefore implicitly enforces the duration cap because the encoding
/// is fixed.
pub(crate) const SYNC_RECOGNIZE_MAX_BYTES: usize = 1_900_000;

/// Build the regional STT V2 endpoint host. Chirp 3 is currently only
/// served by the `us` and `eu` multi-region endpoints (and specific
/// regional ones); the `global` host does not serve `chirp_3`. Callers
/// that explicitly opt into `global` (for non-Chirp models) get the
/// unprefixed host.
fn endpoint_host(location: &str) -> String {
    if location == "global" {
        "speech.googleapis.com".to_string()
    } else {
        format!("{}-speech.googleapis.com", location)
    }
}

pub(crate) fn recognize_url(config: &Config) -> String {
    let recognizer = config.google_stt_recognizer.trim();
    if recognizer.starts_with("projects/") {
        // Extract the location from the recognizer path so the host
        // matches the recognizer's region (Google routes per-region).
        // Falls back to config.google_stt_location if the path is malformed.
        let location = recognizer
            .split('/')
            .nth(3)
            .filter(|s| !s.is_empty())
            .unwrap_or(config.google_stt_location.as_str());
        let host = endpoint_host(location);
        return format!("https://{}/v2/{}:recognize", host, recognizer);
    }
    let host = endpoint_host(&config.google_stt_location);
    format!(
        "https://{}/v2/projects/{}/locations/{}/recognizers/{}:recognize",
        host, config.gcp_project_id, config.google_stt_location, recognizer,
    )
}

pub(crate) fn build_recognize_request(
    config: &Config,
    audio_bytes: &[u8],
    language: Option<&str>,
) -> String {
    let audio_b64 = base64::engine::general_purpose::STANDARD.encode(audio_bytes);
    // Per-request language wins over the env-default. Empty / "auto" / "und"
    // fall through to the configured codes (multi-language detection).
    let language_codes: Vec<String> = match language {
        Some(lang)
            if !lang.trim().is_empty()
                && !lang.eq_ignore_ascii_case("auto")
                && !lang.eq_ignore_ascii_case("und") =>
        {
            vec![lang.trim().to_string()]
        }
        _ => config.google_stt_language_codes.clone(),
    };
    let body = serde_json::json!({
        "config": {
            "model": config.google_stt_model,
            "languageCodes": language_codes,
            "features": {
                "enableAutomaticPunctuation": config.google_stt_enable_automatic_punctuation,
                "enableWordTimeOffsets": config.google_stt_enable_word_time_offsets,
                "maxAlternatives": config.google_stt_max_alternatives,
            },
            "autoDecodingConfig": {},
        },
        "content": audio_b64,
    });
    body.to_string()
}

/// Parse a protobuf Duration string (e.g. "1.5s", "500ms", bare float) to
/// milliseconds.  Returns `None` for unrecognised formats.
pub(crate) fn parse_offset_to_ms(value: &str) -> Option<u64> {
    let trimmed = value.trim();
    if let Some(stripped) = trimmed.strip_suffix("ms") {
        return stripped
            .trim()
            .parse::<f64>()
            .ok()
            .map(|n| n.round() as u64);
    }
    if let Some(stripped) = trimmed.strip_suffix('s') {
        return stripped
            .trim()
            .parse::<f64>()
            .ok()
            .map(|n| (n * 1000.0).round() as u64);
    }
    // Bare number → treat as seconds (some SDKs serialize this way).
    trimmed
        .parse::<f64>()
        .ok()
        .map(|n| (n * 1000.0).round() as u64)
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct SttWord {
    pub(crate) text: String,
    pub(crate) start_ms: u64,
    pub(crate) end_ms: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct SttResult {
    pub(crate) transcript: String,
    pub(crate) language: Option<String>,
    pub(crate) words: Vec<SttWord>,
}

const CUE_MIN_SPAN_MS: u64 = 1_500;
const CUE_MAX_SPAN_MS: u64 = 3_000;
const CUE_MAX_LINE_CHARS: usize = 84; // two ~42-char lines tolerated by most players
const CUE_BREAK_GAP_MS: u64 = 800; // gap between words that forces a cue break

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Cue {
    pub(crate) start_ms: u64,
    pub(crate) end_ms: u64,
    pub(crate) text: String,
}

pub(crate) fn group_words_into_cues(words: &[SttWord]) -> Vec<Cue> {
    fn flush_buf(buf: &mut Vec<&SttWord>, cues: &mut Vec<Cue>) {
        if buf.is_empty() {
            return;
        }
        let start_ms = buf.first().unwrap().start_ms;
        let end_ms = buf.last().unwrap().end_ms.max(start_ms + 1);
        let text = buf
            .iter()
            .map(|w| w.text.as_str())
            .collect::<Vec<_>>()
            .join(" ");
        cues.push(Cue {
            start_ms,
            end_ms,
            text,
        });
        buf.clear();
    }

    let mut cues: Vec<Cue> = Vec::new();
    let mut buf: Vec<&SttWord> = Vec::new();

    for word in words {
        if let Some(last) = buf.last() {
            let gap = word.start_ms.saturating_sub(last.end_ms);
            let span = word.end_ms.saturating_sub(buf.first().unwrap().start_ms);
            // Count characters not bytes so CJK transcripts get the same
            // cue-density budget as Latin text.
            let pending_text_len: usize = buf
                .iter()
                .map(|w| w.text.chars().count() + 1)
                .sum::<usize>()
                + word.text.chars().count();
            let too_long = span > CUE_MAX_SPAN_MS;
            let big_gap = gap >= CUE_BREAK_GAP_MS;
            let too_wide = pending_text_len > CUE_MAX_LINE_CHARS && span >= CUE_MIN_SPAN_MS;
            if too_long || big_gap || too_wide {
                flush_buf(&mut buf, &mut cues);
            }
        }
        buf.push(word);
    }
    flush_buf(&mut buf, &mut cues);
    cues
}

/// Try to extract spoken text when the model returned a JSON envelope
/// instead of plain text (e.g. Gemini emitting
/// `{"language":"en","segments":[{"start":0.4,"text":"Hey guys..."}]}`).
///
/// Returns `Some(extracted_text)` if the input was JSON-shaped AND yielded
/// useful text. Returns `None` for plain text (caller uses original) or
/// when extraction yields nothing.
///
/// Handles three shapes:
/// 1. Clean JSON via serde — walks `text`, `transcript`, `segments[].text`,
///    or `results[].alternatives[0].transcript` fields.
/// 2. Truncated/malformed JSON via byte-walking: scans for `"text":"..."`
///    occurrences and joins them, accepting a missing closing quote at the
///    end of the input (the most common truncation pattern).
pub(crate) fn unwrap_json_envelope(text: &str) -> Option<String> {
    let trimmed = text.trim();
    if !trimmed.starts_with('{') && !trimmed.starts_with('[') {
        return None;
    }

    if let Ok(value) = serde_json::from_str::<serde_json::Value>(trimmed) {
        if let Some(out) = extract_text_from_json_value(&value) {
            let cleaned = out.trim().to_string();
            if !cleaned.is_empty() {
                return Some(cleaned);
            }
        }
    }

    // Truncated or malformed — best-effort regex-equivalent scan.
    let parts = scan_text_fields(trimmed);
    if parts.is_empty() {
        return None;
    }
    let joined = parts.join(" ").trim().to_string();
    if joined.is_empty() {
        None
    } else {
        Some(joined)
    }
}

fn extract_text_from_json_value(v: &serde_json::Value) -> Option<String> {
    // Top-level transcript / text (Whisper verbose, OpenAI, generic).
    for key in &["transcript", "text"] {
        if let Some(s) = v.get(key).and_then(|x| x.as_str()) {
            return Some(s.to_string());
        }
    }
    // Gemini-style: { segments: [{ text: "..." }, ...] }
    if let Some(segments) = v.get("segments").and_then(|x| x.as_array()) {
        let parts: Vec<String> = segments
            .iter()
            .filter_map(|s| s.get("text").and_then(|t| t.as_str()).map(str::to_string))
            .collect();
        if !parts.is_empty() {
            return Some(parts.join(" "));
        }
    }
    // Google STT V2: { results: [{ alternatives: [{ transcript: "..." }] }] }
    if let Some(results) = v.get("results").and_then(|x| x.as_array()) {
        let parts: Vec<String> = results
            .iter()
            .filter_map(|r| {
                r.get("alternatives")
                    .and_then(|a| a.as_array())
                    .and_then(|arr| arr.first())
                    .and_then(|alt| alt.get("transcript"))
                    .and_then(|t| t.as_str())
                    .map(str::to_string)
            })
            .collect();
        if !parts.is_empty() {
            return Some(parts.join(" "));
        }
    }
    None
}

/// Permissive byte-walker: scans for `"text"` keys followed by `:` and a
/// quoted string value. Used when serde_json fails (truncated input).
/// Accepts a missing closing quote at the very end of input as the value
/// running to end-of-input.
fn scan_text_fields(input: &str) -> Vec<String> {
    let bytes = input.as_bytes();
    let needle = b"\"text\"";
    let mut out: Vec<String> = Vec::new();
    let mut i = 0usize;
    while i + needle.len() <= bytes.len() {
        if &bytes[i..i + needle.len()] != needle {
            i += 1;
            continue;
        }
        let mut j = i + needle.len();
        // Skip whitespace then expect ':'.
        while j < bytes.len() && (bytes[j] == b' ' || bytes[j] == b'\t' || bytes[j] == b'\n') {
            j += 1;
        }
        if j >= bytes.len() || bytes[j] != b':' {
            i += 1;
            continue;
        }
        j += 1;
        while j < bytes.len() && (bytes[j] == b' ' || bytes[j] == b'\t' || bytes[j] == b'\n') {
            j += 1;
        }
        if j >= bytes.len() || bytes[j] != b'"' {
            i += 1;
            continue;
        }
        j += 1;
        let value_start = j;
        // Walk until unescaped `"` or end of input.
        let mut value_end_excl = bytes.len();
        while j < bytes.len() {
            match bytes[j] {
                b'\\' if j + 1 < bytes.len() => j += 2,
                b'"' => {
                    value_end_excl = j;
                    break;
                }
                _ => j += 1,
            }
        }
        // Slice safely on UTF-8 boundary by snapping to a known char start.
        let raw = std::str::from_utf8(&bytes[value_start..value_end_excl]).unwrap_or("");
        let unescaped = raw
            .replace("\\\"", "\"")
            .replace("\\n", "\n")
            .replace("\\t", "\t")
            .replace("\\\\", "\\");
        let cleaned = unescaped.trim().to_string();
        if !cleaned.is_empty() {
            out.push(cleaned);
        }
        i = value_end_excl + 1;
    }
    out
}

/// Find the earliest byte position of a JSON-like opener (`{` or `[`
/// followed by whitespace and then a structural character — `"`, `{`, `[`,
/// `}`, or `]`). Plain `{some text}` in prose won't match because the next
/// char would be a letter; only structured-data shapes do.
fn find_structured_data_start(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'{' || b == b'[' {
            let mut j = i + 1;
            while j < bytes.len() && (bytes[j] as char).is_whitespace() {
                j += 1;
            }
            if j < bytes.len() {
                let next = bytes[j];
                if matches!(next, b'"' | b'{' | b'[' | b'}' | b']') {
                    return Some(i);
                }
            }
        }
        i += 1;
    }
    None
}

/// Strip trailing "preamble" prose after the head has been cut. Removes
/// phrases like "Here is the JSON requested:" or "as requested, here's the
/// JSON:" that sit between real speech and the structured data.
fn strip_trailing_preamble(head: &str) -> &str {
    let trimmed = head.trim_end();
    let lower = trimmed.to_lowercase();
    // Markers that, when found near the end, indicate the model started its
    // "explanation" before emitting structured output. Cut the head back to
    // the position of the earliest such marker if it sits in the last ~80
    // chars (i.e. it's the final clause, not earlier prose).
    const TAIL_MARKERS: &[&str] = &[
        "here is the json",
        "here's the json",
        "he is the json",
        "here is the requested",
        "here's the requested",
        "as requested, here",
        "as requested here",
        "the requested json",
        "json requested",
        "the json:",
        "the response:",
        "the output:",
    ];
    let len = lower.len();
    let mut earliest: Option<usize> = None;
    for marker in TAIL_MARKERS {
        if let Some(pos) = lower.rfind(marker) {
            // Must be in the tail region (last 120 chars) to count as a
            // preamble — earlier matches are likely real speech.
            if len.saturating_sub(pos) <= 120 {
                earliest = Some(earliest.map_or(pos, |p| p.min(pos)));
            }
        }
    }
    match earliest {
        Some(pos) => trimmed[..pos]
            .trim_end_matches(|c: char| c.is_whitespace() || c == ',' || c == ':' || c == '-'),
        None => trimmed,
    }
}

/// Strip "explanation tails" the model sometimes appends after real
/// speech. The detection is structural rather than phrase-based: we cut at
/// the earliest occurrence of either a markdown code fence or a JSON-like
/// opener, then walk back through any preamble prose. Real production
/// cases:
///   - "...his ass? He is the JSON requested: ```json\n{...}\n```"
///   - "...launch Divine tomorrow. Here is the JSON: {...}"
///   - "...the show. \n```\n{...}\n```"
///   - "...Thank you. {\"language\":\"en\",\"segments\":[...]}"
pub(crate) fn strip_envelope_explanation_tail(text: &str) -> String {
    let mut earliest: Option<usize> = None;
    let mut consider = |pos: usize| {
        earliest = Some(earliest.map_or(pos, |p| p.min(pos)));
    };

    // Structural artifacts: markdown fences and JSON-like openers.
    if let Some(pos) = text.find("```") {
        consider(pos);
    }
    if let Some(pos) = find_structured_data_start(text) {
        consider(pos);
    }
    // XML/HTML-style tags (Gemini has been observed emitting <response> wrappers).
    if let Some(pos) = text.find("<response") {
        consider(pos);
    }

    // Preamble phrases that introduce structured output, even when the
    // structured part itself doesn't trigger the heuristic above.
    let lower = text.to_lowercase();
    const PREAMBLES: &[&str] = &[
        "here is the json",
        "here's the json",
        "he is the json",
        "here is the requested",
        "here's the requested",
        "as requested, here",
        "as requested here",
        "the requested json",
        "json requested:",
    ];
    for marker in PREAMBLES {
        if let Some(pos) = lower.find(marker) {
            consider(pos);
        }
    }

    let cut = match earliest {
        Some(p) => p,
        None => return text.to_string(),
    };
    let head = &text[..cut];
    strip_trailing_preamble(head).to_string()
}

pub(crate) fn transcript_only_to_parsed_vtt(
    transcript: &str,
    language: Option<String>,
    audio_duration_ms: u64,
) -> ParsedVtt {
    // First, try to unwrap a JSON envelope (text is pure JSON — the model
    // returned its full structured response instead of plain text).
    let unwrap_step: String = match unwrap_json_envelope(transcript) {
        Some(extracted) => extracted,
        None => transcript.to_string(),
    };
    // Then, strip "Here is the JSON requested: ```json {...}``` " style
    // explanation tails the model sometimes appends after real speech.
    // This catches cases where the prefix is real prose (so unwrap doesn't
    // fire) but the model still leaked a JSON tail.
    let cleaned: String = strip_envelope_explanation_tail(&unwrap_step);
    let trimmed: &str = cleaned.trim();
    if trimmed.is_empty() {
        return ParsedVtt {
            content: "WEBVTT\n\n".to_string(),
            text: String::new(),
            language,
            duration_ms: audio_duration_ms,
            cue_count: 0,
            confidence: None,
        };
    }
    let end_secs = if audio_duration_ms == 0 {
        // Just-under-24h sentinel — caller never knew the duration here.
        // Renders as 23:59:59.999, which keeps the cue strictly inside
        // the WebVTT 24h horizon (some parsers, notably older Safari,
        // are strict about HH < 24). Distinct from the 99:59:59.000
        // sentinel `normalize_transcript_to_vtt` uses.
        86_399.999
    } else {
        audio_duration_ms as f64 / 1000.0
    };
    let content = format!(
        "WEBVTT\n\n1\n{} --> {}\n{}\n\n",
        crate::format_vtt_timestamp(0.0),
        crate::format_vtt_timestamp(end_secs),
        trimmed,
    );
    ParsedVtt {
        content,
        text: trimmed.to_string(),
        language,
        duration_ms: audio_duration_ms,
        cue_count: 1,
        confidence: None,
    }
}

pub(crate) fn cues_to_parsed_vtt(cues: &[Cue], language: Option<String>) -> ParsedVtt {
    if cues.is_empty() {
        return ParsedVtt {
            content: "WEBVTT\n\n".to_string(),
            text: String::new(),
            language,
            duration_ms: 0,
            cue_count: 0,
            confidence: None,
        };
    }
    let mut content = String::from("WEBVTT\n\n");
    let mut text_parts: Vec<&str> = Vec::with_capacity(cues.len());
    for (i, cue) in cues.iter().enumerate() {
        content.push_str(&format!(
            "{}\n{} --> {}\n{}\n\n",
            i + 1,
            crate::format_vtt_timestamp(cue.start_ms as f64 / 1000.0),
            crate::format_vtt_timestamp(cue.end_ms as f64 / 1000.0),
            cue.text,
        ));
        text_parts.push(cue.text.as_str());
    }
    let duration_ms = cues.last().map(|c| c.end_ms).unwrap_or(0);
    ParsedVtt {
        content,
        text: text_parts.join(" "),
        language,
        duration_ms,
        cue_count: cues.len() as u32,
        confidence: None,
    }
}

pub(crate) fn parse_stt_v2_response(
    raw: &str,
) -> std::result::Result<Vec<SttResult>, anyhow::Error> {
    let v: serde_json::Value =
        serde_json::from_str(raw).map_err(|e| anyhow::anyhow!("Invalid STT V2 JSON: {}", e))?;
    let results = match v.get("results").and_then(|r| r.as_array()) {
        Some(arr) => arr,
        None => return Ok(Vec::new()),
    };
    let mut out = Vec::with_capacity(results.len());
    for result in results {
        let alt = match result
            .get("alternatives")
            .and_then(|a| a.as_array())
            .and_then(|a| a.first())
        {
            Some(a) => a,
            None => continue,
        };
        let transcript = alt
            .get("transcript")
            .and_then(|t| t.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if transcript.is_empty() {
            continue;
        }
        let language = result
            .get("languageCode")
            .and_then(|l| l.as_str())
            .map(|s| s.to_string());
        let words = alt
            .get("words")
            .and_then(|w| w.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|w| {
                        let text = w.get("word").and_then(|v| v.as_str())?.trim().to_string();
                        if text.is_empty() {
                            return None;
                        }
                        let start_ms = w
                            .get("startOffset")
                            .and_then(|v| v.as_str())
                            .and_then(parse_offset_to_ms)
                            .unwrap_or(0);
                        let end_ms = w
                            .get("endOffset")
                            .and_then(|v| v.as_str())
                            .and_then(parse_offset_to_ms)
                            .unwrap_or(start_ms.saturating_add(1));
                        Some(SttWord {
                            text,
                            start_ms,
                            end_ms,
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        out.push(SttResult {
            transcript,
            language,
            words,
        });
    }
    Ok(out)
}

pub(crate) async fn transcribe_with_budget(
    config: &Config,
    audio_path: &Path,
    language: Option<&str>,
    worker_deadline: Option<std::time::Instant>,
    min_dispatch_budget: std::time::Duration,
) -> std::result::Result<String, ProviderFailure> {
    let audio_bytes = tokio::fs::read(audio_path).await.map_err(|e| {
        parse_provider_status(None, None, &format!("Failed to read audio: {}", e), false)
    })?;

    #[cfg(test)]
    crate::maybe_inject_test_request_prep_delay().await;

    crate::remaining_budget_for_dispatch(
        worker_deadline,
        min_dispatch_budget,
        "after STT V2 audio preparation",
    )?;

    if audio_bytes.len() > SYNC_RECOGNIZE_MAX_BYTES {
        // Non-retryable: caller may choose fallback.
        return Err(parse_provider_status(
            Some(413),
            None,
            &format!(
                "audio_too_large_for_sync_recognize: {} bytes > {}",
                audio_bytes.len(),
                SYNC_RECOGNIZE_MAX_BYTES
            ),
            false,
        ));
    }

    let access_token = crate::fetch_gcp_access_token().await?;
    let url = recognize_url(config);
    let body = build_recognize_request(config, &audio_bytes, language);
    let client = reqwest::Client::new();
    let request = client
        .post(&url)
        .bearer_auth(&access_token)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(body);

    // Recompute remaining worker budget AFTER base64 encoding, JSON request
    // serialization, and client/request construction, immediately before
    // `.send()`, so preparation overhead can never push submission below the
    // detached worker's minimum budget.
    let worker_remaining = crate::remaining_budget_for_dispatch(
        worker_deadline,
        min_dispatch_budget,
        "before STT V2 inference dispatch",
    )?;
    let request_timeout = worker_remaining
        .map(|rem| std::time::Duration::from_secs(120).min(rem))
        .unwrap_or(std::time::Duration::from_secs(120));

    crate::mark_provider_inference_dispatched();
    let response = request
        .timeout(request_timeout)
        .send()
        .await
        .map_err(|e| parse_provider_request_error(None, None, "Failed to call STT V2", &e))?;

    let status = response.status();
    let retry_after = response
        .headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.to_string());
    let resp_body = response.text().await.map_err(|e| {
        parse_provider_request_error(
            Some(status.as_u16()),
            retry_after.as_deref(),
            "Failed to read STT V2 response",
            &e,
        )
    })?;

    gcp_provider_response_outcome(
        &access_token,
        status.as_u16(),
        retry_after.as_deref(),
        resp_body,
    )
}

pub(crate) fn contains_provider_json_artifact(text: &str) -> bool {
    let needles = [
        "\"total_tokens\"",
        "\"usage\":{",
        "\"results\":[",
        "\"alternatives\":[",
    ];
    needles.iter().any(|n| text.contains(n))
}

/// Drop the transcript if a single token, bigram, or trigram dominates
/// it (≥ 80% of tokens). Avoids the "thanks thanks thanks ..." failure
/// mode without hurting legitimate short utterances. Threshold raised
/// from 0.60 → 0.80 after the bigram/trigram paths mis-flagged real
/// onomatopoeic speech in production (sports/hype clips with "go go go
/// go" + "eh eh eh eh eh eh" pushed trigram coverage to exactly 0.75).
pub(crate) fn is_repeated_phrase_hallucination(text: &str) -> bool {
    let tokens: Vec<String> = text
        .split_whitespace()
        .map(|t| {
            t.chars()
                .filter(|c| c.is_alphanumeric())
                .flat_map(|c| c.to_lowercase())
                .collect::<String>()
        })
        .filter(|t| !t.is_empty())
        .collect();
    let n = tokens.len();
    if n < 6 {
        return false;
    }

    fn dominates<F: Fn(&[String], usize) -> Option<String>>(
        tokens: &[String],
        gram_size: usize,
        threshold_ratio: f64,
        gram_at: F,
    ) -> bool {
        if tokens.len() < gram_size * 2 {
            return false;
        }
        let mut counts: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
        let total = tokens.len() + 1 - gram_size;
        for i in 0..total {
            if let Some(g) = gram_at(tokens, i) {
                *counts.entry(g).or_insert(0) += 1;
            }
        }
        // Approximate coverage as fraction of total tokens. Cap at the
        // total so the ratio stays in [0, 1] for fully-repeated input
        // (overlapping windows would otherwise push it above 1.0).
        counts
            .values()
            .max()
            .copied()
            .map(|m| {
                let covered = (m * gram_size).min(tokens.len());
                covered as f64 / tokens.len() as f64 >= threshold_ratio
            })
            .unwrap_or(false)
    }

    dominates(&tokens, 1, 0.80, |t, i| Some(t[i].clone()))
        || dominates(&tokens, 2, 0.80, |t, i| {
            Some(format!("{} {}", t[i], t[i + 1]))
        })
        || dominates(&tokens, 3, 0.80, |t, i| {
            Some(format!("{} {} {}", t[i], t[i + 1], t[i + 2]))
        })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GoogleDropReason {
    JsonArtifact,
    RepeatedPhrase,
    NonSpeechGarbage,
}

pub(crate) fn google_drop_reason(parsed: &ParsedVtt) -> Option<GoogleDropReason> {
    if parsed.text.trim().is_empty() {
        return None; // already empty — nothing to drop further
    }
    // Check parsed.content (the rendered WebVTT) as well as parsed.text
    // because malformed STT responses sometimes leak the JSON envelope into
    // cue bodies. False-positive risk: tech-podcast transcripts that
    // literally pronounce JSON syntax ('"results":[' etc.); deemed acceptable.
    if contains_provider_json_artifact(&parsed.text)
        || contains_provider_json_artifact(&parsed.content)
    {
        return Some(GoogleDropReason::JsonArtifact);
    }
    if is_repeated_phrase_hallucination(&parsed.text) {
        return Some(GoogleDropReason::RepeatedPhrase);
    }
    if is_non_speech_garbage(&parsed.text) {
        return Some(GoogleDropReason::NonSpeechGarbage);
    }
    None
}

/// Drop the transcript when Chirp 3 returns mostly punctuation/dash tokens
/// or one-character "words" — the failure mode it exhibits when fed
/// non-speech audio (music, ambient noise, sound effects). Real production
/// case sha256 d8cae7fd...: cue body had alphanum_ratio=0.005,
/// dash_token_ratio=0.995, then 20 more cues each one character long.
///
/// Triggers when the transcript is at least 60 chars AND any of:
///   - Less than 35% of characters are alphanumeric
///   - More than 30% of whitespace-separated tokens are pure dashes
pub(crate) fn is_non_speech_garbage(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed.chars().count() < 60 {
        return false;
    }
    let total = trimmed.chars().count();
    let alpha = trimmed.chars().filter(|c| c.is_alphanumeric()).count();
    let alpha_ratio = alpha as f64 / total as f64;
    if alpha_ratio < 0.35 {
        return true;
    }
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    if tokens.is_empty() {
        return false;
    }
    let dash_only = tokens
        .iter()
        .filter(|t| t.chars().all(|c| c == '-'))
        .count();
    (dash_only as f64) / (tokens.len() as f64) > 0.30
}

/// Whether word-level timestamps, degraded single-cue, or empty output was
/// produced by `parse_response_to_parsed_vtt`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ParseTimingMode {
    WordLevel,
    Degraded,
    Empty,
}

/// Parse an STT V2 response body into a ParsedVtt, applying the
/// word-grouping or single-cue fallback as appropriate. Does NOT apply
/// the silence/repeat/json guards — the caller decides those (so they
/// can branch on whether to fall back to another provider).
pub(crate) fn parse_response_to_parsed_vtt(
    raw: &str,
    audio_duration_ms: u64,
) -> std::result::Result<(ParsedVtt, ParseTimingMode), anyhow::Error> {
    let results = parse_stt_v2_response(raw)?;
    if results.is_empty() {
        return Ok((
            ParsedVtt {
                content: "WEBVTT\n\n".to_string(),
                text: String::new(),
                language: None,
                duration_ms: audio_duration_ms,
                cue_count: 0,
                confidence: None,
            },
            ParseTimingMode::Empty,
        ));
    }
    let language = results.iter().find_map(|r| r.language.clone());
    let mut all_words: Vec<SttWord> = Vec::new();
    let mut all_text: Vec<String> = Vec::new();
    for r in &results {
        all_words.extend(r.words.iter().cloned());
        all_text.push(r.transcript.clone());
    }
    if all_words.is_empty() {
        let combined = all_text.join(" ");
        return Ok((
            transcript_only_to_parsed_vtt(&combined, language, audio_duration_ms),
            ParseTimingMode::Degraded,
        ));
    }
    let cues = group_words_into_cues(&all_words);
    let parsed = cues_to_parsed_vtt(&cues, language);
    Ok((parsed, ParseTimingMode::WordLevel))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unwrap_envelope_handles_clean_gemini_segments() {
        let json = r#"{"language":"en","segments":[{"start":0.4,"text":"Hey guys"},{"start":1.2,"text":"my name's Tristan"}]}"#;
        assert_eq!(
            unwrap_json_envelope(json).as_deref(),
            Some("Hey guys my name's Tristan")
        );
    }

    #[test]
    fn unwrap_envelope_handles_top_level_text() {
        let json = r#"{"text":"Hello world","language":"en"}"#;
        assert_eq!(unwrap_json_envelope(json).as_deref(), Some("Hello world"));
    }

    #[test]
    fn unwrap_envelope_handles_truncated_envelope() {
        // Real production case sha256 26e4bece...: Gemini emitted a
        // structurally-broken envelope (no closing quote/brackets) with
        // the actual transcript inside the first text field.
        let bad = "{ \"language\": \"en\", \"segments\": [ { \"start\": 0.403, \"text\": \"Hey guys, my name's Tristan. I'm just trying to use this platform to make y'all laugh and be happy. Thank you all.  Here is the JSON requested:";
        let extracted = unwrap_json_envelope(bad)
            .expect("scan_text_fields should recover the transcript from truncated JSON");
        assert!(
            extracted.starts_with("Hey guys, my name's Tristan."),
            "extracted = {extracted:?}"
        );
        assert!(
            extracted.contains("happy. Thank you all."),
            "extracted = {extracted:?}"
        );
    }

    #[test]
    fn unwrap_envelope_returns_none_for_plain_text() {
        assert_eq!(
            unwrap_json_envelope("Hello world this is a normal sentence"),
            None
        );
    }

    #[test]
    fn unwrap_envelope_returns_none_for_empty_json() {
        // Pure JSON with no extractable text — caller should fall back.
        assert_eq!(unwrap_json_envelope("{}"), None);
        assert_eq!(unwrap_json_envelope("[]"), None);
    }

    #[test]
    fn transcript_only_unwraps_envelope_in_pipeline() {
        let bad = r#"{"language":"en","segments":[{"text":"Hello there"}]}"#;
        let parsed = transcript_only_to_parsed_vtt(bad, Some("en".into()), 5_000);
        assert_eq!(parsed.text, "Hello there");
        assert!(parsed.content.contains("Hello there"));
        assert!(!parsed.content.contains("\"language\""));
    }

    #[test]
    fn strip_tail_handles_markdown_fenced_json_with_he_is_typo() {
        // Production case: sha c60a0373f9121df3e7c01b0c19464b22931c5a149b9417f6c60dd9a56419b85b
        // Gemini occasionally appends a JSON envelope after the real speech with
        // a typo'd preamble ("He is" instead of "Here is").
        let bad = "Hey man, why'd you put the crutch on his ass? He is the JSON requested: ```json\n{\n  \"language\": \"en\"\n}\n```";
        let cleaned = strip_envelope_explanation_tail(bad);
        assert_eq!(cleaned, "Hey man, why'd you put the crutch on his ass?");
    }

    #[test]
    fn strip_tail_handles_here_is_the_json_variant() {
        let bad = "Welcome to the show. Here is the JSON: {\"segments\": []}";
        let cleaned = strip_envelope_explanation_tail(bad);
        assert_eq!(cleaned, "Welcome to the show.");
    }

    #[test]
    fn strip_tail_handles_bare_markdown_fence() {
        let bad = "Real speech here.\n```json\n{\"x\":1}\n```";
        let cleaned = strip_envelope_explanation_tail(bad);
        assert_eq!(cleaned, "Real speech here.");
    }

    #[test]
    fn strip_tail_passes_plain_speech_unchanged() {
        let good = "Hello and welcome to the show today.";
        assert_eq!(strip_envelope_explanation_tail(good), good);
    }

    #[test]
    fn strip_tail_catches_bare_json_object_no_preamble() {
        // Detection is structural: any JSON-like opener gets cut even
        // without a known preamble phrase.
        let bad = "Real speech here. {\"language\":\"en\",\"segments\":[]}";
        let cleaned = strip_envelope_explanation_tail(bad);
        assert_eq!(cleaned, "Real speech here.");
    }

    #[test]
    fn strip_tail_catches_bare_json_array_no_preamble() {
        let bad = "Some words. [{\"text\":\"foo\"}]";
        let cleaned = strip_envelope_explanation_tail(bad);
        assert_eq!(cleaned, "Some words.");
    }

    #[test]
    fn strip_tail_catches_xml_response_wrapper() {
        let bad = "Real speech. <response><text>foo</text></response>";
        let cleaned = strip_envelope_explanation_tail(bad);
        assert_eq!(cleaned, "Real speech.");
    }

    #[test]
    fn strip_tail_does_not_cut_curly_braces_in_prose() {
        // `{some text}` in real prose has letters after `{`, not JSON
        // structural chars — should NOT be cut.
        let prose = "He shouted {wow} loudly and that was the end.";
        assert_eq!(strip_envelope_explanation_tail(prose), prose);
    }

    #[test]
    fn strip_tail_is_case_insensitive() {
        let bad = "Speech text. HERE IS THE JSON requested: {}";
        let cleaned = strip_envelope_explanation_tail(bad);
        assert_eq!(cleaned, "Speech text.");
    }

    #[test]
    fn transcript_only_strips_prose_then_json_tail() {
        // End-to-end: parsed VTT should contain only the real speech.
        let bad = "Hey man, why'd you put the crutch on his ass? He is the JSON requested: ```json\n{\n  \"language\": \"en\"\n}\n```";
        let parsed = transcript_only_to_parsed_vtt(bad, Some("en".into()), 5_000);
        assert_eq!(parsed.text, "Hey man, why'd you put the crutch on his ass?");
        assert!(!parsed.content.contains("```"));
        assert!(!parsed.content.contains("JSON"));
        assert!(!parsed.content.contains("\"language\""));
    }

    #[test]
    fn limits_are_sane() {
        // Must allow at least ~1 MB of audio (≈30 s of 16 kHz mono PCM) so
        // typical short clips fit, and must stay under Google's 10 MB hard
        // cap with margin.
        assert!(SYNC_RECOGNIZE_MAX_BYTES >= 1_000_000);
        assert!(SYNC_RECOGNIZE_MAX_BYTES <= 10 * 1024 * 1024);
    }

    #[test]
    fn builds_recognize_request_body_with_word_offsets() {
        let cfg = test_config();
        let body = build_recognize_request(&cfg, &b"FAKE_WAV_BYTES"[..], None);
        let v: serde_json::Value = serde_json::from_str(&body).expect("valid JSON");
        assert_eq!(v["config"]["model"], "chirp_3");
        assert_eq!(v["config"]["languageCodes"][0], "en-US");
        assert_eq!(v["config"]["features"]["enableAutomaticPunctuation"], true);
        assert_eq!(v["config"]["features"]["enableWordTimeOffsets"], true);
        assert!(v["config"]["autoDecodingConfig"].is_object());
        assert!(
            v["content"].is_string(),
            "audio bytes must be base64-encoded `content`"
        );
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(v["content"].as_str().unwrap())
            .expect("content is valid base64");
        assert_eq!(decoded, b"FAKE_WAV_BYTES");
    }

    #[test]
    fn build_recognize_uses_per_request_language_when_provided() {
        let cfg = test_config();
        let body = build_recognize_request(&cfg, &b"x"[..], Some("es-ES"));
        let v: serde_json::Value = serde_json::from_str(&body).expect("valid JSON");
        assert_eq!(v["config"]["languageCodes"][0], "es-ES");
        assert_eq!(
            v["config"]["languageCodes"].as_array().unwrap().len(),
            1,
            "explicit language overrides multi-code default"
        );
    }

    #[test]
    fn build_recognize_falls_back_to_config_for_auto_or_empty_language() {
        let cfg = test_config();
        for sentinel in &["", "  ", "auto", "AUTO", "und"] {
            let body = build_recognize_request(&cfg, &b"x"[..], Some(*sentinel));
            let v: serde_json::Value = serde_json::from_str(&body).expect("valid JSON");
            assert_eq!(
                v["config"]["languageCodes"][0], "en-US",
                "sentinel `{sentinel}` should fall back to config default"
            );
        }
    }

    #[test]
    fn recognize_url_uses_project_location_recognizer() {
        let mut env = std::collections::HashMap::new();
        env.insert("GCP_PROJECT_ID", "test-proj");
        env.insert("GOOGLE_CLOUD_LOCATION", "global");
        let cfg = crate::Config::from_lookup(|k| env.get(k).map(|v| v.to_string()));
        let url = recognize_url(&cfg);
        assert_eq!(
            url,
            "https://speech.googleapis.com/v2/projects/test-proj/locations/global/recognizers/_:recognize"
        );
    }

    #[test]
    fn recognize_url_passes_through_full_recognizer_path() {
        let mut env = std::collections::HashMap::new();
        env.insert(
            "GOOGLE_STT_RECOGNIZER",
            "projects/p/locations/global/recognizers/my-rec",
        );
        let cfg = crate::Config::from_lookup(|k| env.get(k).map(|v| v.to_string()));
        let url = recognize_url(&cfg);
        assert!(url.ends_with("/projects/p/locations/global/recognizers/my-rec:recognize"));
    }

    #[test]
    fn recognize_url_uses_regional_endpoint_for_us() {
        let mut env = std::collections::HashMap::new();
        env.insert("GCP_PROJECT_ID", "test-proj");
        env.insert("GOOGLE_CLOUD_LOCATION", "us");
        let cfg = crate::Config::from_lookup(|k| env.get(k).map(|v| v.to_string()));
        let url = recognize_url(&cfg);
        // Chirp 3 lives on regional hosts only — `us-speech.googleapis.com`,
        // not `speech.googleapis.com`.
        assert_eq!(
            url,
            "https://us-speech.googleapis.com/v2/projects/test-proj/locations/us/recognizers/_:recognize"
        );
    }

    #[test]
    fn recognize_url_full_path_derives_host_from_path_location() {
        // Even if config.google_stt_location says `us`, a fully-qualified
        // recognizer in `eu` must hit `eu-speech.googleapis.com`.
        let mut env = std::collections::HashMap::new();
        env.insert("GOOGLE_CLOUD_LOCATION", "us");
        env.insert(
            "GOOGLE_STT_RECOGNIZER",
            "projects/p/locations/eu/recognizers/my-rec",
        );
        let cfg = crate::Config::from_lookup(|k| env.get(k).map(|v| v.to_string()));
        let url = recognize_url(&cfg);
        assert!(url.starts_with("https://eu-speech.googleapis.com/v2/"));
    }

    fn test_config() -> crate::Config {
        crate::Config::from_lookup(|_| None)
    }

    #[test]
    fn parses_protobuf_duration_strings() {
        assert_eq!(parse_offset_to_ms("0s"), Some(0));
        assert_eq!(parse_offset_to_ms("1.5s"), Some(1500));
        assert_eq!(parse_offset_to_ms("12.345s"), Some(12_345));
        assert_eq!(parse_offset_to_ms("500ms"), Some(500));
        // Bare-number branch: treat as seconds.
        assert_eq!(parse_offset_to_ms("1.5"), Some(1500));
        // Empty / unparseable inputs return None, not Some(0).
        assert_eq!(parse_offset_to_ms(""), None);
        assert_eq!(parse_offset_to_ms("garbage"), None);
    }

    #[test]
    fn parses_stt_v2_response_with_words() {
        let raw = r#"{
            "results": [
                {
                    "alternatives": [
                        {
                            "transcript": "Hello world this is a test",
                            "confidence": 0.92,
                            "words": [
                                {"startOffset": "0s",     "endOffset": "0.4s", "word": "Hello"},
                                {"startOffset": "0.4s",   "endOffset": "0.9s", "word": "world"},
                                {"startOffset": "1.0s",   "endOffset": "1.2s", "word": "this"},
                                {"startOffset": "1.2s",   "endOffset": "1.4s", "word": "is"},
                                {"startOffset": "1.4s",   "endOffset": "1.6s", "word": "a"},
                                {"startOffset": "1.6s",   "endOffset": "2.1s", "word": "test"}
                            ]
                        }
                    ],
                    "languageCode": "en-us"
                }
            ]
        }"#;
        let parsed = parse_stt_v2_response(raw).expect("parses");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].transcript, "Hello world this is a test");
        assert_eq!(parsed[0].language.as_deref(), Some("en-us"));
        assert_eq!(parsed[0].words.len(), 6);
        assert_eq!(parsed[0].words[0].start_ms, 0);
        assert_eq!(parsed[0].words[0].end_ms, 400);
    }

    #[test]
    fn parses_stt_v2_response_without_words() {
        let raw = r#"{
            "results": [
                { "alternatives": [{ "transcript": "Hello world" }] }
            ]
        }"#;
        let parsed = parse_stt_v2_response(raw).expect("parses");
        assert_eq!(parsed.len(), 1);
        assert!(parsed[0].words.is_empty());
        assert_eq!(parsed[0].transcript, "Hello world");
    }

    #[test]
    fn parses_stt_v2_empty_results_to_empty_vec() {
        let raw = r#"{ "results": [] }"#;
        let parsed = parse_stt_v2_response(raw).expect("parses");
        assert!(parsed.is_empty());
    }

    #[test]
    fn groups_words_into_short_cues() {
        let words = vec![
            SttWord {
                text: "Hello".into(),
                start_ms: 0,
                end_ms: 400,
            },
            SttWord {
                text: "world".into(),
                start_ms: 400,
                end_ms: 900,
            },
            SttWord {
                text: "this".into(),
                start_ms: 1000,
                end_ms: 1200,
            },
            SttWord {
                text: "is".into(),
                start_ms: 1200,
                end_ms: 1400,
            },
            SttWord {
                text: "a".into(),
                start_ms: 1400,
                end_ms: 1500,
            },
            SttWord {
                text: "test".into(),
                start_ms: 1500,
                end_ms: 2100,
            },
            SttWord {
                text: "of".into(),
                start_ms: 2200,
                end_ms: 2400,
            },
            SttWord {
                text: "grouping".into(),
                start_ms: 2400,
                end_ms: 3100,
            },
            SttWord {
                text: "cues".into(),
                start_ms: 3100,
                end_ms: 3700,
            },
        ];
        let cues = group_words_into_cues(&words);
        assert!(cues.len() >= 2, "should split into multiple cues");
        for cue in &cues {
            let span_ms = cue.end_ms - cue.start_ms;
            assert!(span_ms <= 3500, "cue too long: {}ms", span_ms);
            assert!(!cue.text.trim().is_empty());
        }
        let stitched = cues
            .iter()
            .map(|c| c.text.as_str())
            .collect::<Vec<_>>()
            .join(" ");
        assert!(stitched.contains("Hello world"));
        assert!(stitched.contains("grouping cues"));
    }

    #[test]
    fn group_words_into_cues_handles_empty() {
        assert!(group_words_into_cues(&[]).is_empty());
    }

    #[test]
    fn group_words_breaks_on_long_silence_gap() {
        let words = vec![
            SttWord {
                text: "Hello".into(),
                start_ms: 0,
                end_ms: 400,
            },
            SttWord {
                text: "world".into(),
                start_ms: 400,
                end_ms: 900,
            },
            SttWord {
                text: "later".into(),
                start_ms: 5_000,
                end_ms: 5_400,
            },
        ];
        let cues = group_words_into_cues(&words);
        assert_eq!(cues.len(), 2);
        assert_eq!(cues[0].text, "Hello world");
        assert_eq!(cues[1].text, "later");
    }

    #[test]
    fn cues_to_parsed_vtt_emits_valid_webvtt() {
        let cues = vec![
            Cue {
                start_ms: 0,
                end_ms: 1500,
                text: "Hello world".into(),
            },
            Cue {
                start_ms: 2000,
                end_ms: 3000,
                text: "second cue".into(),
            },
        ];
        let parsed = cues_to_parsed_vtt(&cues, Some("en-US".to_string()));
        assert!(parsed.content.starts_with("WEBVTT"));
        assert_eq!(parsed.cue_count, 2);
        assert_eq!(parsed.duration_ms, 3000);
        assert_eq!(parsed.language.as_deref(), Some("en-US"));
        assert!(parsed.content.contains("00:00:00.000 --> 00:00:01.500"));
        assert!(parsed.content.contains("00:00:02.000 --> 00:00:03.000"));
        assert!(parsed.text.contains("Hello world"));
    }

    #[test]
    fn empty_cues_return_empty_vtt() {
        let parsed = cues_to_parsed_vtt(&[], None);
        assert_eq!(parsed.content, "WEBVTT\n\n");
        assert_eq!(parsed.cue_count, 0);
        assert!(parsed.text.is_empty());
    }

    #[test]
    fn single_cue_fallback_when_no_word_offsets() {
        let parsed = transcript_only_to_parsed_vtt(
            "Hello world without timing",
            Some("en-US".into()),
            6_000,
        );
        assert_eq!(parsed.cue_count, 1);
        assert_eq!(parsed.duration_ms, 6_000);
        assert!(parsed.content.contains("00:00:00.000 --> 00:00:06.000"));
        assert!(parsed.content.contains("Hello world without timing"));
    }

    #[test]
    fn single_cue_fallback_uses_24h_when_duration_unknown() {
        let parsed = transcript_only_to_parsed_vtt("text", None, 0);
        assert!(parsed.content.contains("--> "));
        assert!(parsed.cue_count == 1);
    }

    #[test]
    fn detects_json_artifacts_in_transcript_text() {
        assert!(contains_provider_json_artifact("\"total_tokens\": 42"));
        assert!(contains_provider_json_artifact("foo \"usage\":{ bar"));
        assert!(contains_provider_json_artifact("\"results\":[ ..."));
        assert!(contains_provider_json_artifact("\"alternatives\":["));
        assert!(!contains_provider_json_artifact("Hello world"));
    }

    #[test]
    fn repeated_word_dominance_is_flagged() {
        // 6 of 7 tokens are the same word -> dropped.
        let text = "thanks thanks thanks thanks thanks thanks bye";
        assert!(is_repeated_phrase_hallucination(text));
    }

    #[test]
    fn repeated_short_phrase_is_flagged() {
        let text = "you know you know you know you know you know really";
        assert!(is_repeated_phrase_hallucination(text));
    }

    #[test]
    fn normal_transcripts_are_not_flagged() {
        let text = "Hello world this is a perfectly normal sentence about cats";
        assert!(!is_repeated_phrase_hallucination(text));
    }

    #[test]
    fn repeated_trigram_is_flagged() {
        // 15 tokens, structure "abc abc abc abc xyz". The trigram
        // "alpha bravo charlie" repeats four times → covers 12/15 = 80%
        // and trips the guard at the 0.80 threshold.
        let text = "alpha bravo charlie alpha bravo charlie alpha bravo charlie alpha bravo charlie xray yankee zulu";
        assert!(is_repeated_phrase_hallucination(text));
    }

    #[test]
    fn empty_transcript_is_not_flagged_by_repeat_guard() {
        assert!(!is_repeated_phrase_hallucination(""));
    }

    #[test]
    fn onomatopoeic_short_clip_is_not_flagged() {
        // Real production transcript (sha256 5ed3d748...) where Chirp 3
        // correctly captured a hype clip's speech. 16 tokens, with bigram
        // (eh, eh) covering 10/16 = 62.5% and trigram (eh, eh, eh)
        // covering 12/16 = 75%. Both stay under the 0.80 threshold so
        // legitimate sports/kids/music transcripts are not dropped.
        let text = "She's going to do a gritty. Go, go, go, go. Eh eh eh eh eh eh.";
        assert!(!is_repeated_phrase_hallucination(text));
    }

    #[test]
    fn google_guard_drops_json_artifact_text() {
        let parsed = ParsedVtt {
            content: "WEBVTT\n\n1\n00:00:00.000 --> 00:00:01.000\n\"total_tokens\": 5\n\n".into(),
            text: "\"total_tokens\": 5".into(),
            language: None,
            duration_ms: 1000,
            cue_count: 1,
            confidence: None,
        };
        assert_eq!(
            google_drop_reason(&parsed),
            Some(GoogleDropReason::JsonArtifact)
        );
    }

    #[test]
    fn non_speech_garbage_is_flagged_dash_spam() {
        // Real production case (sha256 d8cae7fd...) where Chirp 3 fed
        // music/non-speech audio emitted a token cloud of single dashes.
        let text = "Ever heard of a sweetie-holic?!-! --- --- --- --- --- --- -- --- -- --- -- - - - --- -- - --- --- - --- - -- - -- --- --- -- - - - -- - - -- -- - -- - - - -- -- - - -- -- --- -- - - - - -- --- -- - - - - - - --- --- ---";
        assert!(is_non_speech_garbage(text));
    }

    #[test]
    fn non_speech_garbage_short_text_is_not_flagged() {
        // Below the 60-char floor — legitimate punctuation-heavy short
        // utterances ("Wait... what?!") shouldn't trip the guard.
        assert!(!is_non_speech_garbage("Wait... what?!"));
        assert!(!is_non_speech_garbage("--- ok"));
    }

    #[test]
    fn non_speech_garbage_normal_text_is_not_flagged() {
        // Long real-speech transcript (200+ chars, normal punctuation
        // density) must stay under both thresholds.
        let text = "Hello and welcome to the show today, where we discuss the latest in technology, business, and culture. Today we have a special guest joining us to talk about their recent project.";
        assert!(!is_non_speech_garbage(text));
    }

    #[test]
    fn google_guard_drops_non_speech_garbage() {
        let dash_body = "Ever heard of a sweetie-holic?!-! --- --- --- --- --- --- -- --- -- --- -- - - - --- -- - --- --- - --- - -- - -- --- --- -- - - - -- - - -- -- - -- - - - -- -- - - -- -- --- -- - - - - -- --- -- - - - - - - --- --- ---";
        let parsed = ParsedVtt {
            content: String::new(),
            text: dash_body.into(),
            language: None,
            duration_ms: 1000,
            cue_count: 1,
            confidence: None,
        };
        assert_eq!(
            google_drop_reason(&parsed),
            Some(GoogleDropReason::NonSpeechGarbage)
        );
    }

    #[test]
    fn google_guard_drops_repeated_phrase() {
        let parsed = ParsedVtt {
            content: String::new(),
            text: "thanks thanks thanks thanks thanks thanks ok".into(),
            language: None,
            duration_ms: 5000,
            cue_count: 1,
            confidence: None,
        };
        assert_eq!(
            google_drop_reason(&parsed),
            Some(GoogleDropReason::RepeatedPhrase)
        );
    }

    #[test]
    fn google_guard_keeps_normal_transcript() {
        let parsed = ParsedVtt {
            content: String::new(),
            text: "Hello world this is fine".into(),
            language: None,
            duration_ms: 2000,
            cue_count: 1,
            confidence: None,
        };
        assert_eq!(google_drop_reason(&parsed), None);
    }

    #[test]
    fn end_to_end_word_level_parse() {
        let raw = include_str!("../tests/fixtures/stt_v2_with_words.json");
        let (parsed, mode) = parse_response_to_parsed_vtt(raw, 6_000).unwrap();
        assert_eq!(mode, ParseTimingMode::WordLevel);
        assert!(parsed.cue_count >= 1);
        assert!(parsed.content.starts_with("WEBVTT"));
    }

    #[test]
    fn end_to_end_degraded_parse_when_no_offsets() {
        let raw = r#"{ "results": [ { "alternatives": [ { "transcript": "no times here" } ] } ] }"#;
        let (parsed, mode) = parse_response_to_parsed_vtt(raw, 4_000).unwrap();
        assert_eq!(mode, ParseTimingMode::Degraded);
        assert_eq!(parsed.cue_count, 1);
        assert_eq!(parsed.duration_ms, 4_000);
    }

    #[test]
    fn end_to_end_empty_results_yields_empty_vtt() {
        let raw = r#"{ "results": [] }"#;
        let (parsed, mode) = parse_response_to_parsed_vtt(raw, 2_000).unwrap();
        assert_eq!(mode, ParseTimingMode::Empty);
        assert_eq!(parsed.content, "WEBVTT\n\n");
        assert_eq!(parsed.cue_count, 0);
    }

    #[test]
    fn fallback_selection_on_provider_error() {
        let mut env = std::collections::HashMap::new();
        env.insert("TRANSCRIPTION_PROVIDER", "google_stt_v2");
        env.insert("TRANSCRIPTION_FALLBACK_PROVIDER", "openai");
        let cfg = crate::Config::from_lookup(|k| env.get(k).map(|v| v.to_string()));
        assert_eq!(
            cfg.transcription_fallback_provider.as_deref(),
            Some("openai")
        );
        assert!(cfg.transcription_fallback_on_provider_error);
    }

    #[test]
    fn no_fallback_when_disabled() {
        let mut env = std::collections::HashMap::new();
        env.insert("TRANSCRIPTION_FALLBACK_PROVIDER", "openai");
        env.insert("TRANSCRIPTION_FALLBACK_ON_PROVIDER_ERROR", "false");
        let cfg = crate::Config::from_lookup(|k| env.get(k).map(|v| v.to_string()));
        assert!(!cfg.transcription_fallback_on_provider_error);
    }
}
