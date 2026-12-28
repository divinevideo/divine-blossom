# Caption inference

The same worker handles editor audio, by-hash captions and source-versioned subtitle translation. Keep endpoints on a trusted private network with authenticated transport outside the local host. Only use workloads and media approved for those endpoints. Neither new client forwards provider credentials or follows redirects. Never put credentials in endpoint URLs.

## Transcription

Existing Gemini, Parakeet, Google STT and OpenAI-compatible routes remain available. The off-cloud Compose stack still defaults to the existing Whisper sidecar via the OpenAI-compatible route. To try timed JSON, set TRANSCRIPTION_PROVIDER=local with LOCAL_ASR_URL pointing to the sidecar's /v1/audio/transcriptions and LOCAL_ASR_MODEL matching the preloaded model. Speaches accepts multipart verbose_json with vad_filter=true. Validate language hints, non-speech clips and sound cues before promotion. Speech-only models do not generate Gemini's sound_event classifications. Keep the audio analyzer.

LOCAL_ASR_SHADOW=true runs one additional local request alongside a different primary, with a five-second client timeout. Leave this off on a saturated worker. It never runs when local is already the fallback or primary. Only the primary and its explicitly configured fallback may supply published output. A timeout can still leave work running on the model server. Use offline comparisons for large samples.

TRANSCRIPTION_FALLBACK_PROVIDER=gemini additionally requires GEMINI_FALLBACK_DAILY_LIMIT from 1 through 100. Missing, malformed, zero or larger limits disable it. Only exhausted retryable failures can spend a slot. Each reservation permits one Flash call with thinking disabled and an output ceiling of 2048 tokens. All replicas must share the same GCS bucket and limit. The worker must already have read and conditional write access to .internal/caption-inference/flash-<UTC epoch day>. Never remove the current counter. Contention, unreadable state, timeout or denied access skips fallback. A failed paid call still spends its reservation. This caps fallback requests, not direct Gemini traffic. Keep the edge routing flag under observation because an edge rollback can restore direct Gemini traffic.

## Translation

TRANSLATION_PROVIDER defaults to google. Set LOCAL_TRANSLATION_URL to a private chat completions endpoint supporting strict JSON schemas and LOCAL_TRANSLATION_MODEL to a loaded instruction model. Use shadow for one local comparison with a three-second client deadline alongside Google. Only Google's response can be published in shadow mode. Use local for a single local attempt with a 20-second deadline and no automatic paid failover. Input is a JSON array of cue texts. Output must contain one nonempty plain line per cue in order. Existing claims, source digest, VTT timing, storage and retry cooldowns still apply.

## Verification and rollback

Run cargo test --locked in cloud-run-transcoder. In an isolated worker with test storage, compare a known multilingual clip, silence, music, two speakers and an invalid response. Check the provider, fallback, usage, duration and shadow logs, inspect the rendered cues and repeat the same request to verify output reuse. Compare aggregate counts with provider billing labels. Exact text matches are diagnostic only. Require human reference checks for dialects, sound descriptions and translation meaning. Never point comparison runs at production storage.

Use the drain and restart procedure in docs/runbooks/off-cloud-run-worker.md. Revert to the previous provider settings, set LOCAL_ASR_SHADOW=false and GEMINI_FALLBACK_DAILY_LIMIT=0 to stop comparisons and paid fallback. Provider changes do not invalidate completed captions. Repair incorrect tracks through the existing authorized repair workflow.
