#!/bin/bash
# ABOUTME: Backfill VTT transcripts for all videos missing them
# ABOUTME: Uses Fastly admin API to scan KV metadata + trigger transcoder transcription

set -euo pipefail

ADMIN_URL="${ADMIN_URL:-https://media.divine.video}"
BATCH_SIZE="${BATCH_SIZE:-50}"
DELAY="${DELAY:-3}"  # seconds between batches (each batch triggers up to 10 transcriptions)
RESET_STALE="${RESET_STALE:-false}"  # set to true to re-trigger stuck "processing" items
MAX_RETRIES="${MAX_RETRIES:-3}"

validate_admin_url() {
    python3 - "$ADMIN_URL" <<'PY'
import sys
from urllib import parse

try:
    parsed = parse.urlsplit(sys.argv[1])
    _ = parsed.port
except Exception:
    print("ERROR: ADMIN_URL is malformed.", file=sys.stderr)
    raise SystemExit(1)
if parsed.username is not None or parsed.password is not None:
    print("ERROR: ADMIN_URL must not contain embedded credentials.", file=sys.stderr)
    raise SystemExit(1)
if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.query or parsed.fragment:
    print("ERROR: ADMIN_URL must be an http(s) base URL without query or fragment.", file=sys.stderr)
    raise SystemExit(1)
PY
}

validate_admin_url

# Auth: prefer webhook secret from GCP, fall back to env var or cookie
if [[ -z "${WEBHOOK_SECRET:-}" ]]; then
    echo "Fetching webhook secret from GCP..."
    WEBHOOK_SECRET=$(gcloud secrets versions access latest --secret=webhook_secret --project=rich-compiler-479518-d2 2>/dev/null || true)
fi

if [[ -n "${WEBHOOK_SECRET:-}" ]]; then
    AUTH_HEADER="Authorization: Bearer ${WEBHOOK_SECRET}"
    AUTH_TYPE="Bearer token"
elif [[ -n "${ADMIN_COOKIE:-}" ]]; then
    AUTH_HEADER="Cookie: admin_session=${ADMIN_COOKIE}"
    AUTH_TYPE="session cookie"
else
    echo "ERROR: Need WEBHOOK_SECRET or ADMIN_COOKIE" >&2
    exit 1
fi

validate_and_parse_response() {
    printf '%s' "$1" | python3 -c '
import json
import sys

def is_nonneg_int(v):
    return isinstance(v, int) and not isinstance(v, bool) and v >= 0

try:
    d = json.load(sys.stdin)
except Exception:
    raise SystemExit(1)

if not isinstance(d, dict) or d.get("success") is not True:
    raise SystemExit(1)
batch = d.get("batch")
results = d.get("results")
if not isinstance(batch, dict) or not isinstance(results, dict):
    raise SystemExit(1)
has_more = batch.get("has_more")
if not isinstance(has_more, bool):
    raise SystemExit(1)
next_offset = batch.get("next_offset")
if has_more and not is_nonneg_int(next_offset):
    raise SystemExit(1)
if next_offset is not None and not is_nonneg_int(next_offset):
    raise SystemExit(1)
next_hash_offset = batch.get("next_hash_offset")
if next_hash_offset is not None and not is_nonneg_int(next_hash_offset):
    raise SystemExit(1)
rec_hash = batch.get("recover_hash") or ""
rec_claim = batch.get("recover_claim_id") or ""
if not isinstance(rec_hash, str) or not isinstance(rec_claim, str) or bool(rec_hash) != bool(rec_claim):
    raise SystemExit(1)
for key in ("triggered", "already_complete"):
    if not is_nonneg_int(results.get(key)):
        raise SystemExit(1)
processing = results.get("already_processing", 0)
errors = results.get("errors", 0)
if not is_nonneg_int(processing) or not is_nonneg_int(errors):
    raise SystemExit(1)
fields = [
    "True" if has_more else "False",
    "" if next_offset is None else str(next_offset),
    "0" if next_hash_offset is None else str(next_hash_offset),
    rec_hash,
    rec_claim,
    str(results["triggered"]),
    str(results["already_complete"]),
    str(processing),
    str(errors),
]
if any("|" in f or "\n" in f for f in fields):
    raise SystemExit(1)
print("|".join(fields))
'
}

echo "=== VTT Transcript Backfill ==="
echo "Server: ${ADMIN_URL}"
echo "Auth: ${AUTH_TYPE}"
echo "Batch: ${BATCH_SIZE} users, 10 triggers per call"
echo "Reset stale: ${RESET_STALE}"
echo ""

offset="${OFFSET:-0}"
hash_offset="${HASH_OFFSET:-0}"
recover_hash="${RECOVER_HASH:-}"
recover_claim_id="${RECOVER_CLAIM_ID:-}"
total_triggered=0
total_complete=0
total_errors=0
total_processing=0
consecutive_failures=0
stalled_recovery_count=0

print_resume_hint() {
    echo "Resume with: ADMIN_URL=$(printf '%q' "$ADMIN_URL") BATCH_SIZE=$(printf '%q' "$BATCH_SIZE") RESET_STALE=$(printf '%q' "$RESET_STALE") OFFSET=$(printf '%q' "$offset") HASH_OFFSET=$(printf '%q' "$hash_offset") RECOVER_HASH=$(printf '%q' "$recover_hash") RECOVER_CLAIM_ID=$(printf '%q' "$recover_claim_id")" >&2
}

while true; do
    echo -n "[$(date '+%H:%M:%S')] offset=${offset} hash_offset=${hash_offset} "

    url="${ADMIN_URL}/admin/api/backfill-vtt?offset=${offset}&hash_offset=${hash_offset}&limit=${BATCH_SIZE}&reset_processing=${RESET_STALE}"
    if [[ -n "$recover_hash" && -n "$recover_claim_id" ]]; then
        url+="&recover_hash=${recover_hash}&recover_claim_id=${recover_claim_id}"
    fi

    set +e
    response=$(curl -s -X POST \
        "$url" \
        -H "${AUTH_HEADER}" \
        --max-time 60 2>&1)
    curl_exit=$?
    set -e

    if [[ $curl_exit -ne 0 ]]; then
        echo "CURL ERROR (exit ${curl_exit})"
        consecutive_failures=$((consecutive_failures + 1))
        if [[ $consecutive_failures -ge $MAX_RETRIES ]]; then
            echo "ERROR: Exhausted ${MAX_RETRIES} retries without advancing or dropping continuation state." >&2
            print_resume_hint
            exit 1
        fi
        echo "  Retrying in ${DELAY}s..."
        sleep "$DELAY"
        continue
    fi

    if ! parsed=$(validate_and_parse_response "$response"); then
        echo "ERROR: ${response}"
        consecutive_failures=$((consecutive_failures + 1))
        if [[ $consecutive_failures -ge $MAX_RETRIES ]]; then
            echo "ERROR: Exhausted ${MAX_RETRIES} retries without advancing or dropping continuation state." >&2
            print_resume_hint
            exit 1
        fi
        echo "  Retrying in ${DELAY}s..."
        sleep "$DELAY"
        continue
    fi

    consecutive_failures=0

    IFS='|' read -r has_more next_offset next_hash_offset next_recover_hash next_recover_claim_id triggered complete processing errors <<< "$parsed"

    total_triggered=$((total_triggered + triggered))
    total_complete=$((total_complete + complete))
    total_errors=$((total_errors + errors))
    total_processing=$((total_processing + processing))

    echo "triggered=${triggered} complete=${complete} processing=${processing} errors=${errors}"

    # Stop when the server reports no remaining batches
    if [[ "$has_more" == "False" ]]; then
        break
    fi

    if [[ -n "$next_recover_hash" && "$next_recover_hash" == "$recover_hash" && "$next_recover_claim_id" == "$recover_claim_id" && "$next_offset" == "$offset" && "$next_hash_offset" == "$hash_offset" ]]; then
        stalled_recovery_count=$((stalled_recovery_count + 1))
        if [[ $stalled_recovery_count -ge $MAX_RETRIES ]]; then
            echo "ERROR: Startup recovery remained inconclusive after ${stalled_recovery_count} consecutive attempts." >&2
            print_resume_hint
            exit 1
        fi
    else
        stalled_recovery_count=0
    fi

    offset=$next_offset
    hash_offset=$next_hash_offset
    recover_hash=$next_recover_hash
    recover_claim_id=$next_recover_claim_id
    sleep "$DELAY"
done

echo ""
echo "=== Done ==="
echo "Triggered: ${total_triggered}"
echo "Already complete: ${total_complete}"
echo "Already processing: ${total_processing}"
echo "Errors: ${total_errors}"
echo ""
echo "Transcriptions run async on the transcoder worker."
echo "VTTs will appear at https://media.divine.video/{hash}.vtt as they complete."
