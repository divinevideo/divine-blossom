#!/bin/bash
# ABOUTME: Backfill VTT transcripts for all videos missing them
# ABOUTME: Uses Fastly admin API to scan KV metadata + trigger Cloud Run transcriber

set -e

ADMIN_URL="${ADMIN_URL:-https://media.divine.video}"
BATCH_SIZE="${BATCH_SIZE:-50}"
DELAY="${DELAY:-3}"  # seconds between batches (each batch triggers up to 10 transcriptions)
RESET_STALE="${RESET_STALE:-false}"  # set to true to re-trigger stuck "processing" items
MAX_RETRIES=3

# Auth: prefer webhook secret from GCP, fall back to env var or cookie
if [[ -z "$WEBHOOK_SECRET" ]]; then
    echo "Fetching webhook secret from GCP..."
    WEBHOOK_SECRET=$(gcloud secrets versions access latest --secret=webhook_secret --project=rich-compiler-479518-d2 2>/dev/null || true)
fi

if [[ -n "$WEBHOOK_SECRET" ]]; then
    AUTH_HEADER="Authorization: Bearer ${WEBHOOK_SECRET}"
    AUTH_TYPE="Bearer token"
elif [[ -n "$ADMIN_COOKIE" ]]; then
    AUTH_HEADER="Cookie: admin_session=${ADMIN_COOKIE}"
    AUTH_TYPE="session cookie"
else
    echo "ERROR: Need WEBHOOK_SECRET or ADMIN_COOKIE"
    exit 1
fi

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

while true; do
    echo -n "[$(date '+%H:%M:%S')] offset=${offset} hash_offset=${hash_offset} "

    url="${ADMIN_URL}/admin/api/backfill-vtt?offset=${offset}&hash_offset=${hash_offset}&limit=${BATCH_SIZE}&reset_processing=${RESET_STALE}"
    if [[ -n "$recover_hash" && -n "$recover_claim_id" ]]; then
        url+="&recover_hash=${recover_hash}&recover_claim_id=${recover_claim_id}"
    fi

    # Use -s (silent) but NOT -f so we can see error bodies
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
            echo "Resume with: OFFSET=${offset} HASH_OFFSET=${hash_offset} RECOVER_HASH=${recover_hash} RECOVER_CLAIM_ID=${recover_claim_id}" >&2
            exit 1
        fi
        echo "  Retrying in ${DELAY}s..."
        sleep "$DELAY"
        continue
    fi

    # Check for error responses (503, 401, etc.) or malformed payloads
    is_error=$(echo "$response" | python3 -c "
import sys, json
try:
    d = json.load(sys.stdin)
    ok = isinstance(d, dict) and 'batch' in d and 'results' in d and 'has_more' in d['batch'] and not ('error' in d and 'success' not in d)
    print('no' if ok else 'yes')
except Exception:
    print('yes')
" 2>/dev/null)

    if [[ "$is_error" == "yes" ]]; then
        echo "ERROR: ${response}"
        consecutive_failures=$((consecutive_failures + 1))
        if [[ $consecutive_failures -ge $MAX_RETRIES ]]; then
            echo "ERROR: Exhausted ${MAX_RETRIES} retries without advancing or dropping continuation state." >&2
            echo "Resume with: OFFSET=${offset} HASH_OFFSET=${hash_offset} RECOVER_HASH=${recover_hash} RECOVER_CLAIM_ID=${recover_claim_id}" >&2
            exit 1
        fi
        echo "  Retrying in ${DELAY}s..."
        sleep "$DELAY"
        continue
    fi

    consecutive_failures=0

    # Parse response fields
    has_more=$(echo "$response" | python3 -c "import sys,json; print(json.load(sys.stdin)['batch']['has_more'])")
    next_offset=$(echo "$response" | python3 -c "import sys,json; r=json.load(sys.stdin)['batch'].get('next_offset'); print('' if r is None else r)")
    next_hash_offset=$(echo "$response" | python3 -c "import sys,json; r=json.load(sys.stdin)['batch'].get('next_hash_offset'); print(0 if r is None else r)")
    next_recover_hash=$(echo "$response" | python3 -c "import sys,json; print(json.load(sys.stdin)['batch'].get('recover_hash') or '')")
    next_recover_claim_id=$(echo "$response" | python3 -c "import sys,json; print(json.load(sys.stdin)['batch'].get('recover_claim_id') or '')")
    triggered=$(echo "$response" | python3 -c "import sys,json; print(json.load(sys.stdin)['results']['triggered'])")
    complete=$(echo "$response" | python3 -c "import sys,json; print(json.load(sys.stdin)['results']['already_complete'])")
    processing=$(echo "$response" | python3 -c "import sys,json; print(json.load(sys.stdin)['results'].get('already_processing', 0))")
    errors=$(echo "$response" | python3 -c "import sys,json; print(json.load(sys.stdin)['results'].get('errors', 0))")

    total_triggered=$((total_triggered + triggered))
    total_complete=$((total_complete + complete))
    total_errors=$((total_errors + errors))
    total_processing=$((total_processing + processing))

    echo "triggered=${triggered} complete=${complete} processing=${processing} errors=${errors}"

    # Stop when the server reports no remaining batches
    if [[ "$has_more" == "False" ]] || [[ -z "$next_offset" ]]; then
        break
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
echo "Transcriptions run async on Cloud Run (~30-60s each)."
echo "VTTs will appear at https://media.divine.video/{hash}.vtt as they complete."
