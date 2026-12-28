#!/bin/bash
# ABOUTME: Backfill VTT transcripts via the admin API endpoint
# ABOUTME: Iterates through all users in batches, triggering transcription for missing VTTs

set -e

ADMIN_URL="${ADMIN_URL:-https://media.divine.video}"
BATCH_SIZE="${BATCH_SIZE:-50}"
COOKIE="${ADMIN_COOKIE:?Set ADMIN_COOKIE to your admin session cookie}"

offset="${OFFSET:-0}"
hash_offset="${HASH_OFFSET:-0}"
recover_hash="${RECOVER_HASH:-}"
recover_claim_id="${RECOVER_CLAIM_ID:-}"
total_triggered=0
total_complete=0
total_errors=0

echo "=== VTT Transcript Backfill ==="
echo "Server: $ADMIN_URL"
echo "Batch size: $BATCH_SIZE"
echo ""

while true; do
    echo "[$(date '+%H:%M:%S')] Processing users at offset $offset hash_offset $hash_offset..."

    url="${ADMIN_URL}/admin/api/backfill-vtt?offset=${offset}&hash_offset=${hash_offset}&limit=${BATCH_SIZE}"
    if [[ -n "$recover_hash" && -n "$recover_claim_id" ]]; then
        url+="&recover_hash=${recover_hash}&recover_claim_id=${recover_claim_id}"
    fi

    response=$(curl -sS -X POST \
        "$url" \
        -H "Cookie: admin_session=${COOKIE}")

    # Parse response
    has_more=$(echo "$response" | python3 -c "import sys,json; print(json.load(sys.stdin)['batch']['has_more'])" 2>/dev/null)
    triggered=$(echo "$response" | python3 -c "import sys,json; print(json.load(sys.stdin)['results']['triggered'])" 2>/dev/null)
    complete=$(echo "$response" | python3 -c "import sys,json; print(json.load(sys.stdin)['results']['already_complete'])" 2>/dev/null)
    errors=$(echo "$response" | python3 -c "import sys,json; print(json.load(sys.stdin)['results']['errors'])" 2>/dev/null)
    next_offset=$(echo "$response" | python3 -c "import sys,json; r=json.load(sys.stdin)['batch'].get('next_offset'); print('' if r is None else r)" 2>/dev/null)
    next_hash_offset=$(echo "$response" | python3 -c "import sys,json; r=json.load(sys.stdin)['batch'].get('next_hash_offset'); print(0 if r is None else r)" 2>/dev/null)
    next_recover_hash=$(echo "$response" | python3 -c "import sys,json; print(json.load(sys.stdin)['batch'].get('recover_hash') or '')" 2>/dev/null)
    next_recover_claim_id=$(echo "$response" | python3 -c "import sys,json; print(json.load(sys.stdin)['batch'].get('recover_claim_id') or '')" 2>/dev/null)

    if [[ -z "$has_more" ]]; then
        echo "ERROR: Failed to parse response:" >&2
        echo "$response" >&2
        echo "Resume with: OFFSET=${offset} HASH_OFFSET=${hash_offset} RECOVER_HASH=${recover_hash} RECOVER_CLAIM_ID=${recover_claim_id}" >&2
        exit 1
    fi

    total_triggered=$((total_triggered + triggered))
    total_complete=$((total_complete + complete))
    total_errors=$((total_errors + errors))

    echo "  Triggered: $triggered | Already complete: $complete | Errors: $errors"

    if [[ "$has_more" == "False" ]] || [[ -z "$next_offset" ]]; then
        break
    fi

    offset=$next_offset
    hash_offset=$next_hash_offset
    recover_hash=$next_recover_hash
    recover_claim_id=$next_recover_claim_id

    # Small delay between batches to avoid overwhelming the transcoder
    sleep 2
done

echo ""
echo "=== Backfill complete ==="
echo "Total triggered: $total_triggered"
echo "Already complete: $total_complete"
echo "Total errors: $total_errors"
