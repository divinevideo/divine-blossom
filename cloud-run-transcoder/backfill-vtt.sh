#!/bin/bash
# ABOUTME: Backfill VTT transcripts via the admin API endpoint
# ABOUTME: Iterates through all users in batches, triggering transcription for missing VTTs

set -euo pipefail

ADMIN_URL="${ADMIN_URL:-https://media.divine.video}"
BATCH_SIZE="${BATCH_SIZE:-50}"
DELAY="${DELAY:-2}"
MAX_RECOVERY_RETRIES="${MAX_RECOVERY_RETRIES:-3}"
COOKIE="${ADMIN_COOKIE:?Set ADMIN_COOKIE to your admin session cookie}"

offset="${OFFSET:-0}"
hash_offset="${HASH_OFFSET:-0}"
recover_hash="${RECOVER_HASH:-}"
recover_claim_id="${RECOVER_CLAIM_ID:-}"
total_triggered=0
total_complete=0
total_errors=0
stalled_recovery_count=0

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

print_resume_hint() {
    echo "Resume with: ADMIN_URL=$(printf '%q' "$ADMIN_URL") BATCH_SIZE=$(printf '%q' "$BATCH_SIZE") OFFSET=$(printf '%q' "$offset") HASH_OFFSET=$(printf '%q' "$hash_offset") RECOVER_HASH=$(printf '%q' "$recover_hash") RECOVER_CLAIM_ID=$(printf '%q' "$recover_claim_id")" >&2
}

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
for key in ("triggered", "already_complete", "errors"):
    if not is_nonneg_int(results.get(key)):
        raise SystemExit(1)
fields = [
    "True" if has_more else "False",
    "" if next_offset is None else str(next_offset),
    "0" if next_hash_offset is None else str(next_hash_offset),
    rec_hash,
    rec_claim,
    str(results["triggered"]),
    str(results["already_complete"]),
    str(results["errors"]),
]
if any("|" in f or "\n" in f for f in fields):
    raise SystemExit(1)
print("|".join(fields))
'
}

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

    if ! response=$(curl -sS -X POST \
        "$url" \
        -H "Cookie: admin_session=${COOKIE}"); then
        echo "ERROR: Backfill request failed." >&2
        print_resume_hint
        exit 1
    fi

    if ! parsed=$(validate_and_parse_response "$response"); then
        echo "ERROR: Invalid backfill response:" >&2
        echo "$response" >&2
        print_resume_hint
        exit 1
    fi

    IFS='|' read -r has_more next_offset next_hash_offset next_recover_hash next_recover_claim_id triggered complete errors <<< "$parsed"

    total_triggered=$((total_triggered + triggered))
    total_complete=$((total_complete + complete))
    total_errors=$((total_errors + errors))

    echo "  Triggered: $triggered | Already complete: $complete | Errors: $errors"

    if [[ "$has_more" == "False" ]]; then
        break
    fi

    if [[ -n "$next_recover_hash" && "$next_recover_hash" == "$recover_hash" && "$next_recover_claim_id" == "$recover_claim_id" && "$next_offset" == "$offset" && "$next_hash_offset" == "$hash_offset" ]]; then
        stalled_recovery_count=$((stalled_recovery_count + 1))
        if [[ "$stalled_recovery_count" -ge "$MAX_RECOVERY_RETRIES" ]]; then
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

    # Small delay between batches to avoid overwhelming the transcoder
    sleep "$DELAY"
done

echo ""
echo "=== Backfill complete ==="
echo "Total triggered: $total_triggered"
echo "Already complete: $total_complete"
echo "Total errors: $total_errors"
