#!/bin/bash
# Re-verify VTT transcripts across completed blobs via /admin/api/backfill-vtt.
# Uses force_retranscribe=true, which re-admits completed blobs through edge
# verification (preserving valid VTTs already stored in object storage).
# To overwrite an existing bad VTT, use the separately authorized repair
# workflow documented in docs/runbooks/transcript-storage.md.
#
# Usage: ./backfill-vtt-force.sh
#
# To resume from a specific cursor:
#   OFFSET=500 HASH_OFFSET=0 ./backfill-vtt-force.sh

set -euo pipefail

DEFAULT_BACKFILL_VTT_URL="https://separately-robust-roughy.edgecompute.app/admin/api/backfill-vtt"
BACKFILL_VTT_URL="${BACKFILL_VTT_URL:-$DEFAULT_BACKFILL_VTT_URL}"
ALLOW_LOOPBACK_BACKFILL_URL="${ALLOW_LOOPBACK_BACKFILL_URL:-false}"

validate_backfill_url() {
    python3 - "$BACKFILL_VTT_URL" "$ALLOW_LOOPBACK_BACKFILL_URL" <<'PY'
import sys
from urllib import parse

raw_url, allow_loopback = sys.argv[1], sys.argv[2] == "true"
try:
    parsed = parse.urlsplit(raw_url)
    _ = parsed.port
except Exception:
    print("ERROR: BACKFILL_VTT_URL is malformed.", file=sys.stderr)
    raise SystemExit(1)
approved_hosts = {"separately-robust-roughy.edgecompute.app", "media.divine.video"}
loopback_hosts = {"127.0.0.1", "::1", "localhost"}
if parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment:
    print("ERROR: Invalid BACKFILL_VTT_URL (embedded credentials, query, or fragment disallowed).", file=sys.stderr)
    raise SystemExit(1)
if parsed.path != "/admin/api/backfill-vtt":
    print("ERROR: BACKFILL_VTT_URL must target /admin/api/backfill-vtt.", file=sys.stderr)
    raise SystemExit(1)
if parsed.scheme == "https" and parsed.hostname in approved_hosts:
    raise SystemExit(0)
if parsed.scheme == "http" and allow_loopback and parsed.hostname in loopback_hosts:
    raise SystemExit(0)
print("ERROR: Refusing unapproved BACKFILL_VTT_URL host or scheme.", file=sys.stderr)
raise SystemExit(1)
PY
}

validate_backfill_url

# Auth: prefer webhook secret from env, fall back to GCP Secret Manager
if [[ -z "${WEBHOOK_SECRET:-}" ]]; then
    echo "Fetching webhook secret from GCP..."
    WEBHOOK_SECRET=$(gcloud secrets versions access latest --secret=webhook_secret --project=rich-compiler-479518-d2 2>/dev/null || true)
fi

if [[ -z "${WEBHOOK_SECRET:-}" ]]; then
    echo "ERROR: Could not fetch WEBHOOK_SECRET from GCP and none set in environment" >&2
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
for key in ("triggered", "errors"):
    if not is_nonneg_int(results.get(key)):
        raise SystemExit(1)
reset = results.get("reset_from_processing", 0)
if not is_nonneg_int(reset):
    raise SystemExit(1)
fields = [
    "True" if has_more else "False",
    "" if next_offset is None else str(next_offset),
    "0" if next_hash_offset is None else str(next_hash_offset),
    rec_hash,
    rec_claim,
    str(results["triggered"]),
    str(results["errors"]),
    str(reset),
]
if any("|" in f or "\n" in f for f in fields):
    raise SystemExit(1)
print("|".join(fields))
'
}

AUTH="Authorization: Bearer ${WEBHOOK_SECRET}"
OFFSET="${OFFSET:-0}"
HASH_OFFSET="${HASH_OFFSET:-0}"
RECOVER_HASH="${RECOVER_HASH:-}"
RECOVER_CLAIM_ID="${RECOVER_CLAIM_ID:-}"
LIMIT=1
MAX_TRIGGERS="${MAX_TRIGGERS:-10}"
RETRY_DELAY="${RETRY_DELAY:-2}"
TOTAL=0
BATCH=0
CONSECUTIVE_ERRORS=0
STALLED_RECOVERY_COUNT=0
MAX_CONSECUTIVE_ERRORS="${MAX_CONSECUTIVE_ERRORS:-5}"

print_resume_hint() {
    echo "Resume with: BACKFILL_VTT_URL=$(printf '%q' "$BACKFILL_VTT_URL") MAX_TRIGGERS=$(printf '%q' "$MAX_TRIGGERS") OFFSET=$(printf '%q' "$OFFSET") HASH_OFFSET=$(printf '%q' "$HASH_OFFSET") RECOVER_HASH=$(printf '%q' "$RECOVER_HASH") RECOVER_CLAIM_ID=$(printf '%q' "$RECOVER_CLAIM_ID")" >&2
}

echo "Starting VTT force-verify backfill from offset=$OFFSET hash_offset=$HASH_OFFSET"
echo "Using force_retranscribe=true (verifies completed blobs; see docs/runbooks/transcript-storage.md for overwrite repair)"
echo ""

while true; do
    BATCH=$((BATCH + 1))

    REQ_URL="${BACKFILL_VTT_URL}?offset=${OFFSET}&hash_offset=${HASH_OFFSET}&limit=${LIMIT}&max_triggers=${MAX_TRIGGERS}&force_retranscribe=true"
    if [[ -n "$RECOVER_HASH" && -n "$RECOVER_CLAIM_ID" ]]; then
        REQ_URL="${REQ_URL}&recover_hash=${RECOVER_HASH}&recover_claim_id=${RECOVER_CLAIM_ID}"
    fi

    set +e
    RESPONSE=$(curl -s -X POST -H "$AUTH" \
        "$REQ_URL" \
        2>/dev/null)
    CURL_EXIT=$?
    set -e

    if [[ $CURL_EXIT -ne 0 ]] || ! PARSED=$(validate_and_parse_response "$RESPONSE"); then
        CONSECUTIVE_ERRORS=$((CONSECUTIVE_ERRORS + 1))
        if [[ $CONSECUTIVE_ERRORS -ge $MAX_CONSECUTIVE_ERRORS ]]; then
            echo "ERROR: Exhausted $MAX_CONSECUTIVE_ERRORS retries without advancing or dropping continuation state." >&2
            print_resume_hint
            exit 1
        fi
        echo "Error at offset=$OFFSET hash_offset=$HASH_OFFSET (attempt $CONSECUTIVE_ERRORS/$MAX_CONSECUTIVE_ERRORS), retrying..."
        sleep "$RETRY_DELAY"
        continue
    fi

    CONSECUTIVE_ERRORS=0

    IFS='|' read -r HAS_MORE NEXT_OFFSET NEXT_HASH_OFFSET NEXT_RECOVER_HASH NEXT_RECOVER_CLAIM_ID TRIGGERED ERRORS RESET <<< "$PARSED"

    TOTAL=$((TOTAL + TRIGGERED))
    echo "Batch $BATCH (offset=$OFFSET hash_offset=$HASH_OFFSET): triggered=$TRIGGERED reset=$RESET errors=$ERRORS | total=$TOTAL"

    # Stop if no more users
    if [[ "$HAS_MORE" == "False" ]]; then
        echo ""
        echo "=== COMPLETE ==="
        echo "Total transcriptions triggered: $TOTAL"
        echo "Final offset: $OFFSET"
        break
    fi

    if [[ -n "$NEXT_RECOVER_HASH" && "$NEXT_RECOVER_HASH" == "$RECOVER_HASH" && "$NEXT_RECOVER_CLAIM_ID" == "$RECOVER_CLAIM_ID" && "$NEXT_OFFSET" == "$OFFSET" && "$NEXT_HASH_OFFSET" == "$HASH_OFFSET" ]]; then
        STALLED_RECOVERY_COUNT=$((STALLED_RECOVERY_COUNT + 1))
        if [[ $STALLED_RECOVERY_COUNT -ge $MAX_CONSECUTIVE_ERRORS ]]; then
            echo "ERROR: Startup recovery remained inconclusive after $STALLED_RECOVERY_COUNT consecutive attempts." >&2
            print_resume_hint
            exit 1
        fi
    else
        STALLED_RECOVERY_COUNT=0
    fi

    OFFSET="$NEXT_OFFSET"
    HASH_OFFSET="$NEXT_HASH_OFFSET"
    RECOVER_HASH="$NEXT_RECOVER_HASH"
    RECOVER_CLAIM_ID="$NEXT_RECOVER_CLAIM_ID"

    # Rate limit: scale delay based on how many we triggered
    if [[ "$TRIGGERED" -gt 5 ]]; then
        sleep 10
    elif [[ "$TRIGGERED" -gt 0 ]]; then
        sleep 5
    else
        sleep "$RETRY_DELAY"
    fi
done
