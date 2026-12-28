#!/bin/bash
# ABOUTME: Backfill missing transcript VTTs through the Blossom admin API
# ABOUTME: Supports recent-scope dry runs and bounded enqueueing with pacing

set -euo pipefail

ADMIN_URL="${ADMIN_URL:-https://media.divine.video}"
SCOPE="${SCOPE:-recent}"
OFFSET=0
HASH_OFFSET=0
RECOVER_HASH=""
RECOVER_CLAIM_ID=""
LIMIT=50
MAX_TRIGGERS="${MAX_TRIGGERS:-10}"
MAX_RECOVERY_RETRIES="${MAX_RECOVERY_RETRIES:-3}"
SLEEP_SECONDS="${SLEEP_SECONDS:-2}"
DRY_RUN=false
RESET_PROCESSING=false
FORCE_RETRANSCRIBE=false

usage() {
    cat <<'EOF'
Usage: backfill_missing_transcripts.sh [options]

Options:
  --dry-run               List candidate hashes without enqueueing transcription
  --limit N               Batch size per request (default: 50)
  --offset N              Starting offset within the selected scope (default: 0)
  --hash-offset N         Starting intra-user hash offset for --scope users (default: 0)
  --recover-hash SHA256   Pending compensation hash from a prior interrupted batch
  --recover-claim-id ID   Pending compensation claim ID paired with --recover-hash
  --scope recent|users    Enumerate the recent index or the full user index (default: recent)
  --max-triggers N        Max enqueue operations per API request (default: 10)
  --sleep N               Delay in seconds between batches (default: 2)
  --reset-processing      Requeue blobs stuck in processing
  --force-retranscribe    Requeue blobs currently marked complete
  --admin-url URL         Blossom base URL (default: $ADMIN_URL)
  -h, --help              Show this help text

Authentication:
  Set either ADMIN_BEARER_TOKEN or ADMIN_COOKIE.
  ADMIN_COOKIE should be the value of the admin_session cookie from /admin.

Examples:
  ADMIN_BEARER_TOKEN=... bash scripts/backfill_missing_transcripts.sh --dry-run --limit 20
  ADMIN_BEARER_TOKEN=... bash scripts/backfill_missing_transcripts.sh --limit 200 --sleep 2
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dry-run)
            DRY_RUN=true
            shift
            ;;
        --limit)
            LIMIT="${2:?missing value for --limit}"
            shift 2
            ;;
        --offset)
            OFFSET="${2:?missing value for --offset}"
            shift 2
            ;;
        --hash-offset)
            HASH_OFFSET="${2:?missing value for --hash-offset}"
            shift 2
            ;;
        --recover-hash)
            RECOVER_HASH="${2:?missing value for --recover-hash}"
            shift 2
            ;;
        --recover-claim-id)
            RECOVER_CLAIM_ID="${2:?missing value for --recover-claim-id}"
            shift 2
            ;;
        --scope)
            SCOPE="${2:?missing value for --scope}"
            shift 2
            ;;
        --max-triggers)
            MAX_TRIGGERS="${2:?missing value for --max-triggers}"
            shift 2
            ;;
        --sleep)
            SLEEP_SECONDS="${2:?missing value for --sleep}"
            shift 2
            ;;
        --reset-processing)
            RESET_PROCESSING=true
            shift
            ;;
        --force-retranscribe)
            FORCE_RETRANSCRIBE=true
            shift
            ;;
        --admin-url)
            ADMIN_URL="${2:?missing value for --admin-url}"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

if [[ -z "${ADMIN_BEARER_TOKEN:-}" && -z "${ADMIN_COOKIE:-}" ]]; then
    echo "Set ADMIN_BEARER_TOKEN or ADMIN_COOKIE before running this script." >&2
    exit 1
fi

if [[ "$SCOPE" != "recent" && "$SCOPE" != "users" ]]; then
    echo "--scope must be 'recent' or 'users'." >&2
    exit 1
fi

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

request_backfill() {
    local offset="$1"
    local hash_offset="$2"
    local recover_hash="${3:-}"
    local recover_claim_id="${4:-}"
    local url="${ADMIN_URL}/admin/api/backfill-vtt?offset=${offset}&hash_offset=${hash_offset}&limit=${LIMIT}&scope=${SCOPE}&dry_run=${DRY_RUN}&max_triggers=${MAX_TRIGGERS}&reset_processing=${RESET_PROCESSING}&force_retranscribe=${FORCE_RETRANSCRIBE}"
    if [[ -n "$recover_hash" && -n "$recover_claim_id" ]]; then
        url+="&recover_hash=${recover_hash}&recover_claim_id=${recover_claim_id}"
    fi
    local curl_args=(
        -sS
        -X POST
        "$url"
    )

    if [[ -n "${ADMIN_BEARER_TOKEN:-}" ]]; then
        curl_args+=(-H "Authorization: Bearer ${ADMIN_BEARER_TOKEN}")
    else
        curl_args+=(-H "Cookie: admin_session=${ADMIN_COOKIE}")
    fi

    curl "${curl_args[@]}"
}

validate_and_parse_response() {
    local json="$1"
    printf '%s' "$json" | python3 -c '
import json
import sys

def is_nonneg_int(v):
    return isinstance(v, int) and not isinstance(v, bool) and v >= 0

try:
    data = json.load(sys.stdin)
except Exception as exc:
    print(f"invalid JSON: {exc}", file=sys.stderr)
    raise SystemExit(1)

if not isinstance(data, dict) or data.get("success") is not True:
    print("response missing success=true", file=sys.stderr)
    raise SystemExit(1)
batch = data.get("batch")
results = data.get("results")
if not isinstance(batch, dict) or not isinstance(results, dict):
    print("response missing batch or results object", file=sys.stderr)
    raise SystemExit(1)
has_more = batch.get("has_more")
if not isinstance(has_more, bool):
    print("batch.has_more must be boolean", file=sys.stderr)
    raise SystemExit(1)
next_offset = batch.get("next_offset")
if has_more and not is_nonneg_int(next_offset):
    print("batch.next_offset must be a non-negative integer when has_more=true", file=sys.stderr)
    raise SystemExit(1)
if next_offset is not None and not is_nonneg_int(next_offset):
    print("batch.next_offset must be null or non-negative integer", file=sys.stderr)
    raise SystemExit(1)
next_hash_offset = batch.get("next_hash_offset")
if next_hash_offset is not None and not is_nonneg_int(next_hash_offset):
    print("batch.next_hash_offset must be null or non-negative integer", file=sys.stderr)
    raise SystemExit(1)
recover_hash = batch.get("recover_hash") or ""
recover_claim_id = batch.get("recover_claim_id") or ""
if not isinstance(recover_hash, str) or not isinstance(recover_claim_id, str):
    print("recovery fields must be strings or null", file=sys.stderr)
    raise SystemExit(1)
if bool(recover_hash) != bool(recover_claim_id):
    print("incomplete recovery continuation pair", file=sys.stderr)
    raise SystemExit(1)
for key in ("triggered", "already_processing", "already_complete", "errors"):
    if not is_nonneg_int(results.get(key)):
        print(f"results.{key} must be a non-negative integer", file=sys.stderr)
        raise SystemExit(1)
cooling_down = results.get("cooling_down", 0)
processed_hashes = batch.get("processed_hashes", 0)
if not is_nonneg_int(cooling_down) or not is_nonneg_int(processed_hashes):
    print("cooling_down/processed_hashes must be non-negative integers", file=sys.stderr)
    raise SystemExit(1)

fields = [
    "True" if has_more else "False",
    "" if next_offset is None else str(next_offset),
    "0" if next_hash_offset is None else str(next_hash_offset),
    recover_hash,
    recover_claim_id,
    str(processed_hashes),
    str(results["triggered"]),
    str(results["already_processing"]),
    str(results["already_complete"]),
    str(cooling_down),
    str(results["errors"]),
]
if any("|" in f or "\n" in f for f in fields):
    print("unexpected delimiter in parsed response", file=sys.stderr)
    raise SystemExit(1)
print("|".join(fields))
'
}

print_resume_hint() {
    local args=(
        --admin-url "$ADMIN_URL"
        --scope "$SCOPE"
        --limit "$LIMIT"
        --max-triggers "$MAX_TRIGGERS"
        --sleep "$SLEEP_SECONDS"
        --offset "$OFFSET"
        --hash-offset "$HASH_OFFSET"
    )
    if [[ "$DRY_RUN" == "true" ]]; then
        args+=(--dry-run)
    fi
    if [[ "$RESET_PROCESSING" == "true" ]]; then
        args+=(--reset-processing)
    fi
    if [[ "$FORCE_RETRANSCRIBE" == "true" ]]; then
        args+=(--force-retranscribe)
    fi
    if [[ -n "$RECOVER_HASH" && -n "$RECOVER_CLAIM_ID" ]]; then
        args+=(--recover-hash "$RECOVER_HASH" --recover-claim-id "$RECOVER_CLAIM_ID")
    fi
    local escaped=""
    local arg
    for arg in "${args[@]}"; do
        escaped+=" $(printf '%q' "$arg")"
    done
    echo "Resume with:${escaped}" >&2
}

print_candidates() {
    local json="$1"
    printf '%s' "$json" | python3 -c '
import json
import sys

data = json.load(sys.stdin)
candidates = data.get("results", {}).get("candidates", [])
if not candidates:
    print("  (no eligible hashes in this batch)")
    raise SystemExit(0)

for candidate in candidates:
    status = candidate.get("transcript_status") or "missing"
    retry_after = candidate.get("cooldown_remaining_secs")
    suffix = f" cooldown={retry_after}s" if retry_after is not None else ""
    print(
        f"  {candidate['sha256']} uploaded={candidate.get('uploaded')} "
        f"owner={candidate.get('owner')} status={status}{suffix}"
    )
'
}

total_triggered=0
total_duplicates=0
total_complete=0
total_cooling_down=0
total_errors=0
stalled_recovery_count=0

echo "=== Transcript backfill ==="
echo "Server: $ADMIN_URL"
echo "Scope: $SCOPE"
echo "Batch size: $LIMIT"
echo "Dry run: $DRY_RUN"
echo ""

while true; do
    if [[ "$SCOPE" == "users" ]]; then
        echo "[$(date '+%H:%M:%S')] Processing scope=$SCOPE offset=$OFFSET hash_offset=$HASH_OFFSET..."
    else
        echo "[$(date '+%H:%M:%S')] Processing scope=$SCOPE offset=$OFFSET..."
    fi
    if ! response="$(request_backfill "$OFFSET" "$HASH_OFFSET" "$RECOVER_HASH" "$RECOVER_CLAIM_ID")"; then
        echo "ERROR: Backfill request failed." >&2
        print_resume_hint
        exit 1
    fi

    if ! parsed="$(validate_and_parse_response "$response")"; then
        echo "ERROR: Invalid backfill response: $response" >&2
        print_resume_hint
        exit 1
    fi

    IFS='|' read -r has_more next_offset next_hash_offset next_recover_hash next_recover_claim_id processed_hashes triggered already_processing already_complete cooling_down errors <<< "$parsed"

    total_triggered=$((total_triggered + triggered))
    total_duplicates=$((total_duplicates + already_processing))
    total_complete=$((total_complete + already_complete))
    total_cooling_down=$((total_cooling_down + cooling_down))
    total_errors=$((total_errors + errors))

    echo "  Processed hashes: $processed_hashes"
    echo "  Triggered: $triggered | In progress: $already_processing | Already complete: $already_complete | Cooling down: $cooling_down | Errors: $errors"

    if [[ "$DRY_RUN" == "true" ]]; then
        echo "  Candidates:"
        print_candidates "$response"
    fi

    if [[ "$has_more" == "False" || "$DRY_RUN" == "true" ]]; then
        break
    fi

    if [[ -n "$next_recover_hash" && "$next_recover_hash" == "$RECOVER_HASH" && "$next_recover_claim_id" == "$RECOVER_CLAIM_ID" && "$next_offset" == "$OFFSET" && "$next_hash_offset" == "$HASH_OFFSET" ]]; then
        stalled_recovery_count=$((stalled_recovery_count + 1))
        if [[ "$stalled_recovery_count" -ge "$MAX_RECOVERY_RETRIES" ]]; then
            echo "ERROR: Startup recovery remained inconclusive after ${stalled_recovery_count} consecutive attempts." >&2
            print_resume_hint
            exit 1
        fi
    else
        stalled_recovery_count=0
    fi

    OFFSET="$next_offset"
    HASH_OFFSET="$next_hash_offset"
    RECOVER_HASH="$next_recover_hash"
    RECOVER_CLAIM_ID="$next_recover_claim_id"
    sleep "$SLEEP_SECONDS"
done

echo ""
echo "=== Summary ==="
echo "Triggered: $total_triggered"
echo "Duplicates/in progress: $total_duplicates"
echo "Already complete: $total_complete"
echo "Cooling down: $total_cooling_down"
echo "Errors: $total_errors"
