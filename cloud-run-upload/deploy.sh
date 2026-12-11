#!/bin/bash
# ABOUTME: Deploy blossom-upload-rust to Cloud Run from source with the live production runtime settings
# ABOUTME: Includes the transcoder wiring used by Fastly and binds the Sentry secret for worker-side reporting

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

PROJECT_ID="${PROJECT_ID:-$(gcloud config get-value project)}"
REGION="${REGION:-us-central1}"
SERVICE_NAME="${SERVICE_NAME:-blossom-upload-rust}"
SERVICE_ACCOUNT="${SERVICE_ACCOUNT:-149672065768-compute@developer.gserviceaccount.com}"
GCS_BUCKET="${GCS_BUCKET:-divine-blossom-media}"

PRODUCTION_PROJECT_ID="rich-compiler-479518-d2"
PRODUCTION_SERVICE_NAME="blossom-upload-rust"
PRODUCTION_GCS_BUCKET="divine-blossom-media"
if [ "${PROJECT_ID}" = "${PRODUCTION_PROJECT_ID}" ] && \
  [ "${SERVICE_NAME}" = "${PRODUCTION_SERVICE_NAME}" ] && \
  [ "${GCS_BUCKET}" != "${PRODUCTION_GCS_BUCKET}" ]; then
  echo "Refusing production deploy: GCS_BUCKET must be ${PRODUCTION_GCS_BUCKET} for ${PRODUCTION_SERVICE_NAME} in ${PRODUCTION_PROJECT_ID}." >&2
  echo "Unset the exported GCS_BUCKET and retry." >&2
  exit 1
fi

CDN_BASE_URL="${CDN_BASE_URL:-https://media.divine.video}"
SENTRY_ENVIRONMENT="${SENTRY_ENVIRONMENT:-production}"
SENTRY_SECRET="${SENTRY_SECRET:-sentry_dsn}"
WEBHOOK_SECRET="${WEBHOOK_SECRET:-webhook_secret}"

# --- Autoscaling -----------------------------------------------------------
#
# This service handles both streaming uploads and CPU-bound on-demand ffmpeg
# thumbnail extraction (bounded per instance by MAX_CONCURRENT_THUMBNAIL_EXTRACTIONS).
# Keeping per-instance concurrency at 16 with 2 vCPU / 1 GiB ensures Cloud Run
# scales out promptly under cold-cache thumbnail bursts instead of queuing 80
# requests behind a single instance's extraction semaphore.
CONCURRENCY="${CONCURRENCY:-16}"
MAX_INSTANCES="${MAX_INSTANCES:-100}"

# Keep one warm instance so synchronous PUT /upload and on-demand thumbnail
# requests avoid 15s cold-start stalls.
MIN_INSTANCES="${MIN_INSTANCES:-1}"

# Production CI inherits derivative routes and the legacy queue bindings.
# Explicit operator values still update those settings, including an empty value.
if [ "${PROJECT_ID}" != "${PRODUCTION_PROJECT_ID}" ] ||
   [ "${SERVICE_NAME}" != "${PRODUCTION_SERVICE_NAME}" ]; then
  TRANSCODER_URL="${TRANSCODER_URL:-https://divine-transcoder-149672065768.us-central1.run.app}"
  TRANSCRIBER_URL="${TRANSCRIBER_URL:-${TRANSCODER_URL}}"
fi
UPLOAD_ENV_VARS="GCS_BUCKET=${GCS_BUCKET},CDN_BASE_URL=${CDN_BASE_URL},SENTRY_ENVIRONMENT=${SENTRY_ENVIRONMENT}"
REPO_ROOT=""
HEAD_SHA=""
if [ -n "${UPLOAD_TREE_SHA:-}" ]; then
  if [[ ! "${UPLOAD_TREE_SHA}" =~ ^[0-9a-f]{32}$ ]]; then
    echo "Refusing deploy: invalid UPLOAD_TREE_SHA '${UPLOAD_TREE_SHA}' (expected 32 lowercase hex chars)." >&2
    exit 1
  fi
  REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
  if ! git -C "${REPO_ROOT}" rev-parse --verify HEAD >/dev/null 2>&1 || \
     ! git -C "${REPO_ROOT}" diff --quiet HEAD -- cloud-run-upload blossom-core || \
     [ -n "$(git -C "${REPO_ROOT}" ls-files --others --exclude-standard -- cloud-run-upload blossom-core)" ]; then
    echo "Refusing deploy: UPLOAD_TREE_SHA requires a clean Git checkout of cloud-run-upload and blossom-core. Unset UPLOAD_TREE_SHA for manual/dirty deploys." >&2
    exit 1
  fi
  HEAD_SHA="$(git -C "${REPO_ROOT}" rev-parse HEAD)"
  COMPUTED_TREE_SHA="$(cd "${REPO_ROOT}" && python3 "${REPO_ROOT}/scripts/check_deploy_ref.py" tree-hash --sha "${HEAD_SHA}" --paths cloud-run-upload blossom-core)"
  if [ "${UPLOAD_TREE_SHA}" != "${COMPUTED_TREE_SHA}" ]; then
    echo "Refusing deploy: UPLOAD_TREE_SHA (${UPLOAD_TREE_SHA}) does not match HEAD tree hash (${COMPUTED_TREE_SHA}). Unset UPLOAD_TREE_SHA for manual deploys." >&2
    exit 1
  fi
  UPLOAD_ENV_VARS+=",UPLOAD_TREE_SHA=${UPLOAD_TREE_SHA}"
else
  # Explicitly clear inherited revision provenance on manual/unpinned deploys so
  # CI reconciliation never mistakes a manual build for a CI-verified tree hash.
  UPLOAD_ENV_VARS+=",UPLOAD_TREE_SHA="
fi
for binding in TRANSCODER_URL TRANSCRIBER_URL TRANSCODE_QUEUE TRANSCODE_QUEUE_INVOKER_SA; do
  if [ "${!binding+present}" = present ]; then
    UPLOAD_ENV_VARS+=",${binding}=${!binding}"
  fi
done

PRESERVE_IAM_POLICY="${PRESERVE_IAM_POLICY:-false}"
case "${PRESERVE_IAM_POLICY}" in
  true|false) ;;
  *)
    echo "Refusing deploy: invalid PRESERVE_IAM_POLICY '${PRESERVE_IAM_POLICY}' (expected 'true' or 'false')." >&2
    exit 1
    ;;
esac

BUILD_CONTEXT="$(mktemp -d)"
ARCHIVE_ROOT=""
cleanup() {
  rm -rf "${BUILD_CONTEXT}" "${ARCHIVE_ROOT}"
}
trap cleanup EXIT
if [ -n "${UPLOAD_TREE_SHA:-}" ]; then
  # Stage marked builds directly from the verified Git commit tree so local
  # assume-unchanged edits or gitignored files cannot diverge from UPLOAD_TREE_SHA.
  ARCHIVE_ROOT="$(mktemp -d)"
  git -C "${REPO_ROOT}" archive "${HEAD_SHA}" -- cloud-run-upload blossom-core | tar -x -C "${ARCHIVE_ROOT}"
  bash "${ARCHIVE_ROOT}/cloud-run-upload/prepare-build-context.sh" "${BUILD_CONTEXT}"
else
  bash "${SCRIPT_DIR}/prepare-build-context.sh" "${BUILD_CONTEXT}"
fi
printf '%s\n' "${UPLOAD_TREE_SHA:-}" > "${BUILD_CONTEXT}/upload-tree-sha.txt"

DEPLOY_ARGS=(
  --project "${PROJECT_ID}"
  --region "${REGION}"
  --source "${BUILD_CONTEXT}"
  --service-account "${SERVICE_ACCOUNT}"
  --cpu 2
  --memory 1Gi
  --concurrency "${CONCURRENCY}"
  --timeout 300
  --max-instances "${MAX_INSTANCES}"
  --min-instances "${MIN_INSTANCES}"
  --update-env-vars "${UPLOAD_ENV_VARS}"
  --update-secrets "SENTRY_DSN=${SENTRY_SECRET}:latest,WEBHOOK_SECRET=${WEBHOOK_SECRET}:latest"
)
if [ "${PRESERVE_IAM_POLICY}" = "true" ]; then
  # Automated CI reconciliation preserves the service's existing IAM invoker
  # policy instead of re-enabling public invocation after an operator revoked it.
  DEPLOY_ARGS+=(--quiet)
else
  DEPLOY_ARGS+=(--allow-unauthenticated)
fi

echo "Deploying ${SERVICE_NAME} from source..."
gcloud run deploy "${SERVICE_NAME}" "${DEPLOY_ARGS[@]}"

echo "Done! Service URL:"
gcloud run services describe "${SERVICE_NAME}" \
  --project "${PROJECT_ID}" \
  --region "${REGION}" \
  --format='value(status.url)'
