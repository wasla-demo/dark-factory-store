#!/usr/bin/env bash
# Sign one delivery and POST it to the judge. This is the last step of the
# workflow, and it works by hand:
#
#   JUDGE_WEBHOOK_URL=http://127.0.0.1:8080/webhook JUDGE_HMAC_SECRET=... \
#   REPO=wasla-demo/dark-factory-store SHA=$(git rev-parse HEAD) \
#   IMAGE=ghcr.io/wasla-demo/dark-factory-store:$(git rev-parse HEAD) \
#   ./judge/scripts/notify.sh
#
# The body is signed as bytes, and the same bytes are what gets posted: any
# re-serialisation between signing and sending would invalidate the signature.
set -euo pipefail

: "${JUDGE_WEBHOOK_URL:?JUDGE_WEBHOOK_URL is not set}"
: "${JUDGE_HMAC_SECRET:?JUDGE_HMAC_SECRET is not set}"
: "${REPO:?REPO is not set}"
: "${SHA:?SHA is not set}"
: "${IMAGE:?IMAGE is not set}"

body="$(jq -n \
  --arg repo "$REPO" \
  --arg sha "$SHA" \
  --arg image "$IMAGE" \
  --arg run_id "${RUN_ID:-}" \
  --arg run_url "${RUN_URL:-}" \
  --arg ref "${REF:-}" \
  '{schema_version: 1, repo: $repo, sha: $sha, image: $image,
    run_id: $run_id, run_url: $run_url, ref: $ref}')"

signature="sha256=$(printf '%s' "$body" \
  | openssl dgst -sha256 -hmac "$JUDGE_HMAC_SECRET" -binary \
  | xxd -p -c 256)"

echo "POST $JUDGE_WEBHOOK_URL  sha=$SHA"
curl --fail-with-body --silent --show-error \
  --max-time 30 \
  --retry 5 --retry-delay 5 --retry-connrefused --retry-all-errors \
  --request POST "$JUDGE_WEBHOOK_URL" \
  --header 'content-type: application/json' \
  --header "X-Judge-Signature: $signature" \
  --data-binary "$body"
echo
