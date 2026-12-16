#!/usr/bin/env bash
# Make main require the "external-judge" check and refuse direct pushes.
#
#   ./scripts/protect-main.sh
#
# Public repos can use branch protection on any plan. Private repos on a free plan
# need a ruleset instead; this script falls back to one automatically.
set -euo pipefail

OWNER="${OWNER:-$(gh api user --jq .login)}"
STORE_REPO="${STORE_REPO:-dark-factory-store}"
BRANCH="${BRANCH:-main}"

echo "protecting $OWNER/$STORE_REPO@$BRANCH"

if gh api -X PUT "repos/$OWNER/$STORE_REPO/branches/$BRANCH/protection" --input - >/dev/null 2>&1 <<'JSON'
{
  "required_status_checks": {
    "strict": true,
    "contexts": ["external-judge"]
  },
  "enforce_admins": true,
  "required_pull_request_reviews": {
    "required_approving_review_count": 0,
    "dismiss_stale_reviews": true
  },
  "restrictions": null,
  "allow_force_pushes": false,
  "allow_deletions": false,
  "required_conversation_resolution": true
}
JSON
then
  echo "branch protection set: PR required, 'external-judge' required, no force push, admins included"
else
  echo "branch protection API refused (private repo on a free plan?), trying a ruleset"
  gh api -X POST "repos/$OWNER/$STORE_REPO/rulesets" --input - >/dev/null <<'JSON'
{
  "name": "main needs a green judge",
  "target": "branch",
  "enforcement": "active",
  "conditions": {"ref_name": {"include": ["refs/heads/main"], "exclude": []}},
  "rules": [
    {"type": "deletion"},
    {"type": "non_fast_forward"},
    {"type": "pull_request", "parameters": {
      "required_approving_review_count": 0,
      "dismiss_stale_reviews_on_push": true,
      "require_code_owner_review": false,
      "require_last_push_approval": false,
      "required_review_thread_resolution": true
    }},
    {"type": "required_status_checks", "parameters": {
      "strict_required_status_checks_policy": true,
      "required_status_checks": [{"context": "external-judge"}]
    }}
  ]
}
JSON
  echo "ruleset created"
fi

gh api "repos/$OWNER/$STORE_REPO/branches/$BRANCH" --jq '.protection // "no branch protection object (ruleset only)"' || true
