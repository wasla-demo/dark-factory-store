#!/usr/bin/env bash
# Make main match the settings this repository actually runs under.
#
#   ./scripts/protect-main.sh
#
# The settings below are not a wish list: they are main's live configuration, read
# back on 2026-12-17, written down so a repository rebuilt from this script ends up
# with the same main as the one running today. The script applies them and then
# reads them back, and it fails when the read-back disagrees, because a protection
# script that prints "done" without checking is a script that lies once and is
# trusted forever after.
#
# What main requires, and why each line is there:
#   * a pull request, with 0 required approvals: most days there is one person
#     available, and GitHub never lets an author approve their own work, so any
#     number above zero blocks every change forever;
#   * a review from a code owner: this is the rule that gives CODEOWNERS its teeth,
#     and the reason a second account exists;
#   * stale approvals dismissed on push, and the conversation resolved;
#   * the ten checks the two workflows report, and a branch that is up to date
#     before it merges;
#   * admins included, no force push, no deletion of the branch.
#
# Public repos can use branch protection on any plan. Private repos on a free plan
# need a ruleset instead; this script falls back to one automatically and then says
# that it cannot read that back with the same call.
set -euo pipefail

OWNER="${OWNER:-$(gh api user --jq .login)}"
STORE_REPO="${STORE_REPO:-dark-factory-store}"
BRANCH="${BRANCH:-main}"

# The checks main requires, by the name each job reports. The names are copied
# from the checks list with their spaces and parentheses intact: a required check
# whose name does not match a job exactly is a check that never reports, and a
# required check that never reports blocks the branch forever.
CONTEXTS_JSON='["gates", "code (semgrep)", "dependencies (trivy)", "image (trivy)", "secrets (gitleaks)", "secrets-verified (trufflehog)", "workflows (zizmor, actionlint)", "pins (expiry)", "policy (pass, warn, block)", "publish findings (SARIF)"]'

protection_body() {
  python3 - "$CONTEXTS_JSON" <<'PY'
import json
import sys

print(json.dumps({
    "required_status_checks": {"strict": True, "contexts": json.loads(sys.argv[1])},
    "enforce_admins": True,
    "required_pull_request_reviews": {
        "required_approving_review_count": 0,
        "dismiss_stale_reviews": True,
        "require_code_owner_reviews": True,
        "require_last_push_approval": False,
    },
    "restrictions": None,
    "allow_force_pushes": False,
    "allow_deletions": False,
    "required_conversation_resolution": True,
    "required_linear_history": False,
    "lock_branch": False,
    "allow_fork_syncing": False,
}, indent=2))
PY
}

ruleset_body() {
  python3 - "$CONTEXTS_JSON" <<'PY'
import json
import sys

print(json.dumps({
    "name": "main needs a green gate",
    "target": "branch",
    "enforcement": "active",
    "conditions": {"ref_name": {"include": ["refs/heads/main"], "exclude": []}},
    "rules": [
        {"type": "deletion"},
        {"type": "non_fast_forward"},
        {"type": "pull_request", "parameters": {
            "required_approving_review_count": 0,
            "dismiss_stale_reviews_on_push": True,
            "require_code_owner_review": True,
            "require_last_push_approval": False,
            "required_review_thread_resolution": True,
        }},
        {"type": "required_status_checks", "parameters": {
            "strict_required_status_checks_policy": True,
            "required_status_checks": [{"context": name} for name in json.loads(sys.argv[1])],
        }},
    ],
}, indent=2))
PY
}

echo "protecting $OWNER/$STORE_REPO@$BRANCH"

if protection_body | gh api -X PUT "repos/$OWNER/$STORE_REPO/branches/$BRANCH/protection" --input - >/dev/null 2>&1; then
  echo "branch protection set: pull request required, code owner review required, ten checks required, admins included"
else
  echo "branch protection API refused (private repo on a free plan?), trying a ruleset"
  ruleset_body | gh api -X POST "repos/$OWNER/$STORE_REPO/rulesets" --input - >/dev/null
  echo "ruleset created: the same ten checks, code owner review, no force push, no deletion"
  echo "a ruleset is not read back by the branch protection endpoint; check it under Settings > Rules"
  exit 0
fi

readback="$(mktemp)"
trap 'rm -f "$readback"' EXIT
gh api "repos/$OWNER/$STORE_REPO/branches/$BRANCH/protection" > "$readback"

echo
echo "read back:"
python3 - "$readback" "$CONTEXTS_JSON" <<'PY'
import json
import pathlib
import sys

data = json.loads(pathlib.Path(sys.argv[1]).read_text())
wanted_contexts = sorted(json.loads(sys.argv[2]))
checks = data.get("required_status_checks") or {}
reviews = data.get("required_pull_request_reviews") or {}
actual = {
    "required checks": sorted(checks.get("contexts") or []),
    "branch up to date before merging": checks.get("strict"),
    "required approvals": reviews.get("required_approving_review_count"),
    "dismiss stale approvals on push": reviews.get("dismiss_stale_reviews"),
    "review from a code owner": reviews.get("require_code_owner_reviews"),
    "approve the last push": reviews.get("require_last_push_approval"),
    "admins included": (data.get("enforce_admins") or {}).get("enabled"),
    "conversation resolved": data.get("required_conversation_resolution"),
    "force push allowed": (data.get("allow_force_pushes") or {}).get("enabled"),
    "deletion allowed": (data.get("allow_deletions") or {}).get("enabled"),
    "linear history required": (data.get("required_linear_history") or {}).get("enabled"),
}
expected = {
    "required checks": wanted_contexts,
    "branch up to date before merging": True,
    "required approvals": 0,
    "dismiss stale approvals on push": True,
    "review from a code owner": True,
    "approve the last push": False,
    "admins included": True,
    "conversation resolved": True,
    "force push allowed": False,
    "deletion allowed": False,
    "linear history required": False,
}
wrong = 0
for name, value in actual.items():
    ok = value == expected[name]
    wrong += 0 if ok else 1
    print(f"  {'ok   ' if ok else 'WRONG'} {name}: {value!r}")
    if not ok:
        print(f"         expected: {expected[name]!r}")
if wrong:
    print()
    print(f"{wrong} setting(s) do not match. The script and main disagree: fix one of them, do not ignore this.")
    sys.exit(1)
print()
print("main matches the script: a pull request, a code owner review, the ten checks, admins included.")
PY
