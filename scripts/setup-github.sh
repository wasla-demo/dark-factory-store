#!/usr/bin/env bash
# Wire the two repos, the secret, and protected main.
#
#   cd dark-factory-store
#   ./scripts/setup-github.sh
#
# Needs: gh, authenticated (gh auth login). Never prints a token, never writes one to disk.
set -euo pipefail

OWNER="${OWNER:-$(gh api user --jq .login)}"
STORE_REPO="${STORE_REPO:-dark-factory-store}"
HOLDOUT_REPO="${HOLDOUT_REPO:-dark-factory-holdout}"
HOLDOUT_DIR="${HOLDOUT_DIR:-../dark-factory-holdout}"
VISIBILITY="${VISIBILITY:-public}"

echo "owner:        $OWNER"
echo "store repo:   $OWNER/$STORE_REPO ($VISIBILITY)"
echo "holdout repo: $OWNER/$HOLDOUT_REPO (private)"
echo

# 1. the private judge --------------------------------------------------------
if gh repo view "$OWNER/$HOLDOUT_REPO" >/dev/null 2>&1; then
  echo "holdout repo exists, skipping create"
else
  gh repo create "$OWNER/$HOLDOUT_REPO" --private \
    --description "Private acceptance suite for $STORE_REPO (the judge)" \
    --source "$HOLDOUT_DIR" --remote origin --push
fi

# 2. the repo under judgement -------------------------------------------------
if gh repo view "$OWNER/$STORE_REPO" >/dev/null 2>&1; then
  echo "store repo exists, pushing main"
  git remote get-url origin >/dev/null 2>&1 || \
    git remote add origin "https://github.com/$OWNER/$STORE_REPO.git"
  git push -u origin main
else
  sed -i.bak "s/@OWNER/@${OWNER}/g" CODEOWNERS && rm -f CODEOWNERS.bak
  git add CODEOWNERS && git commit -qm "CODEOWNERS: point at ${OWNER}" || true
  gh repo create "$OWNER/$STORE_REPO" "--$VISIBILITY" \
    --description "A deliberately small store that shows a gate-driven coding loop" \
    --source . --remote origin --push
fi

# 3. the secret the workflow reads the judge with -----------------------------
cat <<'TXT'

Now create two fine-grained tokens at https://github.com/settings/tokens?type=beta

  A) "coding-agent"  - Repository access: only dark-factory-store
                       Permissions: Contents read/write, Pull requests read/write
                       Give this to Claude Code. It cannot see the holdout repo.

  B) "gates-ci"      - Repository access: only dark-factory-holdout
                       Permissions: Contents read-only
                       This one goes in the Actions secret and nowhere else.

TXT
read -r -s -p "Paste the gates-ci token (input hidden), then press enter: " GATES_CI_TOKEN
echo
if [ -z "${GATES_CI_TOKEN}" ]; then
  echo "no token given, stopping before the secret step" >&2
  exit 1
fi
printf '%s' "$GATES_CI_TOKEN" | gh secret set HOLDOUT_TOKEN --repo "$OWNER/$STORE_REPO"
unset GATES_CI_TOKEN

echo
gh secret list --repo "$OWNER/$STORE_REPO"

# 4. protect main -------------------------------------------------------------
./scripts/protect-main.sh

echo
echo "Done. Open https://github.com/$OWNER/$STORE_REPO"
