#!/usr/bin/env bash
# Wire the two repos, the two secrets the workflow needs, and protected main.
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

# 3. the two secrets the workflow needs ---------------------------------------
cat <<'TXT'

Two tokens are involved now, and neither one is for the workflow:

  A) "coding-agent"  - Repository access: only dark-factory-store
                       Permissions: Contents read/write, Pull requests read/write
                       Give this to the coding agent. It cannot see the holdout repo.

  B) "judge"         - Repository access: only dark-factory-store
                       Permissions: Checks read/write
                       This one goes into judge/.env on your server. It can post a
                       verdict and nothing else: no code, no pull requests.

The private suite is not read by GitHub at all any more. The judge holds a
checkout of it on your own machine, so no Actions secret can reach it.

What GitHub does need is the judge's address and the shared secret that signs
the one message between you:

TXT

if [ -z "${JUDGE_HMAC_SECRET:-}" ]; then
  JUDGE_HMAC_SECRET="$(openssl rand -hex 32)"
  echo "generated a fresh HMAC secret (put the same value in judge/.env):"
  echo
  echo "  $JUDGE_HMAC_SECRET"
  echo
fi
read -r -p "Judge webhook URL (e.g. https://judge.example.com/webhook): " JUDGE_WEBHOOK_URL
if [ -z "${JUDGE_WEBHOOK_URL}" ]; then
  echo "no webhook URL given, stopping before the secret step" >&2
  exit 1
fi

printf '%s' "$JUDGE_HMAC_SECRET" | gh secret set JUDGE_HMAC_SECRET --repo "$OWNER/$STORE_REPO"
printf '%s' "$JUDGE_WEBHOOK_URL" | gh secret set JUDGE_WEBHOOK_URL --repo "$OWNER/$STORE_REPO"
echo
gh secret list --repo "$OWNER/$STORE_REPO"

# 4. protect main -------------------------------------------------------------
# The check name has to exist before GitHub accepts it, so run this after the
# judge has posted at least one check.
./scripts/protect-main.sh

echo
echo "Done. Open https://github.com/$OWNER/$STORE_REPO"
echo "Next: judge/README.md, then set JUDGE_HMAC_SECRET in judge/.env to the value above."
