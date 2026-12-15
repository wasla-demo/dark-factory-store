#!/usr/bin/env bash
# Recreate the demo: one PR, red on a holdout scenario, then green after the fix.
# The PR is left open. Merging is the human step.
#
#   ./scripts/make-demo-pr.sh
set -euo pipefail

BRANCH="${BRANCH:-feature/cart-quantity}"

git fetch origin main
git checkout -B "$BRANCH" origin/main

echo "== commit 1: the feature, with the regression"
git am demo/patches/0001-*.patch
git push -u origin "$BRANCH" --force-with-lease

gh pr create --base main --head "$BRANCH" \
  --title "Cart: accept an explicit quantity per line item" \
  --body-file demo/pr-body.md

echo "== waiting for the first check (expected: red)"
gh pr checks "$BRANCH" --watch || true

echo
echo "== commit 2: the fix"
git am demo/patches/0002-*.patch
git push

echo "== waiting for the second check (expected: green)"
gh pr checks "$BRANCH" --watch

echo
echo "Open the PR, read the two runs, then merge it yourself:"
gh pr view "$BRANCH" --web
