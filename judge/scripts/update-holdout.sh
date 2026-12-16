#!/usr/bin/env bash
# Refresh the private acceptance suite on the judge host.
#
#   JUDGE_HOLDOUT_DIR=/srv/holdout ./judge/scripts/update-holdout.sh
#
# The judge never fetches it itself: the suite is a checkout this script keeps
# current, so the judge's credentials do not need read access to it at all. Put
# this on a timer (see judge/README.md) so the judge never runs last month's
# specification.
set -euo pipefail

HOLDOUT_DIR="${JUDGE_HOLDOUT_DIR:-/srv/holdout}"

if [ ! -d "$HOLDOUT_DIR/.git" ]; then
  echo "no checkout at $HOLDOUT_DIR" >&2
  echo "clone it once: git clone https://github.com/<owner>/dark-factory-holdout.git $HOLDOUT_DIR" >&2
  exit 1
fi

git -C "$HOLDOUT_DIR" fetch --quiet --prune origin
branch="$(git -C "$HOLDOUT_DIR" rev-parse --abbrev-ref HEAD)"
git -C "$HOLDOUT_DIR" reset --quiet --hard "origin/$branch"
echo "holdout at $(git -C "$HOLDOUT_DIR" rev-parse --short HEAD) ($branch)"
