#!/usr/bin/env bash
# Re-pin the semgrep rules after you change them.
#
# The rules are part of this repository, not something the judge downloads. That
# only stays true if every change to them is recorded, so this script rewrites
# LOCK.json from the files on disk and refuses to do it silently: it prints what
# changed, and it validates the rules against the pinned semgrep image when docker
# is available on this machine.
#
#   ./judge/scripts/update-semgrep-rules.sh                 # re-lock what is here
#   ./judge/scripts/update-semgrep-rules.sh --semgrep-image semgrep/semgrep@sha256:...
#
# Then commit the rule files and LOCK.json together. The judge refuses to run a
# scan when a rule file does not match the lock, or when JUDGE_SEMGREP_IMAGE is
# not the image the lock names, so a half-done update fails loudly instead of
# quietly scanning with rules nobody reviewed.
#
# To move to a newer semgrep:
#   1. find the digest of the tag you want:
#        curl -s "https://hub.docker.com/v2/repositories/semgrep/semgrep/tags?page_size=20" \
#          | jq -r '.results[] | "\(.name) \(.digest)"'
#      prefer a "-nonroot" tag: the scan container runs as a non-root user.
#   2. run this script with --semgrep-image <repo>@sha256:<digest>
#   3. set JUDGE_SEMGREP_IMAGE in judge/.env to the same value
#   4. run the judge's own tests: python -m pytest judge/tests -q
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
rules_dir="$here/../rules/semgrep"
image=""

while [ $# -gt 0 ]; do
  case "$1" in
    --semgrep-image) image="$2"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

python3 - "$rules_dir" "$image" <<'PY'
import hashlib, json, sys
from pathlib import Path

rules_dir = Path(sys.argv[1]).resolve()
image_override = sys.argv[2].strip()
lock_path = rules_dir / "LOCK.json"
lock = json.loads(lock_path.read_text()) if lock_path.exists() else {}

files = sorted(p for p in rules_dir.iterdir() if p.suffix in (".yml", ".yaml"))
if not files:
    sys.exit(f"no rule files in {rules_dir}")

before = {entry["file"]: entry["sha256"] for entry in lock.get("rules", [])}
entries = []
for path in files:
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    entries.append({"file": path.name, "sha256": digest})
    state = "unchanged" if before.get(path.name) == digest else ("changed" if path.name in before else "new")
    print(f"{state:9} {path.name} {digest[:12]}")

for name in sorted(set(before) - {entry["file"] for entry in entries}):
    print(f"removed   {name}")

document = {
    "version": int(lock.get("version") or 0) + 1,
    "updated_at": __import__("time").strftime("%Y-%m-%d"),
    "semgrep_version": lock.get("semgrep_version", ""),
    "semgrep_image": image_override or lock.get("semgrep_image", ""),
    "upstream": "authored in this repository; no registry rules are fetched at run time",
    "rules": entries,
}
if not document["semgrep_image"]:
    sys.exit("no semgrep image in LOCK.json and none passed with --semgrep-image")
lock_path.write_text(json.dumps(document, indent=2) + "\n")
print(f"\nwrote {lock_path} (version {document['version']}, image {document['semgrep_image']})")
PY

if command -v docker >/dev/null 2>&1; then
  image="$(python3 -c "import json,sys;print(json.load(open('$rules_dir/LOCK.json'))['semgrep_image'])")"
  echo "validating the rules against $image"
  docker run --rm --network none -v "$rules_dir:/rules:ro" "$image" \
    semgrep scan --config=/rules --validate --metrics=off --disable-version-check
else
  echo "docker is not on this machine: the rules were re-locked but not validated." >&2
  echo "Validate before you deploy: docker run --rm -v $rules_dir:/rules:ro <image> semgrep scan --config=/rules --validate" >&2
fi
