"""The pinned semgrep rules: shipped in the image, locked by hash, copied for the mount.

Reproducibility is the whole point of pinning, so the rules are not fetched from
the semgrep registry at run time. They live in this repository, under
`judge/rules/semgrep`, are baked into the judge image, and are described by
`judge/rules/semgrep/LOCK.json`: one sha256 per rule file plus the semgrep image
the rules were tested against.

At run time the judge does three things before semgrep is allowed to start:

1. verifies every file in the image's rules directory against the lock, and
   refuses a directory that holds a rule the lock does not name;
2. refuses a `JUDGE_SEMGREP_IMAGE` that differs from the one the lock was made
   for, because the rules are only proven against that engine;
3. copies the verified rules to `JUDGE_RULES_DIR` under the data directory, so
   the scan container can mount them from a path that exists on the host.

Any of those failing is a failed stage, not a scan with fewer rules.

`judge/scripts/update-semgrep-rules.sh` is the documented way to change them.
"""

from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path

from .config import Config

LOCK_NAME = "LOCK.json"
RULE_SUFFIXES = (".yml", ".yaml")


class RulesError(RuntimeError):
    """The pinned rules are missing, altered, or not the ones the lock describes."""


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_lock(rules_dir: Path) -> dict:
    lock_path = Path(rules_dir) / LOCK_NAME
    if not lock_path.is_file():
        raise RulesError(f"no {LOCK_NAME} beside the semgrep rules at {rules_dir}")
    try:
        document = json.loads(lock_path.read_text("utf-8"))
    except json.JSONDecodeError as exc:
        raise RulesError(f"{lock_path} is not valid JSON: {exc.msg}") from exc
    if not isinstance(document, dict) or not isinstance(document.get("rules"), list):
        raise RulesError(f"{lock_path} does not describe a list of rules")
    return document


def verify(rules_dir: Path, semgrep_image: str = "") -> dict:
    """Every rule matches its hash, and nothing unlisted is present."""
    rules_dir = Path(rules_dir)
    if not rules_dir.is_dir():
        raise RulesError(f"the pinned semgrep rules are missing at {rules_dir}")
    lock = load_lock(rules_dir)

    listed = {str(entry.get("file")): str(entry.get("sha256")) for entry in lock["rules"]}
    for name, expected in listed.items():
        path = rules_dir / name
        if not path.is_file():
            raise RulesError(f"{name} is named in {LOCK_NAME} but missing from {rules_dir}")
        actual = _sha256(path)
        if actual != expected:
            raise RulesError(
                f"{name} does not match {LOCK_NAME} (expected {expected[:12]}, got {actual[:12]})"
            )

    for path in sorted(rules_dir.iterdir()):
        if path.is_file() and path.suffix in RULE_SUFFIXES and path.name not in listed:
            raise RulesError(f"{path.name} is a rule the lock does not name")

    pinned_image = str(lock.get("semgrep_image") or "")
    if semgrep_image and pinned_image and semgrep_image != pinned_image:
        raise RulesError(
            "JUDGE_SEMGREP_IMAGE is not the image the rules were pinned against "
            f"({semgrep_image} != {pinned_image}); update the rules and the lock together"
        )
    return lock


def sync_rules(config: Config, log_path: Path) -> Path:
    """Verify the image's rules, then copy them where a container can mount them."""
    source = Path(config.rules_image_dir)
    lock = verify(source, config.semgrep_image)

    destination = Path(config.rules_dir)
    destination.mkdir(parents=True, exist_ok=True)
    for path in sorted(source.iterdir()):
        if path.is_file() and (path.suffix in RULE_SUFFIXES or path.name == LOCK_NAME):
            shutil.copyfile(path, destination / path.name)

    # Verify the copy too: the mount reads this directory, not the image's.
    verify(destination, config.semgrep_image)
    names = ", ".join(sorted(entry["file"] for entry in lock["rules"]))
    log_path.write_text(
        f"verified and copied {len(lock['rules'])} rule file(s) to {destination}: {names}\n"
        f"lock version {lock.get('version')}, updated {lock.get('updated_at')}, "
        f"semgrep {lock.get('semgrep_version')}\n",
        "utf-8",
    )
    return destination


def lock_summary(config: Config) -> dict:
    """What the report says about the rules that produced its findings."""
    source = Path(config.rules_image_dir)
    try:
        lock = load_lock(source)
    except RulesError as exc:
        return {"error": str(exc)}
    return {
        "version": lock.get("version"),
        "updated_at": lock.get("updated_at"),
        "semgrep_version": lock.get("semgrep_version"),
        "semgrep_image": lock.get("semgrep_image"),
        "rules": [entry.get("file") for entry in lock["rules"]],
        "lock_sha256": _sha256(source / LOCK_NAME),
    }
