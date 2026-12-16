"""The pinned rules: verified against their lock, and copied where a container can mount them."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from service.config import Config
from service.rules import RulesError, lock_summary, sync_rules, verify


def test_the_rules_in_this_repository_match_their_lock(config: Config) -> None:
    lock = verify(config.rules_image_dir, config.semgrep_image)
    assert lock["rules"], "the repository must ship at least one rule"
    assert lock["semgrep_image"] == config.semgrep_image


def test_a_rule_edited_after_the_lock_is_refused(config: Config, tmp_path: Path) -> None:
    copy = tmp_path / "rules"
    shutil.copytree(config.rules_image_dir, copy)
    rule = next(path for path in copy.iterdir() if path.suffix == ".yml")
    rule.write_text(rule.read_text("utf-8") + "\n# edited after the lock\n", "utf-8")
    with pytest.raises(RulesError):
        verify(copy, config.semgrep_image)


def test_a_rule_the_lock_does_not_name_is_refused(config: Config, tmp_path: Path) -> None:
    copy = tmp_path / "rules"
    shutil.copytree(config.rules_image_dir, copy)
    (copy / "extra.yml").write_text("rules: []\n", "utf-8")
    with pytest.raises(RulesError):
        verify(copy, config.semgrep_image)


def test_a_different_semgrep_image_than_the_lock_names_is_refused(config: Config) -> None:
    with pytest.raises(RulesError):
        verify(config.rules_image_dir, "semgrep/semgrep@sha256:" + "0" * 64)


def test_a_missing_lock_is_refused(config: Config, tmp_path: Path) -> None:
    copy = tmp_path / "rules"
    shutil.copytree(config.rules_image_dir, copy)
    (copy / "LOCK.json").unlink()
    with pytest.raises(RulesError):
        verify(copy, config.semgrep_image)


def test_the_rules_are_copied_to_the_host_path_the_scan_mounts(
    config: Config, tmp_path: Path
) -> None:
    log = tmp_path / "rules.log"
    destination = sync_rules(config, log)
    assert destination == config.rules_dir
    copied = sorted(path.name for path in destination.iterdir())
    assert "LOCK.json" in copied
    assert any(name.endswith(".yml") for name in copied)
    assert "verified and copied" in log.read_text("utf-8")
    # The copy is verified too: it is what the container reads.
    verify(destination, config.semgrep_image)


def test_the_summary_names_the_rules_and_the_lock(config: Config) -> None:
    summary = lock_summary(config)
    assert summary["semgrep_version"]
    assert summary["rules"]
    assert len(summary["lock_sha256"]) == 64


def test_the_lock_records_a_digest_pinned_image(config: Config) -> None:
    lock = json.loads((Path(config.rules_image_dir) / "LOCK.json").read_text("utf-8"))
    assert "@sha256:" in lock["semgrep_image"]
    assert all(len(entry["sha256"]) == 64 for entry in lock["rules"])
