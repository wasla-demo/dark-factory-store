"""The runner's commands and its verdicts.

Each test drives the real Runner against the fake container CLI and then reads
back both the commands it built and the verdict it reached. The last few prove
the property that matters most: every way of failing ends in a failure.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from service.config import Config
from service.runner import Runner, junit_counts, junit_failing_ids


def calls(tmp_path: Path) -> list[list[str]]:
    log = tmp_path / "runtime.jsonl"
    if not log.exists():
        return []
    return [json.loads(line) for line in log.read_text("utf-8").splitlines() if line.strip()]


def mode(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setenv("FAKE_RUNTIME_MODE", value)


def test_a_good_run_passes(config: Config, delivery, tmp_path: Path) -> None:
    outcome = Runner(config).run(delivery, tmp_path / "report")
    assert outcome.conclusion == "success", outcome.reason
    assert outcome.counts is not None
    assert outcome.counts["passed"] == 7
    assert outcome.failing_scenarios == []
    assert outcome.image_digest.startswith("sha256:")


def test_the_image_is_pulled_by_its_commit_tag(config: Config, delivery, tmp_path: Path) -> None:
    Runner(config).run(delivery, tmp_path / "report")
    pulls = [call for call in calls(tmp_path) if call[0] == "pull"]
    assert pulls == [["pull", f"ghcr.io/{delivery.repo}:{delivery.sha}"]]


def test_the_app_container_runs_under_hard_limits(config: Config, delivery, tmp_path: Path) -> None:
    Runner(config).run(delivery, tmp_path / "report")
    run = next(call for call in calls(tmp_path) if call[0] == "run" and "--detach" in call)
    flags = {
        "--network": "none",
        "--memory": config.memory,
        "--memory-swap": config.memory,
        "--cpus": config.cpus,
        "--pids-limit": str(config.pids_limit),
        "--cap-drop": "ALL",
        "--security-opt": "no-new-privileges",
        "--user": config.run_user,
    }
    for flag, value in flags.items():
        assert flag in run, f"missing {flag}"
        assert run[run.index(flag) + 1] == value, f"{flag} is not {value}"
    assert "--read-only" in run
    assert "--tmpfs" in run
    assert run[-1] == delivery.image
    assert not any(":latest" in arg for arg in run)


def test_the_suite_gets_the_private_suite_read_only(
    config: Config, delivery, tmp_path: Path
) -> None:
    Runner(config).run(delivery, tmp_path / "report")
    suite = next(call for call in calls(tmp_path) if call[0] == "run" and "pytest" in call)
    volumes = [suite[i + 1] for i, arg in enumerate(suite) if arg == "--volume"]
    assert f"{config.holdout_dir}:/holdout:ro" in volumes
    assert any(volume.endswith(":/out:rw") for volume in volumes)
    assert f"container:judge-{delivery.sha[:12]}" in suite
    assert "--junitxml=/out/junit.xml" in suite


def test_the_container_is_always_torn_down(config: Config, delivery, tmp_path: Path) -> None:
    Runner(config).run(delivery, tmp_path / "report")
    assert any(call[0] == "remove" and "--force" in call for call in calls(tmp_path))


def test_a_registry_login_happens_before_the_pull(config: Config, delivery, tmp_path: Path) -> None:
    with_token = Config(**{**config.__dict__, "registry_user": "robot", "registry_token": "t"})
    Runner(with_token).run(delivery, tmp_path / "report")
    order = [call[0] for call in calls(tmp_path) if call[0] in ("login", "pull")]
    assert order == ["login", "pull"]
    login = next(call for call in calls(tmp_path) if call[0] == "login")
    assert login[:5] == ["login", "ghcr.io", "--username", "robot", "--password-stdin"]


def test_a_failed_login_is_a_failure_and_stops_before_the_pull(
    config: Config, delivery, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mode(monkeypatch, "login-fail")
    with_token = Config(**{**config.__dict__, "registry_user": "robot", "registry_token": "t"})
    outcome = Runner(with_token).run(delivery, tmp_path / "report")
    assert outcome.conclusion == "failure"
    assert "could not log in" in outcome.reason
    assert not any(call[0] == "pull" for call in calls(tmp_path))


def test_no_login_when_no_token_is_configured(config: Config, delivery, tmp_path: Path) -> None:
    Runner(config).run(delivery, tmp_path / "report")
    assert not any(call[0] == "login" for call in calls(tmp_path))


def test_a_missing_runtime_is_a_failure_not_a_crash(
    config: Config, delivery, tmp_path: Path
) -> None:
    absent = Config(**{**config.__dict__, "runtime": str(tmp_path / "no-such-runtime")})
    outcome = Runner(absent).run(delivery, tmp_path / "report")
    assert outcome.conclusion == "failure"
    assert "could not pull" in outcome.reason
    assert "the judge itself failed" not in outcome.reason


def test_a_failed_pull_is_a_failure(
    config: Config, delivery, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mode(monkeypatch, "pull-fail")
    outcome = Runner(config).run(delivery, tmp_path / "report")
    assert outcome.conclusion == "failure"
    assert "could not pull" in outcome.reason
    assert not any(call[0] == "run" for call in calls(tmp_path))


def test_an_unhealthy_container_is_a_failure(
    config: Config, delivery, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mode(monkeypatch, "health-fail")
    outcome = Runner(config).run(delivery, tmp_path / "report")
    assert outcome.conclusion == "failure"
    assert "never answered /health" in outcome.reason
    assert not any("pytest" in call for call in calls(tmp_path))


def test_a_failing_scenario_names_only_the_id(
    config: Config, delivery, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mode(monkeypatch, "suite-fail")
    outcome = Runner(config).run(delivery, tmp_path / "report")
    assert outcome.conclusion == "failure"
    assert outcome.failing_scenarios == [
        "tests/test_acceptance.py::test_scenario_0",
        "tests/test_acceptance.py::test_scenario_1",
    ]
    assert all("assertion" not in scenario for scenario in outcome.failing_scenarios)


def test_a_skipped_scenario_is_not_a_pass(
    config: Config, delivery, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mode(monkeypatch, "suite-skip")
    outcome = Runner(config).run(delivery, tmp_path / "report")
    assert outcome.conclusion == "failure"
    assert "skipped" in outcome.reason


def test_no_junit_file_is_a_failure(
    config: Config, delivery, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mode(monkeypatch, "no-junit")
    outcome = Runner(config).run(delivery, tmp_path / "report")
    assert outcome.conclusion == "failure"
    assert "no junit results" in outcome.reason


def test_zero_scenarios_is_a_failure(
    config: Config, delivery, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mode(monkeypatch, "zero-tests")
    outcome = Runner(config).run(delivery, tmp_path / "report")
    assert outcome.conclusion == "failure"
    assert "ran no scenarios" in outcome.reason


def test_a_hanging_suite_is_killed_by_the_wall_clock(
    config: Config, delivery, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mode(monkeypatch, "suite-timeout")
    short = Config(**{**config.__dict__, "timeout_seconds": 2})
    outcome = Runner(short).run(delivery, tmp_path / "report")
    assert outcome.conclusion == "failure"
    suite_step = next(step for step in outcome.steps if step.name == "suite")
    assert suite_step.status == "fail"
    assert suite_step.exit_code == 124


def test_a_missing_holdout_suite_fails_before_the_app_is_started(
    config: Config, delivery, tmp_path: Path
) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    broken = Config(**{**config.__dict__, "holdout_dir": empty})
    outcome = Runner(broken).run(delivery, tmp_path / "report")
    assert outcome.conclusion == "failure"
    assert "private suite is missing" in outcome.reason
    # The scans still run first: they are stages 2 to 4 and the holdout is stage 5.
    assert not any(call[0] == "run" and "--detach" in call for call in calls(tmp_path))
    assert not any("pytest" in call for call in calls(tmp_path))


def test_junit_helpers_ignore_a_missing_file(tmp_path: Path) -> None:
    assert junit_counts(tmp_path / "nope.xml") is None
    assert junit_failing_ids(tmp_path / "nope.xml") == []


def test_reports_are_written_where_the_store_expects_them(
    config: Config, delivery, tmp_path: Path
) -> None:
    report_dir = tmp_path / "report"
    Runner(config).run(delivery, report_dir)
    assert (report_dir / "logs" / "01-pull.log").exists()
    assert (report_dir / "logs" / "05-suite.log").exists()
    assert (report_dir / "suite" / "junit.xml").exists()
    assert os.access(report_dir / "suite", os.W_OK)
