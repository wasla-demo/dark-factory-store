"""The order, the gate, and what happens when an engine cannot do its job.

These are the tests that stand in for a live run: no docker on this machine, so the
container runtime is the fake one the judge already used, and everything else is
real - real git fetch of a real commit, real arguments built by the real Runner,
real reports parsed by the real parsers.

The property under test is the one the old gate got wrong: nothing here may reach
"passed" because a check could not run, and the holdout may not start until the
three scans have passed.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from service import checks
from service.config import Config
from service.payload import Delivery
from service.report import write_report
from service.runner import STAGE_ORDER, Runner, StageOrderError
from service.scanners import gitleaks_plan


def calls(tmp_path: Path) -> list[list[str]]:
    log = tmp_path / "runtime.jsonl"
    if not log.exists():
        return []
    return [json.loads(line) for line in log.read_text("utf-8").splitlines() if line.strip()]


def mode(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setenv("FAKE_RUNTIME_MODE", value)


def engines_run(tmp_path: Path) -> list[str]:
    """The order the container commands ran in, as an engine-level sequence."""
    sequence: list[str] = []
    for call in calls(tmp_path):
        if call[0] == "pull":
            sequence.append("pull")
        elif call[0] == "save":
            sequence.append("save")
        elif call[0] == "run":
            joined = " ".join(call)
            if "gitleaks" in joined:
                sequence.append("gitleaks")
            elif "semgrep" in joined:
                sequence.append("semgrep")
            elif "trivy" in joined and "--download-db-only" in call:
                sequence.append("trivy-db")
            elif "trivy" in joined:
                sequence.append("trivy")
            elif "--detach" in call:
                sequence.append("app")
            elif "pytest" in call:
                sequence.append("holdout")
            elif "python" in call and "-c" in call:
                sequence.append("health")
    return sequence


def test_the_whole_chain_runs_in_the_order_he_specified(
    config: Config, delivery: Delivery, tmp_path: Path
) -> None:
    outcome = Runner(config).run(delivery, tmp_path / "report")
    assert outcome.conclusion == "success", outcome.reason
    assert outcome.stage_order == list(STAGE_ORDER)
    # pull -> secrets -> code -> image -> holdout, with the image export before
    # trivy reads it and the database fetched before that.
    assert engines_run(tmp_path) == [
        "pull",
        "gitleaks",
        "semgrep",
        "save",
        "trivy-db",
        "trivy",
        "app",
        "health",
        "holdout",
    ]


def test_a_secret_stops_the_run_before_anything_else(
    config: Config, delivery: Delivery, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mode(monkeypatch, "secret")
    outcome = Runner(config).run(delivery, tmp_path / "report")
    assert outcome.conclusion == "failure"
    assert "secret finding" in outcome.reason
    assert outcome.stage_order == ["pull", "inspect", "source", "secrets"]
    assert engines_run(tmp_path) == ["pull", "gitleaks"]
    assert outcome.findings and outcome.findings[0].engine == "gitleaks"
    assert outcome.findings[0].id


def test_a_code_finding_stops_before_the_image_scan_and_the_holdout(
    config: Config, delivery: Delivery, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mode(monkeypatch, "code-finding")
    outcome = Runner(config).run(delivery, tmp_path / "report")
    assert outcome.conclusion == "failure"
    assert outcome.stage_order == ["pull", "inspect", "source", "secrets", "code"]
    assert engines_run(tmp_path) == ["pull", "gitleaks", "semgrep"]
    assert [finding.engine for finding in outcome.findings] == ["semgrep"]


def test_a_vulnerable_image_stops_before_the_holdout(
    config: Config, delivery: Delivery, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mode(monkeypatch, "cve")
    outcome = Runner(config).run(delivery, tmp_path / "report")
    assert outcome.conclusion == "failure"
    assert outcome.stage_order == ["pull", "inspect", "source", "secrets", "code", "image"]
    assert "holdout" not in engines_run(tmp_path)
    assert [finding.rule for finding in outcome.findings] == ["CVE-2024-1234"]


def test_an_info_rule_is_reported_and_does_not_stop_the_run(
    config: Config, delivery: Delivery, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mode(monkeypatch, "code-info")
    outcome = Runner(config).run(delivery, tmp_path / "report")
    assert outcome.conclusion == "success", outcome.reason
    assert [finding.severity for finding in outcome.findings] == ["info"]
    assert outcome.finding_counts["total"] == 1


def test_the_first_blocking_engine_ends_the_run_so_later_engines_do_not_duplicate_it(
    config: Config, delivery: Delivery, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With this order, a secret stops the run at gitleaks, so semgrep never sees it.

    Cross-engine dedup is therefore a property of the report layer, proven in
    test_findings.py: it applies when two engines do report the same rule at the
    same place, which today needs a non-blocking finding from an earlier engine.
    """
    mode(monkeypatch, "duplicate-finding")
    outcome = Runner(config).run(delivery, tmp_path / "report")
    assert outcome.conclusion == "failure"
    assert engines_run(tmp_path) == ["pull", "gitleaks"]
    assert len(outcome.findings) == 1
    assert outcome.findings[0].engine == "gitleaks"


# -- fail closed -------------------------------------------------------------


@pytest.mark.parametrize(
    ("runtime_mode", "expected"),
    [
        ("scan-error", "could not run"),
        ("scan-no-report", "no usable report"),
        ("scan-bad-json", "no usable report"),
        ("db-fail", "vulnerability database could not be refreshed"),
        ("save-fail", "could not export the image"),
    ],
)
def test_a_scan_that_cannot_run_is_a_failure_and_never_reaches_the_holdout(
    config: Config,
    delivery: Delivery,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    runtime_mode: str,
    expected: str,
) -> None:
    mode(monkeypatch, runtime_mode)
    outcome = Runner(config).run(delivery, tmp_path / "report")
    assert outcome.conclusion == "failure", "a scan that could not run must never pass"
    assert expected in outcome.reason
    assert "holdout" not in engines_run(tmp_path)
    assert not any(call[0] == "run" and "--detach" in call for call in calls(tmp_path))


def test_a_hanging_scan_is_killed_by_the_wall_clock(
    config: Config, delivery: Delivery, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mode(monkeypatch, "scan-timeout")
    short = Config(**{**config.__dict__, "scanner_timeout_seconds": 2})
    outcome = Runner(short).run(delivery, tmp_path / "report")
    assert outcome.conclusion == "failure"
    step = next(step for step in outcome.steps if step.name == "secrets")
    assert step.exit_code == 124
    assert "holdout" not in engines_run(tmp_path)


def test_a_commit_that_cannot_be_fetched_fails_before_any_scan(
    config: Config, delivery: Delivery, tmp_path: Path
) -> None:
    missing = Delivery(
        repo=delivery.repo,
        sha="0" * 40,
        image=f"ghcr.io/{delivery.repo}:{'0' * 40}",
        run_id="",
        run_url="",
        ref="",
        body_sha256="",
    )
    outcome = Runner(config).run(missing, tmp_path / "report")
    assert outcome.conclusion == "failure"
    assert "could not be fetched" in outcome.reason
    assert outcome.stage_order == ["pull", "inspect", "source"]
    assert engines_run(tmp_path) == ["pull"]


def test_rules_that_do_not_match_their_lock_stop_the_run(
    config: Config, delivery: Delivery, tmp_path: Path
) -> None:
    tampered = tmp_path / "tampered-rules"
    shutil.copytree(config.rules_image_dir, tampered)
    rule = next(path for path in tampered.iterdir() if path.suffix == ".yml")
    rule.write_text(rule.read_text("utf-8") + "\n# a rule nobody reviewed\n", "utf-8")
    broken = Config(**{**config.__dict__, "rules_image_dir": tampered})
    outcome = Runner(broken).run(delivery, tmp_path / "report")
    assert outcome.conclusion == "failure"
    assert "rules" in outcome.reason
    assert "semgrep" not in engines_run(tmp_path)


def test_a_stage_cannot_run_out_of_order() -> None:
    runner = Runner.__new__(Runner)
    runner._executed = []
    with pytest.raises(StageOrderError):
        runner._enter("holdout")


# -- what the verdict says ---------------------------------------------------


def test_the_check_run_carries_finding_ids_and_no_secret(
    config: Config, delivery: Delivery, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mode(monkeypatch, "secret")
    outcome = Runner(config).run(delivery, tmp_path / "report")
    payload = checks.check_payload(config, delivery, outcome)
    summary = payload["output"]["summary"]
    assert payload["conclusion"] == "failure"
    assert outcome.findings[0].id in summary
    assert "generic-api-key" in summary
    assert "app/config.py" in summary
    assert "REDACTED" not in summary, "no matched text in a public check"
    assert "assertion" not in summary


def test_the_report_records_the_order_the_scans_and_the_findings(
    config: Config, delivery: Delivery, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mode(monkeypatch, "secret")
    report_dir = tmp_path / "report"
    outcome = Runner(config).run(delivery, report_dir)
    report_path, summary_path = write_report(config, delivery, outcome, None, "not posted")
    document = json.loads(report_path.read_text("utf-8"))
    assert document["stage_order"] == ["pull", "inspect", "source", "secrets"]
    assert document["findings"][0]["id"] == outcome.findings[0].id
    assert document["scans"]["secrets"]["engine"] == "gitleaks"
    assert document["source"]["commit"] == delivery.sha
    assert document["advisory"]["status"] == "off"
    summary = summary_path.read_text("utf-8")
    assert "stages run, in order: pull -> inspect -> source -> secrets" in summary
    assert outcome.findings[0].id in summary


def test_the_scan_argv_the_runner_actually_used_is_locked_down(
    config: Config, delivery: Delivery, tmp_path: Path
) -> None:
    Runner(config).run(delivery, tmp_path / "report")
    scans = [call for call in calls(tmp_path) if call[0] == "run" and "gitleaks" in " ".join(call)]
    assert len(scans) == 1
    argv = scans[0]
    assert argv[argv.index("--network") + 1] == "none"
    assert "--read-only" in argv
    assert argv[argv.index("--user") + 1] == config.run_user
    assert argv[argv.index("--cap-drop") + 1] == "ALL"
    assert "--redact" in argv


def test_the_plan_and_the_runner_agree_on_the_image(
    config: Config, delivery: Delivery, tmp_path: Path
) -> None:
    Runner(config).run(delivery, tmp_path / "report")
    used = [call for call in calls(tmp_path) if call[0] == "run" and "gitleaks" in " ".join(call)][
        0
    ]
    planned = gitleaks_plan(config, Path("/src"), Path("/out"))
    assert config.gitleaks_image in used
    assert config.gitleaks_image in planned.argv
