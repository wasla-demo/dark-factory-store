"""The worker's job: run, report, post, record - and say so when a check cannot post."""

from __future__ import annotations

import json
from pathlib import Path

from service.report import report_dir_for
from service.runner import Outcome
from service.store import RunStore
from service.worker import JudgeWorker


class StubRunner:
    def __init__(self, result: Outcome) -> None:
        self.result = result
        self.calls = 0

    def run(self, delivery, report_dir: Path) -> Outcome:
        self.calls += 1
        report_dir.mkdir(parents=True, exist_ok=True)
        return self.result


def outcome(**overrides) -> Outcome:
    base = Outcome(
        conclusion="failure",
        reason="2 failed, 0 error(s) out of 5 scenarios",
        image="ghcr.io/wasla-demo/dark-factory-store:" + "a" * 40,
        started_at="2026-01-01T00:00:00Z",
        finished_at="2026-01-01T00:01:00Z",
        counts={"passed": 3, "failed": 2, "errors": 0, "skipped": 0, "total": 5},
        failing_scenarios=["tests/test_acceptance.py::test_a"],
    )
    base.__dict__.update(overrides)
    return base


def test_a_run_is_recorded_and_reported(config, delivery) -> None:
    store = RunStore(config.db_path())
    store.claim(delivery, "2026-01-01T00:00:00Z")
    posted: list[dict] = []

    def poster(_config, _delivery, _outcome):
        posted.append({"ok": True})
        return {"id": 7, "name": "external-judge", "conclusion": "failure", "html_url": "u"}

    worker = JudgeWorker(config, store, runner=StubRunner(outcome()), check_poster=poster)
    worker._handle(delivery)

    record = store.get(delivery.sha)
    assert record is not None
    assert record.conclusion == "failure"
    assert record.failing_scenarios == ["tests/test_acceptance.py::test_a"]
    assert record.check_posted
    report = json.loads((Path(record.report_dir) / "report.json").read_text("utf-8"))
    assert report["check"]["posted"] is True
    assert report["check"]["run"]["id"] == 7
    assert (Path(record.report_dir) / "summary.md").exists()
    assert posted
    store.close()


def test_a_check_that_cannot_post_is_reported_not_hidden(config, delivery) -> None:
    store = RunStore(config.db_path())
    store.claim(delivery, "2026-01-01T00:00:00Z")

    def poster(_config, _delivery, _outcome):
        raise RuntimeError("HTTP 403: Resource not accessible by integration")

    worker = JudgeWorker(config, store, runner=StubRunner(outcome()), check_poster=poster)
    worker._handle(delivery)

    record = store.get(delivery.sha)
    assert record is not None
    assert record.check_posted is False
    report = json.loads((Path(record.report_dir) / "report.json").read_text("utf-8"))
    assert "403" in report["check"]["error"]
    store.close()


def test_a_crash_in_the_runner_still_produces_a_failure_verdict(config, delivery) -> None:
    class Exploding:
        def run(self, delivery, report_dir):
            raise RuntimeError("docker socket went away")

    store = RunStore(config.db_path())
    store.claim(delivery, "2026-01-01T00:00:00Z")
    worker = JudgeWorker(config, store, runner=Exploding(), check_poster=lambda *args: {"id": 1})
    worker._handle(delivery)
    record = store.get(delivery.sha)
    assert record is not None
    assert record.conclusion == "failure"
    assert "docker socket went away" in (record.reason or "")
    store.close()


def test_report_dir_is_stable_for_one_commit(config, delivery) -> None:
    assert report_dir_for(config, delivery) == report_dir_for(config, delivery)
    assert delivery.sha in str(report_dir_for(config, delivery))
