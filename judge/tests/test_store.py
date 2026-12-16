"""One row per commit, and the second delivery never runs anything."""

from __future__ import annotations

from pathlib import Path

from service.store import RunStore


def test_first_claim_creates_and_second_does_not(tmp_path: Path, delivery) -> None:
    store = RunStore(tmp_path / "judge.sqlite3")
    first, created = store.claim(delivery, "2026-01-01T00:00:00Z")
    assert created
    assert first.status == "queued"

    second, created_again = store.claim(delivery, "2026-01-01T00:00:05Z")
    assert not created_again
    assert second.received_at == first.received_at  # the first delivery owns the row
    store.close()


def test_finish_is_visible_and_idempotent(tmp_path: Path, delivery) -> None:
    store = RunStore(tmp_path / "judge.sqlite3")
    store.claim(delivery, "2026-01-01T00:00:00Z")
    store.mark_running(delivery.repo, delivery.sha, "2026-01-01T00:00:01Z")
    store.finish(
        delivery.repo,
        delivery.sha,
        conclusion="failure",
        reason="2 failed",
        now="2026-01-01T00:02:00Z",
        report_dir="/data/runs/x",
        failing_scenarios=["tests/test_acceptance.py::test_a"],
        check_posted=True,
    )
    record = store.get(delivery.sha)
    assert record is not None
    assert record.status == "finished"
    assert record.conclusion == "failure"
    assert record.failing_scenarios == ["tests/test_acceptance.py::test_a"]
    assert record.check_posted
    store.close()


def test_stale_running_rows_are_visible_and_closable(tmp_path: Path, delivery) -> None:
    store = RunStore(tmp_path / "judge.sqlite3")
    store.claim(delivery, "2026-01-01T00:00:00Z")
    store.mark_running(delivery.repo, delivery.sha, "2026-01-01T00:00:01Z")
    assert [row.sha for row in store.stale_running()] == [delivery.sha]
    store.close_stale(delivery.repo, delivery.sha, "2026-01-01T00:05:00Z", "judge restarted")
    record = store.get(delivery.sha)
    assert record is not None
    assert record.conclusion == "failure"
    assert store.stale_running() == []
    store.close()


def test_forget_lets_a_commit_be_judged_again(tmp_path: Path, delivery) -> None:
    store = RunStore(tmp_path / "judge.sqlite3")
    store.claim(delivery, "2026-01-01T00:00:00Z")
    assert store.forget(delivery.repo, delivery.sha)
    assert store.get(delivery.sha) is None
    _, created = store.claim(delivery, "2026-01-02T00:00:00Z")
    assert created
    store.close()


def test_a_finding_that_only_moved_is_known_not_new(config, delivery) -> None:
    """The id has no line number in it, so a second commit reports the same finding."""
    from service.findings import make

    store = RunStore(config.db_path())
    first = make(
        engine="gitleaks",
        rule="generic-api-key",
        path="app/config.py",
        line=12,
        severity="critical",
        title="key",
        context="API_KEY = REDACTED",
    )
    second = make(
        engine="gitleaks",
        rule="generic-api-key",
        path="app/config.py",
        line=64,
        severity="critical",
        title="key",
        context="API_KEY = REDACTED",
    )
    recorded = store.record_findings(delivery.repo, "a" * 40, "2026-01-01T00:00:00Z", [first])
    assert recorded[0].new is True
    assert recorded[0].first_seen_sha == "a" * 40

    again = store.record_findings(delivery.repo, "b" * 40, "2026-01-02T00:00:00Z", [second])
    assert again[0].new is False, "a line shift must not make a finding look new"
    assert again[0].first_seen_sha == "a" * 40
    assert again[0].id == first.id
    assert store.known_findings(delivery.repo) == 1
    store.close()
