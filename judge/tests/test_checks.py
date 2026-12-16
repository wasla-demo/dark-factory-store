"""What goes on the wire: a check run when the token can, a commit status when it cannot."""

from __future__ import annotations

import pytest
from service import checks
from service.checks import CheckError, check_payload, status_payload
from service.runner import Outcome


def outcome(**overrides) -> Outcome:
    base = Outcome(
        conclusion="failure",
        reason="2 failed, 0 error(s) out of 5 scenarios",
        image="ghcr.io/wasla-demo/dark-factory-store:" + "a" * 40,
        counts={"passed": 3, "failed": 2, "errors": 0, "skipped": 0, "total": 5},
        failing_scenarios=["tests/test_acceptance.py::test_a", "tests/test_acceptance.py::test_b"],
    )
    base.__dict__.update(overrides)
    return base


def test_a_failing_check_names_the_scenarios_and_nothing_else(config, delivery) -> None:
    payload = check_payload(config, delivery, outcome())
    assert payload["conclusion"] == "failure"
    assert payload["head_sha"] == delivery.sha
    summary = payload["output"]["summary"]
    assert "tests/test_acceptance.py::test_a" in summary
    assert "assertion" not in summary


def test_a_passing_check_says_how_many_scenarios_ran(config, delivery) -> None:
    passing = outcome(
        conclusion="success",
        reason="7 acceptance scenarios passed",
        counts={"passed": 7, "failed": 0, "errors": 0, "skipped": 0, "total": 7},
        failing_scenarios=[],
    )
    payload = check_payload(config, delivery, passing)
    assert payload["conclusion"] == "success"
    assert "7" in payload["output"]["summary"]


def test_a_commit_status_carries_the_context_and_a_short_description(config, delivery) -> None:
    payload = status_payload(config, delivery, outcome())
    assert payload["context"] == config.check_name
    assert payload["state"] == "failure"
    assert len(payload["description"]) <= 140
    assert "tests/test_acceptance.py::test_a" in payload["description"]


def test_the_fallback_is_used_only_for_the_app_only_refusal(
    config, delivery, monkeypatch: pytest.MonkeyPatch
) -> None:
    def app_only(*_args, **_kwargs):
        raise CheckError('HTTP 403: {"message":"You must authenticate via a GitHub App."}')

    monkeypatch.setattr(checks, "post_check", app_only)
    monkeypatch.setattr(checks, "post_status", lambda *a, **k: {"context": "external-judge"})
    result = checks.post_verdict(config, delivery, outcome())
    assert result["kind"] == "commit_status"


def test_a_real_failure_to_post_is_not_swallowed(
    config, delivery, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*_args, **_kwargs):
        raise CheckError("HTTP 500: server error")

    monkeypatch.setattr(checks, "post_check", broken)
    with pytest.raises(CheckError):
        checks.post_verdict(config, delivery, outcome())
