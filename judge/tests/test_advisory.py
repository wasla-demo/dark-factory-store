"""The advisory layer: off by default, never able to fail or move a run."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from service import advisory as advisory_module
from service.config import Config
from service.findings import make
from service.payload import Delivery
from service.runner import Runner
from service.runner_types import Outcome

REPLY = {
    "notes": [
        "The CVE is in libssl3, which this diff does not call.",
        "The eval() is on a constant string, but a rule cannot tell.",
    ],
    "confidence": 0.72,
    "summary": "Two findings, neither reachable from the changed code.",
}


class FakeResponse:
    def __init__(self, body: dict) -> None:
        self._body = json.dumps(body).encode("utf-8")

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> FakeResponse:
        return self

    def __exit__(self, *_exc) -> None:
        return None


def outcome(**overrides) -> Outcome:
    base = Outcome(
        conclusion="failure",
        reason="1 secret finding(s)",
        image="ghcr.io/wasla-demo/dark-factory-store:" + "a" * 40,
        started_at="2026-01-01T00:00:00Z",
    )
    base.__dict__.update(overrides)
    return base


def delivery() -> Delivery:
    return Delivery(
        repo="wasla-demo/dark-factory-store",
        sha="a" * 40,
        image="ghcr.io/wasla-demo/dark-factory-store:" + "a" * 40,
        run_id="",
        run_url="",
        ref="",
        body_sha256="",
    )


def finding(engine: str = "trivy") -> object:
    return make(
        engine=engine,
        rule="CVE-2024-1234",
        path="store:libssl3",
        line=0,
        severity="high",
        title="heap overflow",
        context="libssl3 3.0.11-1",
    )


def test_it_is_off_when_no_key_is_configured(
    config: Config, monkeypatch: pytest.MonkeyPatch
) -> None:
    called = []
    monkeypatch.setattr(advisory_module.urllib.request, "urlopen", lambda *a, **k: called.append(1))
    result = advisory_module.review(config, delivery(), outcome(), [finding()], diff="diff")
    assert result.status == "off"
    assert called == [], "no key means no request at all"


def test_a_key_without_a_model_is_skipped_not_guessed(config: Config) -> None:
    keyed = Config(**{**config.__dict__, "advisor_enabled": True, "advisor_api_key": "k"})
    result = advisory_module.review(keyed, delivery(), outcome(), [], diff="")
    assert result.status == "skipped"
    assert "JUDGE_ADVISOR_MODEL" in result.error


def test_it_writes_notes_with_a_confidence_score(
    config: Config, monkeypatch: pytest.MonkeyPatch
) -> None:
    keyed = Config(
        **{
            **config.__dict__,
            "advisor_enabled": True,
            "advisor_api_key": "k",
            "advisor_model": "a-model",
        }
    )
    monkeypatch.setattr(
        advisory_module.urllib.request,
        "urlopen",
        lambda *a, **k: FakeResponse({"content": [{"type": "text", "text": json.dumps(REPLY)}]}),
    )
    result = advisory_module.review(keyed, delivery(), outcome(), [finding()], diff="a diff")
    assert result.status == "ran"
    assert result.notes == REPLY["notes"]
    assert result.confidence == pytest.approx(0.72)
    assert result.diff_included is True
    assert result.as_json()["can_change_verdict"] is False


def test_the_diff_is_withheld_when_a_secret_is_in_it(
    config: Config, monkeypatch: pytest.MonkeyPatch
) -> None:
    keyed = Config(
        **{
            **config.__dict__,
            "advisor_enabled": True,
            "advisor_api_key": "k",
            "advisor_model": "a-model",
        }
    )
    seen: list[bytes] = []

    def capture(request, **_kwargs):
        seen.append(request.data)
        return FakeResponse({"content": [{"type": "text", "text": json.dumps(REPLY)}]})

    monkeypatch.setattr(advisory_module.urllib.request, "urlopen", capture)
    secret = make(
        engine="gitleaks",
        rule="generic-api-key",
        path="app/config.py",
        line=3,
        severity="critical",
        title="key",
        context="API_KEY = REDACTED",
    )
    result = advisory_module.review(
        keyed, delivery(), outcome(), [secret], diff="+API_KEY = the-real-value"
    )
    assert result.status == "ran"
    assert result.diff_included is False
    assert b"the-real-value" not in seen[0], "the secret never leaves the box"


def test_a_broken_advisory_is_recorded_and_never_raises(
    config: Config, monkeypatch: pytest.MonkeyPatch
) -> None:
    keyed = Config(
        **{
            **config.__dict__,
            "advisor_enabled": True,
            "advisor_api_key": "k",
            "advisor_model": "a-model",
        }
    )

    def explode(*_args, **_kwargs):
        raise OSError("no route to the API")

    monkeypatch.setattr(advisory_module.urllib.request, "urlopen", explode)
    result = advisory_module.review(keyed, delivery(), outcome(), [], diff="")
    assert result.status == "failed"
    assert "no route" in result.error


def test_a_reply_that_is_not_the_json_we_asked_for_is_a_failure_not_a_crash(
    config: Config, monkeypatch: pytest.MonkeyPatch
) -> None:
    keyed = Config(
        **{
            **config.__dict__,
            "advisor_enabled": True,
            "advisor_api_key": "k",
            "advisor_model": "a-model",
        }
    )
    monkeypatch.setattr(
        advisory_module.urllib.request,
        "urlopen",
        lambda *a, **k: FakeResponse({"content": [{"type": "text", "text": "no json here"}]}),
    )
    result = advisory_module.review(keyed, delivery(), outcome(), [], diff="")
    assert result.status == "failed"


def test_the_advisory_runs_last_and_cannot_change_a_passing_verdict(
    config: Config, delivery: Delivery, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    keyed = Config(
        **{
            **config.__dict__,
            "advisor_enabled": True,
            "advisor_api_key": "k",
            "advisor_model": "a-model",
        }
    )
    monkeypatch.setattr(
        advisory_module.urllib.request,
        "urlopen",
        lambda *a, **k: FakeResponse({"content": [{"type": "text", "text": json.dumps(REPLY)}]}),
    )
    result = Runner(keyed).run(delivery, tmp_path / "report")
    assert result.conclusion == "success", result.reason
    assert result.advisory is not None
    assert result.advisory["status"] == "ran"
    assert result.advisory["can_change_verdict"] is False
    assert result.stage_order[-1] == "holdout", "the advisory is not a stage; it runs after them"


def test_an_advisory_that_breaks_leaves_a_passing_verdict_alone(
    config: Config, delivery: Delivery, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    keyed = Config(
        **{
            **config.__dict__,
            "advisor_enabled": True,
            "advisor_api_key": "k",
            "advisor_model": "a-model",
        }
    )

    def explode(*_args, **_kwargs):
        raise OSError("the API is down")

    monkeypatch.setattr(advisory_module.urllib.request, "urlopen", explode)
    result = Runner(keyed).run(delivery, tmp_path / "report")
    assert result.conclusion == "success", "an advisory that cannot run is not a failure"
    assert result.advisory["status"] == "failed"
