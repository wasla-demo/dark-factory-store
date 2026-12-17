"""The pin expiry rule, tested without a registry.

A pin that never expires is the failure this guards against, and it fails
quietly: every run stays green while the data behind the pin ages.
"""

import datetime as dt
import importlib.util
import json
import sys
from pathlib import Path

import pytest

PINS = Path(__file__).resolve().parents[1] / ".gates" / "pins.py"
if not PINS.exists():
    pytest.skip("the gate is not present in this tree", allow_module_level=True)

_spec = importlib.util.spec_from_file_location("pins", PINS)
pins = importlib.util.module_from_spec(_spec)
sys.modules["pins"] = pins
_spec.loader.exec_module(pins)


def pin_file(tmp_path: Path, digest: str, expires: str) -> dict:
    workflow = tmp_path / ".github" / "workflows"
    workflow.mkdir(parents=True)
    (workflow / "gate.yml").write_text(
        "env:\n  TRIVY_DB_REPOSITORY: public.ecr.aws/aquasecurity/trivy-db@" + digest + "\n",
        encoding="utf-8",
    )
    return {
        "pins": [
            {
                "name": "trivy-db",
                "file": ".github/workflows/gate.yml",
                "variable": "TRIVY_DB_REPOSITORY",
                "image": "public.ecr.aws/aquasecurity/trivy-db",
                "digest": digest,
                "pinned_on": "2026-12-16",
                "validity_days": 30,
                "expires_on": expires,
            }
        ]
    }


def test_a_current_pin_has_no_problems(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pins, "ROOT", tmp_path)
    payload = pin_file(tmp_path, "sha256:abc", "2027-01-15")
    assert pins.check(payload, today=dt.date(2026, 12, 17)) == []


def test_an_expired_pin_is_a_problem(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pins, "ROOT", tmp_path)
    payload = pin_file(tmp_path, "sha256:abc", "2026-12-01")
    problems = pins.check(payload, today=dt.date(2026, 12, 17))
    assert len(problems) == 1
    assert "expired on 2026-12-01" in problems[0]
    assert "16 day(s) ago" in problems[0]


def test_a_file_that_no_longer_holds_the_digest_is_a_problem(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pins, "ROOT", tmp_path)
    payload = pin_file(tmp_path, "sha256:abc", "2027-01-15")
    payload["pins"][0]["digest"] = "sha256:def"
    problems = pins.check(payload, today=dt.date(2026, 12, 17))
    assert len(problems) == 1
    assert "no longer holds" in problems[0]


def test_a_missing_file_is_a_problem(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pins, "ROOT", tmp_path)
    payload = pin_file(tmp_path, "sha256:abc", "2027-01-15")
    payload["pins"][0]["file"] = ".github/workflows/absent.yml"
    problems = pins.check(payload, today=dt.date(2026, 12, 17))
    assert problems and "does not exist" in problems[0]


def test_bump_moves_both_the_pin_and_the_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pins, "ROOT", tmp_path)
    payload = pin_file(tmp_path, "sha256:old", "2027-01-15")
    pin_path = tmp_path / ".gates" / "pins.json"
    pin_path.parent.mkdir(parents=True)
    pin_path.write_text(json.dumps(payload), encoding="utf-8")
    monkeypatch.setattr(pins, "PIN_FILE", pin_path)

    updated = pins.bump(payload, "trivy-db", "sha256:new", today=dt.date(2026, 12, 17))

    assert updated["digest"] == "sha256:new"
    assert updated["expires_on"] == "2027-01-16"
    assert "sha256:new" in (tmp_path / ".github" / "workflows" / "gate.yml").read_text()
    assert "sha256:new" in pin_path.read_text()
