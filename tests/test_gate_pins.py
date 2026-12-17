"""The pin rules, tested without a registry.

A pin that never expires is the failure this guards against, and it fails
quietly: every run stays green while the data behind the pin ages. The second
failure is a pin with a second copy: the copy is what gets bumped, or what does
not, and nobody notices until the two disagree.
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

DIGEST = "sha256:" + "a" * 64
NEWER = "sha256:" + "b" * 64


def pin_file(tmp_path: Path, digest: str = DIGEST, expires: str = "2027-01-15") -> dict:
    return {
        "pins": [
            {
                "name": "trivy-db",
                "image": "public.ecr.aws/aquasecurity/trivy-db",
                "registry": "ecr-public",
                "digest": digest,
                "pinned_on": "2026-12-16",
                "validity_days": 30,
                "expires_on": expires,
            }
        ]
    }


def test_a_current_pin_has_no_problems(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pins, "ROOT", tmp_path)
    assert pins.check(pin_file(tmp_path), today=dt.date(2026, 12, 17)) == []


def test_an_expired_pin_is_a_problem(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pins, "ROOT", tmp_path)
    problems = pins.check(pin_file(tmp_path, expires="2026-12-01"), today=dt.date(2026, 12, 17))
    assert len(problems) == 1
    assert "expired on 2026-12-01" in problems[0]
    assert "16 day(s) ago" in problems[0]


def test_a_digest_that_is_not_a_digest_is_a_problem(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pins, "ROOT", tmp_path)
    problems = pins.check(pin_file(tmp_path, digest="sha256:abc"), today=dt.date(2026, 12, 17))
    assert problems and "is not a digest" in problems[0]


def test_a_second_copy_of_the_digest_is_a_problem(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The whole point of the single source: a workflow that writes the digest out."""
    monkeypatch.setattr(pins, "ROOT", tmp_path)
    workflow = tmp_path / ".github" / "workflows"
    workflow.mkdir(parents=True)
    (workflow / "gate.yml").write_text(
        f"env:\n  TRIVY_DB_REPOSITORY: x@{DIGEST}\n", encoding="utf-8"
    )
    problems = pins.check(pin_file(tmp_path), today=dt.date(2026, 12, 17))
    assert len(problems) == 1
    assert "also written in" in problems[0]
    assert ".github/workflows/gate.yml" in problems[0]


def test_two_pins_with_one_name_is_a_problem(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pins, "ROOT", tmp_path)
    payload = pin_file(tmp_path)
    payload["pins"].append(dict(payload["pins"][0]))
    problems = pins.check(payload, today=dt.date(2026, 12, 17))
    assert any("share this name" in problem for problem in problems)


def test_value_prints_the_reference_a_workflow_uses() -> None:
    pin = pin_file(Path("."))["pins"][0]
    assert pins.value(pin) == f"public.ecr.aws/aquasecurity/trivy-db@{DIGEST}"


def test_value_refuses_a_pin_that_is_not_a_digest() -> None:
    pin = pin_file(Path("."), digest="sha256:abc")["pins"][0]
    with pytest.raises(pins.PinError, match="not a digest"):
        pins.value(pin)


def test_bump_rewrites_the_pin_file_and_nothing_else(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pins, "ROOT", tmp_path)
    pin_path = tmp_path / ".gates" / "pins.json"
    pin_path.parent.mkdir(parents=True)
    payload = pin_file(tmp_path)
    pin_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    workflow = tmp_path / ".github" / "workflows"
    workflow.mkdir(parents=True)
    gate = workflow / "gate.yml"
    gate.write_text("env:\n  TRIVY_DB_REPOSITORY: read at run time\n", encoding="utf-8")
    before = gate.read_text(encoding="utf-8")

    updated = pins.bump(payload, "trivy-db", NEWER, today=dt.date(2026, 12, 17))

    assert updated["digest"] == NEWER
    assert json.loads(pin_path.read_text(encoding="utf-8"))["pins"][0]["digest"] == NEWER
    assert gate.read_text(encoding="utf-8") == before
    assert updated["expires_on"] == "2027-01-16"


def test_a_pin_that_names_another_host_is_refused() -> None:
    pin = {"name": "evil", "image": "evil.example/a/b", "registry": "ecr-public", "tag": "latest"}
    with pytest.raises(pins.PinError, match="ecr-public"):
        pins.resolve(pin)


def test_a_repository_that_is_not_a_path_is_refused() -> None:
    for repository in ("../../etc/passwd", "a b/c", "aquasecurity/trivy-db?x=1", "a@b/c"):
        with pytest.raises(pins.PinError, match="repository"):
            pins._checked_repository(repository)


def test_a_tag_that_is_not_a_tag_is_refused() -> None:
    for tag in ("../../x", "a/b", "", "a b"):
        with pytest.raises(pins.PinError, match="tag"):
            pins._checked_tag(tag)


def test_a_host_off_the_allowlist_is_refused_before_any_connection() -> None:
    with pytest.raises(pins.PinError, match="not a registry"):
        pins._get("evil.example", "/v2/x/manifests/latest")


def test_the_allowed_hosts_are_the_two_registries() -> None:
    assert pins.ALLOWED_HOSTS == frozenset({"public.ecr.aws", "hub.docker.com"})


def test_a_pin_inside_the_warning_window_is_a_problem(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The scheduled job has to fail while there is still time to act."""
    monkeypatch.setattr(pins, "ROOT", tmp_path)
    problems = pins.check(
        pin_file(tmp_path, expires="2026-12-20"),
        today=dt.date(2026, 12, 17),
        warn_within_days=7,
    )
    assert problems
    assert "warning window" in problems[0]
    assert "3 day(s)" in problems[0]


def test_a_pin_outside_the_warning_window_is_not_a_problem(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pins, "ROOT", tmp_path)
    problems = pins.check(
        pin_file(tmp_path, expires="2027-01-15"),
        today=dt.date(2026, 12, 17),
        warn_within_days=7,
    )
    assert problems == []
