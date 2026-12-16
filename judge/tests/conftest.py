"""Fixtures: a judge configuration pointed at the fake runtime, and a real store."""

from __future__ import annotations

import secrets
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from service.config import Config  # noqa: E402
from service.payload import Delivery  # noqa: E402

SHA = "0123456789abcdef0123456789abcdef01234567"
REPO = "wasla-demo/dark-factory-store"
SECRET = "test-" + secrets.token_hex(24)  # generated, never a credential literal


@pytest.fixture
def fake_runtime(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """An executable named like a container CLI that is really the fake runtime."""
    runner = tmp_path / "fake-runtime"
    script = Path(__file__).with_name("fake_runtime.py")
    runner.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{script}" "$@"\n', encoding="utf-8")
    runner.chmod(0o755)
    monkeypatch.setenv("FAKE_RUNTIME_LOG", str(tmp_path / "runtime.jsonl"))
    monkeypatch.setenv("FAKE_RUNTIME_MODE", "ok")
    return runner


@pytest.fixture
def holdout(tmp_path: Path) -> Path:
    root = tmp_path / "holdout"
    (root / "tests").mkdir(parents=True)
    (root / "tests" / "test_acceptance.py").write_text(
        "def test_placeholder():\n    assert True\n", encoding="utf-8"
    )
    return root


@pytest.fixture
def config(tmp_path: Path, fake_runtime: Path, holdout: Path) -> Config:
    return Config(
        hmac_secret=SECRET,
        data_dir=tmp_path / "data",
        holdout_dir=holdout,
        allowed_repos=(REPO,),
        github_api="https://api.github.invalid",
        github_token="not-used",
        github_token_command="",
        check_name="external-judge",
        runtime=str(fake_runtime),
        runner_image="dark-factory-judge-runner:1",
        image_prefix="ghcr.io",
        registry_host="ghcr.io",
        registry_user="",
        registry_token="",
        timeout_seconds=60,
        pull_timeout_seconds=30,
        health_timeout_seconds=5,
        memory="512m",
        cpus="1",
        pids_limit=256,
        run_user="1000:1000",
        store_admin_token="",
        admin_token="",
        port=8080,
    )


@pytest.fixture
def delivery() -> Delivery:
    return Delivery(
        repo=REPO,
        sha=SHA,
        image=f"ghcr.io/{REPO}:{SHA}",
        run_id="gh-1-1",
        run_url="https://github.com/wasla-demo/dark-factory-store/actions/runs/1",
        ref="refs/pull/9/merge",
        body_sha256="0" * 64,
    )
