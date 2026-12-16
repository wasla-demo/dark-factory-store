"""Fixtures: a judge configuration pointed at the fake runtime, a real store, and a
real git repository for the commit the scanners are pointed at.

The commit is a real one: a tiny repo built here, fetched by the real `source`
stage with real git. Nothing about the scanners' input is faked - what is faked is
the container runtime, which is the part a machine without docker cannot provide.
"""

from __future__ import annotations

import secrets
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from service.config import Config  # noqa: E402
from service.payload import Delivery  # noqa: E402

REPO = "wasla-demo/dark-factory-store"
SECRET = "test-" + secrets.token_hex(24)  # generated, never a credential literal
RULES_DIR = Path(__file__).resolve().parents[1] / "rules" / "semgrep"


def _build_commit() -> tuple[Path, str]:
    """A real git repo with one commit, built once for the whole session."""
    root = Path(tempfile.mkdtemp(prefix="judge-commit-")) / "repo"
    root.mkdir()
    (root / "app.py").write_text("def handler(payload):\n    return payload\n", encoding="utf-8")
    (root / "README.md").write_text("a small store\n", encoding="utf-8")

    def git(*args: str) -> str:
        completed = subprocess.run(
            ["git", *args],
            cwd=str(root),
            capture_output=True,
            text=True,
            check=True,
            env={
                "PATH": "/usr/local/bin:/usr/bin:/bin",
                "HOME": str(root.parent),
                "GIT_AUTHOR_NAME": "Test",
                "GIT_AUTHOR_EMAIL": "test@example.invalid",
                "GIT_COMMITTER_NAME": "Test",
                "GIT_COMMITTER_EMAIL": "test@example.invalid",
            },
        )
        return completed.stdout.strip()

    git("init", "--quiet")
    git("add", "-A")
    git("commit", "--quiet", "-m", "the commit under judgement")
    return root, git("rev-parse", "HEAD")


SOURCE_REPO, SHA = _build_commit()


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


@pytest.fixture(scope="session")
def source_repo() -> tuple[Path, str]:
    """The real commit every test judges: a tiny repo, built once, fetched by git."""
    return SOURCE_REPO, SHA


@pytest.fixture
def holdout(tmp_path: Path) -> Path:
    root = tmp_path / "holdout"
    (root / "tests").mkdir(parents=True)
    (root / "tests" / "test_acceptance.py").write_text(
        "def test_placeholder():\n    assert True\n", encoding="utf-8"
    )
    return root


@pytest.fixture
def config(
    tmp_path: Path, fake_runtime: Path, holdout: Path, source_repo: tuple[Path, str]
) -> Config:
    repo_path, _ = source_repo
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
        source_remote_template=f"file://{repo_path}",
        source_timeout_seconds=60,
        scanner_timeout_seconds=30,
        trivy_cache_dir=tmp_path / "trivy-cache",
        trivy_db_max_age_hours=24,
        rules_dir=tmp_path / "rules",
        rules_image_dir=RULES_DIR,
        advisor_enabled=False,
        advisor_api_key="",
        advisor_model="",
    )


@pytest.fixture
def delivery(source_repo: tuple[Path, str]) -> Delivery:
    _, sha = source_repo
    return Delivery(
        repo=REPO,
        sha=sha,
        image=f"ghcr.io/{REPO}:{sha}",
        run_id="gh-1-1",
        run_url="https://github.com/wasla-demo/dark-factory-store/actions/runs/1",
        ref="refs/pull/9/merge",
        body_sha256="0" * 64,
    )
