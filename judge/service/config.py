"""Configuration, from the environment only.

Every value the service needs is read once at startup. A missing required value
is a startup error, never a quiet default: a judge that cannot post its verdict
must not look like a judge that passed.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


class ConfigError(RuntimeError):
    """A required setting is missing or unusable. Raised at startup, on purpose."""


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def _int(name: str, default: int) -> int:
    raw = _env(name)
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} must be a whole number, got {raw!r}") from exc


@dataclass(frozen=True)
class Config:
    # required
    hmac_secret: str
    data_dir: Path
    holdout_dir: Path
    allowed_repos: tuple[str, ...]
    # github check runs
    github_api: str
    github_token: str
    github_token_command: str
    check_name: str
    # container work
    runtime: str
    runner_image: str
    image_prefix: str
    registry_host: str
    registry_user: str
    registry_token: str
    timeout_seconds: int
    pull_timeout_seconds: int
    health_timeout_seconds: int
    memory: str
    cpus: str
    pids_limit: int
    run_user: str
    store_admin_token: str
    # service
    admin_token: str
    port: int

    @classmethod
    def from_env(cls) -> Config:
        missing: list[str] = []

        hmac_secret = _env("JUDGE_HMAC_SECRET")
        if not hmac_secret:
            missing.append("JUDGE_HMAC_SECRET")
        elif len(hmac_secret) < 16:
            raise ConfigError(
                "JUDGE_HMAC_SECRET is too short to be a secret; generate one with "
                "`openssl rand -hex 32`"
            )

        allowed = tuple(
            part.strip().lower() for part in _env("JUDGE_ALLOWED_REPOS").split(",") if part.strip()
        )
        if not allowed:
            missing.append("JUDGE_ALLOWED_REPOS")

        github_token = _env("JUDGE_GITHUB_TOKEN")
        github_token_command = _env("JUDGE_GITHUB_TOKEN_COMMAND")
        if not github_token and not github_token_command:
            missing.append("JUDGE_GITHUB_TOKEN (or JUDGE_GITHUB_TOKEN_COMMAND)")

        if missing:
            raise ConfigError(
                "missing required setting(s): "
                + ", ".join(missing)
                + ". Copy .env.example to .env and fill it in."
            )

        data_dir = Path(_env("JUDGE_DATA_DIR", "/var/lib/judge")).expanduser()
        holdout_dir = Path(_env("JUDGE_HOLDOUT_DIR", "/srv/holdout")).expanduser()
        for name, path in (("JUDGE_DATA_DIR", data_dir), ("JUDGE_HOLDOUT_DIR", holdout_dir)):
            if not path.is_absolute():
                raise ConfigError(f"{name} must be an absolute path, got {str(path)!r}")

        return cls(
            hmac_secret=hmac_secret,
            data_dir=data_dir,
            holdout_dir=holdout_dir,
            allowed_repos=allowed,
            github_api=_env("JUDGE_GITHUB_API", "https://api.github.com").rstrip("/"),
            github_token=github_token,
            github_token_command=github_token_command,
            check_name=_env("JUDGE_CHECK_NAME", "external-judge"),
            runtime=_env("JUDGE_CONTAINER_RUNTIME", "docker"),
            runner_image=_env("JUDGE_RUNNER_IMAGE", "dark-factory-judge-runner:1"),
            image_prefix=_env("JUDGE_IMAGE_PREFIX", "ghcr.io").rstrip("/").lower(),
            registry_host=_env("JUDGE_REGISTRY_HOST", "ghcr.io").rstrip("/"),
            registry_user=_env("JUDGE_REGISTRY_USER"),
            registry_token=_env("JUDGE_REGISTRY_TOKEN"),
            timeout_seconds=_int("JUDGE_TIMEOUT_SECONDS", 900),
            pull_timeout_seconds=_int("JUDGE_PULL_TIMEOUT_SECONDS", 600),
            health_timeout_seconds=_int("JUDGE_HEALTH_TIMEOUT_SECONDS", 90),
            memory=_env("JUDGE_MEMORY", "512m"),
            cpus=_env("JUDGE_CPUS", "1"),
            pids_limit=_int("JUDGE_PIDS_LIMIT", 256),
            run_user=_env("JUDGE_RUN_USER", "1000:1000"),
            store_admin_token=_env("JUDGE_STORE_ADMIN_TOKEN"),
            admin_token=_env("JUDGE_ADMIN_TOKEN"),
            port=_int("JUDGE_PORT", 8080),
        )

    def runs_dir(self) -> Path:
        return self.data_dir / "runs"

    def db_path(self) -> Path:
        return self.data_dir / "judge.sqlite3"
