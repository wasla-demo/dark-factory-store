"""The commit itself, on this host, so the scanners have something to read.

The judge is handed a repo and a sha by a signed delivery and it already refuses
anything outside its allowlist. This module turns that pair into a directory: it
fetches exactly that commit with git, checks that the checkout really is that
commit, and keeps the diff of it against its parent for the advisory step.

Two things are deliberate:

- **The sha is verified after the fetch.** A remote that answers with a different
  commit is not a checkout we scan, it is an error. `git rev-parse HEAD` must
  equal the sha the payload named, or the stage fails.
- **The fetch is the only step with a route off the box.** Everything after it
  reads a directory that is mounted read-only into a container with no network.
  The token, when one is needed, travels in the git process environment, never on
  a command line that ends up in a log.

A missing git, a commit that does not exist, a shallow fetch that cannot reach
the parent: each of those is a `SourceError`, and the run fails. There is no path
where the scanners run against an empty directory and call it clean.
"""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .config import Config
from .payload import Delivery

DIFF_MAX_BYTES = 200_000


class SourceError(RuntimeError):
    """The commit could not be materialised. The run fails; it does not skip."""


@dataclass(frozen=True)
class Source:
    directory: Path
    sha: str
    files: int
    diff: str
    diff_error: str = ""

    def as_json(self) -> dict:
        document = {
            "commit": self.sha,
            "files": self.files,
            "directory": str(self.directory),
            "diff_bytes": len(self.diff.encode("utf-8")),
        }
        if self.diff_error:
            document["diff_error"] = self.diff_error
        return document


def _env(token: str) -> dict[str, str]:
    """The token goes in the environment, not in argv: argv is what a log keeps."""
    if not token:
        return {}
    return {
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": "http.extraHeader",
        "GIT_CONFIG_VALUE_0": f"Authorization: Bearer {token}",
        "GIT_TERMINAL_PROMPT": "0",
    }


def _git(args: list[str], cwd: Path, token: str, timeout: int) -> tuple[int, str]:
    environment = dict(os.environ)
    environment.update(_env(token))
    environment["GIT_TERMINAL_PROMPT"] = "0"
    try:
        completed = subprocess.run(
            ["git", *args],
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env=environment,
        )
    except FileNotFoundError as exc:
        raise SourceError("git is not installed in the judge image") from exc
    except subprocess.TimeoutExpired as exc:
        raise SourceError(f"git {args[0]} timed out after {timeout}s") from exc
    return completed.returncode, (completed.stdout or "") + (completed.stderr or "")


def fetch_source(config: Config, delivery: Delivery, dest: Path, token: str = "") -> Source:
    """Clone exactly one commit into `dest` and prove it is the one we asked for."""
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    remote = config.source_remote_template.format(repo=delivery.repo)
    timeout = config.source_timeout_seconds

    code, output = _git(["init", "--quiet"], dest, "", timeout)
    if code != 0:
        raise SourceError(f"git init failed in {dest}: {output.strip()[:300]}")

    code, output = _git(
        ["fetch", "--quiet", "--no-tags", "--depth", "2", remote, delivery.sha],
        dest,
        token,
        timeout,
    )
    if code != 0:
        raise SourceError(f"could not fetch {delivery.sha} from {remote}: {output.strip()[:300]}")

    code, output = _git(
        ["-c", "advice.detachedHead=false", "checkout", "--quiet", "FETCH_HEAD"], dest, "", timeout
    )
    if code != 0:
        raise SourceError(f"could not check out {delivery.sha}: {output.strip()[:300]}")

    code, output = _git(["rev-parse", "HEAD"], dest, "", timeout)
    head = output.strip().splitlines()[0] if output.strip() else ""
    if code != 0 or head != delivery.sha:
        raise SourceError(
            f"the checkout is {head or 'unknown'}, not the commit under judgement "
            f"({delivery.sha}); refusing to scan a different commit"
        )

    code, output = _git(["ls-tree", "-r", "--name-only", "HEAD"], dest, "", timeout)
    files = len([line for line in output.splitlines() if line.strip()]) if code == 0 else 0
    if files == 0:
        raise SourceError(f"the checkout of {delivery.sha} holds no files")

    diff, diff_error = _diff(dest, delivery.sha, timeout)
    return Source(directory=dest, sha=head, files=files, diff=diff, diff_error=diff_error)


def _diff(directory: Path, sha: str, timeout: int) -> tuple[str, str]:
    """The commit's own patch. Missing it is not fatal: it only feeds the advisory."""
    code, output = _git(
        ["diff", "--no-color", "--no-ext-diff", f"{sha}^", sha], directory, "", timeout
    )
    if code != 0:
        return "", f"no diff against the parent: {output.strip()[:200]}"
    if len(output.encode("utf-8")) > DIFF_MAX_BYTES:
        return output.encode("utf-8")[:DIFF_MAX_BYTES].decode("utf-8", "ignore"), "diff truncated"
    return output, ""
