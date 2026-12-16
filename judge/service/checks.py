"""The verdict, posted back to GitHub as a check run.

The check is what branch protection reads, so it carries the verdict and the ids
of the failing scenarios, and nothing else. Assertion text, expected values and
log tails stay on the judge's disk: a check summary is visible to anyone who can
read the pull request, and the suite is private for a reason.

Posting is retried, and a failure to post is reported, never swallowed: a check
that never arrives leaves the pull request blocked, which is the safe direction.
"""

from __future__ import annotations

import json
import subprocess
import time
import urllib.error
import urllib.request

from . import __version__
from .config import Config
from .payload import Delivery
from .runner import Outcome

API_VERSION = "2022-11-28"
TIMEOUT_SECONDS = 20


class CheckError(RuntimeError):
    pass


def github_token(config: Config) -> str:
    """A static token, or one minted by a command (a GitHub App helper, `gh auth token`)."""
    if config.github_token_command:
        completed = subprocess.run(
            config.github_token_command,
            shell=True,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        if completed.returncode != 0 or not completed.stdout.strip():
            raise CheckError(
                f"JUDGE_GITHUB_TOKEN_COMMAND failed ({completed.returncode}): "
                f"{completed.stderr.strip()[:300]}"
            )
        return completed.stdout.strip()
    return config.github_token


def check_output(outcome: Outcome, delivery: Delivery) -> tuple[str, str]:
    """(title, summary). The summary names what broke, never what it asserted."""
    if outcome.conclusion == "success":
        counts = outcome.counts or {}
        title = f"External judge: PASS ({counts.get('passed', 0)} scenarios)"
        summary = (
            f"The private acceptance suite passed against `{delivery.image}`"
            + (f" (`{outcome.image_digest}`)" if outcome.image_digest else "")
            + f": {counts.get('passed', 0)} scenarios, none skipped.\n\n"
            f"Judged off GitHub, on the judge host. Reason: {outcome.reason}."
        )
        return title, summary

    failing = outcome.failing_scenarios
    title = (
        f"External judge: FAIL ({len(failing)} failing scenario(s))"
        if failing
        else "External judge: FAIL"
    )
    lines = [
        f"The judge could not certify `{delivery.image}`: {outcome.reason}.",
        "",
    ]
    if failing:
        lines.append("Failing scenarios:")
        lines.extend(f"- `{scenario}`" for scenario in failing)
        lines.append("")
    lines.append("Assertion text and logs stay on the judge host, not in this check.")
    return title, "\n".join(lines)


def post_check(config: Config, delivery: Delivery, outcome: Outcome) -> dict:
    title, summary = check_output(outcome, delivery)
    payload = {
        "name": config.check_name,
        "head_sha": delivery.sha,
        "status": "completed",
        "conclusion": "success" if outcome.conclusion == "success" else "failure",
        "output": {
            "title": title,
            "summary": summary,
            "text": f"judge {__version__}: {outcome.reason}",
        },
    }
    body = json.dumps(payload).encode("utf-8")
    url = f"{config.github_api}/repos/{delivery.repo}/check-runs"
    last_error = "no attempt"
    for attempt in range(1, 4):
        request = urllib.request.Request(
            url,
            data=body,
            method="POST",
            headers={
                "Authorization": f"Bearer {github_token(config)}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": API_VERSION,
                "Content-Type": "application/json",
                "User-Agent": "dark-factory-judge",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
                return json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:500]
            last_error = f"HTTP {exc.code}: {detail}"
            if exc.code in (401, 403, 404, 422):
                break  # a bad token or a bad sha will not get better by retrying
        except Exception as exc:  # network trouble: worth one more try
            last_error = f"{type(exc).__name__}: {exc}"
        if attempt < 3:
            time.sleep(2 * attempt)
    raise CheckError(last_error)
