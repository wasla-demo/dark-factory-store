"""The verdict, posted back to GitHub as a check run.

The check is what branch protection reads, so it carries the verdict and the ids
of the failing scenarios, and nothing else. Assertion text, expected values and
log tails stay on the judge's disk: a check summary is visible to anyone who can
read the pull request, and the suite is private for a reason.

Posting is retried, and a failure to post is reported, never swallowed: a verdict
that never arrives leaves the pull request blocked, which is the safe direction.

Two ways to write it, because GitHub allows two:

- A **check run** carries a title and a summary, so it can list the failing
  scenario ids, and it has a re-run button. Only a GitHub App installation token
  can create one: a personal access token, classic or fine-grained, is answered
  with "403 You must authenticate via a GitHub App".
- A **commit status** works with any token that can write to the repository. It
  carries one line of text, enough for the verdict and the counts, and branch
  protection can require it by the same context name.

The judge posts a check run when its token can, and falls back to a commit status
when it cannot, which is what a personal access token gets. Either way the
context name is the one branch protection requires.
"""

from __future__ import annotations

import json
import shlex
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
        # Split into an argument list and never hand it to a shell: the value comes
        # from the operator's .env, and a token helper that could be made to run a
        # shell command is a bigger door than it closes. The setting is a command
        # and its arguments, not a shell line.
        completed = subprocess.run(
            shlex.split(config.github_token_command),
            shell=False,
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


FINDINGS_IN_CHECK = 20


def _finding_lines(outcome: Outcome, limit: int = FINDINGS_IN_CHECK) -> list[str]:
    """Stable ids only: no matched text, no secret, no assertion, no advisory prose."""
    lines: list[str] = []
    for finding in outcome.findings[:limit]:
        engines = finding.engine
        if finding.also_reported_by:
            engines = "+".join((finding.engine,) + finding.also_reported_by)
        state = "new" if finding.new else "known"
        lines.append(
            f"- `{finding.id}` {finding.severity} {engines}/{finding.rule} "
            f"`{finding.path}` ({state})"
        )
    extra = len(outcome.findings) - limit
    if extra > 0:
        lines.append(f"- and {extra} more in the report on the judge host")
    return lines


def check_output(outcome: Outcome, delivery: Delivery) -> tuple[str, str]:
    """(title, summary). The summary names what broke, never what it asserted."""
    if outcome.conclusion == "success":
        counts = outcome.counts or {}
        title = f"External judge: PASS ({counts.get('passed', 0)} scenarios)"
        summary = (
            f"The security stages and the private acceptance suite passed against "
            f"`{delivery.image}`"
            + (f" (`{outcome.image_digest}`)" if outcome.image_digest else "")
            + f": {counts.get('passed', 0)} scenarios, none skipped.\n\n"
            f"Stages, in order: {' -> '.join(outcome.stage_order) or 'not recorded'}.\n\n"
            f"Judged off GitHub, on the judge host. Reason: {outcome.reason}."
        )
        return title, summary

    failing = outcome.failing_scenarios
    findings = outcome.findings
    if findings:
        title = f"External judge: FAIL ({len(findings)} finding(s))"
    elif failing:
        title = f"External judge: FAIL ({len(failing)} failing scenario(s))"
    else:
        title = "External judge: FAIL"
    lines = [
        f"The judge could not certify `{delivery.image}`: {outcome.reason}.",
        "",
    ]
    if findings:
        lines.append("Findings (id, severity, engine/rule, path):")
        lines.extend(_finding_lines(outcome))
        lines.append("")
    if failing:
        lines.append("Failing scenarios:")
        lines.extend(f"- `{scenario}`" for scenario in failing)
        lines.append("")
    if outcome.stage_order:
        lines.append(f"Stages that ran, in order: {' -> '.join(outcome.stage_order)}.")
        lines.append("")
    lines.append("Matched text, test output and logs stay on the judge host, not in this check.")
    return title, "\n".join(lines)


def check_payload(config: Config, delivery: Delivery, outcome: Outcome) -> dict:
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
    return payload


def status_payload(config: Config, delivery: Delivery, outcome: Outcome) -> dict:
    """One line, which is all a commit status carries."""
    if outcome.conclusion == "success":
        counts = outcome.counts or {}
        description = f"{counts.get('passed', 0)} acceptance scenarios passed"
    else:
        description = outcome.reason
        if outcome.findings:
            first = outcome.findings[0]
            description = f"{len(outcome.findings)} finding(s): {first.rule} in {first.path}"
        elif outcome.failing_scenarios:
            description = f"{description}: {', '.join(outcome.failing_scenarios)}"
    return {
        "state": "success" if outcome.conclusion == "success" else "failure",
        "context": config.check_name,
        "description": description[:140],
        "target_url": delivery.run_url or None,
    }


def _post(config: Config, url: str, payload: dict) -> dict:
    body = json.dumps(payload).encode("utf-8")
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


def post_check(config: Config, delivery: Delivery, outcome: Outcome) -> dict:
    """A check run. Needs a GitHub App installation token; a PAT is refused."""
    return _post(
        config,
        f"{config.github_api}/repos/{delivery.repo}/check-runs",
        check_payload(config, delivery, outcome),
    )


def post_status(config: Config, delivery: Delivery, outcome: Outcome) -> dict:
    """A commit status. Works with a personal access token."""
    return _post(
        config,
        f"{config.github_api}/repos/{delivery.repo}/statuses/{delivery.sha}",
        status_payload(config, delivery, outcome),
    )


def post_verdict(config: Config, delivery: Delivery, outcome: Outcome) -> dict:
    """Check run if the token can, commit status if it cannot. Never both."""
    try:
        result = post_check(config, delivery, outcome)
        return {"kind": "check_run", **result}
    except CheckError as exc:
        if "authenticate via a GitHub App" not in str(exc):
            raise
        print(f"check run refused ({exc}); falling back to a commit status", flush=True)
    result = post_status(config, delivery, outcome)
    return {"kind": "commit_status", **result}
