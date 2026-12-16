"""The written record of one run: a JSON file and a short summary, kept forever.

Nothing here is ever deleted or overwritten: one directory per commit, holding the
report, the human summary, every command's log, and the junit file the suite
wrote. The check run on GitHub carries the verdict and the failing ids; the
reasoning, the assertion text and the logs stay on your disk, which is the only
place they belong.
"""

from __future__ import annotations

import json
from pathlib import Path

from . import __version__
from .config import Config
from .payload import Delivery
from .runner import Outcome, utc_now

SCHEMA_VERSION = 1


def report_dir_for(config: Config, delivery: Delivery) -> Path:
    owner, _, name = delivery.repo.partition("/")
    return config.runs_dir() / f"{owner}__{name}" / delivery.sha


def _summary_markdown(delivery: Delivery, outcome: Outcome, check: dict | None) -> str:
    lines: list[str] = []
    verdict = "PASS" if outcome.conclusion == "success" else "FAIL"
    lines.append(f"# External judge: {verdict}")
    lines.append("")
    lines.append(f"- repo: `{delivery.repo}`")
    lines.append(f"- commit: `{delivery.sha}`")
    lines.append(f"- image: `{delivery.image}`")
    if outcome.image_digest:
        lines.append(f"- image id: `{outcome.image_digest}`")
    if delivery.run_url:
        lines.append(f"- workflow run: {delivery.run_url}")
    lines.append(f"- started: {outcome.started_at}  finished: {outcome.finished_at}")
    lines.append("")
    lines.append(f"**Reason:** {outcome.reason}")
    lines.append("")
    if outcome.counts:
        counts = outcome.counts
        lines.append(
            f"Scenarios: {counts['passed']} passed, {counts['failed']} failed, "
            f"{counts['errors']} error(s), {counts['skipped']} skipped "
            f"of {counts['total']}."
        )
    if outcome.failing_scenarios:
        lines.append("")
        lines.append("Failing scenarios:")
        for scenario in outcome.failing_scenarios:
            lines.append(f"- `{scenario}`")
    lines.append("")
    lines.append("Steps:")
    lines.append("")
    lines.append("| step | result | seconds | exit | log |")
    lines.append("| --- | --- | --- | --- | --- |")
    for step in outcome.steps:
        lines.append(
            f"| {step.name} | {step.status} | {step.seconds:.1f} | "
            f"{step.exit_code if step.exit_code is not None else ''} | "
            f"`logs/{step.log}` |"
            if step.log
            else f"| {step.name} | {step.status} | {step.seconds:.1f} | "
            f"{step.exit_code if step.exit_code is not None else ''} | - |"
        )
    lines.append("")
    lines.append("Limits the container ran under:")
    lines.append("")
    for key, value in outcome.limits.items():
        lines.append(f"- {key}: {value}")
    lines.append("")
    if check is not None:
        lines.append(
            f"Check run posted: `{check.get('name')}` -> "
            f"{check.get('conclusion')} ({check.get('html_url') or 'no url'})"
        )
    else:
        lines.append("Check run: **not posted** (see the log; a missing check blocks the PR)")
    lines.append("")
    return "\n".join(lines)


def write_report(
    config: Config,
    delivery: Delivery,
    outcome: Outcome,
    check: dict | None,
    check_error: str = "",
) -> tuple[Path, Path]:
    directory = report_dir_for(config, delivery)
    directory.mkdir(parents=True, exist_ok=True)
    document = {
        "schema_version": SCHEMA_VERSION,
        "judge_version": __version__,
        "repo": delivery.repo,
        "sha": delivery.sha,
        "image": delivery.image,
        "delivery": delivery.as_json(),
        "delivery_body_sha256": delivery.body_sha256,
        "conclusion": outcome.conclusion,
        "reason": outcome.reason,
        "counts": outcome.counts,
        "failing_scenarios": outcome.failing_scenarios,
        "steps": [step.as_json() for step in outcome.steps],
        "limits": outcome.limits,
        "started_at": outcome.started_at,
        "finished_at": outcome.finished_at,
        "written_at": utc_now(),
        "check": {
            "name": config.check_name,
            "posted": check is not None,
            "error": check_error,
            "run": check,
        },
    }
    report_path = directory / "report.json"
    report_path.write_text(json.dumps(document, indent=2) + "\n", "utf-8")
    summary_path = directory / "summary.md"
    summary_path.write_text(_summary_markdown(delivery, outcome, check), "utf-8")

    latest = config.runs_dir() / "latest.json"
    latest.write_text(
        json.dumps(
            {
                "repo": delivery.repo,
                "sha": delivery.sha,
                "conclusion": outcome.conclusion,
                "reason": outcome.reason,
                "finished_at": outcome.finished_at,
                "report": str(report_path),
            },
            indent=2,
        )
        + "\n",
        "utf-8",
    )
    return report_path, summary_path
