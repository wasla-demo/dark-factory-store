"""The written record of one run: a JSON file and a short summary, kept forever.

Nothing here is ever deleted or overwritten: one directory per commit, holding the
report, the human summary, every command's log, the scanners' own reports, the
source it scanned and the junit file the suite wrote. The check run on GitHub
carries the verdict, the failing scenario ids and the finding ids; the reasoning,
the assertion text, the matched code and the logs stay on your disk, which is the
only place they belong.

Two things a reader should be able to answer from the report alone: what ran, in
what order, and why the verdict is what it is. `stage_order` is the order the
stages actually executed in; `scans` names the pinned image behind each one;
`findings` carries the stable id of everything found, with `new` telling this
commit's findings apart from the ones that were already there.
"""

from __future__ import annotations

import json
from pathlib import Path

from . import __version__
from .config import Config
from .payload import Delivery
from .runner_types import Outcome, utc_now

SCHEMA_VERSION = 2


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
    if outcome.stage_order:
        lines.append(f"- stages run, in order: {' -> '.join(outcome.stage_order)}")
    lines.append("")
    lines.append(f"**Reason:** {outcome.reason}")
    lines.append("")

    if outcome.finding_counts:
        tally = outcome.finding_counts
        new = len([finding for finding in outcome.findings if finding.new])
        lines.append(
            f"Findings: {tally.get('total', 0)} total, {tally.get('critical', 0)} critical, "
            f"{tally.get('high', 0)} high, {new} new on this commit."
        )
        lines.append("")
        for finding in outcome.findings:
            lines.append(f"- {finding.as_line()}")
        if outcome.merged_findings:
            lines.append("")
            lines.append("Reported by more than one engine (kept by precedence):")
            for merged in outcome.merged_findings:
                lines.append(
                    f"- `{merged['id']}` {merged['rule']} in `{merged['path']}`: "
                    f"kept {merged['kept']}, dropped {merged['dropped']}"
                )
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

    if outcome.scans:
        lines.append("")
        lines.append("Security stages:")
        lines.append("")
        lines.append("| stage | engine | image | findings | blocking |")
        lines.append("| --- | --- | --- | --- | --- |")
        for name, scan in outcome.scans.items():
            if not isinstance(scan, dict):
                continue
            lines.append(
                f"| {name} | {scan.get('engine', '')} | `{scan.get('image', '')}` | "
                f"{scan.get('findings', '-')} | {scan.get('blocking', '-')} |"
            )
        rules = (outcome.scans.get("code") or {}).get("rules") or {}
        if rules.get("rules"):
            lines.append("")
            lines.append(
                f"Semgrep rules: {', '.join(rules['rules'])} "
                f"(lock version {rules.get('version')}, updated {rules.get('updated_at')}, "
                f"lock sha256 `{str(rules.get('lock_sha256'))[:12]}`)"
            )
        database = (outcome.scans.get("image") or {}).get("database") or {}
        if database:
            age = database.get("age_hours")
            state = f"present, {age}h old" if database.get("present") else "missing"
            lines.append(f"Trivy database: {state}")

    lines.append("")
    lines.append("Steps:")
    lines.append("")
    lines.append("| step | stage | result | seconds | exit | log |")
    lines.append("| --- | --- | --- | --- | --- | --- |")
    for step in outcome.steps:
        lines.append(
            f"| {step.name} | {step.stage or '-'} | {step.status} | {step.seconds:.1f} | "
            f"{step.exit_code if step.exit_code is not None else ''} | "
            f"{'`logs/' + step.log + '`' if step.log else '-'} |"
        )
    lines.append("")
    lines.append("Limits the containers ran under:")
    lines.append("")
    for key, value in outcome.limits.items():
        if isinstance(value, dict):
            lines.append(f"- {key}: " + ", ".join(f"{k}={v}" for k, v in value.items()))
        else:
            lines.append(f"- {key}: {value}")
    lines.append("")

    if outcome.advisory:
        advisory = outcome.advisory
        lines.append("Advisory review (cannot change the verdict):")
        lines.append("")
        if advisory.get("status") == "ran":
            confidence = advisory.get("confidence")
            lines.append(
                f"- model: `{advisory.get('model')}`, confidence: "
                f"{confidence if confidence is not None else 'not given'}"
            )
            if advisory.get("summary"):
                lines.append(f"- summary: {advisory.get('summary')}")
            for note in advisory.get("notes") or []:
                lines.append(f"- {note}")
            if not advisory.get("diff_included"):
                lines.append("- the diff was withheld from the model: secret findings are present")
        else:
            reason = advisory.get("error") or "no reason given"
            lines.append(f"- not run ({advisory.get('status')}): {reason}")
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
        "stage_order": outcome.stage_order,
        "source": outcome.source,
        "scans": outcome.scans,
        "findings": [finding.as_json() for finding in outcome.findings],
        "merged_findings": outcome.merged_findings,
        "finding_counts": outcome.finding_counts,
        "advisory": outcome.advisory,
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
