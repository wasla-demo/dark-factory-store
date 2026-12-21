#!/usr/bin/env python3
"""The gate: six deterministic stages. No LLM, no network, no judgement calls.

    python .gates/gates.py                 # run all six stages
    python .gates/gates.py --only lint,unit
    python .gates/gates.py --list
    python .gates/gates.py --json

Exit code 0 only when every stage that ran passed. A skipped stage is not a pass.

Stage 5 (build) builds the image and leaves the container running. Stage 6
(holdout) is the one the coding agent cannot read: it runs the private acceptance
suite that CI clones into .holdout/, over HTTP, against that container. The suite
imports nothing from this repo, so it can only see what a real client sees.

Locally the .holdout directory will be missing, and the stage then FAILS on
purpose. Never turn a missing holdout suite into a skip: a skip is a green light
the agent could give itself by deleting a folder.

Live status: every stage start, every stage end and the final verdict are emitted
as one JSON object each and POSTed to GATE_WEBHOOK_URL when that variable is set.
The same events plus the verdict are written to .gates/gate-status.json on every
run. The webhook is best effort: unset, slow or broken, the gate prints one line
and carries on, because a status feed must never be able to turn a green run red.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import http.client
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse
from dataclasses import asdict, dataclass, field
from pathlib import Path

from defusedxml import ElementTree as ET


def _http_request(
    url: str,
    *,
    method: str = "GET",
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 5.0,
) -> tuple[int, bytes]:
    """Perform an HTTP/HTTPS request strictly rejecting non-network schemes (e.g. file://)."""
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"Unsupported or invalid URL scheme for HTTP request: {url!r}")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    target = parsed.path or "/"
    if parsed.query:
        target = f"{target}?{parsed.query}"
    conn_cls = (
        http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
    )
    conn = conn_cls(parsed.hostname, port, timeout=timeout)
    try:
        conn.request(method, target, body=body, headers=headers or {})
        response = conn.getresponse()
        return response.status, response.read()
    finally:
        conn.close()


ROOT = Path(__file__).resolve().parent.parent
REPORT_PATH = ROOT / ".gates" / "report.json"
SECRETS_BASELINE_PATH = ROOT / ".gates" / "secrets-baseline.json"
HOLDOUT_DIR = Path(os.environ.get("HOLDOUT_DIR", ROOT / ".holdout"))
MUTATION_DIR = ROOT / "mutants"
MUTATION_CACHE = ROOT / ".mutmut-cache"
# What the acceptance suite passed on main, recorded by a run on main. See the
# classification section for why it is a committed file and not a cache.
HOLDOUT_BASELINE = Path(
    os.environ.get("HOLDOUT_BASELINE", ROOT / ".gates" / "holdout-baseline.json")
)
IMAGE_TAG = "dark-factory-store:gate"
CONTAINER_NAME = "dark-factory-store-gate"
DEFAULT_PORT = int(os.environ.get("GATE_PORT", "18080"))

# The coverage floor for the unit stage. The suite measures 96% of app/ today, so
# 92 leaves about twelve statements of room for a refactor or a Python-version
# difference, while deleting any one test module still fails the stage.
COVERAGE_PACKAGE = "app"
COVERAGE_FLOOR = 92.0

# A container user of "" is Docker's default, and that default is root.
ROOT_USER_VALUES = {"", "0", "root", "0:0", "root:root", "0:root", "root:0"}

# Live status feed. GATE_WEBHOOK_URL is optional: unset means no event leaves this
# machine and the run behaves exactly as it did before. Short timeout, no retries,
# nothing raised: a status feed must never be able to fail the gate.
WEBHOOK_URL = os.environ.get("GATE_WEBHOOK_URL", "").strip()
WEBHOOK_TIMEOUT_SECONDS = 5.0
STATUS_PATH = ROOT / ".gates" / "gate-status.json"
STATUS_SCHEMA_VERSION = 1
REPO_NAME = "dark-factory-store"

# What the build stage started, so the holdout stage can talk to it over HTTP.
RUNTIME: dict[str, str | None] = {"base_url": None, "admin_token": None, "container": None}


@dataclass
class StageResult:
    name: str
    status: str  # pass | fail | skipped
    seconds: float
    summary: str
    output: str = ""
    details: dict = field(default_factory=dict)


# --------------------------------------------------------------------------- helpers


def run(
    cmd: list[str],
    timeout: int = 600,
    cwd: Path = ROOT,
    extra_env: dict[str, str] | None = None,
) -> tuple[int, str]:
    env = dict(os.environ)
    env.update(extra_env or {})
    env["PYTHONPATH"] = str(ROOT)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except FileNotFoundError:
        return 127, f"command not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, f"timed out after {timeout}s: {' '.join(cmd)}"
    return proc.returncode, (proc.stdout or "") + (proc.stderr or "")


def tail(text: str, lines: int = 40) -> str:
    rows = [row for row in text.strip().splitlines() if row.strip()]
    return "\n".join(rows[-lines:])


def python() -> str:
    return sys.executable


def last_summary_line(output: str) -> str:
    for row in reversed(output.strip().splitlines()):
        if re.search(r"\d+ (passed|failed|error)", row):
            return row.strip("= ").strip()
    return tail(output, 3).replace("\n", " / ")


def pytest_counts(xml_path: Path) -> tuple[int, int, int, int] | None:
    """Read pass/fail counts from pytest's own junit file instead of its console text."""
    if not xml_path.exists():
        return None
    try:
        root = ET.parse(xml_path).getroot()
    except ET.ParseError:
        return None
    suites = [root] if root.tag == "testsuite" else list(root)
    passed = failed = errors = skipped = 0
    for suite in suites:
        for case in suite.iter("testcase"):
            if case.find("failure") is not None:
                failed += 1
            elif case.find("error") is not None:
                errors += 1
            elif case.find("skipped") is not None:
                skipped += 1
            else:
                passed += 1
    return passed, failed, errors, skipped


def counts_summary(counts: tuple[int, int, int, int] | None) -> str:
    if counts is None:
        return ""
    passed, failed, errors, skipped = counts
    parts = [f"{passed} passed"]
    if failed:
        parts.append(f"{failed} failed")
    if errors:
        parts.append(f"{errors} error(s)")
    if skipped:
        parts.append(f"{skipped} skipped")
    return ", ".join(parts)


def utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def run_id() -> str:
    """One id per run: the Actions run plus its attempt, or a random local one."""
    actions_run = os.environ.get("GITHUB_RUN_ID", "").strip()
    if actions_run:
        attempt = os.environ.get("GITHUB_RUN_ATTEMPT", "1").strip()
        return f"gh-{actions_run}-{attempt}"
    return f"local-{secrets.token_hex(6)}"


def run_url() -> str | None:
    server = os.environ.get("GITHUB_SERVER_URL", "").strip().rstrip("/")
    repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
    actions_run = os.environ.get("GITHUB_RUN_ID", "").strip()
    if server and repo and actions_run:
        return f"{server}/{repo}/actions/runs/{actions_run}"
    return None


def pytest_skipped_ids(xml_path: Path) -> list[str]:
    """Ids of the skipped tests, read from the same junit file as the counts."""
    if not xml_path.exists():
        return []
    try:
        root = ET.parse(xml_path).getroot()
    except ET.ParseError:
        return []
    suites = [root] if root.tag == "testsuite" else list(root)
    ids: list[str] = []
    for suite in suites:
        for case in suite.iter("testcase"):
            if case.find("skipped") is None:
                continue
            path = case.get("file") or case.get("classname") or ""
            name = case.get("name") or "unknown"
            ids.append(f"{path}::{name}" if path else name)
    return ids


# ----------------------------------------------------------------- holdout classes
#
# The acceptance suite lives in a repository this one cannot read, and that is the
# point: it is the part of the test nobody can edit to fit their code. So this
# section never looks at the tests. It reads the JUnit report of one run and
# answers one question per scenario: was it passing on main, and is it passing now?
#
#     PASS_TO_PASS    passed on main, passes now       the change kept it working
#     REGRESSION      passed on main, fails now        the change broke it
#     FAIL_TO_PASS    not passing on main, passes now  the change fixed it
#     STILL_FAILING   not passing on main, fails now   the change did not fix it
#
# "Passing on main" comes from .gates/holdout-baseline.json: the ids a run on main
# recorded, with the commit and the date. It is a committed file, so changing it
# is a change to the gate and needs the gate-change-approved label. A baseline
# nobody can widen quietly is the only kind worth having.
#
# What a red run may say, and what it may not:
#
#     it prints   the scenario id, its class, its outcome, how long it took, and a
#                 coarse failure kind: assertion, connection, timeout or other
#     it never    prints the test's source, its docstring, or the text of the
#                 assertion that failed
#
# The id and the coarse kind tell a reviewer which behaviour broke and whether to
# look at the pull request or at main. The assertion text is the part that would
# hand the suite to whoever reads the log.

PASS_TO_PASS = "PASS_TO_PASS"
REGRESSION = "REGRESSION"
FAIL_TO_PASS = "FAIL_TO_PASS"
STILL_FAILING = "STILL_FAILING"
HOLDOUT_ORDER = (REGRESSION, STILL_FAILING, FAIL_TO_PASS, PASS_TO_PASS)

# A closed vocabulary for a failure. The exception class is mapped onto it because
# a class name can be specific enough to describe the assertion.
FAILURE_KINDS = (
    ("assert", "assertion"),
    ("timeout", "timeout"),
    ("connect", "connection"),
    ("http", "connection"),
)

# Set by --record-holdout-baseline. Off by default: a baseline that updates itself
# is not a baseline.
RECORD_BASELINE = False


class HoldoutBaselineError(Exception):
    """The baseline file exists and cannot be trusted."""


@dataclass(frozen=True)
class HoldoutScenario:
    scenario_id: str
    outcome: str  # passed | failed | error | skipped
    seconds: float = 0.0
    kind: str = ""  # assertion | connection | timeout | other, on failures only

    @property
    def passing(self) -> bool:
        return self.outcome == "passed"


def failure_kind(exc_type: str) -> str:
    lowered = (exc_type or "").lower()
    for needle, kind in FAILURE_KINDS:
        if needle in lowered:
            return kind
    return "other"


# pytest's junit writer often leaves the type attribute off a failure, so the
# exception class has to come out of the traceback. It is read and thrown away:
# only the word this function returns ever leaves this module.
EXC_LINE = re.compile(r"^\s*E\s+([A-Za-z_][\w.]*)(?::|$)")


def failure_kind_of(element) -> str:
    exc_type = element.get("type") or ""
    if not exc_type:
        for line in (element.text or "").splitlines():
            match = EXC_LINE.match(line)
            if match:
                exc_type = match.group(1)
                break
    return failure_kind(exc_type)


def read_holdout_scenarios(xml_path: Path) -> list[HoldoutScenario]:
    """One row per scenario, from pytest's junit file. Ids and outcomes only."""
    if not xml_path.exists():
        return []
    try:
        root = ET.parse(xml_path).getroot()
    except ET.ParseError:
        return []
    suites = [root] if root.tag == "testsuite" else list(root)
    rows: list[HoldoutScenario] = []
    for suite in suites:
        for case in suite.iter("testcase"):
            path = case.get("file") or case.get("classname") or ""
            name = case.get("name") or "unknown"
            scenario_id = f"{path}::{name}" if path else name
            outcome = "passed"
            kind = ""
            failure = case.find("failure")
            error = case.find("error")
            if failure is not None:
                outcome = "failed"
                kind = failure_kind_of(failure)
            elif error is not None:
                outcome = "error"
                kind = failure_kind_of(error)
            elif case.find("skipped") is not None:
                outcome = "skipped"
            try:
                seconds = float(case.get("time") or 0.0)
            except ValueError:
                seconds = 0.0
            rows.append(HoldoutScenario(scenario_id, outcome, seconds, kind))
    return rows


def load_holdout_baseline(path: Path) -> tuple[set[str], dict]:
    """The ids that passed on main, and the record that says when that was."""
    if not path.exists():
        return set(), {}
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise HoldoutBaselineError(f"{path.name} is not valid JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise HoldoutBaselineError(f"{path.name} must be a JSON object")
    scenarios = payload.get("scenarios")
    if not isinstance(scenarios, list) or not all(isinstance(item, str) for item in scenarios):
        raise HoldoutBaselineError(f"{path.name}: scenarios must be a list of strings")
    return set(scenarios), payload


def classify_holdout(
    rows: list[HoldoutScenario], baseline: set[str]
) -> dict[str, list[HoldoutScenario]]:
    classes: dict[str, list[HoldoutScenario]] = {name: [] for name in HOLDOUT_ORDER}
    for row in rows:
        if row.passing:
            name = PASS_TO_PASS if row.scenario_id in baseline else FAIL_TO_PASS
        else:
            # A skip is not a pass, here as everywhere else in this gate.
            name = REGRESSION if row.scenario_id in baseline else STILL_FAILING
        classes[name].append(row)
    return classes


def render_holdout_counts(classes: dict[str, list[HoldoutScenario]]) -> str:
    parts = [f"{len(classes[name])} {name.lower()}" for name in HOLDOUT_ORDER if classes[name]]
    return ", ".join(parts) or "no scenarios"


def render_holdout(classes: dict[str, list[HoldoutScenario]]) -> str:
    """The classification as text, and nothing the suite did not classify.

    Every row here is built from an id, an outcome and a duration. No assertion
    text, no test source, no docstring: see the section comment.
    """
    lines = [render_holdout_counts(classes)]
    for name in (REGRESSION, STILL_FAILING, FAIL_TO_PASS):
        for row in sorted(classes[name], key=lambda item: item.scenario_id):
            detail = row.outcome if not row.kind else f"{row.outcome} ({row.kind})"
            lines.append(f"  {name:<13} {row.scenario_id}  {detail} in {row.seconds:.1f}s")
    return "\n".join(lines)


def holdout_baseline_document(ids: list[str], commit: str, recorded_at: str) -> dict:
    return {
        "note": (
            "Scenario ids that passed on main, recorded by a run on main. The holdout stage "
            "reads this to tell a regression from a scenario that never passed. Changing it is "
            "a change to the gate: it needs the gate-change-approved label."
        ),
        "recorded_at": recorded_at,
        "recorded_commit": commit,
        "scenarios": sorted(ids),
    }


class StatusFeed:
    """One JSON event per stage start, stage end and final verdict.

    Events are appended to `events` and, when a webhook URL is configured, POSTed
    one at a time as they happen. Posting is best effort by construction: every
    failure is swallowed and reported on stderr, never raised.
    """

    def __init__(self, repo: str, sha: str, webhook_url: str, url: str | None) -> None:
        self.repo = repo
        self.sha = sha
        self.webhook_url = webhook_url
        self.run_url = url
        self.run_id = run_id()
        self.started_at = utc_now()
        self.events: list[dict] = []

    @property
    def enabled(self) -> bool:
        return bool(self.webhook_url)

    def emit(
        self,
        event: str,
        stage: str | None = None,
        status: str | None = None,
        duration_ms: int | None = None,
        failing_scenarios: list[str] | None = None,
    ) -> dict:
        payload = {
            "schema_version": STATUS_SCHEMA_VERSION,
            "event": event,
            "run_id": self.run_id,
            "repo": self.repo,
            "sha": self.sha,
            "stage": stage,
            "status": status,
            "duration_ms": duration_ms,
            "failing_scenarios": list(failing_scenarios or []),
            "timestamp": utc_now(),
            "run_url": self.run_url,
        }
        self.events.append(payload)
        self.post(payload)
        return payload

    def post(self, payload: dict) -> None:
        if not self.webhook_url:
            return
        try:
            _http_request(
                self.webhook_url,
                method="POST",
                body=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json", "User-Agent": "dark-factory-gate"},
                timeout=WEBHOOK_TIMEOUT_SECONDS,
            )
        except Exception as exc:  # best effort: a broken webhook never fails the gate
            print(f"GATE webhook: {type(exc).__name__}: {exc} (ignored)", file=sys.stderr)

    def write_status(self, verdict: str) -> Path:
        """gate-status.json: the events plus the final verdict, written on every run."""
        document = {
            "schema_version": STATUS_SCHEMA_VERSION,
            "run_id": self.run_id,
            "repo": self.repo,
            "sha": self.sha,
            "run_url": self.run_url,
            "verdict": verdict,
            "started_at": self.started_at,
            "finished_at": utc_now(),
            "webhook_configured": self.enabled,
            "events": self.events,
        }
        STATUS_PATH.parent.mkdir(parents=True, exist_ok=True)
        STATUS_PATH.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
        return STATUS_PATH


# --------------------------------------------------------------------------- stages

SECRET_PATTERNS = [
    (re.compile(r"AKIA[0-9A-Z]{16}"), "AWS access key id"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), "GitHub token"),
    (re.compile(r"github_pat_[A-Za-z0-9_]{20,}"), "GitHub fine-grained token"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "private key block"),
    (re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"), "API key"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}"), "Slack token"),
]
ASSIGNMENT = re.compile(
    r"(?i)\b(?:password|passwd|secret|token|api_key|apikey)\b\s*[:=]\s*[\"']([^\"'\n]{16,})[\"']"
)
PLACEHOLDER_HINTS = ("change-me", "changeme", "example", "your-", "xxx", "${", "<", "placeholder")


def load_secret_baseline() -> tuple[list[dict], str]:
    """Triaged findings from .gates/secrets-baseline.json, each with a reason.

    An entry names one exact match: the file, the rule that fired, and a hash of
    the matched value. A different secret on the same file hashes differently and
    still fails the stage. Nothing here can be a pattern, so a wildcard path, a
    malformed hash, a missing reason or a file that is not readable JSON makes the
    baseline broken, and a broken baseline fails the stage instead of quietly
    suppressing nothing.
    """
    if not SECRETS_BASELINE_PATH.exists():
        return [], ""
    try:
        raw = json.loads(SECRETS_BASELINE_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return [], f"baseline is not readable JSON: {exc}"
    entries = raw.get("entries") if isinstance(raw, dict) else None
    if not isinstance(entries, list):
        return [], "baseline has no entries list"
    clean: list[dict] = []
    for index, entry in enumerate(entries, start=1):
        if not isinstance(entry, dict):
            return [], f"baseline entry {index} is not an object"
        missing = [
            key
            for key in ("file", "rule", "value_sha256_16", "reason")
            if not str(entry.get(key) or "").strip()
        ]
        if missing:
            return [], f"baseline entry {index} is missing {', '.join(missing)}"
        digest = str(entry["value_sha256_16"]).strip().lower()
        if not re.fullmatch(r"[0-9a-f]{16}", digest):
            return [], f"baseline entry {index} has a hash that is not 16 hex characters"
        path = str(entry["file"]).strip()
        if any(token in path for token in ("*", "?", "[")):
            return [], f"baseline entry {index} uses a wildcard in the file path"
        clean.append({"file": path, "rule": str(entry["rule"]).strip(), "hash": digest})
    return clean, ""


def finding_label(finding: dict) -> str:
    if finding["line"]:
        return f"{finding['file']}:{finding['line']}: {finding['rule']}"
    return f"{finding['file']}: {finding['rule']}"


def stage_secrets() -> StageResult:
    started = time.time()
    baseline, baseline_error = load_secret_baseline()
    if baseline_error:
        return StageResult(
            "secrets",
            "fail",
            time.time() - started,
            "the secrets baseline is broken",
            baseline_error,
        )

    tracked: list[str] = []
    code, out = run(["git", "ls-files"])
    if code == 0:
        tracked = [row for row in out.splitlines() if row.strip()]
    else:
        skip_dirs = {
            ".git",
            ".holdout",
            "__pycache__",
            ".ruff_cache",
            ".mypy_cache",
            ".pytest_cache",
        }
        for path in ROOT.rglob("*"):
            if not path.is_file():
                continue
            if any(part in skip_dirs for part in path.relative_to(ROOT).parts):
                continue
            tracked.append(str(path.relative_to(ROOT)))

    findings: list[dict] = []
    scanned = 0
    for rel in tracked:
        path = ROOT / rel
        if not path.is_file() or path.stat().st_size > 400_000:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        scanned += 1
        for lineno, line in enumerate(text.splitlines(), start=1):
            for pattern, label in SECRET_PATTERNS:
                for match in pattern.finditer(line):
                    findings.append(
                        {"file": rel, "line": lineno, "rule": label, "value": match.group(0)}
                    )
            match = ASSIGNMENT.search(line)
            if match:
                value = match.group(1)
                lowered = value.lower()
                if (
                    not any(hint in lowered for hint in PLACEHOLDER_HINTS)
                    and re.search(r"[A-Za-z]", value)
                    and re.search(r"[0-9]", value)
                ):
                    findings.append(
                        {
                            "file": rel,
                            "line": lineno,
                            "rule": "hard-coded credential",
                            "value": value,
                        }
                    )

    # These two are structural, not secrets: an empty value means no baseline entry
    # can ever hash-match them, so they cannot be silenced from the baseline file.
    holdout_tracked = [rel for rel in tracked if rel.startswith(".holdout/")]
    if holdout_tracked:
        findings.append(
            {
                "file": holdout_tracked[0],
                "line": 0,
                "rule": "holdout suite is committed",
                "value": "",
            }
        )

    gitignore = ROOT / ".gitignore"
    ignored = gitignore.read_text(encoding="utf-8") if gitignore.exists() else ""
    if ".holdout" not in ignored:
        findings.append(
            {
                "file": ".gitignore",
                "line": 0,
                "rule": ".gitignore does not ignore .holdout/",
                "value": "",
            }
        )

    remaining: list[str] = []
    baselined: list[str] = []
    used: set[int] = set()
    for finding in findings:
        digest = (
            hashlib.sha256(finding["value"].encode()).hexdigest()[:16] if finding["value"] else ""
        )
        match_index = None
        if digest:
            for index, entry in enumerate(baseline):
                if (
                    entry["file"] == finding["file"]
                    and entry["rule"] == finding["rule"]
                    and entry["hash"] == digest
                ):
                    match_index = index
                    break
        if match_index is None:
            remaining.append(finding_label(finding))
        else:
            used.add(match_index)
            baselined.append(finding_label(finding))

    stale = [
        f"{entry['file']}: {entry['rule']}"
        for index, entry in enumerate(baseline)
        if index not in used
    ]
    details = {
        "files_scanned": scanned,
        "findings": remaining,
        "baselined": baselined,
        "unused_baseline_entries": stale,
    }
    seconds = time.time() - started

    if remaining:
        notes = [f"{len(remaining)} finding(s)"]
        if baselined:
            notes.append(f"{len(baselined)} baselined")
        if stale:
            notes.append(f"{len(stale)} baseline entry/entries not seen in this tree")
        output_lines = remaining[:20]
        if baselined:
            output_lines += ["", "baselined, not failing the gate:"]
            output_lines += baselined[:20]
        return StageResult(
            "secrets", "fail", seconds, ", ".join(notes), "\n".join(output_lines), details
        )

    summary = f"{scanned} files scanned, no credentials, holdout not committed"
    if baselined:
        summary += f", {len(baselined)} baselined"
    if stale:
        summary += f", {len(stale)} baseline entry/entries not seen in this tree"
    return StageResult("secrets", "pass", seconds, summary, "", details)


def stage_lint() -> StageResult:
    started = time.time()
    code_check, out_check = run([python(), "-m", "ruff", "check", "."])
    code_fmt, out_fmt = run([python(), "-m", "ruff", "format", "--check", "."])
    if code_check == 127 or "No module named" in out_check:
        return StageResult(
            "lint", "fail", 0.0, "ruff is missing (pip install -r requirements-dev.txt)"
        )
    seconds = time.time() - started
    if code_check == 0 and code_fmt == 0:
        return StageResult("lint", "pass", seconds, "ruff check and ruff format --check clean")
    return StageResult(
        "lint",
        "fail",
        seconds,
        "ruff reported problems",
        tail(out_check + "\n" + out_fmt),
    )


def stage_types() -> StageResult:
    started = time.time()
    code, out = run([python(), "-m", "mypy"])
    if code == 127 or "No module named" in out:
        return StageResult(
            "types", "fail", 0.0, "mypy is missing (pip install -r requirements-dev.txt)"
        )
    seconds = time.time() - started
    if code == 0:
        return StageResult("types", "pass", seconds, "mypy clean")
    errors = [row for row in out.splitlines() if ": error:" in row]
    return StageResult(
        "types",
        "fail",
        seconds,
        f"{len(errors)} type error(s)",
        tail("\n".join(errors) or out),
    )


def read_coverage(path: Path) -> tuple[float, str]:
    """The total percentage from pytest-cov's JSON report, or a reason it is unusable."""
    if not path.exists():
        return 0.0, (
            "pytest-cov wrote no JSON report, so coverage cannot be checked. Install it with\n"
            "  pip install -r requirements-dev.txt"
        )
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        percent = float(data["totals"]["percent_covered"])
    except (OSError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
        return 0.0, f"the coverage report is unreadable: {exc}"
    return percent, ""


def stage_unit() -> StageResult:
    started = time.time()
    xml = Path(tempfile.gettempdir()) / "gate-unit.xml"
    coverage_json = Path(tempfile.gettempdir()) / "gate-coverage.json"
    for stale in (xml, coverage_json):
        stale.unlink(missing_ok=True)

    code, out = run(
        [
            python(),
            "-m",
            "pytest",
            "tests",
            "-q",
            "-p",
            "no:cacheprovider",
            f"--junitxml={xml}",
            f"--cov={COVERAGE_PACKAGE}",
            "--cov-report=term-missing",
            f"--cov-report=json:{coverage_json}",
        ],
        # Keep coverage's own data file out of the working tree.
        extra_env={"COVERAGE_FILE": str(Path(tempfile.gettempdir()) / "gate.coverage")},
    )
    seconds = time.time() - started

    if "unrecognized arguments" in out and "--cov" in out:
        return StageResult(
            "unit",
            "fail",
            seconds,
            "pytest-cov is missing (pip install -r requirements-dev.txt)",
            tail(out),
        )

    counts = pytest_counts(xml)
    summary = counts_summary(counts) or last_summary_line(out)
    if code != 0:
        return StageResult("unit", "fail", seconds, summary or "visible tests failed", tail(out))

    # A skipped test is not a pass: it shrinks the suite the gate stands behind,
    # the same way a skipped acceptance test does in the holdout stage.
    if counts is not None and counts[3]:
        skipped = pytest_skipped_ids(xml)
        return StageResult(
            "unit",
            "fail",
            seconds,
            f"visible tests were skipped ({summary})",
            "A skipped test is not a pass. Fix what it needs, or delete it in a commit\n"
            "that says why.\n" + "\n".join(skipped[:20]),
            {"skipped": skipped},
        )

    percent, coverage_error = read_coverage(coverage_json)
    if coverage_error:
        return StageResult("unit", "fail", seconds, "coverage was not measured", coverage_error)

    if percent < COVERAGE_FLOOR:
        return StageResult(
            "unit",
            "fail",
            seconds,
            f"coverage {percent:.1f}% is below the {COVERAGE_FLOOR:.0f}% floor",
            tail(out, 30),
            {"coverage_percent": round(percent, 2), "floor": COVERAGE_FLOOR},
        )

    return StageResult(
        "unit",
        "pass",
        seconds,
        f"{summary}, coverage {percent:.1f}% (floor {COVERAGE_FLOOR:.0f}%)",
        "",
        {"coverage_percent": round(percent, 2), "floor": COVERAGE_FLOOR},
    )


def stage_holdout() -> StageResult:
    started = time.time()
    tests_dir = HOLDOUT_DIR / "tests"
    if not tests_dir.is_dir():
        return StageResult(
            "holdout",
            "fail",
            time.time() - started,
            "private acceptance suite is missing",
            (
                f"Expected the holdout suite at {HOLDOUT_DIR}/tests.\n"
                "CI clones it with the HOLDOUT_TOKEN secret. Locally, run:\n"
                "  git clone https://github.com/<owner>/dark-factory-holdout.git .holdout\n"
                "This stage fails instead of skipping: a skip here is a free pass."
            ),
        )

    base_url = RUNTIME.get("base_url") or os.environ.get("STORE_BASE_URL")
    if not base_url:
        return StageResult(
            "holdout",
            "fail",
            time.time() - started,
            "the application is not running",
            (
                "The acceptance suite is black box: it imports nothing and talks HTTP to a store.\n"
                "Run the build stage first (it builds the image and boots the container), or\n"
                "point this stage at an instance that is already running:\n"
                "  python .gates/gates.py --only holdout --base-url http://127.0.0.1:8000\n"
                "This stage fails instead of skipping."
            ),
        )

    xml = Path(tempfile.gettempdir()) / "gate-holdout.xml"
    xml.unlink(missing_ok=True)
    code, out = run(
        [
            python(),
            "-m",
            "pytest",
            str(tests_dir),
            "-q",
            "-p",
            "no:cacheprovider",
            "--no-header",
            f"--junitxml={xml}",
        ],
        timeout=900,
        extra_env={
            "STORE_BASE_URL": str(base_url),
            "STORE_ADMIN_TOKEN": str(
                RUNTIME.get("admin_token") or os.environ.get("STORE_ADMIN_TOKEN", "dev-admin-token")
            ),
        },
    )
    seconds = time.time() - started
    counts = pytest_counts(xml)
    summary = counts_summary(counts) or last_summary_line(out)

    rows = read_holdout_scenarios(xml)
    try:
        baseline, baseline_meta = load_holdout_baseline(HOLDOUT_BASELINE)
    except HoldoutBaselineError as exc:
        return StageResult(
            "holdout",
            "fail",
            seconds,
            "the holdout baseline cannot be read",
            f"{exc}\nA baseline that cannot be read would turn every scenario into a guess.",
        )
    classes = classify_holdout(rows, baseline)
    regressions = [row.scenario_id for row in classes[REGRESSION]]
    report = render_holdout(classes)
    if not baseline:
        report += (
            "\n  no baseline recorded yet: every scenario is being read as one that has not "
            "passed on main.\n  Record it from a green run on main with "
            "`python .gates/gates.py --only holdout --record-holdout-baseline`."
        )
    details = {
        # The status feed names the scenarios that matter most first: the ones this
        # change broke, then the ones it left broken.
        "failing_scenarios": regressions + [row.scenario_id for row in classes[STILL_FAILING]],
        "holdout": {
            "baseline_commit": baseline_meta.get("recorded_commit"),
            "baseline_size": len(baseline),
            "classes": {name: len(classes[name]) for name in HOLDOUT_ORDER},
            "regressions": regressions,
            "fail_to_pass": [row.scenario_id for row in classes[FAIL_TO_PASS]],
        },
    }

    if RECORD_BASELINE:
        if code != 0 or (counts is not None and counts[3]):
            return StageResult(
                "holdout",
                "fail",
                seconds,
                "the baseline was not recorded: this run is not green",
                report,
                details,
            )
        ids = sorted(row.scenario_id for row in rows if row.passing)
        document = holdout_baseline_document(ids, git_sha(), utc_now())
        HOLDOUT_BASELINE.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
        # Printed so the run's log carries the file: the artifact is the copy to
        # commit, and the log is the copy a reader can check without downloading it.
        print(f"GATE baseline: {json.dumps(document, indent=2)}")
        return StageResult(
            "holdout",
            "pass",
            seconds,
            f"baseline recorded: {len(ids)} scenarios from {git_sha()} "
            f"({render_holdout_counts(classes)})",
            f"{report}\n\n{HOLDOUT_BASELINE.relative_to(ROOT)} is a change to the gate. "
            "Commit it on a branch that carries the gate-change-approved label.",
            details,
        )

    if counts is not None and counts[3] and code == 0:
        return StageResult(
            "holdout",
            "fail",
            seconds,
            f"acceptance tests were skipped ({summary})",
            "A skipped acceptance test is not a pass.\n\n" + report,
            details,
        )
    if code != 0:
        headline = (
            f"{len(regressions)} regression(s): behaviour that passed on main fails now"
            if regressions
            else f"{summary or 'acceptance suite failed'} against {base_url}"
        )
        return StageResult("holdout", "fail", seconds, headline, report, details)
    return StageResult(
        "holdout",
        "pass",
        seconds,
        f"{summary} against {base_url} ({render_holdout_counts(classes)})",
        "",
        details,
    )


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def wait_for_health(url: str, seconds: int = 60) -> tuple[bool, str]:
    deadline = time.time() + seconds
    body = ""
    while time.time() < deadline:
        try:
            status, raw = _http_request(url, timeout=2)
            body = raw.decode()
            if status == 200 and '"status":"ok"' in body.replace(" ", ""):
                return True, body
        except (OSError, http.client.HTTPException, ValueError):
            pass
        time.sleep(1)
    return False, body


def stage_build() -> StageResult:
    """Build the image and leave the container running for the holdout stage."""
    started = time.time()
    if shutil.which("docker") is None:
        return StageResult(
            "build",
            "fail",
            0.0,
            "docker is not installed",
            "This stage builds the image and boots the container. Install docker, or run the "
            "other stages with --only secrets,lint,types,unit.",
        )

    build_cmd = ["docker", "build", "-t", IMAGE_TAG, "."]
    if os.environ.get("GATE_DOCKER_CACHE") == "gha":
        # Layer cache lives in the Actions cache service. The workflow sets up buildx first;
        # locally this flag is unset and a plain docker build runs.
        build_cmd = [
            "docker",
            "buildx",
            "build",
            "--load",
            "--cache-from",
            "type=gha",
            "--cache-to",
            "type=gha,mode=max",
            "-t",
            IMAGE_TAG,
            ".",
        ]

    code, out = run(build_cmd, timeout=900)
    if code != 0:
        return StageResult("build", "fail", time.time() - started, "docker build failed", tail(out))

    teardown()
    port = DEFAULT_PORT if os.environ.get("GATE_PORT") else free_port()
    admin_token = secrets.token_hex(16)
    os.environ["ADMIN_TOKEN"] = admin_token  # `docker run -e ADMIN_TOKEN` forwards it by name
    code, out = run(
        [
            "docker",
            "run",
            "-d",
            "--name",
            CONTAINER_NAME,
            "-p",
            f"{port}:8000",
            "-e",
            "DATABASE_URL=sqlite:////tmp/gate.db",
            "-e",
            "ADMIN_TOKEN",
            IMAGE_TAG,
        ],
        timeout=120,
    )
    if code != 0:
        return StageResult("build", "fail", time.time() - started, "docker run failed", tail(out))

    # The image must not start as root. Docker's default user is root, and an empty
    # Config.User is that default, so an empty value is a failure, not a pass.
    code, user_out = run(
        ["docker", "inspect", "--format", "{{.Config.User}}", CONTAINER_NAME], timeout=60
    )
    container_user = user_out.strip()
    if code != 0:
        return StageResult(
            "build",
            "fail",
            time.time() - started,
            "could not read the container user",
            tail(user_out),
        )
    if container_user in ROOT_USER_VALUES:
        return StageResult(
            "build",
            "fail",
            time.time() - started,
            "container runs as root",
            "The image starts as uid 0 (Dockerfile sets no USER, or sets it to root).\n"
            "Create a non-root user in the Dockerfile, give it the paths the app writes to,\n"
            "and set USER before CMD. As root, every bug in the app is a bug with root in the\n"
            "container's namespaces.",
        )

    base_url = f"http://127.0.0.1:{port}"
    RUNTIME.update(base_url=base_url, admin_token=admin_token, container=CONTAINER_NAME)

    healthy, body = wait_for_health(f"{base_url}/health")
    seconds = time.time() - started
    if healthy:
        return StageResult(
            "build",
            "pass",
            seconds,
            f"image built, container up on {port} as uid {container_user}, /health answered {body}",
        )

    logs_code, logs = run(["docker", "logs", CONTAINER_NAME], timeout=60)
    return StageResult(
        "build",
        "fail",
        seconds,
        "container did not answer /health",
        tail(logs if logs_code == 0 else out),
    )


def teardown() -> None:
    container = RUNTIME.get("container")
    if container:
        run(["docker", "rm", "-f", str(container)], timeout=60)
    RUNTIME.update(base_url=None, admin_token=None, container=None)


# ------------------------------------------------------------------ mutation
#
# The floor is about the code the change touched, not the repository: a pull
# request is judged on the lines it wrote. mutmut runs over all of app/, because
# its copy of the tree has to import, and this stage then scores only the mutants
# whose function overlaps a changed line. The whole run costs about fifteen
# seconds today, so the cheap part is the running and the careful part is scope.
#
# The stage always says what it scored. "Nothing to mutate" is a pass with the
# reason printed, never a silent green.


def mutation_floor() -> float:
    """The floor, from the policy file so changing it needs the gate label."""
    path = ROOT / ".gates" / "security-policy.json"
    try:
        policy = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return 60.0
    section = policy.get("mutation") or {}
    try:
        return float(section.get("floor_percent", 60.0))
    except (TypeError, ValueError):
        return 60.0


def changed_app_lines() -> tuple[dict[str, set[int]], str]:
    """Lines added or changed under app/, and the base they were compared to."""
    ref = os.environ.get("GITHUB_BASE_REF") or "main"
    base = os.environ.get("MUTATION_BASE") or f"origin/{ref}"
    code, _ = run(["git", "rev-parse", "--verify", base], timeout=60)
    if code != 0:
        run(["git", "fetch", "--no-tags", "origin", ref], timeout=120)
        code, _ = run(["git", "rev-parse", "--verify", base], timeout=60)
    if code != 0:
        return {}, ""
    code, diff = run(["git", "diff", "--unified=0", f"{base}...HEAD", "--", "app"], timeout=60)
    if code != 0:
        return {}, ""
    lines: dict[str, set[int]] = {}
    current = ""
    for row in diff.splitlines():
        if row.startswith("+++ b/"):
            current = row[6:]
            lines.setdefault(current, set())
        elif row.startswith("@@") and current:
            match = re.match(r"@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@", row)
            if match:
                start = int(match.group(1))
                count = int(match.group(2) or 1)
                lines[current].update(range(start, start + count))
    return {name: rows for name, rows in lines.items() if rows}, base


def mutant_span(name: str) -> tuple[str, int, int] | None:
    """The file and line span a mutant name belongs to, from the module's own AST.

    Three answers, in order, and the third one is the point of the fallback:

    1. a function, a method or a class mutmut named, which is the span of that node;
    2. a module-level name, such as a constant mutmut mutated, which is the span of
       the assignment that defines it;
    3. the whole module, for a mutant on module-level code that has no name to
       find (an expression, a decorator, a bare call).

    Without 3, a mutant that resolved to nothing was counted as outside the scope
    and quietly dropped: a change to a module-level line scored as if the line had
    no mutants at all. Returning the module span instead means the file's changed
    lines decide, which can only pull more mutants in, never fewer. The cost is
    real and worth stating: a module-level mutant that survives now counts against
    the floor, where before it was invisible.
    """
    head = name.split("__mutmut_")[0]
    parts = head.split(".")
    if len(parts) < 2:
        return None
    module, leaf = ".".join(parts[:-1]), parts[-1]
    path = module.replace(".", "/") + ".py"
    source = ROOT / path
    if not source.exists():
        return None
    try:
        text = source.read_text(encoding="utf-8")
        tree = ast.parse(text)
    except (OSError, SyntaxError):
        return None
    wanted = {leaf, leaf[2:] if leaf.startswith("x_") else leaf}
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            if node.name in wanted:
                end = getattr(node, "end_lineno", None) or node.lineno
                return path, node.lineno, end
    for node in tree.body:
        if isinstance(node, ast.Assign):
            targets = node.targets
        elif isinstance(node, ast.AnnAssign):
            targets = [node.target]
        else:
            continue
        if any(isinstance(target, ast.Name) and target.id in wanted for target in targets):
            end = getattr(node, "end_lineno", None) or node.lineno
            return path, node.lineno, end
    return path, 1, max(len(text.splitlines()), 1)


def in_scope(scope: dict[str, set[int]], span: tuple[str, int, int] | None) -> bool:
    """Is any line of this mutant's span a line the change wrote?"""
    if span is None:
        return False
    path, first, last = span
    rows = scope.get(path)
    if not rows:
        return False
    return any(line in rows for line in range(first, last + 1))


def mutant_line(name: str) -> int | None:
    """The exact line mutmut changed, from the diff it prints for that mutant."""
    code, out = run([python(), "-m", "mutmut", "show", name], timeout=120)
    if code != 0:
        return None
    line = None
    for row in out.splitlines():
        if row.startswith("@@"):
            match = re.match(r"@@ -(\d+)(?:,\d+)? \+", row)
            if match:
                line = int(match.group(1))
            continue
        if line is None:
            continue
        if row.startswith("-"):
            return line
        line += 1
    return None


def stage_mutation() -> StageResult:
    started = time.time()
    floor = mutation_floor()
    scope, base = changed_app_lines()
    if not base:
        return StageResult(
            "mutation",
            "fail",
            time.time() - started,
            "the base ref could not be resolved",
            "scope: unknown. Without a base there is no changed set, and scoring the whole "
            "repository instead would report a number that is not about this change.",
        )
    if not scope:
        # Nothing to mutate is a pass by scope, and it is answered before mutmut
        # runs: twenty seconds of mutation on a change that touched no app code
        # would buy a number nobody asked for.
        return StageResult(
            "mutation",
            "pass",
            time.time() - started,
            "nothing to mutate: no changed lines under app/",
            f"scope: {base} -> no changed lines under app/\n"
            "There is no mutation score to compute for this change. "
            "This is a pass by scope, not by quality.",
        )
    shutil.rmtree(MUTATION_DIR, ignore_errors=True)
    MUTATION_CACHE.unlink(missing_ok=True)

    code, out = run(
        [python(), "-m", "mutmut", "run", "--max-children", "4"],
        timeout=1800,
        extra_env={"PYTHONDONTWRITEBYTECODE": "1"},
    )
    seconds = time.time() - started
    if code != 0:
        return StageResult("mutation", "fail", seconds, "mutmut itself failed", tail(out, 40))

    code, listing = run([python(), "-m", "mutmut", "results", "--all", "True"], timeout=300)
    if code != 0:
        return StageResult(
            "mutation", "fail", seconds, "mutmut results could not be read", tail(listing, 20)
        )
    mutants: list[tuple[str, str]] = []
    for row in listing.splitlines():
        row = row.strip()
        if "__mutmut_" not in row or ": " not in row:
            continue
        name, _, status = row.partition(": ")
        mutants.append((name, status.strip()))
    if not mutants:
        return StageResult("mutation", "fail", seconds, "mutmut reported no mutants at all")

    chosen: list[tuple[str, str]] = []
    outside = 0
    for name, status in mutants:
        span = mutant_span(name)
        if span is None:
            outside += 1
            continue
        if in_scope(scope, span):
            chosen.append((name, status))
        else:
            outside += 1

    scope_line = "scope: " + ", ".join(
        f"{path} ({len(rows)} changed lines)" for path, rows in sorted(scope.items())
    )
    if not chosen:
        return StageResult(
            "mutation",
            "pass",
            seconds,
            f"nothing to mutate: 0 of {len(mutants)} mutants fall on the changed lines",
            f"{scope_line}\nbase: {base}\n"
            "No mutant sits on a line this change wrote, so there is no score to compute. "
            "This is a pass by scope, not by quality.",
        )

    killed = [name for name, status in chosen if status == "killed"]
    survivors = [(name, status) for name, status in chosen if status != "killed"]
    score = 100.0 * len(killed) / len(chosen)
    report = [
        scope_line,
        f"base: {base}",
        f"mutants: {len(chosen)} in scope, {outside} outside the change, "
        f"{len(killed)} killed, {len(survivors)} not killed",
        f"score: {score:.1f}% against a floor of {floor:.0f}%",
    ]
    for name, status in sorted(survivors):
        where = mutant_line(name)
        path = name.split("__mutmut_")[0].replace(".", "/")
        report.append(
            f"  not killed ({status}): {name}  {path}:{where}"
            if where
            else f"  not killed ({status}): {name}  {path}"
        )
    text = "\n".join(report)

    if score < floor:
        return StageResult(
            "mutation",
            "fail",
            seconds,
            f"mutation score {score:.1f}% is below the floor of {floor:.0f}% "
            f"({len(killed)}/{len(chosen)} killed on the changed lines)",
            text,
        )
    return StageResult(
        "mutation",
        "pass",
        seconds,
        f"mutation score {score:.1f}% on {len(chosen)} mutants in scope "
        f"({len(killed)} killed, {len(survivors)} not killed)",
        text,
    )


STAGES = {
    "secrets": stage_secrets,
    "lint": stage_lint,
    "types": stage_types,
    "unit": stage_unit,
    "build": stage_build,
    "holdout": stage_holdout,
    "mutation": stage_mutation,
}
# build runs before holdout: the build stage is what starts the container the
# black-box acceptance suite talks to.
ORDER = ["secrets", "lint", "types", "unit", "mutation", "build", "holdout"]


# --------------------------------------------------------------------------- main


def git_sha() -> str:
    code, out = run(["git", "rev-parse", "--short", "HEAD"])
    return out.strip() if code == 0 else "no-git"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Deterministic gate runner")
    parser.add_argument("--only", help="comma separated stage names")
    parser.add_argument("--list", action="store_true", help="list stage names and exit")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    parser.add_argument(
        "--record-holdout-baseline",
        action="store_true",
        help="after a green holdout run, write .gates/holdout-baseline.json and stop",
    )
    parser.add_argument(
        "--base-url",
        help="run the black-box acceptance suite against an instance that is already running, "
        "instead of the container the build stage starts",
    )
    args = parser.parse_args(argv)

    if args.record_holdout_baseline:
        global RECORD_BASELINE
        RECORD_BASELINE = True
        if not args.only:
            args.only = "holdout"

    if args.list:
        print("\n".join(ORDER))
        return 0

    selected = ORDER
    if args.only:
        selected = [name.strip() for name in args.only.split(",") if name.strip()]
        unknown = [name for name in selected if name not in STAGES]
        if unknown:
            print(f"unknown stage(s): {', '.join(unknown)}", file=sys.stderr)
            return 2

    if args.base_url:
        RUNTIME["base_url"] = args.base_url
        RUNTIME["admin_token"] = os.environ.get("STORE_ADMIN_TOKEN", "dev-admin-token")

    sha = git_sha()
    feed = StatusFeed(
        repo=os.environ.get("GITHUB_REPOSITORY", "").strip() or REPO_NAME,
        sha=sha,
        webhook_url=WEBHOOK_URL,
        url=run_url(),
    )
    webhook_state = "configured" if feed.enabled else "not configured (events stay local)"
    print(f"GATE {REPO_NAME} @ {sha}")
    print(f"     run: {feed.run_id}")
    print(f"     webhook: {webhook_state}")
    print(f"     stages: {', '.join(selected)}")
    print("")

    results: list[StageResult] = []
    verdict = "FAIL"
    try:
        for name in selected:
            feed.emit("stage.start", stage=name, status="running")
            result = STAGES[name]()
            results.append(result)
            feed.emit(
                "stage.end",
                stage=name,
                status=result.status,
                duration_ms=round(result.seconds * 1000),
                failing_scenarios=result.details.get("failing_scenarios"),
            )
            print(
                f"[{result.status.upper():^4}] {name:<8} {result.seconds:6.1f}s  {result.summary}"
            )
            if result.status == "fail" and result.output:
                for row in result.output.splitlines():
                    print(f"         | {row}")
                print("")

        failed = [result for result in results if result.status == "fail"]
        skipped = [result for result in results if result.status == "skipped"]
        verdict = "PASS" if not failed and not skipped else "FAIL"
        print("")
        print(f"GATE RESULT: {verdict} ({len(results) - len(failed)}/{len(results)} stages passed)")
        feed.emit("run.verdict", status=verdict.lower())
    finally:
        # Written on every path out of here, a crash included: the workflow
        # uploads both files with `if: always()`.
        report = {
            "repo": REPO_NAME,
            "sha": sha,
            "verdict": verdict,
            "stages": [asdict(result) for result in results],
            "generated_at": utc_now(),
        }
        REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
        REPORT_PATH.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        feed.write_status(verdict)
        teardown()

    if args.json:
        print(json.dumps(report, indent=2))

    return 0 if verdict == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
