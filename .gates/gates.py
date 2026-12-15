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
"""

from __future__ import annotations

import argparse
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
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPORT_PATH = ROOT / ".gates" / "report.json"
HOLDOUT_DIR = Path(os.environ.get("HOLDOUT_DIR", ROOT / ".holdout"))
IMAGE_TAG = "dark-factory-store:gate"
CONTAINER_NAME = "dark-factory-store-gate"
DEFAULT_PORT = int(os.environ.get("GATE_PORT", "18080"))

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


def stage_secrets() -> StageResult:
    started = time.time()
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

    findings: list[str] = []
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
                if pattern.search(line):
                    findings.append(f"{rel}:{lineno}: {label}")
            match = ASSIGNMENT.search(line)
            if match:
                value = match.group(1)
                lowered = value.lower()
                if (
                    not any(hint in lowered for hint in PLACEHOLDER_HINTS)
                    and re.search(r"[A-Za-z]", value)
                    and re.search(r"[0-9]", value)
                ):
                    findings.append(f"{rel}:{lineno}: hard-coded credential")

    holdout_tracked = [rel for rel in tracked if rel.startswith(".holdout/")]
    if holdout_tracked:
        findings.append(f"holdout suite is committed: {holdout_tracked[0]}")

    gitignore = ROOT / ".gitignore"
    ignored = gitignore.read_text(encoding="utf-8") if gitignore.exists() else ""
    if ".holdout" not in ignored:
        findings.append(".gitignore does not ignore .holdout/")

    seconds = time.time() - started
    if findings:
        return StageResult(
            "secrets",
            "fail",
            seconds,
            f"{len(findings)} finding(s)",
            "\n".join(findings[:20]),
            {"files_scanned": scanned, "findings": findings},
        )
    return StageResult(
        "secrets",
        "pass",
        seconds,
        f"{scanned} files scanned, no credentials, holdout not committed",
        "",
        {"files_scanned": scanned},
    )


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


def stage_unit() -> StageResult:
    started = time.time()
    xml = Path(tempfile.gettempdir()) / "gate-unit.xml"
    code, out = run(
        [python(), "-m", "pytest", "tests", "-q", "-p", "no:cacheprovider", f"--junitxml={xml}"]
    )
    seconds = time.time() - started
    summary = counts_summary(pytest_counts(xml)) or last_summary_line(out)
    if code == 0:
        return StageResult("unit", "pass", seconds, summary, output="")
    return StageResult("unit", "fail", seconds, summary or "visible tests failed", tail(out))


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
    if counts is not None and counts[3] and code == 0:
        return StageResult(
            "holdout",
            "fail",
            seconds,
            f"acceptance tests were skipped ({summary})",
            "A skipped acceptance test is not a pass.",
        )
    if code == 0:
        return StageResult("holdout", "pass", seconds, f"{summary} against {base_url}")
    return StageResult(
        "holdout",
        "fail",
        seconds,
        f"{summary or 'acceptance suite failed'} against {base_url}",
        tail(out, 60),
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
            with urllib.request.urlopen(url, timeout=2) as response:
                body = response.read().decode()
                if response.status == 200 and '"status":"ok"' in body.replace(" ", ""):
                    return True, body
        except (urllib.error.URLError, ConnectionError, TimeoutError):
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

    base_url = f"http://127.0.0.1:{port}"
    RUNTIME.update(base_url=base_url, admin_token=admin_token, container=CONTAINER_NAME)

    healthy, body = wait_for_health(f"{base_url}/health")
    seconds = time.time() - started
    if healthy:
        return StageResult(
            "build",
            "pass",
            seconds,
            f"image built, container up on {port}, /health answered {body}",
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


STAGES = {
    "secrets": stage_secrets,
    "lint": stage_lint,
    "types": stage_types,
    "unit": stage_unit,
    "build": stage_build,
    "holdout": stage_holdout,
}
# build runs before holdout: the build stage is what starts the container the
# black-box acceptance suite talks to.
ORDER = ["secrets", "lint", "types", "unit", "build", "holdout"]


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
        "--base-url",
        help="run the black-box acceptance suite against an instance that is already running, "
        "instead of the container the build stage starts",
    )
    args = parser.parse_args(argv)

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
    print(f"GATE dark-factory-store @ {sha}")
    print(f"     stages: {', '.join(selected)}")
    print("")

    results: list[StageResult] = []
    try:
        for name in selected:
            result = STAGES[name]()
            results.append(result)
            print(
                f"[{result.status.upper():^4}] {name:<8} {result.seconds:6.1f}s  {result.summary}"
            )
            if result.status == "fail" and result.output:
                for row in result.output.splitlines():
                    print(f"         | {row}")
                print("")
    finally:
        teardown()

    failed = [result for result in results if result.status == "fail"]
    skipped = [result for result in results if result.status == "skipped"]
    verdict = "PASS" if not failed and not skipped else "FAIL"
    print("")
    print(f"GATE RESULT: {verdict} ({len(results) - len(failed)}/{len(results)} stages passed)")

    report = {
        "repo": "dark-factory-store",
        "sha": sha,
        "verdict": verdict,
        "stages": [asdict(result) for result in results],
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    REPORT_PATH.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    if args.json:
        print(json.dumps(report, indent=2))

    return 0 if verdict == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
