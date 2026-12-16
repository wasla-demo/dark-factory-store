"""A stand-in for the docker CLI, for the judge's own tests.

It records every invocation as one JSON line, then behaves like docker would for
the cases the runner has to handle: a good run, a pull that fails, a container
that never becomes healthy, a suite that fails, a suite that skips, a suite that
writes no junit file, a suite that hangs - and, for the three security engines,
a clean scan, a scan that finds something, and a scan that breaks.

The engine modes are chosen by FAKE_RUNTIME_MODE:

    ok                every scan runs and reports nothing
    secret            gitleaks reports one secret
    code-finding      semgrep reports one ERROR finding
    code-info         semgrep reports one INFO finding (recorded, not blocking)
    cve               trivy reports one fixable HIGH vulnerability
    scan-error        the scan exits 2 and writes no report
    scan-no-report    the scan exits 0 and writes no report
    scan-bad-json     the scan writes a report that is not JSON
    scan-timeout      the scan hangs
    db-fail           the trivy database refresh fails
    duplicate-finding gitleaks and semgrep report the same rule at the same place

This is a test double, not the real thing: it proves the judge builds the right
commands, runs them in the right order and reaches the right verdict for each
outcome. Whether docker itself does what those commands ask is proven on a host
that has docker.
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

LOG = Path(os.environ.get("FAKE_RUNTIME_LOG", "/tmp/fake-runtime.jsonl"))
MODE = os.environ.get("FAKE_RUNTIME_MODE", "ok")

GITLEAKS_REPORT = [
    {
        "RuleID": "generic-api-key",
        "File": "app/config.py",
        "StartLine": 12,
        "EndLine": 12,
        "Match": "API_KEY = REDACTED",
        "Secret": "REDACTED",
        "Description": "Generic API Key",
    }
]

SEMGREP_REPORT = {
    "results": [
        {
            "check_id": "wasla.python.eval-exec",
            "path": "app/routes.py",
            "start": {"line": 40},
            "extra": {
                "severity": "ERROR",
                "message": "eval() runs a string as code",
                "lines": "    eval(payload)",
            },
        }
    ],
    "errors": [],
}

SEMGREP_INFO_REPORT = {
    "results": [
        {
            "check_id": "wasla.python.note",
            "path": "app/routes.py",
            "start": {"line": 7},
            "extra": {"severity": "INFO", "message": "worth a look", "lines": "    x = 1"},
        }
    ],
    "errors": [],
}

TRIVY_REPORT = {
    "SchemaVersion": 2,
    "Results": [
        {
            "Target": "store (debian 12.5)",
            "Vulnerabilities": [
                {
                    "VulnerabilityID": "CVE-2024-1234",
                    "PkgName": "libssl3",
                    "InstalledVersion": "3.0.11-1",
                    "FixedVersion": "3.0.13-1",
                    "Severity": "HIGH",
                    "Title": "libssl3: heap overflow while parsing a certificate",
                }
            ],
        }
    ],
}


def record(argv: list[str]) -> None:
    with LOG.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(argv) + "\n")


def junit(path: Path, failures: int, skipped: int, total: int) -> None:
    cases: list[str] = []
    for index in range(total):
        name = f"test_scenario_{index}"
        if index < failures:
            body = (
                '<failure message="assertion text that must never reach a check run">'
                "expected 2, got 1</failure>"
            )
        elif index < failures + skipped:
            body = "<skipped/>"
        else:
            body = ""
        cases.append(
            f'<testcase classname="tests.test_acceptance" file="tests/test_acceptance.py" '
            f'name="{name}">{body}</testcase>'
        )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        f'<?xml version="1.0"?><testsuite tests="{total}">' + "".join(cases) + "</testsuite>",
        encoding="utf-8",
    )


def host_dir_for(argv: list[str], container_path: str) -> Path | None:
    for index, arg in enumerate(argv):
        if arg == "--volume":
            host, _, container = argv[index + 1].partition(":")
            if container.split(":")[0] == container_path:
                return Path(host)
    return None


def engine_for(argv: list[str]) -> str:
    for arg in argv:
        if "gitleaks" in arg:
            return "gitleaks"
        if "semgrep" in arg:
            return "semgrep"
        if "trivy" in arg:
            return "trivy"
    return ""


def write_report(engine: str, out_dir: Path, payload) -> None:
    name = {"gitleaks": "gitleaks.json", "semgrep": "semgrep.json", "trivy": "trivy.json"}[engine]
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / name).write_text(json.dumps(payload), encoding="utf-8")


def run_scan(argv: list[str], engine: str) -> int:
    out_dir = host_dir_for(argv, "/out")
    if MODE == "scan-timeout":
        time.sleep(600)
        return 124
    if MODE == "scan-error":
        print(f"{engine}: could not load its configuration", file=sys.stderr)
        return 2
    if out_dir is None:
        print(f"{engine}: no /out volume", file=sys.stderr)
        return 2
    if MODE == "scan-no-report":
        return 0
    if MODE == "scan-bad-json":
        (
            out_dir
            / {"gitleaks": "gitleaks.json", "semgrep": "semgrep.json", "trivy": "trivy.json"}[
                engine
            ]
        ).write_text("not json at all", encoding="utf-8")
        return 0

    if engine == "gitleaks":
        if MODE in ("secret", "duplicate-finding"):
            write_report("gitleaks", out_dir, GITLEAKS_REPORT)
        else:
            write_report("gitleaks", out_dir, [])
    elif engine == "semgrep":
        if MODE == "code-finding":
            write_report("semgrep", out_dir, SEMGREP_REPORT)
        elif MODE == "code-info":
            write_report("semgrep", out_dir, SEMGREP_INFO_REPORT)
        elif MODE == "duplicate-finding":
            # Same rule id and same redacted match as gitleaks, at a different
            # line: one finding, not two, and not "new" because the line moved.
            write_report(
                "semgrep",
                out_dir,
                {
                    "results": [
                        {
                            "check_id": "generic-api-key",
                            "path": "app/config.py",
                            "start": {"line": 90},
                            "extra": {
                                "severity": "ERROR",
                                "message": "API key committed",
                                "lines": "API_KEY = REDACTED",
                            },
                        }
                    ],
                    "errors": [],
                },
            )
        else:
            write_report("semgrep", out_dir, {"results": [], "errors": []})
    else:
        if MODE == "cve":
            write_report("trivy", out_dir, TRIVY_REPORT)
        else:
            write_report("trivy", out_dir, {"SchemaVersion": 2, "Results": []})
    return 0


def main(argv: list[str]) -> int:
    record(argv)
    if not argv:
        return 2
    command = argv[0]

    if command == "login":
        if MODE == "login-fail":
            print("Error response from daemon: unauthorized", file=sys.stderr)
            return 1
        print("Login Succeeded")
        return 0

    if command == "pull":
        if MODE == "pull-fail":
            print("Error response from daemon: manifest unknown", file=sys.stderr)
            return 1
        print("pulled")
        return 0

    if command == "image":
        print("sha256:deadbeef ghcr.io/wasla-demo/dark-factory-store@sha256:cafebabe")
        return 0

    if command == "save":
        target = Path(argv[argv.index("--output") + 1])
        target.parent.mkdir(parents=True, exist_ok=True)
        if MODE == "save-fail":
            print("Error response from daemon: no such image", file=sys.stderr)
            return 1
        target.write_bytes(b"fake image archive")
        print(f"saved {target}")
        return 0

    if command == "logs":
        print("app: uvicorn running on http://0.0.0.0:8000")
        return 0

    if command == "remove":
        return 0

    if command == "run":
        if "--download-db-only" in argv:
            if MODE == "db-fail":
                print("FATAL failed to download vulnerability DB", file=sys.stderr)
                return 1
            print("db downloaded")
            return 0
        if "--detach" in argv:
            print("container-id-from-fake-runtime")
            return 0
        if "python" in argv and "-c" in argv:
            if MODE == "health-fail":
                print("not healthy after 1 seconds; last: URLError")
                return 1
            print('healthy: {"status":"ok"}')
            return 0
        if "pytest" in argv:
            if MODE == "suite-timeout":
                time.sleep(600)
                return 124
            out_dir = host_dir_for(argv, "/out")
            if out_dir is None or MODE == "no-junit":
                return 0
            if MODE == "suite-fail":
                junit(out_dir / "junit.xml", failures=2, skipped=0, total=5)
                return 1
            if MODE == "suite-skip":
                junit(out_dir / "junit.xml", failures=0, skipped=1, total=3)
                return 0
            if MODE == "zero-tests":
                junit(out_dir / "junit.xml", failures=0, skipped=0, total=0)
                return 5
            junit(out_dir / "junit.xml", failures=0, skipped=0, total=7)
            return 0
        engine = engine_for(argv)
        if engine:
            return run_scan(argv, engine)
        return 0

    print(f"fake runtime: unknown command {command}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
