"""A stand-in for the docker CLI, for the judge's own tests.

It records every invocation as one JSON line, then behaves like docker would for
the cases the runner has to handle: a good run, a pull that fails, a container
that never becomes healthy, a suite that fails, a suite that skips, a suite that
writes no junit file, and a suite that hangs.

This is a test double, not the real thing: it proves the judge builds the right
commands and reaches the right verdict for each outcome. Whether docker itself
does what those commands ask is proven on a host that has docker.
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

LOG = Path(os.environ.get("FAKE_RUNTIME_LOG", "/tmp/fake-runtime.jsonl"))
MODE = os.environ.get("FAKE_RUNTIME_MODE", "ok")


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

    if command == "logs":
        print("app: uvicorn running on http://0.0.0.0:8000")
        return 0

    if command == "remove":
        return 0

    if command == "run":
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
        return 0

    print(f"fake runtime: unknown command {command}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
