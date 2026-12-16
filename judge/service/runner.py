"""Pull the image by its commit tag, run it under hard limits, run the private suite.

The order is the argument for the whole design:

1. `pull` the image named by the delivery. The tag is the commit sha and the
   payload check already refused anything else, so what runs is what GitHub
   built for this commit, not a moving `latest`.
2. `run` it with the limits below. The app container gets its own network
   namespace with no route anywhere (`--network none`), a read-only root
   filesystem with two small tmpfs mounts, a memory cap, a cpu cap, a pid cap,
   no capabilities, and no way to gain any.
3. `health` a second container joins the app's network namespace and polls
   `/health` on loopback. Nothing is published to the host, so the app is not
   reachable from this machine at all.
4. `suite` a third container joins the same namespace, mounts the private
   acceptance suite read-only, and runs it with pytest. It writes only its junit
   file, into a directory this service owns.
5. teardown, always, in a `finally`.

Any failure in any step is a failure verdict. There is no path here that returns
success because something could not be checked.
"""

from __future__ import annotations

import os
import subprocess
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

from .config import Config
from .payload import Delivery

APP_PORT = 8000
CONTAINER_LABEL = "dark-factory-judge"

# Polls the app over loopback from inside the app's own network namespace, and
# exits 0 only when /health answered the same body the store's own gate waits for.
PROBE = (
    "import sys, time, urllib.request\n"
    "port = {port}\n"
    "deadline = time.time() + int(sys.argv[1])\n"
    "last = 'no attempt'\n"
    "while time.time() < deadline:\n"
    "    try:\n"
    "        url = 'http://127.0.0.1:%d/health' % port\n"
    "        with urllib.request.urlopen(url, timeout=2) as r:\n"
    "            body = r.read().decode('utf-8', 'replace')\n"
    "            if r.status == 200 and '\"status\":\"ok\"' in body.replace(' ', ''):\n"
    "                print('healthy:', body.strip())\n"
    "                sys.exit(0)\n"
    "            last = 'status %s body %r' % (r.status, body[:120])\n"
    "    except Exception as exc:\n"
    "        last = '%s: %s' % (type(exc).__name__, exc)\n"
    "    time.sleep(1)\n"
    "print('not healthy after', sys.argv[1], 'seconds; last:', last)\n"
    "sys.exit(1)\n"
)


@dataclass
class Step:
    name: str
    status: str
    seconds: float
    exit_code: int | None
    log: str
    detail: str = ""

    def as_json(self) -> dict:
        return {
            "name": self.name,
            "status": self.status,
            "seconds": round(self.seconds, 2),
            "exit_code": self.exit_code,
            "log": self.log,
            "detail": self.detail,
        }


@dataclass
class Outcome:
    conclusion: str
    reason: str
    image: str
    image_digest: str = ""
    container: str = ""
    started_at: str = ""
    finished_at: str = ""
    counts: dict | None = None
    failing_scenarios: list[str] = field(default_factory=list)
    steps: list[Step] = field(default_factory=list)
    limits: dict = field(default_factory=dict)

    def as_json(self) -> dict:
        return {
            "conclusion": self.conclusion,
            "reason": self.reason,
            "image": self.image,
            "image_digest": self.image_digest,
            "container": self.container,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "counts": self.counts,
            "failing_scenarios": self.failing_scenarios,
            "steps": [step.as_json() for step in self.steps],
            "limits": self.limits,
        }


def utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def junit_counts(xml_path: Path) -> dict | None:
    if not xml_path.exists():
        return None
    try:
        root = ET.parse(xml_path).getroot()
    except ET.ParseError:
        return None
    suites = [root] if root.tag == "testsuite" else list(root)
    counts = {"passed": 0, "failed": 0, "errors": 0, "skipped": 0}
    for suite in suites:
        for case in suite.iter("testcase"):
            if case.find("failure") is not None:
                counts["failed"] += 1
            elif case.find("error") is not None:
                counts["errors"] += 1
            elif case.find("skipped") is not None:
                counts["skipped"] += 1
            else:
                counts["passed"] += 1
    counts["total"] = sum(counts.values())
    return counts


def junit_failing_ids(xml_path: Path) -> list[str]:
    """Ids only: the module path and the test name. Never assertion text."""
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
            if case.find("failure") is None and case.find("error") is None:
                continue
            path = case.get("file") or case.get("classname") or ""
            name = case.get("name") or "unknown"
            ids.append(f"{path}::{name}" if path else name)
    return ids


class Runner:
    def __init__(self, config: Config) -> None:
        self.config = config
        self._deadline = 0.0

    # -- commands --------------------------------------------------------------

    def login_args(self) -> list[str]:
        """ghcr login, so a private package can be pulled. The token arrives on stdin."""
        return [
            self.config.runtime,
            "login",
            self.config.registry_host,
            "--username",
            self.config.registry_user or "judge",
            "--password-stdin",
        ]

    def pull_args(self, image: str) -> list[str]:
        return [self.config.runtime, "pull", image]

    def inspect_args(self, image: str) -> list[str]:
        return [
            self.config.runtime,
            "image",
            "inspect",
            "--format",
            "{{.Id}} {{if .RepoDigests}}{{index .RepoDigests 0}}{{end}}",
            image,
        ]

    def run_args(self, delivery: Delivery, name: str, admin_token: str) -> list[str]:
        """The app container: no network, read-only, capped, no capabilities."""
        return [
            self.config.runtime,
            "run",
            "--detach",
            "--name",
            name,
            "--label",
            f"{CONTAINER_LABEL}=1",
            "--network",
            "none",
            "--read-only",
            "--tmpfs",
            "/tmp:rw,mode=1777,size=64m",
            "--tmpfs",
            "/data:rw,mode=1777,size=64m",
            "--memory",
            self.config.memory,
            "--memory-swap",
            self.config.memory,
            "--cpus",
            self.config.cpus,
            "--pids-limit",
            str(self.config.pids_limit),
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--user",
            self.config.run_user,
            "--env",
            "DATABASE_URL=sqlite:////data/store.db",
            "--env",
            f"ADMIN_TOKEN={admin_token}",
            "--env",
            "SEED_DEMO=1",
            "--env",
            "PAYMENT_MAX_CENTS=500000",
            delivery.image,
        ]

    def probe_args(self, name: str) -> list[str]:
        return [
            self.config.runtime,
            "run",
            "--rm",
            "--network",
            f"container:{name}",
            "--read-only",
            "--tmpfs",
            "/tmp:rw,mode=1777,size=16m",
            "--memory",
            self.config.memory,
            "--cpus",
            self.config.cpus,
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--user",
            self.config.run_user,
            self.config.runner_image,
            "python",
            "-c",
            PROBE.format(port=APP_PORT),
            str(self.config.health_timeout_seconds),
        ]

    def suite_args(
        self, name: str, holdout_dir: Path, out_dir: Path, admin_token: str
    ) -> list[str]:
        """The private suite: same network namespace, suite mounted read-only."""
        return [
            self.config.runtime,
            "run",
            "--rm",
            "--network",
            f"container:{name}",
            "--volume",
            f"{holdout_dir}:/holdout:ro",
            "--volume",
            f"{out_dir}:/out:rw",
            "--read-only",
            "--tmpfs",
            "/tmp:rw,mode=1777,size=64m",
            "--memory",
            self.config.memory,
            "--cpus",
            self.config.cpus,
            "--pids-limit",
            str(self.config.pids_limit),
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--user",
            self.config.run_user,
            "--env",
            f"STORE_BASE_URL=http://127.0.0.1:{APP_PORT}",
            "--env",
            f"STORE_ADMIN_TOKEN={admin_token}",
            self.config.runner_image,
            "python",
            "-m",
            "pytest",
            "/holdout/tests",
            "-q",
            "-p",
            "no:cacheprovider",
            "--no-header",
            "--junitxml=/out/junit.xml",
        ]

    def remove_args(self, name: str) -> list[str]:
        return [self.config.runtime, "remove", "--force", name]

    def logs_args(self, name: str) -> list[str]:
        return [self.config.runtime, "logs", name]

    # -- execution -------------------------------------------------------------

    def _remaining(self) -> float:
        return self._deadline - time.time()

    def _exec(
        self,
        name: str,
        cmd: list[str],
        timeout: float,
        log_path: Path,
        stdin_data: str | None = None,
    ) -> Step:
        """Run one command, always writing its output to a log file it keeps."""
        budget = min(timeout, self._remaining())
        if budget <= 0:
            log_path.write_text("skipped: the judge ran out of its overall time budget\n", "utf-8")
            return Step(name, "fail", 0.0, 124, log_path.name, "overall timeout reached")
        started = time.time()
        try:
            completed = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=budget,
                check=False,
                input=stdin_data,
            )
            output = (completed.stdout or "") + (completed.stderr or "")
            code: int | None = completed.returncode
            detail = "" if code == 0 else f"exited {code}"
        except subprocess.TimeoutExpired as exc:
            output = (exc.stdout or "") if isinstance(exc.stdout, str) else ""
            output += (exc.stderr or "") if isinstance(exc.stderr, str) else ""
            output += f"\ntimed out after {budget:.0f}s: {' '.join(cmd)}\n"
            code, detail = 124, f"timed out after {budget:.0f}s"
        except (FileNotFoundError, PermissionError) as exc:
            # No runtime installed, or a binary that is there but not executable.
            # Either way nothing was pulled and nothing ran.
            output = f"cannot run {cmd[0]}: {type(exc).__name__}: {exc}\n"
            code, detail = 127, f"cannot run {cmd[0]}"
        seconds = time.time() - started
        log_path.write_text(output, "utf-8")
        return Step(name, "pass" if code == 0 else "fail", seconds, code, log_path.name, detail)

    def run(self, delivery: Delivery, report_dir: Path) -> Outcome:
        started_at = utc_now()
        self._deadline = time.time() + self.config.timeout_seconds
        report_dir.mkdir(parents=True, exist_ok=True)
        logs = report_dir / "logs"
        logs.mkdir(exist_ok=True)
        suite_out = report_dir / "suite"
        suite_out.mkdir(exist_ok=True)
        os.chmod(suite_out, 0o777)

        admin_token = self.config.store_admin_token or os.urandom(16).hex()
        name = f"judge-{delivery.sha[:12]}"
        outcome = Outcome(
            conclusion="failure",
            reason="not finished",
            image=delivery.image,
            container=name,
            started_at=started_at,
            limits={
                "network": "none (loopback only, shared with the suite container)",
                "filesystem": "read-only rootfs, tmpfs /tmp and /data",
                "memory": self.config.memory,
                "cpus": self.config.cpus,
                "pids": self.config.pids_limit,
                "capabilities": "all dropped, no-new-privileges",
                "user": self.config.run_user,
                "wall_clock_seconds": self.config.timeout_seconds,
                "runner_image": self.config.runner_image,
            },
        )

        tests_dir = self.config.holdout_dir / "tests"
        if not tests_dir.is_dir():
            outcome.reason = f"the private suite is missing at {tests_dir}"
            outcome.steps.append(Step("holdout-present", "fail", 0.0, None, "", outcome.reason))
            outcome.finished_at = utc_now()
            return outcome

        try:
            self._exec(name, self.remove_args(name), 60, logs / "00-preclean.log")

            if self.config.registry_token:
                login = self._exec(
                    name="login",
                    cmd=self.login_args(),
                    timeout=60,
                    log_path=logs / "00-login.log",
                    stdin_data=self.config.registry_token + "\n",
                )
                outcome.steps.append(login)
                if login.status != "pass":
                    outcome.reason = (
                        f"could not log in to {self.config.registry_host} ({login.detail})"
                    )
                    return self._finish(outcome)

            pull = self._exec(
                name="pull",
                cmd=self.pull_args(delivery.image),
                timeout=self.config.pull_timeout_seconds,
                log_path=logs / "01-pull.log",
            )
            outcome.steps.append(pull)
            if pull.status != "pass":
                outcome.reason = f"could not pull {delivery.image} ({pull.detail})"
                return self._finish(outcome)

            inspect = self._exec(
                name="inspect",
                cmd=self.inspect_args(delivery.image),
                timeout=60,
                log_path=logs / "02-inspect.log",
            )
            outcome.steps.append(inspect)
            if inspect.status == "pass":
                text = (logs / "02-inspect.log").read_text("utf-8").strip()
                outcome.image_digest = text.split()[0] if text else ""

            run = self._exec(
                name="run",
                cmd=self.run_args(delivery, name, admin_token),
                timeout=120,
                log_path=logs / "03-run.log",
            )
            outcome.steps.append(run)
            if run.status != "pass":
                outcome.reason = f"the image did not start ({run.detail})"
                return self._finish(outcome)

            probe = self._exec(
                name="health",
                cmd=self.probe_args(name),
                timeout=self.config.health_timeout_seconds + 30,
                log_path=logs / "04-health.log",
            )
            outcome.steps.append(probe)
            if probe.status != "pass":
                app_logs = self._exec(
                    name="logs", cmd=self.logs_args(name), timeout=60, log_path=logs / "04-app.log"
                )
                app_logs.status = "pass" if app_logs.exit_code == 0 else app_logs.status
                outcome.steps.append(app_logs)
                outcome.reason = "the container never answered /health"
                return self._finish(outcome)

            suite = self._exec(
                name="suite",
                cmd=self.suite_args(name, self.config.holdout_dir, suite_out, admin_token),
                timeout=self.config.timeout_seconds,
                log_path=logs / "05-suite.log",
            )
            outcome.steps.append(suite)

            xml_path = suite_out / "junit.xml"
            outcome.counts = junit_counts(xml_path)
            outcome.failing_scenarios = junit_failing_ids(xml_path)
            counts = outcome.counts

            if counts is None:
                outcome.reason = "the acceptance suite produced no junit results"
                return self._finish(outcome)
            if counts["total"] == 0:
                outcome.reason = "the acceptance suite ran no scenarios"
                return self._finish(outcome)
            if counts["failed"] or counts["errors"]:
                outcome.reason = (
                    f"{counts['failed']} failed, {counts['errors']} error(s) "
                    f"out of {counts['total']} scenarios"
                )
                return self._finish(outcome)
            if counts["skipped"]:
                outcome.reason = f"{counts['skipped']} scenario(s) skipped; a skip is not a pass"
                return self._finish(outcome)
            if suite.status != "pass":
                outcome.reason = f"the acceptance suite exited {suite.exit_code}"
                return self._finish(outcome)

            outcome.conclusion = "success"
            outcome.reason = f"{counts['passed']} acceptance scenarios passed"
            return self._finish(outcome)
        except Exception as exc:  # fail closed, whatever happened
            outcome.conclusion = "failure"
            outcome.reason = f"the judge itself failed: {type(exc).__name__}: {exc}"
            return self._finish(outcome)
        finally:
            self._exec(name, self.remove_args(name), 60, logs / "99-teardown.log")

    def _finish(self, outcome: Outcome) -> Outcome:
        outcome.finished_at = utc_now()
        return outcome
