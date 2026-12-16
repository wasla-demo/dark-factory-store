"""Pull the image by its commit tag, scan it, then run the private suite.

The order is the argument for the whole design, and it is enforced here rather
than described in a document:

    1. pull      the image named by the delivery, tagged with the commit
    2. source    that commit, fetched and verified by sha, for the scanners to read
    3. secrets   gitleaks over the commit            — any secret: fail, stop
    4. code      semgrep over the same commit        — any blocking rule: fail, stop
    5. image     trivy over the pulled image         — any fixable CVE: fail, stop
    6. holdout   the black-box acceptance suite      — only if 3, 4 and 5 all passed
    7. advisory  an LLM reads the diff and the findings and writes notes; it can
                 never change the verdict, and with no API key it does not run

`STAGE_ORDER` below is that list, and `_enter` refuses to run a stage out of
order, so a future edit that moves the holdout above a scan fails in the tests
and at run time instead of quietly judging an unscanned commit.

Every step is also fail-closed in the same way. A container that will not start,
a scanner that exits non-zero, a report that is missing or unreadable, a database
that cannot be refreshed, a wall clock that runs out: each one ends the run as a
failure with the reason naming the step. Nothing here turns "could not check"
into "passed", which is the defect this replaced.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import time
import xml.etree.ElementTree as ET
from pathlib import Path

from . import advisory as advisory_module
from .config import Config
from .findings import Deduped, Finding, ScanError, blocking, deduplicate
from .findings import counts as finding_counts
from .payload import Delivery
from .runner_types import Outcome, Step, utc_now
from .scanners import (
    gitleaks_plan,
    limits,
    semgrep_plan,
    trivy_db_plan,
    trivy_plan,
)
from .source import Source, SourceError, fetch_source

__all__ = [
    "Runner",
    "Outcome",
    "Step",
    "STAGE_ORDER",
    "junit_counts",
    "junit_failing_ids",
    "utc_now",
]

APP_PORT = 8000
CONTAINER_LABEL = "dark-factory-judge"

# The stage order the judge promises. Executed order is recorded in the report and
# checked here, so "the holdout only runs after the scans pass" is a property of
# the code rather than a comment.
STAGE_ORDER = ("pull", "inspect", "source", "secrets", "code", "image", "holdout")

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


class StageOrderError(RuntimeError):
    """A stage tried to run out of the order this judge promises."""


class Runner:
    def __init__(self, config: Config) -> None:
        self.config = config
        self._deadline = 0.0
        self._executed: list[str] = []
        self._delivery: Delivery | None = None
        self._source: Source | None = None
        self._raw_findings: list[Finding] = []
        self._scans: dict[str, dict] = {}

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

    def save_args(self, image: str, tar_path: Path) -> list[str]:
        """The image as a tar, so trivy reads it without a socket to the daemon."""
        return [self.config.runtime, "save", "--output", str(tar_path), image]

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
            *limits(self.config),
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

    def _enter(self, stage: str) -> None:
        """Record a stage, and refuse to run one out of order."""
        expected = (
            STAGE_ORDER[len(self._executed)] if len(self._executed) < len(STAGE_ORDER) else None
        )
        if stage != expected:
            raise StageOrderError(
                f"stage {stage!r} cannot run here: the order is {', '.join(STAGE_ORDER)} "
                f"and the next stage is {expected!r}"
            )
        self._executed.append(stage)

    def _exec(
        self,
        name: str,
        cmd: list[str],
        timeout: float,
        log_path: Path,
        stdin_data: str | None = None,
        stage: str = "",
    ) -> Step:
        """Run one command, always writing its output to a log file it keeps."""
        budget = min(timeout, self._remaining())
        if budget <= 0:
            log_path.write_text("skipped: the judge ran out of its overall time budget\n", "utf-8")
            return Step(name, "fail", 0.0, 124, log_path.name, "overall timeout reached", stage)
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
        return Step(
            name, "pass" if code == 0 else "fail", seconds, code, log_path.name, detail, stage
        )

    def _scan(
        self, plan, out_dir: Path, logs: Path, stage: str
    ) -> tuple[Step, list[Finding] | None]:
        """Run one engine and read its report. A report we cannot read is a failure."""
        out_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(out_dir, 0o777)
        report_path = out_dir / plan.report_name
        if report_path.exists():
            report_path.unlink()

        step = self._exec(
            plan.name, plan.argv, plan.timeout, logs / f"{plan.name}.log", stage=stage
        )
        self._scans[plan.name] = {
            "engine": plan.engine,
            "image": _engine_image(plan),
            "note": plan.note,
            "report": f"scans/{out_dir.name}/{plan.report_name}",
            "seconds": round(step.seconds, 2),
        }
        if step.status != "pass":
            step.detail = f"{plan.engine} did not finish ({step.detail or step.exit_code})"
            return step, None
        try:
            findings = plan.parse(report_path.read_text("utf-8"))
        except (OSError, ScanError) as exc:
            step.status = "fail"
            step.detail = f"{plan.engine} wrote no usable report: {exc}"
            return step, None
        return step, findings

    def _record(self, stage: str, findings: list[Finding]) -> None:
        self._raw_findings.extend(findings)
        blocking_findings = blocking(findings)
        self._scans[stage]["findings"] = len(findings)
        self._scans[stage]["blocking"] = len(blocking_findings)

    def run(self, delivery: Delivery, report_dir: Path) -> Outcome:
        started_at = utc_now()
        self._deadline = time.time() + self.config.timeout_seconds
        self._delivery = delivery
        self._executed = []
        self._source = None
        self._raw_findings = []
        self._scans = {}

        report_dir.mkdir(parents=True, exist_ok=True)
        logs = report_dir / "logs"
        logs.mkdir(exist_ok=True)
        suite_out = report_dir / "suite"
        suite_out.mkdir(exist_ok=True)
        os.chmod(suite_out, 0o777)
        scans_root = report_dir / "scans"
        scans_root.mkdir(exist_ok=True)
        image_dir = report_dir / "image"
        image_dir.mkdir(exist_ok=True)

        admin_token = self.config.store_admin_token or os.urandom(16).hex()
        name = f"judge-{delivery.sha[:12]}"
        outcome = Outcome(
            conclusion="failure",
            reason="not finished",
            image=delivery.image,
            container=name,
            started_at=started_at,
            limits={
                "network": "none for the app, the suite and every scanner "
                "(the trivy database refresh is the one container with a route)",
                "filesystem": "read-only rootfs, tmpfs /tmp; the commit is mounted read-only",
                "memory": self.config.memory,
                "cpus": self.config.cpus,
                "pids": self.config.pids_limit,
                "capabilities": "all dropped, no-new-privileges",
                "user": self.config.run_user,
                "wall_clock_seconds": self.config.timeout_seconds,
                "scanner_wall_clock_seconds": self.config.scanner_timeout_seconds,
                "runner_image": self.config.runner_image,
                "scanners": {
                    "secrets": self.config.gitleaks_image,
                    "code": self.config.semgrep_image,
                    "image": self.config.trivy_image,
                },
            },
        )

        try:
            self._enter("pull")
            self._exec(name, self.remove_args(name), 60, logs / "00-preclean.log", stage="pull")

            if self.config.registry_token:
                login = self._exec(
                    name="login",
                    cmd=self.login_args(),
                    timeout=60,
                    log_path=logs / "00-login.log",
                    stdin_data=self.config.registry_token + "\n",
                    stage="pull",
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
                stage="pull",
            )
            outcome.steps.append(pull)
            if pull.status != "pass":
                outcome.reason = f"could not pull {delivery.image} ({pull.detail})"
                return self._finish(outcome)

            self._enter("inspect")
            inspect = self._exec(
                name="inspect",
                cmd=self.inspect_args(delivery.image),
                timeout=60,
                log_path=logs / "02-inspect.log",
                stage="inspect",
            )
            outcome.steps.append(inspect)
            if inspect.status == "pass":
                text = (logs / "02-inspect.log").read_text("utf-8").strip()
                outcome.image_digest = text.split()[0] if text else ""

            # -- the commit the scanners read ---------------------------------
            self._enter("source")
            source_step, source = self._fetch(delivery, report_dir / "src", logs)
            outcome.steps.append(source_step)
            if source is None:
                outcome.reason = source_step.detail or "the commit could not be fetched"
                return self._finish(outcome)
            self._source = source
            outcome.source = source.as_json()

            # -- 2. secrets ---------------------------------------------------
            self._enter("secrets")
            plan = gitleaks_plan(self.config, source.directory, scans_root / "secrets")
            step, found = self._scan(plan, scans_root / "secrets", logs, "secrets")
            outcome.steps.append(step)
            if found is None:
                outcome.reason = f"the secrets scan could not run: {step.detail}"
                return self._finish(outcome)
            self._record("secrets", found)
            if blocking(found):
                step.status = "fail"
                step.detail = f"{len(found)} secret finding(s)"
                outcome.reason = (
                    f"{len(found)} secret finding(s) in {delivery.sha}; "
                    "the code scan, the image scan and the holdout did not run"
                )
                return self._finish(outcome)

            # -- 3. code ------------------------------------------------------
            self._enter("code")
            rules_dir = self._rules_dir(logs)
            if rules_dir is None:
                outcome.steps.append(
                    Step(
                        "code",
                        "fail",
                        0.0,
                        None,
                        "",
                        "the pinned semgrep rules are missing or do not match their lock file",
                        "code",
                    )
                )
                outcome.reason = (
                    "the semgrep rules are missing or do not match their lock file; "
                    "the image scan and the holdout did not run"
                )
                return self._finish(outcome)
            plan = semgrep_plan(self.config, source.directory, rules_dir, scans_root / "code")
            step, found = self._scan(plan, scans_root / "code", logs, "code")
            outcome.steps.append(step)
            if found is None:
                outcome.reason = f"the code scan could not run: {step.detail}"
                return self._finish(outcome)
            self._record("code", found)
            self._scans["code"]["rules"] = self._rules_lock_summary()
            if blocking(found):
                step.status = "fail"
                step.detail = f"{len(blocking(found))} blocking finding(s)"
                outcome.reason = (
                    f"{len(blocking(found))} blocking code finding(s) in {delivery.sha}; "
                    "the image scan and the holdout did not run"
                )
                return self._finish(outcome)

            # -- 4. image -----------------------------------------------------
            self._enter("image")
            step, found = self._scan_image(delivery, image_dir, scans_root / "image", logs)
            outcome.steps.append(step)
            if found is None:
                outcome.reason = f"the image scan could not run: {step.detail}"
                return self._finish(outcome)
            self._record("image", found)
            if blocking(found):
                step.status = "fail"
                step.detail = f"{len(found)} fixable CRITICAL/HIGH finding(s)"
                outcome.reason = (
                    f"{len(found)} fixable CRITICAL/HIGH vulnerability finding(s) in "
                    f"{delivery.image}; the holdout did not run"
                )
                return self._finish(outcome)

            # -- 5. holdout: only here, and only because all three passed -----
            self._enter("holdout")
            tests_dir = self.config.holdout_dir / "tests"
            if not tests_dir.is_dir():
                outcome.reason = f"the private suite is missing at {tests_dir}"
                outcome.steps.append(
                    Step("holdout-present", "fail", 0.0, None, "", outcome.reason, "holdout")
                )
                return self._finish(outcome)

            run = self._exec(
                name="run",
                cmd=self.run_args(delivery, name, admin_token),
                timeout=120,
                log_path=logs / "03-run.log",
                stage="holdout",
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
                stage="holdout",
            )
            outcome.steps.append(probe)
            if probe.status != "pass":
                app_logs = self._exec(
                    name="logs",
                    cmd=self.logs_args(name),
                    timeout=60,
                    log_path=logs / "04-app.log",
                    stage="holdout",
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
                stage="holdout",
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
            shutil.rmtree(image_dir, ignore_errors=True)

    # -- the stages that need more than one command ---------------------------

    def _fetch(self, delivery: Delivery, dest: Path, logs: Path) -> tuple[Step, Source | None]:
        started = time.time()
        token = ""
        try:
            from .checks import github_token

            token = github_token(self.config)
        except Exception:  # a public repo needs no token; a private one will say so
            token = ""
        try:
            source = fetch_source(self.config, delivery, dest, token)
        except SourceError as exc:
            seconds = time.time() - started
            (logs / "02-source.log").write_text(f"{exc}\n", "utf-8")
            return (
                Step(
                    "source",
                    "fail",
                    seconds,
                    None,
                    "02-source.log",
                    f"the commit could not be fetched: {exc}",
                    "source",
                ),
                None,
            )
        seconds = time.time() - started
        (logs / "02-source.log").write_text(
            f"fetched {source.sha}: {source.files} files\n{source.diff_error}\n", "utf-8"
        )
        return (
            Step("source", "pass", seconds, 0, "02-source.log", f"{source.files} files", "source"),
            source,
        )

    def _rules_dir(self, logs: Path) -> Path | None:
        """Copy the pinned rules out of the judge image and check them against the lock."""
        from .rules import sync_rules

        try:
            return sync_rules(self.config, logs / "rules-sync.log")
        except Exception as exc:
            (logs / "rules-sync.log").write_text(f"{type(exc).__name__}: {exc}\n", "utf-8")
            return None

    def _rules_lock_summary(self) -> dict:
        from .rules import lock_summary

        return lock_summary(self.config)

    def _scan_image(
        self, delivery: Delivery, image_dir: Path, out_dir: Path, logs: Path
    ) -> tuple[Step, list[Finding] | None]:
        """Save the pulled image, make sure the vulnerability database is current, scan."""
        tar_path = image_dir / "image.tar"
        save = self._exec(
            "image-save",
            self.save_args(delivery.image, tar_path),
            min(300, self.config.pull_timeout_seconds),
            logs / "03-image-save.log",
            stage="image",
        )
        if save.status != "pass":
            save.detail = f"could not export the image for scanning ({save.detail})"
            return save, None

        db_error = self._ensure_trivy_db(logs)
        if db_error:
            return (
                Step("image", "fail", save.seconds, None, "04-trivy-db.log", db_error, "image"),
                None,
            )

        plan = trivy_plan(self.config, tar_path, self.config.trivy_cache_dir, out_dir)
        step, found = self._scan(plan, out_dir, logs, "image")
        self._scans["image"]["database"] = self._trivy_db_state()
        tar_path.unlink(missing_ok=True)
        return step, found

    def _trivy_db_state(self) -> dict:
        db_dir = Path(self.config.trivy_cache_dir) / "db"
        newest = 0.0
        for path in db_dir.glob("*"):
            try:
                newest = max(newest, path.stat().st_mtime)
            except OSError:
                continue
        if not newest:
            return {"present": False}
        return {
            "present": True,
            "age_hours": round((time.time() - newest) / 3600, 1),
            "refreshed_with": self.config.trivy_image,
        }

    def _ensure_trivy_db(self, logs: Path) -> str:
        """Refresh the database when it is missing or older than the limit.

        A refresh that fails is a failure: a judge that silently grades against a
        database of unknown age is the same defect as a scan that never ran.
        """
        cache_dir = Path(self.config.trivy_cache_dir)
        cache_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(cache_dir, 0o777)
        state = self._trivy_db_state()
        fresh_enough = (
            state.get("present")
            and state.get("age_hours", 999) <= self.config.trivy_db_max_age_hours
        )
        if fresh_enough:
            return ""
        step = self._exec(
            "trivy-db",
            trivy_db_plan(self.config, cache_dir),
            self.config.scanner_timeout_seconds,
            logs / "04-trivy-db.log",
            stage="image",
        )
        self._scans.setdefault("image", {})
        self._scans["image"]["database_refresh"] = step.as_json()
        if step.status != "pass":
            return (
                "the vulnerability database could not be refreshed "
                f"({step.detail}); refusing to scan against a database of unknown age"
            )
        return ""

    # -- the end of every run -------------------------------------------------

    def _finish(self, outcome: Outcome) -> Outcome:
        outcome.stage_order = list(self._executed)
        deduped: Deduped = deduplicate(self._raw_findings)
        outcome.findings = deduped.findings
        outcome.merged_findings = deduped.merged
        outcome.finding_counts = finding_counts(deduped.findings)
        outcome.scans = dict(self._scans)

        # Last, and read by nothing above it: the verdict is already decided.
        try:
            advisory = advisory_module.review(
                self.config,
                self._delivery
                or Delivery(
                    repo="",
                    sha="",
                    image=outcome.image,
                    run_id="",
                    run_url="",
                    ref="",
                    body_sha256="",
                ),
                outcome,
                outcome.findings,
                diff=self._source.diff if self._source else "",
            )
            outcome.advisory = advisory.as_json()
        except Exception as exc:  # the advisory can never break a run
            outcome.advisory = {
                "status": "failed",
                "error": f"{type(exc).__name__}: {exc}"[:300],
                "can_change_verdict": False,
            }
        outcome.finished_at = utc_now()
        return outcome


def _engine_image(plan) -> str:
    """The image a scan plan runs, for the report. The argv ends with flags."""
    for argument in plan.argv:
        if "@sha256:" in argument or argument.startswith(("zricethezav/", "semgrep/", "aquasec/")):
            return argument
    return ""
