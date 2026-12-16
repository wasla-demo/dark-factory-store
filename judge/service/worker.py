"""One worker, one run at a time.

Runs are queued, not started in the request. The webhook answers immediately
(a slow webhook is a webhook GitHub times out and retries), and the worker pulls
the image, runs the container, runs the suite, writes the report and posts the
check.

Serial on purpose: a judge that runs three suites at once needs three times the
memory, three times the disk and three times the ports, and buys nothing. A
second delivery for a commit already judged never reaches the queue at all.
"""

from __future__ import annotations

import logging
import queue
import threading
import time

from . import checks as checks_module
from .config import Config
from .payload import Delivery
from .report import report_dir_for, write_report
from .runner import Outcome, Runner, utc_now
from .store import RunStore

log = logging.getLogger("judge.worker")


class JudgeWorker:
    def __init__(
        self,
        config: Config,
        store: RunStore,
        runner: Runner | None = None,
        check_poster=None,
    ) -> None:
        self.config = config
        self.store = store
        self.runner = runner or Runner(config)
        self.check_poster = check_poster or checks_module.post_verdict
        self._queue: queue.Queue[Delivery] = queue.Queue()
        self._thread: threading.Thread | None = None
        self._stopping = threading.Event()

    def start(self) -> None:
        self._thread = threading.Thread(target=self._loop, name="judge-worker", daemon=True)
        self._thread.start()
        self._close_stale()

    def stop(self) -> None:
        self._stopping.set()
        self._queue.put(None)  # type: ignore[arg-type]
        if self._thread is not None:
            self._thread.join(timeout=5)

    def enqueue(self, delivery: Delivery) -> None:
        self._queue.put(delivery)

    def _close_stale(self) -> None:
        """A run that was in flight when the judge died is a failure, and says so."""
        for record in self.store.stale_running():
            log.warning("closing stale run %s@%s", record.repo, record.sha)
            delivery = Delivery(
                repo=record.repo,
                sha=record.sha,
                image=f"{self.config.image_prefix}/{record.repo}:{record.sha}",
                run_id="",
                run_url="",
                ref="",
                body_sha256="",
            )
            outcome = Outcome(
                conclusion="failure",
                reason="the judge restarted while this run was in flight",
                image=delivery.image,
                started_at=record.started_at or record.received_at,
                finished_at=utc_now(),
            )
            check, check_error = self._post_check(delivery, outcome)
            write_report(self.config, delivery, outcome, check, check_error)
            self.store.close_stale(
                record.repo,
                record.sha,
                utc_now(),
                "the judge restarted while this run was in flight; push again to re-run",
            )

    def _post_check(self, delivery: Delivery, outcome: Outcome) -> tuple[dict | None, str]:
        try:
            return self.check_poster(self.config, delivery, outcome), ""
        except Exception as exc:  # a check that cannot be posted is reported, not hidden
            message = f"{type(exc).__name__}: {exc}"
            log.error("check run not posted for %s: %s", delivery.sha, message)
            return None, message

    def _handle(self, delivery: Delivery) -> None:
        self.store.mark_running(delivery.repo, delivery.sha, utc_now())
        log.info("judging %s@%s image=%s", delivery.repo, delivery.sha, delivery.image)
        started = time.time()
        try:
            outcome = self.runner.run(delivery, report_dir_for(self.config, delivery))
        except Exception as exc:  # the runner already fails closed; this is the last net
            outcome = Outcome(
                conclusion="failure",
                reason=f"the judge itself failed: {type(exc).__name__}: {exc}",
                image=delivery.image,
                started_at=utc_now(),
                finished_at=utc_now(),
            )
        if outcome.findings:
            # Stable ids, remembered per repo: a finding that has only moved down
            # the file keeps its row, so the report says "known", not "new".
            try:
                outcome.findings = self.store.record_findings(
                    delivery.repo, delivery.sha, utc_now(), outcome.findings
                )
            except Exception:  # the registry must never lose a verdict
                log.exception("could not record findings for %s", delivery.sha)
        check, check_error = self._post_check(delivery, outcome)
        report_path, summary_path = write_report(self.config, delivery, outcome, check, check_error)
        self.store.finish(
            delivery.repo,
            delivery.sha,
            conclusion=outcome.conclusion,
            reason=outcome.reason,
            now=utc_now(),
            report_dir=str(report_path.parent),
            failing_scenarios=outcome.failing_scenarios,
            check_posted=check is not None,
        )
        log.info(
            "judged %s@%s: %s (%s) in %.1fs; report %s",
            delivery.repo,
            delivery.sha,
            outcome.conclusion,
            outcome.reason,
            time.time() - started,
            summary_path,
        )

    def _loop(self) -> None:
        while not self._stopping.is_set():
            delivery = self._queue.get()
            if delivery is None:
                return
            try:
                self._handle(delivery)
            except Exception:  # never let one bad run kill the worker
                log.exception("unhandled error while judging %s", delivery.sha)
            finally:
                self._queue.task_done()
