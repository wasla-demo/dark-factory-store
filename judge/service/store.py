"""One row per (repo, sha), and that row is the idempotency key.

GitHub retries. A person re-runs a workflow. The same commit can be delivered
five times in a minute. The first delivery claims the row; every later one reads
it and gets the same answer, without pulling an image or starting a container.

`fail_stale` covers the other side of the same promise: if the judge dies
mid-run, the row would otherwise sit at `running` forever and that commit could
never be judged again. At startup those rows are closed as failures and their
checks are posted as failures, so a crash fails closed instead of hanging.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from dataclasses import dataclass
from pathlib import Path

from .payload import Delivery

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    repo              TEXT NOT NULL,
    sha               TEXT NOT NULL,
    status            TEXT NOT NULL,          -- queued | running | finished
    conclusion        TEXT,                   -- success | failure
    reason            TEXT,
    received_at       TEXT NOT NULL,
    started_at        TEXT,
    finished_at       TEXT,
    payload           TEXT NOT NULL,
    report_dir        TEXT,
    failing_scenarios TEXT,                   -- JSON list of ids
    check_posted      INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (repo, sha)
);
"""


@dataclass(frozen=True)
class RunRecord:
    repo: str
    sha: str
    status: str
    conclusion: str | None
    reason: str | None
    received_at: str
    started_at: str | None
    finished_at: str | None
    report_dir: str | None
    failing_scenarios: list[str]
    check_posted: bool

    def as_json(self) -> dict:
        return {
            "repo": self.repo,
            "sha": self.sha,
            "status": self.status,
            "conclusion": self.conclusion,
            "reason": self.reason,
            "received_at": self.received_at,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "report_dir": self.report_dir,
            "failing_scenarios": self.failing_scenarios,
            "check_posted": self.check_posted,
        }


class RunStore:
    def __init__(self, path: Path) -> None:
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(SCHEMA)
            self._conn.commit()

    # -- reads -----------------------------------------------------------------

    def _row(self, repo: str, sha: str) -> sqlite3.Row | None:
        return self._conn.execute(
            "SELECT * FROM runs WHERE repo = ? AND sha = ?", (repo, sha)
        ).fetchone()

    @staticmethod
    def _to_record(row: sqlite3.Row) -> RunRecord:
        return RunRecord(
            repo=row["repo"],
            sha=row["sha"],
            status=row["status"],
            conclusion=row["conclusion"],
            reason=row["reason"],
            received_at=row["received_at"],
            started_at=row["started_at"],
            finished_at=row["finished_at"],
            report_dir=row["report_dir"],
            failing_scenarios=json.loads(row["failing_scenarios"] or "[]"),
            check_posted=bool(row["check_posted"]),
        )

    def get(self, sha: str, repo: str | None = None) -> RunRecord | None:
        with self._lock:
            if repo is not None:
                row = self._row(repo.lower(), sha.lower())
            else:
                row = self._conn.execute(
                    "SELECT * FROM runs WHERE sha = ? ORDER BY received_at DESC LIMIT 1",
                    (sha.lower(),),
                ).fetchone()
        return self._to_record(row) if row else None

    # -- writes ----------------------------------------------------------------

    def claim(self, delivery: Delivery, now: str) -> tuple[RunRecord, bool]:
        """Insert the row if this sha has never been seen. Returns (row, created)."""
        with self._lock:
            cursor = self._conn.execute(
                "INSERT OR IGNORE INTO runs (repo, sha, status, received_at, payload) "
                "VALUES (?, ?, 'queued', ?, ?)",
                (delivery.repo, delivery.sha, now, json.dumps(delivery.as_json())),
            )
            self._conn.commit()
            created = cursor.rowcount == 1
            row = self._row(delivery.repo, delivery.sha)
        assert row is not None
        return self._to_record(row), created

    def mark_running(self, repo: str, sha: str, now: str) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE runs SET status = 'running', started_at = ? "
                "WHERE repo = ? AND sha = ? AND status = 'queued'",
                (now, repo, sha),
            )
            self._conn.commit()

    def finish(
        self,
        repo: str,
        sha: str,
        *,
        conclusion: str,
        reason: str,
        now: str,
        report_dir: str,
        failing_scenarios: list[str],
        check_posted: bool,
    ) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE runs SET status = 'finished', conclusion = ?, reason = ?, "
                "finished_at = ?, report_dir = ?, failing_scenarios = ?, check_posted = ? "
                "WHERE repo = ? AND sha = ?",
                (
                    conclusion,
                    reason,
                    now,
                    report_dir,
                    json.dumps(failing_scenarios),
                    int(check_posted),
                    repo,
                    sha,
                ),
            )
            self._conn.commit()

    def stale_running(self) -> list[RunRecord]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM runs WHERE status = 'running'").fetchall()
        return [self._to_record(row) for row in rows]

    def close_stale(self, repo: str, sha: str, now: str, reason: str) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE runs SET status = 'finished', conclusion = 'failure', reason = ?, "
                "finished_at = ? WHERE repo = ? AND sha = ? AND status = 'running'",
                (reason, now, repo, sha),
            )
            self._conn.commit()

    def forget(self, repo: str, sha: str) -> bool:
        """Let one commit be judged again. Only for a human with shell access."""
        with self._lock:
            cursor = self._conn.execute("DELETE FROM runs WHERE repo = ? AND sha = ?", (repo, sha))
            self._conn.commit()
            return cursor.rowcount > 0

    def close(self) -> None:
        with self._lock:
            self._conn.close()
