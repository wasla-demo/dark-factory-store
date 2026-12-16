"""The shapes the runner hands to the report, the worker and the tests.

Kept apart from `runner.py` so `advisory.py` can describe an outcome without
importing the module that calls it.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from .findings import Finding


@dataclass
class Step:
    name: str
    status: str
    seconds: float
    exit_code: int | None
    log: str
    detail: str = ""
    stage: str = ""

    def as_json(self) -> dict:
        document = {
            "name": self.name,
            "status": self.status,
            "seconds": round(self.seconds, 2),
            "exit_code": self.exit_code,
            "log": self.log,
            "detail": self.detail,
        }
        if self.stage:
            document["stage"] = self.stage
        return document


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
    # Security stages
    findings: list[Finding] = field(default_factory=list)
    merged_findings: list[dict] = field(default_factory=list)
    finding_counts: dict = field(default_factory=dict)
    stage_order: list[str] = field(default_factory=list)
    scans: dict = field(default_factory=dict)
    source: dict = field(default_factory=dict)
    advisory: dict | None = None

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
            "stage_order": self.stage_order,
            "scans": self.scans,
            "source": self.source,
            "findings": [finding.as_json() for finding in self.findings],
            "merged_findings": self.merged_findings,
            "finding_counts": self.finding_counts,
            "advisory": self.advisory,
        }


def utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
