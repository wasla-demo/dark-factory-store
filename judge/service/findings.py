"""One shape for what three engines report, and one identity per finding.

The engines speak three dialects (gitleaks JSON, semgrep JSON, trivy JSON) and
answer three different questions: is there a secret in this commit, is there a
dangerous construct in this code, is there a known vulnerability in this image.
A verdict has to name them the same way every time, so everything funnels through
this module.

Two properties matter more than the shape:

**Identity is stable across line shifts.** A finding's id is derived from the
engine-independent rule id, the file path, and a hash of the *context* that was
found (the redacted match for a secret, the matched code for a semgrep rule, the
package and its installed version for a CVE). It never contains a line number.
Move the same bad line fifty lines down and the id is unchanged, so the report
says "still there", not "one new finding, one fixed".

**The same problem found by two engines is one finding.** The dedup key is
(rule, path, context anchor); when gitleaks and semgrep both flag the same
secret, the record kept is the one from the engine with the fixed precedence
below, and the other engine is named in `also_reported_by`. The precedence is a
constant, not a preference: a secret beats a code pattern beats a package CVE.

Nothing here ever carries a secret. gitleaks runs with redaction on, and only its
redacted match text reaches this module; the identity hash is over redacted text.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field

# Fixed precedence, lowest wins. Same (rule, path, anchor) from two engines keeps
# the record from the earlier engine in this tuple.
PRECEDENCE = ("gitleaks", "semgrep", "trivy")

# One vocabulary for three engines. semgrep says ERROR/WARNING/INFO, trivy says
# CRITICAL/HIGH/MEDIUM/LOW; both are normalised here so a report can be sorted and
# a check run can be read without knowing which engine wrote which line.
SEVERITY_ORDER = {
    "critical": 0,
    "high": 1,
    "error": 2,
    "warning": 3,
    "medium": 4,
    "low": 5,
    "info": 6,
    "unknown": 7,
}
SEVERITY_ALIASES = {"err": "error", "warn": "warning", "moderate": "medium", "negligible": "low"}

# How much context text is kept in the report. Enough to identify the finding on
# the judge's own disk, short enough that the report stays readable.
CONTEXT_MAX = 240


class ScanError(ValueError):
    """An engine's output could not be read. The stage that produced it fails."""


def normalise(text: str) -> str:
    return re.sub(r"\s+", " ", text or "").strip()


def anchor(*parts: str) -> str:
    """A short line-independent hash of what was found."""
    material = "\x00".join(normalise(part) for part in parts)
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:12]


def finding_id(rule: str, path: str, context_anchor: str) -> str:
    """The public identity of a finding: rule, path, anchor. No line, no engine."""
    return hashlib.sha256(
        f"{normalise(rule)}\x00{normalise(path)}\x00{context_anchor}".encode()
    ).hexdigest()[:16]


@dataclass(frozen=True)
class Finding:
    engine: str
    rule: str
    path: str
    line: int
    severity: str
    title: str
    context: str
    anchor: str
    also_reported_by: tuple[str, ...] = ()
    # Filled in when the finding is written into a report: which commit first
    # carried it, and whether this run is the first to see it.
    first_seen_sha: str = ""
    new: bool = True

    @property
    def id(self) -> str:
        return finding_id(self.rule, self.path, self.anchor)

    @property
    def key(self) -> tuple[str, str, str]:
        return (normalise(self.rule), normalise(self.path), self.anchor)

    def as_json(self) -> dict:
        document = {
            "id": self.id,
            "engine": self.engine,
            "rule": self.rule,
            "path": self.path,
            "line": self.line,
            "severity": self.severity,
            "title": self.title,
            "context": self.context[:CONTEXT_MAX],
            "anchor": self.anchor,
            "new": self.new,
        }
        if self.also_reported_by:
            document["also_reported_by"] = list(self.also_reported_by)
        if self.first_seen_sha:
            document["first_seen_sha"] = self.first_seen_sha
        return document

    def as_line(self) -> str:
        """One line for summary.md: the id first, so it can be grepped."""
        where = f"{self.path}:{self.line}" if self.line else self.path
        engines = self.engine
        if self.also_reported_by:
            engines = "+".join((self.engine,) + self.also_reported_by)
        state = "new" if self.new else "known"
        return f"`{self.id}` {self.severity} {engines}/{self.rule} {where} ({state})"


def make(
    *,
    engine: str,
    rule: str,
    path: str,
    line: int,
    severity: str,
    title: str,
    context: str,
) -> Finding:
    severity = (severity or "unknown").strip().lower()
    severity = SEVERITY_ALIASES.get(severity, severity)
    if severity not in SEVERITY_ORDER:
        severity = "unknown"
    return Finding(
        engine=engine,
        rule=rule.strip(),
        path=path.strip().lstrip("./") or ".",
        line=int(line or 0),
        severity=severity,
        title=normalise(title)[:200],
        context=normalise(context)[:CONTEXT_MAX],
        anchor=anchor(rule, context),
    )


@dataclass
class Deduped:
    findings: list[Finding] = field(default_factory=list)
    merged: list[dict] = field(default_factory=list)

    def as_json(self) -> dict:
        return {
            "findings": [finding.as_json() for finding in self.findings],
            "merged": self.merged,
        }


def deduplicate(findings: list[Finding]) -> Deduped:
    """One record per (rule, path, anchor), by the fixed precedence."""
    rank = {engine: index for index, engine in enumerate(PRECEDENCE)}
    kept: dict[tuple[str, str, str], Finding] = {}
    others: dict[tuple[str, str, str], list[str]] = {}  # engines that also reported it
    merged: list[dict] = []

    for finding in findings:
        key = finding.key
        current = kept.get(key)
        if current is None:
            kept[key] = finding
            others[key] = []
            continue
        engines = others[key]
        if rank.get(finding.engine, 99) < rank.get(current.engine, 99):
            # The higher-precedence record survives; the one it replaces is named.
            others[key] = [current.engine] + [
                engine for engine in engines if engine != current.engine
            ]
            kept[key] = finding
            merged.append(
                {
                    "id": finding.id,
                    "kept": finding.engine,
                    "dropped": current.engine,
                    "rule": finding.rule,
                    "path": finding.path,
                }
            )
        elif finding.engine != current.engine and finding.engine not in engines:
            others[key] = engines + [finding.engine]

    result: list[Finding] = []
    for key, finding in kept.items():
        also: tuple[str, ...] = tuple(others[key])
        if also:
            finding = Finding(
                engine=finding.engine,
                rule=finding.rule,
                path=finding.path,
                line=finding.line,
                severity=finding.severity,
                title=finding.title,
                context=finding.context,
                anchor=finding.anchor,
                also_reported_by=also,
            )
        result.append(finding)

    result.sort(
        key=lambda item: (SEVERITY_ORDER.get(item.severity, 9), item.path, item.line, item.rule)
    )
    return Deduped(findings=result, merged=merged)


def blocking(findings: list[Finding]) -> list[Finding]:
    """The findings that stop the run.

    Everything does, with one exception: a semgrep rule at INFO severity is
    recorded in the report but does not fail the gate, because a rule set that
    cannot say "this is worth a look" without blocking every pull request stops
    being read. Every rule shipped in `judge/rules/semgrep` is ERROR or WARNING,
    so in practice the exception covers rules added later by hand.
    """
    return [
        finding
        for finding in findings
        if not (finding.engine == "semgrep" and finding.severity == "info")
    ]


def counts(findings: list[Finding]) -> dict:
    tally = {severity: 0 for severity in SEVERITY_ORDER}
    tally["total"] = 0
    for finding in findings:
        tally[finding.severity] = tally.get(finding.severity, 0) + 1
        tally["total"] += 1
    return tally


def by_engine(findings: list[Finding]) -> dict:
    tally: dict[str, int] = {}
    for finding in findings:
        tally[finding.engine] = tally.get(finding.engine, 0) + 1
    return tally
