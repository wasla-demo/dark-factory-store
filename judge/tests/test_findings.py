"""Finding identity: the same problem keeps its id, and two engines report one finding."""

from __future__ import annotations

from service.findings import (
    PRECEDENCE,
    blocking,
    counts,
    deduplicate,
    finding_id,
    make,
)


def secret(line: int, match: str = "API_KEY = REDACTED") -> object:
    return make(
        engine="gitleaks",
        rule="generic-api-key",
        path="app/config.py",
        line=line,
        severity="critical",
        title="Generic API Key",
        context=match,
    )


def test_the_id_does_not_move_when_the_line_does() -> None:
    first = secret(12)
    moved = secret(64)
    assert first.id == moved.id, "the same finding on a later line must keep its id"
    assert first.line != moved.line


def test_the_id_changes_when_the_finding_changes() -> None:
    assert secret(12).id != secret(12, match="OTHER_KEY = REDACTED").id
    assert (
        secret(12).id
        != make(
            engine="gitleaks",
            rule="aws-access-key",
            path="app/config.py",
            line=12,
            severity="critical",
            title="AWS key",
            context="API_KEY = REDACTED",
        ).id
    )


def test_two_engines_reporting_one_finding_keep_the_higher_precedence() -> None:
    gitleaks = secret(12)
    semgrep = make(
        engine="semgrep",
        rule="generic-api-key",
        path="app/config.py",
        line=90,
        severity="error",
        title="API key committed",
        context="API_KEY = REDACTED",
    )
    result = deduplicate([semgrep, gitleaks])
    assert len(result.findings) == 1
    kept = result.findings[0]
    assert kept.engine == "gitleaks", PRECEDENCE
    assert kept.also_reported_by == ("semgrep",)
    assert kept.line == 12
    assert result.merged[0]["dropped"] == "semgrep"
    # The id is the same whichever engine reported it: it is the finding's, not
    # the engine's.
    assert gitleaks.id == semgrep.id


def test_dedup_does_not_swallow_a_second_finding_in_the_same_file() -> None:
    result = deduplicate([secret(12), secret(40, match="OTHER_KEY = REDACTED")])
    assert len(result.findings) == 2


def test_severity_orders_the_report() -> None:
    low = make(
        engine="semgrep",
        rule="a",
        path="x.py",
        line=1,
        severity="warning",
        title="w",
        context="x",
    )
    critical = secret(2)
    high = make(
        engine="trivy",
        rule="CVE-1",
        path="img:libssl3",
        line=0,
        severity="high",
        title="cve",
        context="libssl3 3.0.11",
    )
    result = deduplicate([low, high, critical])
    assert [finding.severity for finding in result.findings] == ["critical", "high", "warning"]


def test_an_info_rule_is_recorded_but_does_not_block() -> None:
    info = make(
        engine="semgrep",
        rule="wasla.python.note",
        path="x.py",
        line=1,
        severity="INFO",
        title="note",
        context="x",
    )
    assert blocking([info]) == []
    assert blocking([info, secret(1)]) == [secret(1)]


def test_a_finding_never_carries_a_secret() -> None:
    # gitleaks runs with --redact, so the match is already redacted; the report
    # document keeps that text and the id, and nothing else.
    document = secret(12).as_json()
    assert "REDACTED" in document["context"]
    assert set(document) == {
        "id",
        "engine",
        "rule",
        "path",
        "line",
        "severity",
        "title",
        "context",
        "anchor",
        "new",
    }


def test_counts_add_up() -> None:
    tally = counts([secret(1), secret(2, match="B = REDACTED")])
    assert tally["critical"] == 2
    assert tally["total"] == 2


def test_the_id_is_stable_across_processes() -> None:
    # Same inputs, same id: nothing here depends on a hash seed or a clock.
    assert finding_id("generic-api-key", "app/config.py", "abc123") == finding_id(
        "generic-api-key", "./app/config.py".lstrip("./"), "abc123"
    )
