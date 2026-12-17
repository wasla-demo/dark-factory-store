"""The decision layer, tested without a scanner.

`.gates/policy.py` is where a finding becomes a verdict, and it is the part of the
gate people argue with: "why did this stop the merge" and "why did that not". So
these tests pin the two rules no policy file can reach, the ways a suppression can
be wrong, and the reason a finding's identity is a hash of the matched text rather
than a line number.
"""

import importlib.util
import json
import sys
import tempfile
from datetime import date, timedelta
from pathlib import Path

import pytest

POLICY = Path(__file__).resolve().parents[1] / ".gates" / "policy.py"
if not POLICY.exists():
    pytest.skip("the gate is not present in this tree", allow_module_level=True)

_spec = importlib.util.spec_from_file_location("policy", POLICY)
policy = importlib.util.module_from_spec(_spec)
# Registered before execution: the module is not imported the normal way, and
# anything that resolves annotations through sys.modules needs the entry there.
sys.modules["policy"] = policy
_spec.loader.exec_module(policy)

TODAY = date(2026, 12, 17)


def document() -> dict:
    """The real policy file, as a dict a test can bend."""
    return json.loads(policy.POLICY_PATH.read_text(encoding="utf-8"))


def write_policy(tmp_path: Path, body: dict) -> Path:
    path = tmp_path / "security-policy.json"
    path.write_text(json.dumps(body), encoding="utf-8")
    return path


def finding(**overrides) -> dict:
    """One normalised finding, in the shape the scanners produce."""
    row = {
        "tool": "semgrep",
        "rule": "python.lang.security.audit.eval",
        "path": "app/cart.py",
        "line": 10,
        "anchor": policy.text_anchor("eval(payload)"),
        "severity": "low",
        "message": "use of eval",
        "verified": False,
        "fixable": False,
        "secret": False,
        "class": "sast",
    }
    row.update(overrides)
    return row


def verdict_for(row: dict, suppressions: dict | None = None, body: dict | None = None) -> dict:
    """One finding, judged. A body means: judge it against this policy instead."""
    if body is None:
        loaded = policy.load_policy()
    else:
        with tempfile.TemporaryDirectory() as scratch:
            loaded = policy.load_policy(write_policy(Path(scratch), body))
    return policy.decide([row], loaded, suppressions or {}, TODAY)[0]


# --- the file itself -------------------------------------------------------


def test_the_policy_in_this_repository_loads() -> None:
    loaded = policy.load_policy()
    assert loaded["block_at"] == "high"
    assert loaded["warn_at"] == "medium"
    assert loaded["os_packages_at_most"] in ("block", "warn")
    assert loaded["unverified_secret_at_most"] in ("block", "warn")
    assert loaded["max_days"] > 0
    assert loaded["actionlint_severity"]


def test_a_missing_policy_file_stops_the_run(tmp_path: Path) -> None:
    with pytest.raises(policy.PolicyError, match="missing"):
        policy.load_policy(tmp_path / "security-policy.json")


def test_a_policy_file_that_is_not_json_stops_the_run(tmp_path: Path) -> None:
    path = tmp_path / "security-policy.json"
    path.write_text("{ this is not json", encoding="utf-8")
    with pytest.raises(policy.PolicyError, match="not readable JSON"):
        policy.load_policy(path)


@pytest.mark.parametrize(
    "verdict,expected",
    [
        # warn above block: every severity would warn and none would block, which
        # is a policy that reads as strict and behaves as permissive.
        ({"block_at_or_above": "medium", "warn_at_or_above": "high"}, "warn_at_or_above"),
        ({"block_at_or_above": "urgent", "warn_at_or_above": "medium"}, "block_at_or_above"),
        (
            {
                "block_at_or_above": "high",
                "warn_at_or_above": "medium",
                "os_packages_at_most": "ignore",
            },
            "os_packages_at_most",
        ),
    ],
)
def test_a_verdict_block_that_cannot_be_used_stops_the_run(
    tmp_path: Path, verdict: dict, expected: str
) -> None:
    body = document()
    body["verdict"] = verdict
    with pytest.raises(policy.PolicyError, match=expected):
        policy.load_policy(write_policy(tmp_path, body))


def test_an_actionlint_severity_that_is_not_a_severity_stops_the_run(tmp_path: Path) -> None:
    body = document()
    body["actionlint"]["severity"]["syntax-check"] = "fatal"
    with pytest.raises(policy.PolicyError, match="actionlint.severity"):
        policy.load_policy(write_policy(tmp_path, body))


def test_suppression_rules_must_be_usable(tmp_path: Path) -> None:
    body = document()
    body["suppressions"]["reasons"] = []
    with pytest.raises(policy.PolicyError, match="suppressions.reasons"):
        policy.load_policy(write_policy(tmp_path, body))


# --- identity --------------------------------------------------------------


def test_identity_does_not_change_when_the_line_moves() -> None:
    one = policy.fingerprint("sast", "app/cart.py", policy.text_anchor("eval(payload)"))
    two = policy.fingerprint("sast", "app/cart.py", policy.text_anchor("   eval(payload)  "))
    assert one == two


def test_identity_separates_two_files_and_two_categories() -> None:
    anchor = policy.text_anchor("eval(payload)")
    assert (
        len(
            {
                policy.fingerprint("sast", "app/cart.py", anchor),
                policy.fingerprint("sast", "app/orders.py", anchor),
                policy.fingerprint("ci.shell-injection", "app/cart.py", anchor),
            }
        )
        == 3
    )


def test_a_known_rule_joins_a_shared_category() -> None:
    assert policy.classify("dockerfile.security.missing-user") == ("container.root-user", True)
    assert policy.classify("zizmor/unpinned-uses") == ("ci.unpinned-action", False)


def test_an_unknown_rule_keeps_its_own_id() -> None:
    assert policy.classify("some-new-scanner-rule") == ("some-new-scanner-rule", False)


def test_two_findings_with_the_same_text_get_different_identities() -> None:
    first, second = finding(line=10), finding(line=40)
    counters = policy.occurrences([first, second])
    assert (counters[0], counters[1]) == (0, 1)


# --- the rules nothing can configure away ----------------------------------


def test_a_verified_secret_blocks_even_when_it_is_suppressed() -> None:
    row = finding(
        tool="trufflehog", rule="secret/github", secret=True, verified=True, severity="low"
    )
    first = verdict_for(dict(row))
    suppression = {
        first["fingerprint"]: {"reason": "accepted-risk", "expires": date(2027, 1, 1), "index": 1}
    }
    again = verdict_for(dict(row), suppression)
    assert first["verdict"] == "block"
    assert again["verdict"] == "block"
    assert "verified secret" in again["why"]


def test_a_fixable_critical_blocks_even_when_it_is_suppressed() -> None:
    row = finding(
        tool="trivy",
        rule="CVE-2026-0001",
        severity="critical",
        fixable=True,
        **{"class": "lang-pkgs"},
    )
    first = verdict_for(dict(row))
    suppression = {
        first["fingerprint"]: {
            "reason": "upstream-fix-pending",
            "expires": date(2027, 1, 1),
            "index": 1,
        }
    }
    assert verdict_for(dict(row), suppression)["verdict"] == "block"


def test_a_fixable_critical_os_package_still_blocks() -> None:
    # The OS-package cap softens the severity table, not the hard rules: a base
    # image CVE with a published fix is the one thing here a rebuild can clear.
    row = finding(
        tool="trivy",
        rule="CVE-2026-0002",
        severity="critical",
        fixable=True,
        **{"class": "os-pkgs"},
    )
    assert verdict_for(row)["verdict"] == "block"


def test_an_os_package_above_the_cap_is_capped() -> None:
    row = finding(
        tool="trivy", rule="CVE-2026-0003", severity="high", fixable=False, **{"class": "os-pkgs"}
    )
    decided = verdict_for(row)
    assert decided["verdict"] == "warn"
    assert "capped at warn" in decided["why"]


def test_the_same_high_severity_in_our_own_code_blocks() -> None:
    row = finding(tool="semgrep", severity="high", **{"class": "sast"})
    assert verdict_for(row)["verdict"] == "block"


# --- suppressions ----------------------------------------------------------


def test_a_live_suppression_suppresses_and_an_expired_one_does_not() -> None:
    row = finding(severity="high")
    first = verdict_for(dict(row))
    live = {
        first["fingerprint"]: {"reason": "accepted-risk", "expires": date(2026, 12, 31), "index": 1}
    }
    stale = {
        first["fingerprint"]: {"reason": "accepted-risk", "expires": date(2026, 12, 1), "index": 1}
    }
    assert verdict_for(dict(row), live)["verdict"] == "suppressed"
    expired = verdict_for(dict(row), stale)
    assert expired["verdict"] == "block"
    assert "expired on 2026-12-01" in expired["why"]


def test_an_unverified_secret_follows_the_policy_file() -> None:
    row = finding(tool="gitleaks", rule="generic-api-key", secret=True, severity="high")
    assert verdict_for(dict(row))["verdict"] == "warn"
    body = document()
    body["secrets"]["unverified_at_most"] = "block"
    assert verdict_for(dict(row), body=body)["verdict"] == "block"


# --- suppression files -----------------------------------------------------


def suppression_file(tmp_path: Path, entries: list[dict]) -> Path:
    path = tmp_path / "suppressions.json"
    path.write_text(json.dumps({"entries": entries}), encoding="utf-8")
    return path


def valid_entry(**overrides) -> dict:
    entry = {
        "fingerprint": "0123456789abcdef",
        "reason": "accepted-risk",
        "expires": (date.today() + timedelta(days=30)).isoformat(),
        "note": "a fixture",
    }
    entry.update(overrides)
    return entry


def test_a_valid_suppression_loads_keyed_by_its_fingerprint(tmp_path: Path) -> None:
    loaded = policy.load_suppressions(
        policy.load_policy(), suppression_file(tmp_path, [valid_entry()])
    )
    assert set(loaded) == {"0123456789abcdef"}
    assert loaded["0123456789abcdef"]["reason"] == "accepted-risk"


@pytest.mark.parametrize(
    "entry,expected",
    [
        (valid_entry(reason="because i said so"), "reason"),
        (valid_entry(fingerprint="nothex"), "fingerprint"),
        (valid_entry(fingerprint="0123456789abcde"), "fingerprint"),
        (valid_entry(expires="next tuesday"), "expiry that is not a date"),
        (valid_entry(expires="2099-01-01"), "ceiling"),
        (valid_entry(reason=""), "missing reason"),
    ],
)
def test_a_suppression_that_is_wrong_stops_the_run(
    tmp_path: Path, entry: dict, expected: str
) -> None:
    loaded = policy.load_policy()
    with pytest.raises(policy.PolicyError, match=expected):
        policy.load_suppressions(loaded, suppression_file(tmp_path, [entry]))


def test_a_repeated_fingerprint_stops_the_run(tmp_path: Path) -> None:
    loaded = policy.load_policy()
    with pytest.raises(policy.PolicyError, match="repeats"):
        policy.load_suppressions(loaded, suppression_file(tmp_path, [valid_entry(), valid_entry()]))


def test_no_suppression_file_means_no_suppressions(tmp_path: Path) -> None:
    assert policy.load_suppressions(policy.load_policy(), tmp_path / "missing.json") == {}


# --- the report ------------------------------------------------------------


def test_one_finding_from_two_tools_is_one_row() -> None:
    # Two scanners describing the same missing USER line: semgrep by its rule id,
    # trivy by its check id. They share a category, and a file-level category
    # fingerprints on the file alone, so the reader sees one row with two tools.
    first = finding(
        tool="semgrep", rule="dockerfile.security.missing-user", severity="high", line=0
    )
    second = finding(tool="trivy", rule="DS-0002", severity="high", line=0)
    rows = policy.collapse(policy.decide([first, second], policy.load_policy(), {}, TODAY))
    assert len(rows) == 1
    assert rows[0]["tools"] == ["semgrep", "trivy"]
    assert rows[0]["verdict"] == "block"


def test_the_worst_verdict_survives_the_merge() -> None:
    # One missing USER line, reported by both scanners at different severities.
    # The row keeps the worst verdict and the highest severity, so a merge can
    # never soften a finding by adding a second, quieter opinion about it.
    quiet = finding(tool="trivy", rule="DS-0002", severity="medium", line=0)
    loud = finding(tool="semgrep", rule="dockerfile.security.missing-user", severity="high", line=0)
    rows = policy.collapse(policy.decide([quiet, loud], policy.load_policy(), {}, TODAY))
    assert len(rows) == 1
    assert rows[0]["verdict"] == "block"
    assert rows[0]["severity"] == "high"


def test_the_report_says_block_when_anything_blocks() -> None:
    rows = policy.collapse(
        policy.decide([finding(severity="high")], policy.load_policy(), {}, TODAY)
    )
    assert "Verdict: **BLOCK**" in policy.render(rows, policy.load_policy())


def test_the_report_says_pass_when_nothing_blocks() -> None:
    rows = policy.collapse(
        policy.decide([finding(severity="low")], policy.load_policy(), {}, TODAY)
    )
    assert "Verdict: **PASS**" in policy.render(rows, policy.load_policy())
