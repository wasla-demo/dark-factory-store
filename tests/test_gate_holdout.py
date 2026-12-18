"""The holdout classifier, tested without the holdout suite.

The suite itself is private and unreadable from here, which is the whole reason
the gate classifies its results instead of asserting on them. So these tests feed
the classifier JUnit files of its own making and check what it says, including
what it refuses to say.
"""

import importlib.util
import sys
from pathlib import Path

import pytest

GATES = Path(__file__).resolve().parents[1] / ".gates" / "gates.py"
if not GATES.exists():
    pytest.skip("the gate is not present in this tree", allow_module_level=True)

_spec = importlib.util.spec_from_file_location("gates", GATES)
gates = importlib.util.module_from_spec(_spec)
# Register before executing: dataclasses resolves string annotations through
# sys.modules, and this module is not imported the normal way.
sys.modules["gates"] = gates
_spec.loader.exec_module(gates)


def junit(tmp_path: Path, cases: list[tuple[str, str, str]]) -> Path:
    """A junit file with one testcase per (id, outcome, exception type)."""
    body = []
    for scenario_id, outcome, exc_type in cases:
        path, _, name = scenario_id.partition("::")
        if outcome == "passed":
            body.append(f'<testcase file="{path}" name="{name}" time="0.1"/>')
            continue
        # junit spells the element <failure>, while the outcome is "failed"
        tag = {"failed": "failure", "error": "error", "skipped": "skipped"}[outcome]
        body.append(
            f'<testcase file="{path}" name="{name}" time="0.2">'
            f'<{tag} type="{exc_type}" message="secret assertion text"/></testcase>'
        )
    xml = tmp_path / "holdout.xml"
    xml.write_text(
        '<?xml version="1.0"?><testsuites><testsuite>'
        + "".join(body)
        + "</testsuite></testsuites>",
        encoding="utf-8",
    )
    return xml


BASELINE = {"t/test_cart.py::test_add", "t/test_cart.py::test_total"}


def test_classifies_the_four_ways(tmp_path: Path) -> None:
    xml = junit(
        tmp_path,
        [
            ("t/test_cart.py::test_add", "passed", ""),  # in baseline, passes
            ("t/test_cart.py::test_total", "failed", "AssertionError"),  # in baseline, fails
            ("t/test_cart.py::test_cap", "passed", ""),  # not in baseline, passes
            ("t/test_cart.py::test_currency", "error", "ConnectionError"),  # not in baseline
        ],
    )
    classes = gates.classify_holdout(gates.read_holdout_scenarios(xml), BASELINE)
    assert [row.scenario_id for row in classes[gates.PASS_TO_PASS]] == ["t/test_cart.py::test_add"]
    assert [row.scenario_id for row in classes[gates.REGRESSION]] == ["t/test_cart.py::test_total"]
    assert [row.scenario_id for row in classes[gates.FAIL_TO_PASS]] == ["t/test_cart.py::test_cap"]
    assert [row.scenario_id for row in classes[gates.STILL_FAILING]] == [
        "t/test_cart.py::test_currency"
    ]


def test_a_skip_counts_as_not_passing(tmp_path: Path) -> None:
    xml = junit(tmp_path, [("t/test_cart.py::test_add", "skipped", "")])
    classes = gates.classify_holdout(gates.read_holdout_scenarios(xml), BASELINE)
    assert [row.scenario_id for row in classes[gates.REGRESSION]] == ["t/test_cart.py::test_add"]
    assert not classes[gates.PASS_TO_PASS]


def test_failure_kinds_are_a_closed_vocabulary() -> None:
    assert gates.failure_kind("AssertionError") == "assertion"
    assert gates.failure_kind("requests.exceptions.ConnectionError") == "connection"
    assert gates.failure_kind("TimeoutError") == "timeout"
    assert gates.failure_kind("CartTotalMismatch") == "other"
    assert gates.failure_kind("") == "other"


def test_the_kind_comes_from_the_traceback_without_quoting_it(tmp_path: Path) -> None:
    xml = tmp_path / "holdout.xml"
    xml.write_text(
        "<?xml version='1.0'?><testsuites><testsuite>"
        '<testcase file="t/test_cart.py" name="test_add" time="0.1">'
        '<failure message="secret">test_cart.py:9: in test_add\n'
        "E   AssertionError: secret assertion text\nE   assert 1 == 2</failure></testcase>"
        "</testsuite></testsuites>",
        encoding="utf-8",
    )
    rows = gates.read_holdout_scenarios(xml)
    assert rows[0].outcome == "failed"
    assert rows[0].kind == "assertion"


def test_the_report_never_carries_assertion_text(tmp_path: Path) -> None:
    xml = junit(
        tmp_path,
        [
            ("t/test_cart.py::test_add", "failed", "AssertionError"),
            ("t/test_cart.py::test_total", "error", "CartTotalMismatch"),
        ],
    )
    classes = gates.classify_holdout(gates.read_holdout_scenarios(xml), BASELINE)
    report = gates.render_holdout(classes)
    assert "secret assertion text" not in report
    assert "CartTotalMismatch" not in report
    assert "t/test_cart.py::test_add" in report
    assert "failed (assertion)" in report
    assert "2 regression" in report


def test_an_unreadable_baseline_is_an_error_not_an_empty_one(tmp_path: Path) -> None:
    broken = tmp_path / "holdout-baseline.json"
    broken.write_text("{not json", encoding="utf-8")
    with pytest.raises(gates.HoldoutBaselineError):
        gates.load_holdout_baseline(broken)

    wrong_shape = tmp_path / "other.json"
    wrong_shape.write_text('{"scenarios": "not a list"}', encoding="utf-8")
    with pytest.raises(gates.HoldoutBaselineError):
        gates.load_holdout_baseline(wrong_shape)


def test_a_missing_baseline_is_empty_not_an_error(tmp_path: Path) -> None:
    ids, meta = gates.load_holdout_baseline(tmp_path / "absent.json")
    assert ids == set()
    assert meta == {}
