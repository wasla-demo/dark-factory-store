"""The mutation stage's scope rule, tested without running mutmut.

The expensive half of the stage is a subprocess; the part that decides what
counts is pure, and it is the part that can be wrong in a way nobody notices:
score the whole repository and a small pull request gets a number that has
nothing to do with it.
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
sys.modules["gates"] = gates
_spec.loader.exec_module(gates)


def test_a_span_inside_the_changed_lines_is_in_scope() -> None:
    scope = {"app/cart.py": {10, 11, 12}}
    assert gates.in_scope(scope, ("app/cart.py", 8, 14))


def test_a_span_that_only_touches_untouched_lines_is_not() -> None:
    scope = {"app/cart.py": {40}}
    assert not gates.in_scope(scope, ("app/cart.py", 8, 14))


def test_a_different_file_is_never_in_scope() -> None:
    scope = {"app/cart.py": {10}}
    assert not gates.in_scope(scope, ("app/orders.py", 10, 10))


def test_an_unresolved_span_is_not_in_scope() -> None:
    assert not gates.in_scope({"app/cart.py": {10}}, None)


def test_a_mutant_name_resolves_to_its_function_span() -> None:
    span = gates.mutant_span("app.settings.x_get_settings__mutmut_7")
    assert span is not None
    path, first, last = span
    assert path == "app/settings.py"
    source = (GATES.parents[1] / path).read_text().splitlines()
    assert "def get_settings" in source[first - 1]
    assert last >= first


def test_a_module_level_constant_resolves_to_the_line_that_defines_it() -> None:
    span = gates.mutant_span("app.payment.x_DECLINED_TOKEN__mutmut_1")
    assert span is not None
    path, first, last = span
    assert path == "app/payment.py"
    source = (GATES.parents[1] / path).read_text().splitlines()
    assert "DECLINED_TOKEN" in source[first - 1]
    assert last >= first


def test_a_nameless_module_level_mutant_falls_back_to_the_whole_module() -> None:
    # The mutant mutmut could not name has no line to find, so the module is its
    # span. Dropping it instead is what let a changed module-level line score as
    # if it had no mutants.
    span = gates.mutant_span("app.settings.x_nothing_named_this__mutmut_2")
    assert span is not None
    path, first, last = span
    assert (path, first) == ("app/settings.py", 1)
    assert last == len((GATES.parents[1] / path).read_text().splitlines())


def test_an_unknown_mutant_name_resolves_to_nothing() -> None:
    assert gates.mutant_span("app.nope.x_missing__mutmut_1") is None
    assert gates.mutant_span("nonsense") is None


def test_the_floor_comes_from_the_policy_file() -> None:
    floor = gates.mutation_floor()
    assert 0 < floor <= 100
