"""Scratch branch: proves the gate fails when the visible suite skips a test."""

import pytest


@pytest.mark.skip(reason="scratch proof: the gate must fail on a skipped test")
def test_skipped_on_purpose() -> None:
    assert True
