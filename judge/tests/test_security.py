"""The signature gate: signed is accepted, everything else is not."""

from __future__ import annotations

import secrets

import pytest
from service.security import MAX_BODY_BYTES, sign, verify

SECRET = "test-" + secrets.token_hex(24)


def test_signed_body_is_accepted() -> None:
    body = b'{"schema_version": 1}'
    ok, reason = verify(SECRET, body, sign(SECRET, body))
    assert ok, reason


def test_unsigned_is_refused() -> None:
    ok, reason = verify(SECRET, b"{}", None)
    assert not ok
    assert "missing signature" in reason


def test_tampered_body_is_refused() -> None:
    body = b'{"sha": "aaaa"}'
    header = sign(SECRET, body)
    ok, _ = verify(SECRET, b'{"sha": "bbbb"}', header)
    assert not ok


def test_re_encoded_body_is_refused() -> None:
    """Same JSON, different bytes: whitespace is part of what was signed."""
    body = b'{"sha":"aaaa"}'
    header = sign(SECRET, body)
    assert not verify(SECRET, b'{"sha": "aaaa"}', header)[0]


def test_wrong_secret_is_refused() -> None:
    body = b"{}"
    header = sign("another-secret-0123456789abcdef", body)
    assert not verify(SECRET, body, header)[0]


@pytest.mark.parametrize(
    "header",
    ["", "sha256=", "sha1=" + "a" * 40, "sha256=zzzz", "garbage", "sha256=" + "a" * 63],
)
def test_malformed_headers_are_refused(header: str) -> None:
    assert not verify(SECRET, b"{}", header)[0]


def test_oversized_body_is_refused_before_parsing() -> None:
    body = b"x" * (MAX_BODY_BYTES + 1)
    ok, reason = verify(SECRET, body, sign(SECRET, body))
    assert not ok
    assert "larger than" in reason


def test_uppercase_digest_is_the_same_signature() -> None:
    body = b'{"a": 1}'
    header = sign(SECRET, body)
    assert verify(
        SECRET, body, header.replace("sha256=", "SHA256=").upper().replace("SHA256=", "sha256=", 1)
    )[0]
