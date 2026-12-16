"""The signature check for the one POST the workflow sends.

The workflow signs the raw request body with HMAC-SHA256 and sends the digest in
`X-Judge-Signature: sha256=<hex>`. Everything else is refused before the body is
parsed: no header, a malformed header, a body that was re-encoded after signing,
a different algorithm, or a body big enough to be an attack on its own.

`hmac.compare_digest` is used so a wrong signature takes the same time to reject
whether it was wrong in the first byte or the last.
"""

from __future__ import annotations

import hashlib
import hmac

SIGNATURE_HEADER = "x-judge-signature"
ALGORITHM = "sha256"
MAX_BODY_BYTES = 64 * 1024


def sign(secret: str, body: bytes) -> str:
    """The header value the workflow sends for this exact body."""
    digest = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return f"{ALGORITHM}={digest}"


def verify(secret: str, body: bytes, header: str | None) -> tuple[bool, str]:
    """True only for a body this secret signed. The reason is for the log, not the caller."""
    if len(body) > MAX_BODY_BYTES:
        return False, f"body larger than {MAX_BODY_BYTES} bytes"
    if not header:
        return False, "missing signature header"
    value = header.strip()
    algorithm, _, digest = value.partition("=")
    if algorithm.strip().lower() != ALGORITHM or not digest:
        return False, "malformed signature header"
    if len(digest) != 64 or any(char not in "0123456789abcdefABCDEF" for char in digest):
        return False, "signature is not a hex sha256 digest"
    if not hmac.compare_digest(sign(secret, body), f"{ALGORITHM}={digest.lower()}"):
        return False, "signature mismatch"
    return True, "ok"


def body_digest(body: bytes) -> str:
    """sha256 of the body, kept in the report so a run can be tied to one payload."""
    return hashlib.sha256(body).hexdigest()
