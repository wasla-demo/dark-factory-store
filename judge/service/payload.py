"""What a delivery must contain before the judge will touch it.

A signed body proves the sender holds the HMAC secret. It does not prove the body
is sane, so every field is checked here, and the image is pinned to the repo and
the commit: `ghcr.io/<repo>:<sha>`. A signed request therefore cannot ask this
machine to run some other image, a tag that moves, or a commit it is not about.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

from .config import Config
from .security import body_digest

SCHEMA_VERSION = 1
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
FIELD_MAX = 500


class DeliveryError(ValueError):
    """The body is signed but not usable. The request is refused with a 400."""


@dataclass(frozen=True)
class Delivery:
    repo: str
    sha: str
    image: str
    run_id: str
    run_url: str
    ref: str
    body_sha256: str

    def as_json(self) -> dict:
        return {
            "repo": self.repo,
            "sha": self.sha,
            "image": self.image,
            "run_id": self.run_id,
            "run_url": self.run_url,
            "ref": self.ref,
        }


def _text(document: dict, key: str, required: bool = False) -> str:
    value = document.get(key, "")
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise DeliveryError(f"{key} must be a string")
    value = value.strip()
    if required and not value:
        raise DeliveryError(f"{key} is required")
    if len(value) > FIELD_MAX:
        raise DeliveryError(f"{key} is longer than {FIELD_MAX} characters")
    return value


def parse_delivery(config: Config, body: bytes) -> Delivery:
    try:
        document = json.loads(body)
    except json.JSONDecodeError as exc:
        raise DeliveryError(f"body is not JSON: {exc.msg}") from exc
    if not isinstance(document, dict):
        raise DeliveryError("body must be a JSON object")

    schema = document.get("schema_version")
    if schema != SCHEMA_VERSION:
        raise DeliveryError(f"schema_version must be {SCHEMA_VERSION}, got {schema!r}")

    repo = _text(document, "repo", required=True).lower()
    if repo not in config.allowed_repos:
        raise DeliveryError(f"repo {repo!r} is not one this judge accepts")

    sha = _text(document, "sha", required=True).lower()
    if not SHA_RE.match(sha):
        raise DeliveryError("sha must be a full 40-character commit sha")

    image = _text(document, "image", required=True)
    expected = f"{config.image_prefix}/{repo}:{sha}"
    if image.lower() != expected:
        raise DeliveryError(
            f"image must be {expected!r} (the repo's own image, tagged with the commit); "
            f"got {image!r}"
        )

    return Delivery(
        repo=repo,
        sha=sha,
        image=image,
        run_id=_text(document, "run_id"),
        run_url=_text(document, "run_url"),
        ref=_text(document, "ref"),
        body_sha256=body_digest(body),
    )
