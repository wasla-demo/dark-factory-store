"""A signed body still has to name this repo's own image at this commit."""

from __future__ import annotations

import json

import pytest
from conftest import REPO, SHA
from service.config import Config
from service.payload import DeliveryError, parse_delivery


def body(**overrides: object) -> bytes:
    document = {
        "schema_version": 1,
        "repo": REPO,
        "sha": SHA,
        "image": f"ghcr.io/{REPO}:{SHA}",
        "run_id": "gh-1-1",
        "run_url": "https://example.invalid/run",
        "ref": "refs/pull/9/merge",
    }
    document.update(overrides)
    return json.dumps(document).encode()


def test_a_good_delivery_parses(config: Config) -> None:
    delivery = parse_delivery(config, body())
    assert delivery.sha == SHA
    assert delivery.image.endswith(SHA)
    assert len(delivery.body_sha256) == 64


def test_other_repos_are_refused(config: Config) -> None:
    with pytest.raises(DeliveryError, match="not one this judge accepts"):
        parse_delivery(config, body(repo="someone/else"))


def test_short_sha_is_refused(config: Config) -> None:
    with pytest.raises(DeliveryError, match="40-character"):
        parse_delivery(config, body(sha="abc1234", image=f"ghcr.io/{REPO}:abc1234"))


def test_latest_tag_is_refused(config: Config) -> None:
    with pytest.raises(DeliveryError, match="tagged with the commit"):
        parse_delivery(config, body(image=f"ghcr.io/{REPO}:latest"))


def test_a_different_image_is_refused(config: Config) -> None:
    with pytest.raises(DeliveryError, match="tagged with the commit"):
        parse_delivery(config, body(image="ghcr.io/someone/else:" + SHA))


def test_a_moving_tag_on_another_sha_is_refused(config: Config) -> None:
    other = "f" * 40
    with pytest.raises(DeliveryError, match="tagged with the commit"):
        parse_delivery(config, body(image=f"ghcr.io/{REPO}:{other}"))


def test_wrong_schema_version_is_refused(config: Config) -> None:
    with pytest.raises(DeliveryError, match="schema_version"):
        parse_delivery(config, body(schema_version=2))


def test_non_json_is_refused(config: Config) -> None:
    with pytest.raises(DeliveryError, match="not JSON"):
        parse_delivery(config, b"not json")


def test_json_array_is_refused(config: Config) -> None:
    with pytest.raises(DeliveryError, match="JSON object"):
        parse_delivery(config, b"[]")
