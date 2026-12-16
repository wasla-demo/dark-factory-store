"""The HTTP surface: unsigned refused, signed accepted, retried never re-run."""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest
from conftest import REPO, SECRET, SHA
from fastapi.testclient import TestClient
from service.config import Config
from service.main import create_app
from service.security import sign


def payload(sha: str = SHA, **overrides: object) -> bytes:
    document = {
        "schema_version": 1,
        "repo": REPO,
        "sha": sha,
        "image": f"ghcr.io/{REPO}:{sha}",
        "run_id": "gh-1-1",
        "run_url": "",
        "ref": "refs/pull/9/merge",
    }
    document.update(overrides)
    return json.dumps(document).encode()


def wait_for(client: TestClient, sha: str, seconds: float = 20.0) -> dict:
    deadline = time.time() + seconds
    while time.time() < deadline:
        response = client.get(f"/runs/{sha}")
        if response.status_code == 200:
            record = response.json()
            if record["status"] == "finished":
                return record
        time.sleep(0.1)
    raise AssertionError(f"run {sha} did not finish: {client.get(f'/runs/{sha}').json()}")


@pytest.fixture
def client(config: Config) -> TestClient:
    with TestClient(create_app(config)) as test_client:
        yield test_client


def test_healthz(client: TestClient) -> None:
    assert client.get("/healthz").json()["status"] == "ok"


def test_an_unsigned_delivery_is_refused(client: TestClient) -> None:
    response = client.post("/webhook", content=payload())
    assert response.status_code == 401
    assert client.get(f"/runs/{SHA}").status_code == 404


def test_a_tampered_delivery_is_refused(client: TestClient) -> None:
    body = payload()
    tampered = body.replace(b'"schema_version": 1', b'"schema_version":  1')
    response = client.post(
        "/webhook", content=tampered, headers={"X-Judge-Signature": sign(SECRET, body)}
    )
    assert response.status_code == 401


def test_a_wrong_secret_is_refused(client: TestClient) -> None:
    body = payload()
    response = client.post(
        "/webhook",
        content=body,
        headers={"X-Judge-Signature": sign("not-the-secret-0123456789", body)},
    )
    assert response.status_code == 401


def test_a_signed_delivery_is_accepted_and_judged(client: TestClient) -> None:
    body = payload()
    response = client.post(
        "/webhook", content=body, headers={"X-Judge-Signature": sign(SECRET, body)}
    )
    assert response.status_code == 202
    assert response.json() == {"sha": SHA, "status": "queued", "duplicate": False}
    record = wait_for(client, SHA)
    assert record["conclusion"] == "success"
    assert record["check_posted"] is False  # no token in the test config: reported, not hidden


def test_a_second_delivery_returns_the_stored_result_and_does_not_rerun(
    client: TestClient, tmp_path: Path
) -> None:
    body = payload()
    headers = {"X-Judge-Signature": sign(SECRET, body)}
    assert client.post("/webhook", content=body, headers=headers).status_code == 202
    wait_for(client, SHA)

    runtime_log = tmp_path / "runtime.jsonl"
    calls_before = len(runtime_log.read_text("utf-8").splitlines())
    second = client.post("/webhook", content=body, headers=headers)
    assert second.status_code == 200
    assert second.json()["duplicate"] is True
    assert second.json()["conclusion"] == "success"
    calls_after = len(runtime_log.read_text("utf-8").splitlines())
    assert calls_after == calls_before, "a duplicate delivery ran the container again"


def test_a_delivery_for_another_repo_is_refused(client: TestClient) -> None:
    body = payload(repo="someone/else", image="ghcr.io/someone/else:" + SHA)
    response = client.post(
        "/webhook", content=body, headers={"X-Judge-Signature": sign(SECRET, body)}
    )
    assert response.status_code == 400


def test_the_report_is_served(client: TestClient) -> None:
    body = payload()
    client.post("/webhook", content=body, headers={"X-Judge-Signature": sign(SECRET, body)})
    wait_for(client, SHA)
    report = client.get(f"/runs/{SHA}/report")
    assert report.status_code == 200
    document = report.json()
    assert document["conclusion"] == "success"
    assert document["counts"]["passed"] == 7
    assert document["check"]["posted"] is False
