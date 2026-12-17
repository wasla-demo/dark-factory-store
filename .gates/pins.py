"""Pinned digests, with the day each one stops being acceptable.

A digest pin buys determinism: the same commit is judged by the same bytes next
week. It also freezes the data. For a vulnerability database that is the whole
risk, because a database frozen in December cannot see the CVE published in
January, and nothing about a green run says so.

So every pin carries two dates: the day it was pinned, and the day it expires.
`check` fails when a pin is past its expiry or when the file no longer holds the
digest the pin file claims. `resolve` asks the registry what the newest digest
is. `bump` moves a pin forward and rewrites both the pin file and the workflow.

The refresh job that calls this cannot approve anything: it opens a pull request,
and a human merges it. That is the point of the two dates.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import http.client
import json
import re
import ssl
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PIN_FILE = ROOT / ".gates" / "pins.json"
# The gate talks to exactly two registries, and it reaches them by host from
# this list. A pin's `image` field chooses which one; nothing else is reachable,
# whatever the pin file says, and the request is built here rather than handed
# to urllib as a whole URL.
ECR_PUBLIC_HOST = "public.ecr.aws"
DOCKER_HUB_HOST = "hub.docker.com"
ALLOWED_HOSTS = frozenset({ECR_PUBLIC_HOST, DOCKER_HUB_HOST})
REPOSITORY_PATTERN = re.compile(r"^[a-z0-9][a-z0-9._-]*(?:/[a-z0-9][a-z0-9._-]*)*$")
TAG_PATTERN = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$")
PATH_PATTERN = re.compile(r"^/[A-Za-z0-9._~%:/@!$&'()*+,;=?-]{1,512}$")
MANIFEST_ACCEPT = (
    "application/vnd.oci.image.index.v1+json,"
    "application/vnd.docker.distribution.manifest.list.v2+json,"
    "application/vnd.oci.image.manifest.v1+json,"
    "application/vnd.docker.distribution.manifest.v2+json"
)


class PinError(Exception):
    """The pin file cannot be read, or a pin cannot be resolved."""


def load(path: Path = PIN_FILE) -> dict:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise PinError(f"{path} cannot be read: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise PinError(f"{path} is not valid JSON: {exc}") from exc
    pins = payload.get("pins")
    if not isinstance(pins, list) or not pins:
        raise PinError(f"{path}: pins must be a non-empty list")
    return payload


def expiry(pin: dict) -> dt.date:
    try:
        return dt.date.fromisoformat(str(pin["expires_on"]))
    except (KeyError, ValueError) as exc:
        raise PinError(f"pin {pin.get('name', '?')} has no usable expires_on: {exc}") from exc


def check(payload: dict, today: dt.date | None = None) -> list[str]:
    """Every reason this pin file is not acceptable right now."""
    today = today or dt.date.today()
    problems: list[str] = []
    for pin in payload["pins"]:
        name = str(pin.get("name", "?"))
        path = ROOT / str(pin.get("file", ""))
        digest = str(pin.get("digest", ""))
        variable = str(pin.get("variable", ""))
        if not path.exists():
            problems.append(f"{name}: {pin.get('file')} does not exist")
            continue
        text = path.read_text(encoding="utf-8")
        if not any(variable in row and digest in row for row in text.splitlines()):
            problems.append(
                f"{name}: {pin.get('file')} no longer holds {digest} for {variable}. "
                "Either the pin was changed without this file, or this file is stale."
            )
        expires = expiry(pin)
        if today > expires:
            days = (today - expires).days
            problems.append(
                f"{name}: the pin expired on {expires.isoformat()}, {days} day(s) ago. "
                f"Run `python .gates/pins.py bump --name {name}` or take the pull request "
                "that refresh-pins.yml opened."
            )
    return problems


def _checked_host(host: str) -> str:
    """The host, if it is one of the two registries this gate is allowed to reach."""
    if host not in ALLOWED_HOSTS:
        raise PinError(
            f"{host!r}: not a registry this gate talks to "
            f"(allowed: {', '.join(sorted(ALLOWED_HOSTS))})"
        )
    return host


def _checked_repository(repository: str) -> str:
    """The repository path, if it is only the characters a registry path uses."""
    if not REPOSITORY_PATTERN.match(repository):
        raise PinError(f"{repository!r}: not a repository name a registry would serve")
    return repository


def _checked_tag(tag: str) -> str:
    if not TAG_PATTERN.match(tag):
        raise PinError(f"{tag!r}: not a tag a registry would serve")
    return tag


def _get(host: str, path: str, headers: dict[str, str] | None = None) -> bytes:
    """One GET against an allowlisted host and a path built from checked parts.

    The connection is made here, over TLS, to a host that came out of
    ALLOWED_HOSTS: the pin file can pick a registry, it cannot pick a URL.
    Redirects are not followed either, so an answer cannot send this somewhere
    else after the checks have run.
    """
    host = _checked_host(host)
    if not PATH_PATTERN.match(path) or ".." in path:
        raise PinError(f"{host}{path}: not a path this gate sends")
    connection = http.client.HTTPSConnection(
        host, 443, timeout=60, context=ssl.create_default_context()
    )
    try:
        connection.request("GET", path, headers=headers or {})
        response = connection.getresponse()
        body = response.read()
        status = response.status
    finally:
        connection.close()
    if status != 200:
        raise PinError(f"https://{host}{path} answered {status}")
    return body


def _ecr_public_token(repository: str) -> str:
    repository = _checked_repository(repository)
    body = _get(
        ECR_PUBLIC_HOST, f"/token/?service=public.ecr.aws&scope=repository:{repository}:pull"
    )
    try:
        return str(json.loads(body)["token"])
    except (json.JSONDecodeError, KeyError) as exc:
        raise PinError(f"the ECR public token endpoint answered without a token: {exc}") from exc


def resolve(pin: dict) -> str:
    """The digest the registry serves for this pin's tag right now."""
    image = str(pin["image"])
    registry = str(pin.get("registry", "ecr-public"))
    tag = str(pin.get("tag", "latest"))
    if registry == "ecr-public":
        host, _, repository = image.partition("/")
        if host != ECR_PUBLIC_HOST:
            raise PinError(f"{image!r}: registry ecr-public, but the image names {host!r}")
        repository = _checked_repository(repository)
        tag = _checked_tag(tag)
        token = _ecr_public_token(repository)
        body = _get(
            ECR_PUBLIC_HOST,
            f"/v2/{repository}/manifests/{tag}",
            {"Authorization": f"Bearer {token}", "Accept": MANIFEST_ACCEPT},
        )
        # The digest of a manifest is the sha256 of its own bytes.
        return "sha256:" + hashlib.sha256(body).hexdigest()
    if registry == "docker-hub":
        repository = image.split("/", 1)[1] if "/" in image else image
        repository = _checked_repository(repository)
        tag = _checked_tag(tag)
        body = _get(DOCKER_HUB_HOST, f"/v2/repositories/{repository}/tags/{tag}")
        try:
            return str(json.loads(body)["digest"])
        except (json.JSONDecodeError, KeyError) as exc:
            raise PinError(f"{image}:{tag} has no digest in the Hub answer: {exc}") from exc
    raise PinError(f"{image}: unknown registry {registry}")


def bump(payload: dict, name: str, digest: str, today: dt.date | None = None) -> dict:
    """Move one pin to a new digest and rewrite the file that holds it."""
    today = today or dt.date.today()
    for pin in payload["pins"]:
        if pin.get("name") != name:
            continue
        old = str(pin.get("digest", ""))
        path = ROOT / str(pin["file"])
        text = path.read_text(encoding="utf-8")
        if old and old not in text:
            raise PinError(f"{path} does not contain {old}; refusing to rewrite blind")
        path.write_text(text.replace(old, digest), encoding="utf-8")
        pin["digest"] = digest
        pin["pinned_on"] = today.isoformat()
        days = int(pin.get("validity_days", 30))
        pin["expires_on"] = (today + dt.timedelta(days=days)).isoformat()
        PIN_FILE.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        return pin
    raise PinError(f"no pin named {name}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Pinned digests with an expiry")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("check", help="fail when a pin is expired or the file disagrees")
    resolve_parser = sub.add_parser("resolve", help="print the digest the registry serves now")
    resolve_parser.add_argument("--name", required=True)
    resolve_parser.add_argument("--json", action="store_true")
    bump_parser = sub.add_parser("bump", help="move a pin to a new digest")
    bump_parser.add_argument("--name", required=True)
    bump_parser.add_argument("--digest", help="default: resolve the newest one")
    args = parser.parse_args(argv)

    try:
        payload = load()
        if args.command == "check":
            problems = check(payload)
            for problem in problems:
                print(f"PIN {problem}", file=sys.stderr)
            if problems:
                return 1
            for pin in payload["pins"]:
                print(
                    f"PIN ok: {pin['name']} {str(pin['digest'])[:19]}... "
                    f"expires {pin['expires_on']}"
                )
            return 0
        if args.command == "resolve":
            pin = next((p for p in payload["pins"] if p.get("name") == args.name), None)
            if pin is None:
                raise PinError(f"no pin named {args.name}")
            newest = resolve(pin)
            if args.json:
                print(json.dumps({"name": args.name, "current": pin["digest"], "newest": newest}))
            else:
                print(newest)
            return 0
        if args.command == "bump":
            pin = next((p for p in payload["pins"] if p.get("name") == args.name), None)
            if pin is None:
                raise PinError(f"no pin named {args.name}")
            digest = args.digest or resolve(pin)
            if digest == pin["digest"]:
                print(f"PIN {args.name} is already at {digest[:19]}...")
                return 0
            updated = bump(payload, args.name, digest)
            print(
                f"PIN {args.name} moved to {updated['digest'][:19]}..., "
                f"expires {updated['expires_on']}"
            )
            return 0
    except (PinError, OSError, http.client.HTTPException) as exc:
        print(f"PIN error: {exc}", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
