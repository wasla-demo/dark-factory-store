"""The three security engines: how each one is started, and how its report is read.

Each engine is a pinned container image (by digest, never a tag that can move),
started the way the app and the suite are started: its own container, no route to
anywhere, a read-only root filesystem, a non-root user, a memory and cpu cap, a
pid cap, no capabilities, and a wall clock. The differences between them are the
volume they need and whether they need a database.

    engine     input                                network
    gitleaks   the commit's source, mounted ro       none
    semgrep    the commit's source + pinned rules    none
    trivy      the image, saved to a tar             none (the DB is pre-fetched)

trivy is the one that needs a vulnerability database. It is fetched by a separate
container that is allowed the network, then mounted read-only into a scan
container that is not, so the thing that reads the untrusted image never has a
route off the box. A database that is missing or too old is a failure, not a scan
with no results.

Reading the reports is deliberately unforgiving: a report file that is missing,
empty, or not the shape this module expects raises `ScanError`, and the stage
fails. There is no path here where an engine that could not run comes out clean.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from .config import Config
from .findings import Finding, ScanError, make

CONTAINER_LABEL = "dark-factory-judge"

# The engines' own exit codes, and why they are all treated as "the scan broke":
# findings are read from the report file, never inferred from an exit code, so a
# non-zero exit can only mean the engine did not do its job. gitleaks is asked for
# --exit-code 0 and semgrep is not given --error for the same reason: an engine
# that exits non-zero because it found something would be indistinguishable from
# one that crashed, and this module must never make that call.
ENGINE_REPORT_NAME = {
    "gitleaks": "gitleaks.json",
    "semgrep": "semgrep.json",
    "trivy": "trivy.json",
}


@dataclass(frozen=True)
class ScanPlan:
    name: str
    engine: str
    argv: list[str]
    report_name: str
    parse: Callable[[str], list[Finding]]
    timeout: int
    note: str = ""


def limits(config: Config, memory: str | None = None) -> list[str]:
    """The flags every container this judge starts gets, minus the ones that vary."""
    return [
        "--memory",
        memory or config.memory,
        "--memory-swap",
        memory or config.memory,
        "--cpus",
        config.cpus,
        "--pids-limit",
        str(config.pids_limit),
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--user",
        config.run_user,
    ]


def read_only_root() -> list[str]:
    return [
        "--read-only",
        "--tmpfs",
        "/tmp:rw,mode=1777,size=256m",
    ]


def gitleaks_plan(config: Config, source_dir: Path, out_dir: Path) -> ScanPlan:
    """Secrets in the commit. Redaction is on, so no secret reaches the report."""
    argv = [
        config.runtime,
        "run",
        "--rm",
        "--name",
        f"judge-gitleaks-{out_dir.parent.name[:12]}",
        "--label",
        f"{CONTAINER_LABEL}=1",
        "--network",
        "none",
        *read_only_root(),
        *limits(config),
        "--volume",
        f"{source_dir}:/src:ro",
        "--volume",
        f"{out_dir}:/out:rw",
        "--workdir",
        "/src",
        config.gitleaks_image,
        "detect",
        # Relative to the workdir, so a finding's path is "app/config.py" and not
        # "/src/app/config.py": the identity has to be the same on any host.
        "--source=.",
        "--no-git",
        "--no-banner",
        "--redact",
        "--report-format=json",
        f"--report-path=/out/{ENGINE_REPORT_NAME['gitleaks']}",
        "--exit-code=0",
        "--log-level=error",
    ]
    return ScanPlan(
        name="secrets",
        engine="gitleaks",
        argv=argv,
        report_name=ENGINE_REPORT_NAME["gitleaks"],
        parse=parse_gitleaks,
        timeout=config.scanner_timeout_seconds,
        note="the commit's source, read-only, no network, redacted output",
    )


def semgrep_plan(config: Config, source_dir: Path, rules_dir: Path, out_dir: Path) -> ScanPlan:
    """Code patterns in the same commit, against rules pinned in this repo."""
    argv = [
        config.runtime,
        "run",
        "--rm",
        "--name",
        f"judge-semgrep-{out_dir.parent.name[:12]}",
        "--label",
        f"{CONTAINER_LABEL}=1",
        "--network",
        "none",
        *read_only_root(),
        *limits(config),
        "--env",
        "HOME=/tmp",
        "--env",
        "SEMGREP_SEND_METRICS=off",
        "--volume",
        f"{source_dir}:/src:ro",
        "--volume",
        f"{rules_dir}:/rules:ro",
        "--volume",
        f"{out_dir}:/out:rw",
        "--workdir",
        "/src",
        config.semgrep_image,
        "semgrep",
        "scan",
        "--config=/rules",
        "--json",
        f"--output=/out/{ENGINE_REPORT_NAME['semgrep']}",
        "--metrics=off",
        "--disable-version-check",
        "--no-git-ignore",
        "--quiet",
        ".",
    ]
    return ScanPlan(
        name="code",
        engine="semgrep",
        argv=argv,
        report_name=ENGINE_REPORT_NAME["semgrep"],
        parse=parse_semgrep,
        timeout=config.scanner_timeout_seconds,
        note="the commit's source plus the rules pinned in this repo, read-only, no network",
    )


def trivy_db_plan(config: Config, cache_dir: Path) -> list[str]:
    """Refresh the vulnerability database. The only container here with a network."""
    return [
        config.runtime,
        "run",
        "--rm",
        "--name",
        "judge-trivy-db",
        "--label",
        f"{CONTAINER_LABEL}=1",
        *limits(config),
        "--volume",
        f"{cache_dir}:/cache:rw",
        config.trivy_image,
        "image",
        "--download-db-only",
        "--cache-dir",
        "/cache",
        "--no-progress",
    ]


def trivy_plan(config: Config, image_tar: Path, cache_dir: Path, out_dir: Path) -> ScanPlan:
    """Known vulnerabilities in the pulled image, CRITICAL and HIGH, fix available only."""
    argv = [
        config.runtime,
        "run",
        "--rm",
        "--name",
        f"judge-trivy-{out_dir.parent.name[:12]}",
        "--label",
        f"{CONTAINER_LABEL}=1",
        "--network",
        "none",
        *read_only_root(),
        *limits(config),
        "--volume",
        f"{image_tar.parent}:/in:ro",
        "--volume",
        f"{cache_dir}:/cache:rw",
        "--volume",
        f"{out_dir}:/out:rw",
        config.trivy_image,
        "image",
        "--input",
        f"/in/{image_tar.name}",
        "--cache-dir",
        "/cache",
        "--skip-db-update",
        "--skip-java-db-update",
        "--offline-scan",
        "--scanners",
        "vuln",
        "--severity",
        "CRITICAL,HIGH",
        "--ignore-unfixed",
        "--format",
        "json",
        f"--output=/out/{ENGINE_REPORT_NAME['trivy']}",
        "--no-progress",
        "--quiet",
    ]
    return ScanPlan(
        name="image",
        engine="trivy",
        argv=argv,
        report_name=ENGINE_REPORT_NAME["trivy"],
        parse=parse_trivy,
        timeout=config.scanner_timeout_seconds,
        note="the pulled image, offline, CRITICAL and HIGH with a fix available",
    )


# -- reading what the engines wrote -------------------------------------------


def _load(raw: str, engine: str) -> object:
    if not raw.strip():
        raise ScanError(f"{engine} wrote an empty report")
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ScanError(f"{engine} wrote a report that is not JSON: {exc.msg}") from exc


def _relative(path: str) -> str:
    """A path as it should appear in an identity: relative to the commit's root."""
    cleaned = path.strip().lstrip("./")
    for prefix in ("src/", "/src/"):
        if cleaned.startswith(prefix):
            cleaned = cleaned[len(prefix) :]
    return cleaned


def parse_gitleaks(raw: str) -> list[Finding]:
    """gitleaks: a JSON array of findings, secrets already redacted."""
    document = _load(raw, "gitleaks")
    if not isinstance(document, list):
        raise ScanError("gitleaks report is not a JSON array")
    findings: list[Finding] = []
    for item in document:
        if not isinstance(item, dict):
            raise ScanError("gitleaks report holds something that is not an object")
        rule = str(item.get("RuleID") or item.get("RuleId") or "").strip()
        path = _relative(str(item.get("File") or ""))
        if not rule or not path:
            raise ScanError("gitleaks finding without a rule id or a file")
        # Match is redacted by --redact; it is the only context that is safe to
        # keep and the right thing to hash for a stable identity.
        context = str(item.get("Match") or item.get("Secret") or "")
        findings.append(
            make(
                engine="gitleaks",
                rule=rule,
                path=path,
                line=int(item.get("StartLine") or 0),
                severity="critical",
                title=str(item.get("Description") or "secret detected"),
                context=context,
            )
        )
    return findings


# semgrep error types that mean "this file could not be fully parsed", which is a
# property of the file, not a broken scan. Every other error is a broken scan.
SEMGREP_TOLERATED_ERRORS = {"PartialParsing", "Syntax error", "SyntaxError"}


def parse_semgrep(raw: str) -> list[Finding]:
    """semgrep: {"results": [...], "errors": [...]}. Errors are the scan's own."""
    document = _load(raw, "semgrep")
    if not isinstance(document, dict):
        raise ScanError("semgrep report is not a JSON object")
    if "results" not in document:
        raise ScanError("semgrep report has no results key")
    broken = [
        error
        for error in document.get("errors") or []
        if str((error or {}).get("type") or "") not in SEMGREP_TOLERATED_ERRORS
    ]
    if broken:
        first = broken[0] if isinstance(broken[0], dict) else {}
        raise ScanError(
            f"semgrep reported {len(broken)} error(s); first: "
            f"{first.get('type') or 'unknown'}: {str(first.get('message') or '')[:200]}"
        )
    findings: list[Finding] = []
    for item in document.get("results") or []:
        if not isinstance(item, dict):
            raise ScanError("semgrep result is not an object")
        extra = item.get("extra") or {}
        rule = str(item.get("check_id") or "").strip()
        path = _relative(str(item.get("path") or ""))
        if not rule or not path:
            raise ScanError("semgrep result without a rule id or a path")
        start = item.get("start") or {}
        findings.append(
            make(
                engine="semgrep",
                rule=rule,
                path=path,
                line=int(start.get("line") or 0),
                severity=str(extra.get("severity") or "unknown"),
                title=str(extra.get("message") or rule),
                context=str(extra.get("lines") or ""),
            )
        )
    return findings


def parse_trivy(raw: str) -> list[Finding]:
    """trivy: {"Results": [{"Target": ..., "Vulnerabilities": [...]}]}."""
    document = _load(raw, "trivy")
    if not isinstance(document, dict):
        raise ScanError("trivy report is not a JSON object")
    # trivy omits Results entirely when there is nothing to report, so an absent
    # key is a clean scan - but only in a document that is a trivy report at all.
    # Without SchemaVersion this is a truncated or foreign file, and the stage fails.
    if "SchemaVersion" not in document:
        raise ScanError("trivy report has no SchemaVersion; it is not a trivy report")
    findings: list[Finding] = []
    for result in document.get("Results") or []:
        if not isinstance(result, dict):
            raise ScanError("trivy result is not an object")
        target = str(result.get("Target") or "image")
        for item in result.get("Vulnerabilities") or []:
            if not isinstance(item, dict):
                raise ScanError("trivy vulnerability is not an object")
            cve = str(item.get("VulnerabilityID") or "").strip()
            package = str(item.get("PkgName") or "").strip()
            installed = str(item.get("InstalledVersion") or "").strip()
            if not cve or not package:
                raise ScanError("trivy vulnerability without an id or a package")
            fixed = str(item.get("FixedVersion") or "").strip()
            if not fixed:
                # --ignore-unfixed should have removed these; if one is here the
                # report is not what we asked for, and the stage should say so.
                raise ScanError(f"trivy reported {cve} in {package} with no fixed version")
            findings.append(
                make(
                    engine="trivy",
                    rule=cve,
                    path=f"{target}:{package}",
                    line=0,
                    severity=str(item.get("Severity") or "unknown"),
                    title=str(item.get("Title") or f"{package} {installed} is vulnerable to {cve}"),
                    # The installed version is the identity: same package, same
                    # version, same CVE is the same finding on every scan.
                    context=f"{package} {installed}",
                )
            )
    return findings


PARSERS = {
    "gitleaks": parse_gitleaks,
    "semgrep": parse_semgrep,
    "trivy": parse_trivy,
}
