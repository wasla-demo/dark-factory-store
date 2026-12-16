"""The three engines: the commands they are given, and how their reports are read."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from service.config import Config
from service.findings import ScanError
from service.scanners import (
    gitleaks_plan,
    parse_gitleaks,
    parse_semgrep,
    parse_trivy,
    semgrep_plan,
    trivy_db_plan,
    trivy_plan,
)

SRC = Path("/tmp/src")
OUT = Path("/tmp/runs/wasla-demo__dark-factory-store/" + "a" * 40 + "/scans/secrets")


def flag_value(argv: list[str], flag: str) -> str:
    return argv[argv.index(flag) + 1]


def test_gitleaks_runs_read_only_with_no_network_and_no_root(config: Config) -> None:
    plan = gitleaks_plan(config, SRC, OUT)
    argv = plan.argv
    assert flag_value(argv, "--network") == "none"
    assert "--read-only" in argv
    assert flag_value(argv, "--user") == config.run_user
    assert flag_value(argv, "--memory") == config.memory
    assert flag_value(argv, "--pids-limit") == str(config.pids_limit)
    assert flag_value(argv, "--cap-drop") == "ALL"
    assert flag_value(argv, "--security-opt") == "no-new-privileges"
    assert f"{SRC}:/src:ro" in argv
    assert "--redact" in argv
    assert "--report-format=json" in argv
    assert config.gitleaks_image in argv
    assert "@sha256:" in config.gitleaks_image, "the engine is pinned by digest, not by tag"


def test_semgrep_mounts_the_rules_and_the_source_read_only(config: Config, tmp_path: Path) -> None:
    rules = tmp_path / "rules"
    rules.mkdir()
    plan = semgrep_plan(config, SRC, rules, OUT)
    argv = plan.argv
    assert flag_value(argv, "--network") == "none"
    assert "--read-only" in argv
    assert flag_value(argv, "--user") == config.run_user
    assert f"{SRC}:/src:ro" in argv
    assert f"{rules}:/rules:ro" in argv
    assert "--config=/rules" in argv
    assert "--metrics=off" in argv
    assert config.semgrep_image in argv


def test_trivy_reads_a_saved_image_offline_and_only_fixable_highs(
    config: Config, tmp_path: Path
) -> None:
    tar = tmp_path / "image.tar"
    plan = trivy_plan(config, tar, tmp_path / "cache", OUT)
    argv = plan.argv
    assert flag_value(argv, "--network") == "none"
    assert f"{tmp_path}:/in:ro" in argv
    assert flag_value(argv, "--input") == f"/in/{tar.name}"
    assert flag_value(argv, "--severity") == "CRITICAL,HIGH"
    assert "--ignore-unfixed" in argv
    assert "--skip-db-update" in argv
    assert "--offline-scan" in argv
    assert config.trivy_image in argv


def test_the_database_refresh_is_the_only_container_with_a_network(
    config: Config, tmp_path: Path
) -> None:
    argv = trivy_db_plan(config, tmp_path / "cache")
    assert "--network" not in argv, "the refresh uses the default network on purpose, and says so"
    assert "--download-db-only" in argv


# -- reading reports ---------------------------------------------------------


def test_gitleaks_findings_become_findings() -> None:
    raw = json.dumps(
        [
            {
                "RuleID": "aws-access-key",
                "File": "app/settings.py",
                "StartLine": 3,
                "Match": "AWS_KEY = REDACTED",
                "Secret": "REDACTED",
                "Description": "AWS Access Key",
            }
        ]
    )
    findings = parse_gitleaks(raw)
    assert len(findings) == 1
    assert findings[0].rule == "aws-access-key"
    assert findings[0].path == "app/settings.py"
    assert findings[0].line == 3
    assert findings[0].severity == "critical"


def test_an_empty_gitleaks_report_is_a_clean_scan() -> None:
    assert parse_gitleaks("[]") == []


def test_semgrep_findings_become_findings() -> None:
    raw = json.dumps(
        {
            "results": [
                {
                    "check_id": "wasla.python.eval-exec",
                    "path": "app/routes.py",
                    "start": {"line": 40},
                    "extra": {
                        "severity": "ERROR",
                        "message": "eval runs a string",
                        "lines": "  eval(x)",
                    },
                }
            ],
            "errors": [],
        }
    )
    findings = parse_semgrep(raw)
    assert len(findings) == 1
    assert findings[0].severity == "error"
    assert findings[0].line == 40


def test_semgrep_partial_parse_errors_are_tolerated() -> None:
    raw = json.dumps(
        {
            "results": [],
            "errors": [{"type": "PartialParsing", "message": "one file could not be parsed"}],
        }
    )
    assert parse_semgrep(raw) == []


def test_semgrep_a_broken_scan_is_an_error() -> None:
    raw = json.dumps({"results": [], "errors": [{"type": "Timeout", "message": "took too long"}]})
    with pytest.raises(ScanError):
        parse_semgrep(raw)


def test_trivy_findings_become_findings() -> None:
    raw = json.dumps(
        {
            "SchemaVersion": 2,
            "Results": [
                {
                    "Target": "store (debian 12.5)",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2024-1234",
                            "PkgName": "libssl3",
                            "InstalledVersion": "3.0.11-1",
                            "FixedVersion": "3.0.13-1",
                            "Severity": "HIGH",
                            "Title": "heap overflow",
                        }
                    ],
                }
            ],
        }
    )
    findings = parse_trivy(raw)
    assert len(findings) == 1
    assert findings[0].rule == "CVE-2024-1234"
    assert findings[0].path == "store (debian 12.5):libssl3"
    assert findings[0].severity == "high"


def test_trivy_an_unfixed_vulnerability_is_not_what_we_asked_for() -> None:
    raw = json.dumps(
        {
            "SchemaVersion": 2,
            "Results": [
                {
                    "Target": "store",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-1",
                            "PkgName": "pkg",
                            "InstalledVersion": "1",
                            "FixedVersion": "",
                            "Severity": "HIGH",
                        }
                    ],
                }
            ],
        }
    )
    with pytest.raises(ScanError):
        parse_trivy(raw)


def test_a_clean_trivy_scan_has_no_results_key_and_that_is_clean() -> None:
    assert parse_trivy(json.dumps({"SchemaVersion": 2, "ArtifactName": "hello-world:latest"})) == []


@pytest.mark.parametrize("raw", ["", "not json", "{}"])
def test_a_report_that_is_not_the_shape_we_asked_for_is_an_error(raw: str) -> None:
    with pytest.raises(ScanError):
        parse_trivy(raw)


def test_a_finding_without_an_id_is_an_error_not_a_skip() -> None:
    with pytest.raises(ScanError):
        parse_gitleaks(json.dumps([{"File": "a.py", "StartLine": 1}]))
