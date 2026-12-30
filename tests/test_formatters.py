"""Unit tests for distvet output formatters."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from distvet.formatters import (
    SUPPORTED_FORMATS,
    format_diff,
    format_inspect,
    format_report,
    format_rules,
)
from distvet.models import (
    ArchiveEntry,
    ArtifactDiff,
    ArtifactInfo,
    ArtifactKind,
    AuditReport,
    Finding,
    RecordEntry,
    RuleSpec,
    Severity,
)


def _sample_wheel(
    filename: str = "demo-1.0.0-py3-none-any.whl",
    version: str = "1.0.0",
    *,
    entries: tuple[ArchiveEntry, ...] | None = None,
    metadata: dict[str, tuple[str, ...]] | None = None,
    file_size: int = 2048,
    sha256: str = "a" * 64,
    parse_warnings: tuple[str, ...] = (),
    record_issues: tuple[str, ...] = (),
    record_entries: tuple[RecordEntry, ...] | None = None,
    wheel_tags: tuple[str, ...] = ("py3-none-any",),
    wheel_root_is_purelib: bool | None = True,
    dist_info_dir: str | None = "demo-1.0.0.dist-info",
    sdist_root: str | None = None,
) -> ArtifactInfo:
    if entries is None:
        entries = (
            ArchiveEntry(
                path="demo/",
                compressed_size=0,
                uncompressed_size=0,
                mode=0o040755,
                is_dir=True,
            ),
            ArchiveEntry(
                path="demo/__init__.py",
                compressed_size=64,
                uncompressed_size=128,
                mode=0o100644,
                sha256="b" * 64,
            ),
        )
    if metadata is None:
        metadata = {
            "metadata-version": ("2.3",),
            "name": ("demo",),
            "version": (version,),
            "summary": ("A demo | package",),
        }
    return ArtifactInfo(
        path=Path(f"/tmp/{filename}"),
        kind=ArtifactKind.WHEEL,
        file_size=file_size,
        sha256=sha256,
        entries=entries,
        metadata=metadata,
        dist_info_dir=dist_info_dir,
        sdist_root=sdist_root,
        record_entries=record_entries,
        record_issues=record_issues,
        wheel_tags=wheel_tags,
        wheel_root_is_purelib=wheel_root_is_purelib,
        parse_warnings=parse_warnings,
    )


def _sample_findings() -> tuple[Finding, ...]:
    return (
        Finding(
            rule_id="DV010",
            severity=Severity.INFO,
            category="hygiene",
            message="Info note",
            artifact="demo-1.0.0-py3-none-any.whl",
            location=None,
            remediation="",
        ),
        Finding(
            rule_id="DV004",
            severity=Severity.LOW,
            category="metadata",
            message="Missing classifier | optional",
            artifact="demo-1.0.0-py3-none-any.whl",
            location="demo-1.0.0.dist-info/METADATA",
            remediation="Add classifiers in pyproject.toml.",
        ),
        Finding(
            rule_id="DV003",
            severity=Severity.MEDIUM,
            category="content",
            message="Line one\nLine two | pipe",
            artifact="demo-1.0.0-py3-none-any.whl",
            location="demo/a|b.py",
            remediation="Review file | remove if unused.",
        ),
        Finding(
            rule_id="DV002",
            severity=Severity.HIGH,
            category="supply-chain",
            message="Executable .pth file found",
            artifact="demo-1.0.0-py3-none-any.whl",
            location="demo.pth",
            remediation="Remove the .pth file.",
        ),
        Finding(
            rule_id="DV001",
            severity=Severity.CRITICAL,
            category="archive",
            message="Path traversal entry detected",
            artifact="demo-1.0.0-py3-none-any.whl",
            location="../evil.py",
            remediation="Rebuild wheel without traversal paths.",
        ),
    )


def _sample_report(
    findings: tuple[Finding, ...] | None = None,
    *,
    artifacts: tuple[ArtifactInfo, ...] | None = None,
    fail_on: Severity = Severity.HIGH,
) -> AuditReport:
    return AuditReport(
        artifacts=(_sample_wheel(),) if artifacts is None else artifacts,
        findings=_sample_findings() if findings is None else findings,
        fail_on=fail_on,
        tool_version="0.1.0",
    )


def _sample_rules() -> tuple[RuleSpec, ...]:
    return (
        RuleSpec(
            id="DV001",
            title="Path traversal | zip slip",
            default_severity=Severity.CRITICAL,
            category="archive",
            description="Archive contains `..` or absolute path.",
            remediation="Rebuild using a clean build backend | remove bad files.",
            applies_to=(ArtifactKind.WHEEL, ArtifactKind.SDIST),
        ),
        RuleSpec(
            id="DV020",
            title="Missing license",
            default_severity=Severity.LOW,
            category="metadata",
            description="Distribution lacks a license file.",
            remediation="",
            applies_to=(ArtifactKind.WHEEL,),
        ),
    )


def _split_md_row(line: str) -> list[str]:
    """Split a GFM table row on unescaped pipe characters."""
    assert line.startswith("|")
    assert line.endswith("|")
    return re.split(r"(?<!\\)\|", line[1:-1])


def test_supported_formats_constant() -> None:
    assert SUPPORTED_FORMATS == ("text", "json", "markdown", "sarif")


def test_format_report_text_no_color() -> None:
    report = _sample_report()
    out = format_report(report, "text", color=False)

    assert "\x1b[" not in out
    assert out.endswith("\n")
    for tag in ("[CRITICAL]", "[HIGH]", "[MEDIUM]", "[LOW]", "[INFO]"):
        assert tag in out

    # Ordered highest severity first.
    assert out.index("[CRITICAL]") < out.index("[HIGH]") < out.index("[MEDIUM]")
    assert out.index("[MEDIUM]") < out.index("[LOW]") < out.index("[INFO]")

    assert "DV001  demo-1.0.0-py3-none-any.whl!/../evil.py" in out
    assert "remediation: Rebuild wheel without traversal paths." in out
    assert "Summary: FAIL (fail-on: high)" in out
    assert "critical: 1, high: 1, medium: 1, low: 1, info: 1" in out


def test_format_report_text_with_color() -> None:
    report = _sample_report()
    out = format_report(report, "text", color=True)

    assert "\x1b[" in out
    assert "\x1b[0m" in out
    assert "\x1b[1;91m[CRITICAL]\x1b[0m" in out
    assert "\x1b[1;31mFAIL\x1b[0m" in out


def test_format_report_text_empty_findings_and_artifacts() -> None:
    report = _sample_report(findings=(), artifacts=())
    out = format_report(report, "text", color=True)

    assert "0 artifact(s)" in out
    assert "No findings." in out
    assert "\x1b[1;32mPASS\x1b[0m" in out
    assert "critical: 0, high: 0, medium: 0, low: 0, info: 0" in out


def test_format_report_json_deterministic() -> None:
    report = _sample_report()
    out1 = format_report(report, "json")
    out2 = format_report(report, " JSON ")

    assert out1 == out2
    assert out1.endswith("\n")
    assert "\n  " in out1  # indent=2
    assert json.loads(out1) == report.to_dict()


def test_format_report_markdown_escapes_pipes_and_newlines() -> None:
    report = _sample_report()
    out = format_report(report, "markdown")

    assert out.endswith("\n")
    assert "## distvet Audit Report" in out
    assert "**Status:** FAIL" in out
    assert "| 1 | 5 | 1 | 1 | 1 | 1 | 1 |" in out
    assert r"Line one<br>Line two \| pipe" in out
    assert r"`demo/a\|b.py`" in out
    assert r"Review file \| remove if unused." in out

    # Every row in the Findings table must have exactly 6 columns.
    lines = out.splitlines()
    findings_header = lines.index(
        "| Severity | Rule | Artifact | Location | Message | Remediation |"
    )
    for row in lines[findings_header : findings_header + 7]:
        assert len(_split_md_row(row)) == 6


def test_format_report_markdown_empty_findings() -> None:
    report = _sample_report(findings=(), artifacts=())
    out = format_report(report, "markdown")

    assert "**Status:** PASS" in out
    assert "### Artifacts" not in out
    assert "No findings detected." in out


def test_format_report_markdown_escapes_backticks() -> None:
    finding = Finding(
        rule_id="DV099",
        severity=Severity.LOW,
        category="content",
        message="has | pipe",
        artifact="pkg.whl",
        location="`weird|name`",
    )
    out = format_report(_sample_report(findings=(finding,)), "markdown")
    assert r"`` `weird\|name` ``" in out


def test_format_report_sarif_valid_and_deduplicates_rules() -> None:
    findings = (
        *_sample_findings(),
        Finding(
            rule_id="DV001",
            severity=Severity.HIGH,
            category="archive",
            message="Second DV001 finding",
            artifact="demo-1.0.0-py3-none-any.whl",
            location="other/../bad.py",
            remediation="",
        ),
        Finding(
            rule_id="DV010",
            severity=Severity.INFO,
            category="hygiene",
            message="Second info with remediation",
            artifact="",
            location=None,
            remediation="Follow hygiene guide.",
        ),
    )
    report = _sample_report(findings=findings)
    out = format_report(report, "sarif")

    assert out.endswith("\n")
    data = json.loads(out)
    assert data["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    assert data["version"] == "2.1.0"
    assert len(data["runs"]) == 1

    driver = data["runs"][0]["tool"]["driver"]
    assert driver["name"] == "distvet"
    assert driver["version"] == "0.1.0"
    assert driver["informationUri"] == "https://github.com/kurosakitaboo/distvet"

    rules_by_id = {rule["id"]: rule for rule in driver["rules"]}
    assert len(driver["rules"]) == len(rules_by_id) == 5
    assert rules_by_id["DV001"]["defaultConfiguration"]["level"] == "error"
    assert rules_by_id["DV001"]["shortDescription"]["text"]
    assert rules_by_id["DV001"]["help"]["text"] == "Rebuild wheel without traversal paths."
    # Later non-empty remediation fills empty remediation from earlier finding.
    assert rules_by_id["DV010"]["help"]["text"] == "Follow hygiene guide."

    results = data["runs"][0]["results"]
    assert len(results) == len(findings)

    levels_by_severity = {
        "critical": "error",
        "high": "error",
        "medium": "warning",
        "low": "note",
        "info": "note",
    }
    for result in results:
        sev = result["properties"]["severity"]
        assert result["level"] == levels_by_severity[sev]
        assert result["properties"]["category"]
        assert result["message"]["text"]
        uri = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        assert isinstance(uri, str)
        assert len(uri) > 0

    with_location = next(r for r in results if r["ruleId"] == "DV002")
    assert (
        with_location["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        == "demo-1.0.0-py3-none-any.whl!/demo.pth"
    )
    assert with_location["properties"]["member"] == "demo.pth"

    without_location = next(r for r in results if r["message"]["text"] == "Info note")
    assert (
        without_location["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        == "demo-1.0.0-py3-none-any.whl"
    )
    assert "member" not in without_location["properties"]


def test_format_report_sarif_empty_findings() -> None:
    report = _sample_report(findings=())
    data = json.loads(format_report(report, "sarif"))

    assert data["version"] == "2.1.0"
    assert data["runs"][0]["tool"]["driver"]["rules"] == []
    assert data["runs"][0]["results"] == []


@pytest.mark.parametrize("bad_fmt", ["xml", "yaml", ""])
def test_format_report_invalid_format_raises(bad_fmt: str) -> None:
    with pytest.raises(ValueError, match="Unsupported format"):
        format_report(_sample_report(), bad_fmt)


def _sample_diff() -> ArtifactDiff:
    baseline = _sample_wheel("demo-1.0.0.whl", "1.0.0", file_size=1024)
    candidate = _sample_wheel("demo-1.1.0.whl", "1.1.0", file_size=3072)
    return ArtifactDiff(
        baseline=baseline,
        candidate=candidate,
        added_files=("demo/new|mod.py", "demo.pth"),
        removed_files=("demo/old.py",),
        changed_files=("demo/__init__.py",),
        size_delta_bytes=2048,
        uncompressed_delta_bytes=-512,
        metadata_changes={
            "version": (("1.0.0",), ("1.1.0",)),
            "summary": (("old | summary",), ()),
        },
        new_pth_files=("demo.pth",),
        new_native_binaries=("demo/_ext.so",),
        new_scripts=("bin/run",),
        new_suspicious_files=("demo/.env",),
        risk_findings=(
            Finding(
                rule_id="DV002",
                severity=Severity.HIGH,
                category="supply-chain",
                message="New .pth | file added",
                artifact="demo-1.1.0.whl",
                location="demo.pth",
                remediation="Verify necessity.",
            ),
        ),
    )


def test_format_diff_text_json_markdown() -> None:
    diff = _sample_diff()

    text_plain = format_diff(diff, "text", color=False)
    assert "\x1b[" not in text_plain
    assert "Diff: demo-1.0.0.whl -> demo-1.1.0.whl" in text_plain
    assert "+2.0 KiB (+2048 B)" in text_plain
    assert "-512 B" in text_plain
    assert "New .pth files (1):" in text_plain
    assert "New native binaries (1):" in text_plain
    assert "New scripts (1):" in text_plain
    assert "New suspicious files (1):" in text_plain
    assert "Added files (2):" in text_plain
    assert "Removed files (1):" in text_plain
    assert "Changed files (1):" in text_plain
    assert "Metadata changes (2):" in text_plain
    assert "Risk findings (1):" in text_plain
    assert "remediation: Verify necessity." in text_plain

    text_color = format_diff(diff, "text", color=True)
    assert "\x1b[" in text_color

    json_out = format_diff(diff, "json")
    assert json_out.endswith("\n")
    assert json.loads(json_out) == diff.to_dict()

    md_out = format_diff(diff, "markdown")
    assert "## distvet Artifact Diff" in md_out
    assert "### Notable Additions" in md_out
    assert "### File Changes" in md_out
    assert "### Metadata Changes" in md_out
    assert "### Risk Findings" in md_out
    assert r"`demo/new\|mod.py`" in md_out
    assert r"old \| summary" in md_out
    assert r"New .pth \| file added" in md_out


def test_format_diff_no_changes() -> None:
    artifact = _sample_wheel()
    diff = ArtifactDiff(
        baseline=artifact,
        candidate=artifact,
        added_files=(),
        removed_files=(),
        changed_files=(),
        size_delta_bytes=0,
        uncompressed_delta_bytes=0,
        metadata_changes={},
        new_pth_files=(),
        new_native_binaries=(),
        new_scripts=(),
        new_suspicious_files=(),
        risk_findings=(),
    )

    text_out = format_diff(diff, "text")
    assert "0 B" in text_out
    assert "No differences detected." in text_out

    md_out = format_diff(diff, "markdown")
    assert "No differences detected." in md_out


@pytest.mark.parametrize("bad_fmt", ["sarif", "html"])
def test_format_diff_invalid_format_raises(bad_fmt: str) -> None:
    with pytest.raises(ValueError, match="expected one of: text, json, markdown"):
        format_diff(_sample_diff(), bad_fmt)


def test_format_inspect_text_json_markdown() -> None:
    entries = (
        ArchiveEntry(
            path="demo/", compressed_size=0, uncompressed_size=0, mode=0o040755, is_dir=True
        ),
        ArchiveEntry(
            path="demo/link",
            compressed_size=0,
            uncompressed_size=0,
            mode=0o120777,
            is_symlink=True,
            link_target="/etc/passwd",
        ),
        ArchiveEntry(
            path="demo/hard",
            compressed_size=0,
            uncompressed_size=0,
            mode=None,
            is_hardlink=True,
            link_target="demo/a|b.py",
        ),
        ArchiveEntry(
            path="demo/dev",
            compressed_size=0,
            uncompressed_size=0,
            mode=0o020600,
            is_special=True,
        ),
        ArchiveEntry(
            path="demo/big.bin",
            compressed_size=1024,
            uncompressed_size=2 * 1024**3,
            mode=0o100755,
            sha256="c" * 64,
            content_truncated=True,
        ),
    )
    artifact = _sample_wheel(
        entries=entries,
        sdist_root="demo-1.0.0",
        record_entries=(
            RecordEntry(path="demo/big.bin", hash_algorithm="sha256", hash_digest="abc", size=1),
        ),
        parse_warnings=("warn | one",),
        record_issues=("mismatch | file",),
    )

    text_plain = format_inspect(artifact, "text", color=False)
    assert "\x1b[" not in text_plain
    assert "Artifact:          demo-1.0.0-py3-none-any.whl" in text_plain
    assert "Wheel tags:        py3-none-any" in text_plain
    assert "Root-Is-Purelib:   true" in text_plain
    assert "RECORD entries:    1" in text_plain
    assert "Parse warnings (1):" in text_plain
    assert "RECORD issues (1):" in text_plain
    assert "demo/link -> /etc/passwd" in text_plain
    assert "2.0 GiB" in text_plain
    assert "----" in text_plain

    text_color = format_inspect(artifact, "text", color=True)
    assert "\x1b[" in text_color

    json_out = format_inspect(artifact, "json")
    assert json_out.endswith("\n")
    data = json.loads(json_out)
    for key, value in artifact.to_summary_dict().items():
        assert data[key] == value
    assert data["metadata"]["summary"] == ["A demo | package"]
    assert data["record_entry_count"] == 1
    assert data["parse_warnings"] == ["warn | one"]
    assert data["record_issues"] == ["mismatch | file"]
    assert len(data["entries"]) == 5
    assert data["entries"][1]["mode"] == oct(0o120777)
    assert data["entries"][2]["mode"] is None
    assert data["entries"][4]["content_truncated"] is True

    md_out = format_inspect(artifact, "markdown")
    assert "## Artifact Inspection: `demo-1.0.0-py3-none-any.whl`" in md_out
    assert "### Parse Warnings" in md_out
    assert r"warn \| one" in md_out
    assert "### RECORD Issues" in md_out
    assert r"mismatch \| file" in md_out
    assert r"A demo \| package" in md_out
    assert r"`demo/hard -> demo/a\|b.py`" in md_out
    assert "symlink" in md_out
    assert "hardlink" in md_out
    assert "special" in md_out


def test_format_inspect_empty_entries() -> None:
    artifact = _sample_wheel(entries=(), metadata={}, wheel_tags=(), wheel_root_is_purelib=None)
    assert "(none)" in format_inspect(artifact, "text")
    assert "No entries." in format_inspect(artifact, "markdown")


@pytest.mark.parametrize("bad_fmt", ["sarif", "csv"])
def test_format_inspect_invalid_format_raises(bad_fmt: str) -> None:
    with pytest.raises(ValueError, match="Unsupported format"):
        format_inspect(_sample_wheel(), bad_fmt)


def test_format_rules_text_json_markdown() -> None:
    rules = _sample_rules()

    text_out = format_rules(rules, "text")
    assert text_out.endswith("\n")
    assert "DV001  [CRITICAL]  archive" in text_out
    assert "applies to:  wheel, sdist" in text_out
    assert "remediation: Rebuild using a clean build backend | remove bad files." in text_out
    assert "DV020  [LOW]       metadata" in text_out

    json_out = format_rules(rules, "json")
    assert json_out.endswith("\n")
    data = json.loads(json_out)
    assert len(data) == 2
    assert data[0]["id"] == "DV001"
    assert data[0]["default_severity"] == "critical"
    assert data[0]["applies_to"] == ["wheel", "sdist"]

    md_out = format_rules(rules, "markdown")
    assert "## distvet Rules" in md_out
    assert r"Path traversal \| zip slip" in md_out
    assert r"Rebuild using a clean build backend \| remove bad files." in md_out
    lines = md_out.splitlines()
    header_idx = lines.index(
        "| ID | Severity | Category | Applies To | Title | Description | Remediation |"
    )
    for row in lines[header_idx : header_idx + 4]:
        assert len(_split_md_row(row)) == 7


def test_format_rules_empty() -> None:
    assert format_rules((), "text") == "No rules registered.\n"
    assert json.loads(format_rules((), "json")) == []
    assert "No rules registered." in format_rules((), "markdown")


@pytest.mark.parametrize("bad_fmt", ["sarif", "toml"])
def test_format_rules_invalid_format_raises(bad_fmt: str) -> None:
    with pytest.raises(ValueError, match="Unsupported format"):
        format_rules(_sample_rules(), bad_fmt)
