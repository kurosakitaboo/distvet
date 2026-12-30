"""Output formatters for distvet audit, diff, inspection, and rules views."""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Any

from .models import ArtifactDiff, ArtifactInfo, AuditReport, Finding, RuleSpec, Severity

SUPPORTED_FORMATS: tuple[str, ...] = ("text", "json", "markdown", "sarif")
_BASE_FORMATS: tuple[str, ...] = ("text", "json", "markdown")

_SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_SARIF_VERSION = "2.1.0"
_TOOL_NAME = "distvet"
_TOOL_INFO_URI = "https://github.com/kurosakitaboo/distvet"

_SEVERITY_ORDER: tuple[Severity, ...] = (
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
)

_TAG_WIDTH = len("[CRITICAL]")

_RESET = "\x1b[0m"
_BOLD = "\x1b[1m"
_DIM = "\x1b[2m"
_GREEN = "\x1b[1;32m"
_RED = "\x1b[1;31m"
_YELLOW = "\x1b[33m"

_SEVERITY_COLOR: dict[Severity, str] = {
    Severity.CRITICAL: "\x1b[1;91m",
    Severity.HIGH: "\x1b[31m",
    Severity.MEDIUM: "\x1b[33m",
    Severity.LOW: "\x1b[36m",
    Severity.INFO: "\x1b[90m",
}

__all__ = [
    "SUPPORTED_FORMATS",
    "format_diff",
    "format_inspect",
    "format_report",
    "format_rules",
]


def _validate_format(fmt: str, allowed: tuple[str, ...]) -> str:
    """Normalize and validate an output format name."""
    normalized = fmt.strip().lower()
    if normalized not in allowed:
        valid = ", ".join(allowed)
        raise ValueError(f"Unsupported format {fmt!r}; expected one of: {valid}")
    return normalized


def _style(text: str, code: str, *, color: bool) -> str:
    """Wrap text in ANSI escape codes when color output is enabled."""
    if not color:
        return text
    return f"{code}{text}{_RESET}"


def _severity_tag(severity: Severity, *, color: bool, padded: bool = True) -> str:
    """Render a bracketed severity tag with optional ANSI coloring."""
    raw = f"[{severity.value.upper()}]"
    label = raw.ljust(_TAG_WIDTH) if padded else raw
    return _style(label, _SEVERITY_COLOR[severity], color=color)


def _format_bytes(num_bytes: int) -> str:
    """Format a non-negative byte count in human-readable binary units."""
    abs_bytes = abs(num_bytes)
    sign = "-" if num_bytes < 0 else ""
    if abs_bytes < 1024:
        return f"{sign}{abs_bytes} B"
    if abs_bytes < 1024**2:
        return f"{sign}{abs_bytes / 1024:.1f} KiB"
    if abs_bytes < 1024**3:
        return f"{sign}{abs_bytes / (1024**2):.1f} MiB"
    return f"{sign}{abs_bytes / (1024**3):.1f} GiB"


def _format_delta_bytes(delta: int) -> str:
    """Format a signed byte delta with explicit sign."""
    if delta == 0:
        return "0 B"
    sign = "+" if delta > 0 else "-"
    abs_delta = abs(delta)
    if abs_delta < 1024:
        return f"{sign}{abs_delta} B"
    return f"{sign}{_format_bytes(abs_delta)} ({sign}{abs_delta} B)"


def _sort_findings(findings: Sequence[Finding]) -> list[Finding]:
    """Sort findings deterministically from highest to lowest severity."""
    return sorted(
        findings,
        key=lambda f: (-f.severity.rank, f.rule_id, f.artifact, f.location or "", f.message),
    )


def _artifact_uri(finding: Finding) -> str:
    """Build a non-empty SARIF/display URI referencing the finding target."""
    if finding.artifact and finding.location:
        return f"{finding.artifact}!/{finding.location}"
    if finding.artifact:
        return finding.artifact
    if finding.location:
        return finding.location
    return "artifact"


def _sarif_level(severity: Severity) -> str:
    """Map a distvet Severity to a SARIF 2.1.0 result level."""
    if severity in (Severity.CRITICAL, Severity.HIGH):
        return "error"
    if severity == Severity.MEDIUM:
        return "warning"
    return "note"


def _dump_json(payload: object) -> str:
    """Serialize data as deterministic pretty-printed JSON with a trailing newline."""
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def _md_escape(text: str) -> str:
    """Escape text for safe inclusion inside a GitHub-flavored Markdown table cell."""
    return text.replace("\r\n", "\n").replace("\r", "\n").replace("\n", "<br>").replace("|", r"\|")


def _md_code(text: str) -> str:
    """Render text as an inline Markdown code span safe inside a table cell."""
    escaped = _md_escape(text)
    if not escaped:
        return ""
    longest = 0
    current = 0
    for ch in escaped:
        if ch == "`":
            current += 1
            if current > longest:
                longest = current
        else:
            current = 0
    fence = "`" * (longest + 1)
    if escaped.startswith("`") or escaped.endswith("`"):
        return f"{fence} {escaped} {fence}"
    return f"{fence}{escaped}{fence}"


def _format_finding_text_block(finding: Finding, *, color: bool) -> list[str]:
    """Render a single finding as aligned terminal text lines."""
    tag = _severity_tag(finding.severity, color=color, padded=True)
    target = _artifact_uri(finding)
    indent = " " * (_TAG_WIDTH + 1)
    lines = [
        f"{tag} {_style(finding.rule_id, _BOLD, color=color)}  {target}",
        f"{indent}{finding.message}",
    ]
    if finding.remediation:
        hint = _style(f"remediation: {finding.remediation}", _DIM, color=color)
        lines.append(f"{indent}{hint}")
    return lines


def format_report(report: AuditReport, fmt: str = "text", *, color: bool = False) -> str:
    """Format an AuditReport as text, json, markdown, or SARIF 2.1.0."""
    normalized = _validate_format(fmt, SUPPORTED_FORMATS)
    if normalized == "json":
        return _dump_json(report.to_dict())
    if normalized == "markdown":
        return _format_report_markdown(report)
    if normalized == "sarif":
        return _format_report_sarif(report)
    return _format_report_text(report, color=color)


def _format_report_text(report: AuditReport, *, color: bool) -> str:
    """Format an AuditReport as scannable terminal output."""
    lines: list[str] = [
        _style(
            f"{_TOOL_NAME} {report.tool_version} - audited {len(report.artifacts)} artifact(s)",
            _BOLD,
            color=color,
        )
    ]
    if report.artifacts:
        for artifact in report.artifacts:
            pkg = artifact.name or "(unnamed)"
            ver = f" {artifact.version}" if artifact.version else ""
            lines.append(
                f"  - {artifact.path.name} ({artifact.kind.value}, {pkg}{ver}, "
                f"{_format_bytes(artifact.file_size)}, {len(artifact.file_entries)} files)"
            )

    lines.append("")
    sorted_findings = _sort_findings(report.findings)
    if not sorted_findings:
        lines.append(_style("No findings.", _GREEN, color=color))
    else:
        for idx, finding in enumerate(sorted_findings):
            if idx > 0:
                lines.append("")
            lines.extend(_format_finding_text_block(finding, color=color))

    counts = report.counts_by_severity()
    severity_summary = ", ".join(f"{sev.value}: {counts[sev.value]}" for sev in _SEVERITY_ORDER)
    status_raw = "PASS" if report.passed else "FAIL"
    status_styled = _style(status_raw, _GREEN if report.passed else _RED, color=color)
    lines.append("")
    lines.append(
        f"Summary: {status_styled} (fail-on: {report.fail_on.value}) | "
        f"{len(report.artifacts)} artifact(s) | {len(report.findings)} finding(s) | "
        f"{severity_summary}"
    )
    return "\n".join(lines) + "\n"


def _format_report_markdown(report: AuditReport) -> str:
    """Format an AuditReport as GitHub-flavored Markdown."""
    status = "PASS" if report.passed else "FAIL"
    counts = report.counts_by_severity()
    lines: list[str] = [
        f"## {_TOOL_NAME} Audit Report",
        "",
        f"**Status:** {status} | **Fail on:** `{report.fail_on.value}` | "
        f"**Version:** `{report.tool_version}`",
        "",
        "| Artifacts | Findings | Critical | High | Medium | Low | Info |",
        "| ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        (
            f"| {len(report.artifacts)} | {len(report.findings)} | "
            f"{counts['critical']} | {counts['high']} | {counts['medium']} | "
            f"{counts['low']} | {counts['info']} |"
        ),
    ]

    if report.artifacts:
        lines.extend(
            [
                "",
                "### Artifacts",
                "",
                "| Artifact | Kind | Name | Version | Size | Files | SHA-256 |",
                "| --- | --- | --- | --- | ---: | ---: | --- |",
            ]
        )
        for artifact in report.artifacts:
            lines.append(
                f"| {_md_code(artifact.path.name)} "
                f"| {_md_escape(artifact.kind.value)} "
                f"| {_md_escape(artifact.name or '-')} "
                f"| {_md_escape(artifact.version or '-')} "
                f"| {_format_bytes(artifact.file_size)} "
                f"| {len(artifact.file_entries)} "
                f"| {_md_code(artifact.sha256[:12])} |"
            )

    lines.extend(["", "### Findings", ""])
    sorted_findings = _sort_findings(report.findings)
    if not sorted_findings:
        lines.append("No findings detected.")
    else:
        lines.extend(
            [
                "| Severity | Rule | Artifact | Location | Message | Remediation |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for finding in sorted_findings:
            location_cell = _md_code(finding.location) if finding.location else "-"
            remediation_cell = _md_escape(finding.remediation) if finding.remediation else "-"
            lines.append(
                f"| {finding.severity.value.upper()} "
                f"| {_md_code(finding.rule_id)} "
                f"| {_md_code(finding.artifact)} "
                f"| {location_cell} "
                f"| {_md_escape(finding.message)} "
                f"| {remediation_cell} |"
            )

    return "\n".join(lines) + "\n"


def _format_report_sarif(report: AuditReport) -> str:
    """Format an AuditReport as valid SARIF 2.1.0 JSON."""
    sorted_findings = _sort_findings(report.findings)
    rule_index: dict[str, tuple[Severity, str, str]] = {}
    results: list[dict[str, Any]] = []

    for finding in sorted_findings:
        existing = rule_index.get(finding.rule_id)
        if existing is None:
            rule_index[finding.rule_id] = (
                finding.severity,
                finding.category,
                finding.remediation,
            )
        else:
            prev_sev, prev_cat, prev_rem = existing
            max_sev = finding.severity if finding.severity > prev_sev else prev_sev
            rem = prev_rem or finding.remediation
            rule_index[finding.rule_id] = (max_sev, prev_cat, rem)

        properties: dict[str, Any] = {
            "severity": finding.severity.value,
            "category": finding.category,
        }
        if finding.location:
            properties["member"] = finding.location

        results.append(
            {
                "ruleId": finding.rule_id,
                "level": _sarif_level(finding.severity),
                "message": {"text": finding.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": _artifact_uri(finding),
                            }
                        }
                    }
                ],
                "properties": properties,
            }
        )

    rules: list[dict[str, Any]] = []
    for rule_id in sorted(rule_index):
        max_sev, category, remediation = rule_index[rule_id]
        help_text = (
            remediation
            if remediation
            else f"Review rule {rule_id} ({category}) in the distvet documentation at {_TOOL_INFO_URI}."
        )
        rules.append(
            {
                "id": rule_id,
                "shortDescription": {"text": f"{rule_id} ({category})"},
                "defaultConfiguration": {"level": _sarif_level(max_sev)},
                "help": {"text": help_text},
            }
        )

    sarif: dict[str, Any] = {
        "$schema": _SARIF_SCHEMA,
        "version": _SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": _TOOL_NAME,
                        "version": report.tool_version,
                        "informationUri": _TOOL_INFO_URI,
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return _dump_json(sarif)


def format_diff(diff: ArtifactDiff, fmt: str = "text", *, color: bool = False) -> str:
    """Format an ArtifactDiff as text, json, or markdown."""
    normalized = _validate_format(fmt, _BASE_FORMATS)
    if normalized == "json":
        return _dump_json(diff.to_dict())
    if normalized == "markdown":
        return _format_diff_markdown(diff)
    return _format_diff_text(diff, color=color)


def _format_diff_text(diff: ArtifactDiff, *, color: bool) -> str:
    """Format an ArtifactDiff as aligned terminal output."""
    lines: list[str] = [
        _style(
            f"Diff: {diff.baseline.path.name} -> {diff.candidate.path.name}",
            _BOLD,
            color=color,
        ),
        (
            f"  Archive size:      {_format_bytes(diff.baseline.file_size)} -> "
            f"{_format_bytes(diff.candidate.file_size)} "
            f"({_format_delta_bytes(diff.size_delta_bytes)})"
        ),
        (
            f"  Uncompressed size: {_format_bytes(diff.baseline.total_uncompressed_size)} -> "
            f"{_format_bytes(diff.candidate.total_uncompressed_size)} "
            f"({_format_delta_bytes(diff.uncompressed_delta_bytes)})"
        ),
        (
            f"  Files:             +{len(diff.added_files)} "
            f"-{len(diff.removed_files)} ~{len(diff.changed_files)}"
        ),
    ]

    risk_groups = (
        ("New .pth files", diff.new_pth_files),
        ("New native binaries", diff.new_native_binaries),
        ("New scripts", diff.new_scripts),
        ("New suspicious files", diff.new_suspicious_files),
    )
    for label, items in risk_groups:
        if items:
            lines.append("")
            lines.append(_style(f"{label} ({len(items)}):", _RED, color=color))
            for item in items:
                lines.append(f"  ! {item}")

    file_groups = (
        ("Added files", "+", _GREEN, diff.added_files),
        ("Removed files", "-", _RED, diff.removed_files),
        ("Changed files", "~", _YELLOW, diff.changed_files),
    )
    for label, marker, code, items in file_groups:
        if items:
            lines.append("")
            lines.append(_style(f"{label} ({len(items)}):", _BOLD, color=color))
            for item in items:
                prefix = _style(marker, code, color=color)
                lines.append(f"  {prefix} {item}")

    if diff.metadata_changes:
        lines.append("")
        lines.append(
            _style(f"Metadata changes ({len(diff.metadata_changes)}):", _BOLD, color=color)
        )
        for key in sorted(diff.metadata_changes):
            before, after = diff.metadata_changes[key]
            before_str = ", ".join(before) if before else "(none)"
            after_str = ", ".join(after) if after else "(none)"
            lines.append(f"  {_style('-', _RED, color=color)} {key}: {before_str}")
            lines.append(f"  {_style('+', _GREEN, color=color)} {key}: {after_str}")

    if diff.risk_findings:
        lines.append("")
        lines.append(_style(f"Risk findings ({len(diff.risk_findings)}):", _BOLD, color=color))
        sorted_findings = _sort_findings(diff.risk_findings)
        for idx, finding in enumerate(sorted_findings):
            if idx > 0:
                lines.append("")
            lines.extend(_format_finding_text_block(finding, color=color))

    has_changes = any(
        (
            diff.added_files,
            diff.removed_files,
            diff.changed_files,
            diff.metadata_changes,
            diff.new_pth_files,
            diff.new_native_binaries,
            diff.new_scripts,
            diff.new_suspicious_files,
            diff.risk_findings,
        )
    )
    if not has_changes:
        lines.append("")
        lines.append("No differences detected.")

    return "\n".join(lines) + "\n"


def _format_diff_markdown(diff: ArtifactDiff) -> str:
    """Format an ArtifactDiff as GitHub-flavored Markdown."""
    entry_delta = len(diff.candidate.file_entries) - len(diff.baseline.file_entries)
    lines: list[str] = [
        f"## {_TOOL_NAME} Artifact Diff",
        "",
        "| Metric | Baseline | Candidate | Delta |",
        "| --- | --- | --- | --- |",
        (
            f"| File | {_md_code(diff.baseline.path.name)} "
            f"| {_md_code(diff.candidate.path.name)} | - |"
        ),
        (
            f"| Kind | {_md_escape(diff.baseline.kind.value)} "
            f"| {_md_escape(diff.candidate.kind.value)} | - |"
        ),
        (
            f"| Name | {_md_escape(diff.baseline.name or '-')} "
            f"| {_md_escape(diff.candidate.name or '-')} | - |"
        ),
        (
            f"| Version | {_md_escape(diff.baseline.version or '-')} "
            f"| {_md_escape(diff.candidate.version or '-')} | - |"
        ),
        (
            f"| Archive size | {_format_bytes(diff.baseline.file_size)} "
            f"| {_format_bytes(diff.candidate.file_size)} "
            f"| {_format_delta_bytes(diff.size_delta_bytes)} |"
        ),
        (
            f"| Uncompressed size | {_format_bytes(diff.baseline.total_uncompressed_size)} "
            f"| {_format_bytes(diff.candidate.total_uncompressed_size)} "
            f"| {_format_delta_bytes(diff.uncompressed_delta_bytes)} |"
        ),
        (
            f"| Files | {len(diff.baseline.file_entries)} "
            f"| {len(diff.candidate.file_entries)} "
            f"| {entry_delta:+d} |"
        ),
    ]

    risk_groups = (
        ("New .pth files", diff.new_pth_files),
        ("New native binaries", diff.new_native_binaries),
        ("New scripts", diff.new_scripts),
        ("New suspicious files", diff.new_suspicious_files),
    )
    active_risk_groups = [(label, items) for label, items in risk_groups if items]
    if active_risk_groups:
        lines.extend(
            [
                "",
                "### Notable Additions",
                "",
                "| Category | Path |",
                "| --- | --- |",
            ]
        )
        for label, items in active_risk_groups:
            for item in items:
                lines.append(f"| {_md_escape(label)} | {_md_code(item)} |")

    file_groups = (
        ("Added", diff.added_files),
        ("Removed", diff.removed_files),
        ("Changed", diff.changed_files),
    )
    active_file_groups = [(status, items) for status, items in file_groups if items]
    if active_file_groups:
        lines.extend(
            [
                "",
                "### File Changes",
                "",
                "| Change | Path |",
                "| --- | --- |",
            ]
        )
        for status, items in active_file_groups:
            for item in items:
                lines.append(f"| {status} | {_md_code(item)} |")

    if diff.metadata_changes:
        lines.extend(
            [
                "",
                "### Metadata Changes",
                "",
                "| Field | Before | After |",
                "| --- | --- | --- |",
            ]
        )
        for key in sorted(diff.metadata_changes):
            before, after = diff.metadata_changes[key]
            before_cell = _md_escape(", ".join(before)) if before else "-"
            after_cell = _md_escape(", ".join(after)) if after else "-"
            lines.append(f"| {_md_code(key)} | {before_cell} | {after_cell} |")

    if diff.risk_findings:
        lines.extend(
            [
                "",
                "### Risk Findings",
                "",
                "| Severity | Rule | Location | Message | Remediation |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for finding in _sort_findings(diff.risk_findings):
            location_cell = _md_code(finding.location) if finding.location else "-"
            remediation_cell = _md_escape(finding.remediation) if finding.remediation else "-"
            lines.append(
                f"| {finding.severity.value.upper()} "
                f"| {_md_code(finding.rule_id)} "
                f"| {location_cell} "
                f"| {_md_escape(finding.message)} "
                f"| {remediation_cell} |"
            )

    if not any((active_risk_groups, active_file_groups, diff.metadata_changes, diff.risk_findings)):
        lines.extend(["", "No differences detected."])

    return "\n".join(lines) + "\n"


def _entry_type_flag(
    *,
    is_dir: bool,
    is_symlink: bool,
    is_hardlink: bool,
    is_special: bool,
) -> str:
    """Return a single-character archive entry type indicator."""
    if is_dir:
        return "d"
    if is_symlink:
        return "l"
    if is_hardlink:
        return "h"
    if is_special:
        return "s"
    return "f"


def _entry_type_label(
    *,
    is_dir: bool,
    is_symlink: bool,
    is_hardlink: bool,
    is_special: bool,
) -> str:
    """Return a human-readable archive entry type label."""
    if is_dir:
        return "dir"
    if is_symlink:
        return "symlink"
    if is_hardlink:
        return "hardlink"
    if is_special:
        return "special"
    return "file"


def format_inspect(artifact: ArtifactInfo, fmt: str = "text", *, color: bool = False) -> str:
    """Format an ArtifactInfo inspection summary as text, json, or markdown."""
    normalized = _validate_format(fmt, _BASE_FORMATS)
    if normalized == "json":
        return _format_inspect_json(artifact)
    if normalized == "markdown":
        return _format_inspect_markdown(artifact)
    return _format_inspect_text(artifact, color=color)


def _format_inspect_json(artifact: ArtifactInfo) -> str:
    """Serialize an ArtifactInfo including metadata and archive entries as JSON."""
    payload = artifact.to_summary_dict()
    payload["dist_info_dir"] = artifact.dist_info_dir
    payload["sdist_root"] = artifact.sdist_root
    payload["metadata"] = {k: list(v) for k, v in sorted(artifact.metadata.items())}
    payload["record_entry_count"] = (
        len(artifact.record_entries) if artifact.record_entries is not None else None
    )
    payload["record_issues"] = list(artifact.record_issues)
    payload["parse_warnings"] = list(artifact.parse_warnings)
    payload["entries"] = [
        {
            "path": entry.path,
            "compressed_size": entry.compressed_size,
            "uncompressed_size": entry.uncompressed_size,
            "mode": oct(entry.mode) if entry.mode is not None else None,
            "is_dir": entry.is_dir,
            "is_symlink": entry.is_symlink,
            "is_hardlink": entry.is_hardlink,
            "is_special": entry.is_special,
            "link_target": entry.link_target,
            "sha256": entry.sha256,
            "content_truncated": entry.content_truncated,
        }
        for entry in artifact.entries
    ]
    return _dump_json(payload)


def _format_inspect_text(artifact: ArtifactInfo, *, color: bool) -> str:
    """Format an ArtifactInfo as aligned terminal text."""
    lines: list[str] = [
        _style(f"Artifact:          {artifact.path.name}", _BOLD, color=color),
        f"Path:              {artifact.path}",
        f"Kind:              {artifact.kind.value}",
        f"Name:              {artifact.name or '(unknown)'}",
        f"Version:           {artifact.version or '(unknown)'}",
        f"File size:         {_format_bytes(artifact.file_size)} ({artifact.file_size} B)",
        (
            f"Uncompressed size: {_format_bytes(artifact.total_uncompressed_size)} "
            f"({artifact.total_uncompressed_size} B)"
        ),
        f"Entries:           {len(artifact.file_entries)} files ({len(artifact.entries)} total)",
        f"SHA-256:           {artifact.sha256}",
    ]
    if artifact.dist_info_dir:
        lines.append(f"Dist-info dir:     {artifact.dist_info_dir}")
    if artifact.sdist_root:
        lines.append(f"Sdist root:        {artifact.sdist_root}")
    if artifact.wheel_tags:
        lines.append(f"Wheel tags:        {', '.join(artifact.wheel_tags)}")
    if artifact.wheel_root_is_purelib is not None:
        lines.append(f"Root-Is-Purelib:   {str(artifact.wheel_root_is_purelib).lower()}")
    if artifact.record_entries is not None:
        lines.append(f"RECORD entries:    {len(artifact.record_entries)}")

    if artifact.parse_warnings:
        lines.append("")
        lines.append(
            _style(f"Parse warnings ({len(artifact.parse_warnings)}):", _YELLOW, color=color)
        )
        for warning in artifact.parse_warnings:
            lines.append(f"  ! {warning}")

    if artifact.record_issues:
        lines.append("")
        lines.append(_style(f"RECORD issues ({len(artifact.record_issues)}):", _RED, color=color))
        for issue in artifact.record_issues:
            lines.append(f"  ! {issue}")

    if artifact.metadata:
        lines.append("")
        lines.append(_style("Metadata:", _BOLD, color=color))
        for key in sorted(artifact.metadata):
            for value in artifact.metadata[key]:
                lines.append(f"  {key}: {value}")

    lines.append("")
    lines.append(_style(f"Entries ({len(artifact.entries)}):", _BOLD, color=color))
    if not artifact.entries:
        lines.append("  (none)")
    else:
        for entry in artifact.entries:
            flag = _entry_type_flag(
                is_dir=entry.is_dir,
                is_symlink=entry.is_symlink,
                is_hardlink=entry.is_hardlink,
                is_special=entry.is_special,
            )
            mode = f"{entry.mode & 0o7777:04o}" if entry.mode is not None else "----"
            size = _format_bytes(entry.uncompressed_size).rjust(10)
            target_suffix = f" -> {entry.link_target}" if entry.link_target is not None else ""
            lines.append(f"  {flag} {mode} {size}  {entry.path}{target_suffix}")

    return "\n".join(lines) + "\n"


def _format_inspect_markdown(artifact: ArtifactInfo) -> str:
    """Format an ArtifactInfo as GitHub-flavored Markdown."""
    lines: list[str] = [
        f"## Artifact Inspection: {_md_code(artifact.path.name)}",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| Path | {_md_code(str(artifact.path))} |",
        f"| Kind | {_md_escape(artifact.kind.value)} |",
        f"| Name | {_md_escape(artifact.name or '-')} |",
        f"| Version | {_md_escape(artifact.version or '-')} |",
        f"| File size | {_format_bytes(artifact.file_size)} ({artifact.file_size} B) |",
        (
            f"| Uncompressed size | {_format_bytes(artifact.total_uncompressed_size)} "
            f"({artifact.total_uncompressed_size} B) |"
        ),
        f"| Entries | {len(artifact.file_entries)} files ({len(artifact.entries)} total) |",
        f"| SHA-256 | {_md_code(artifact.sha256)} |",
    ]
    if artifact.dist_info_dir:
        lines.append(f"| Dist-info dir | {_md_code(artifact.dist_info_dir)} |")
    if artifact.sdist_root:
        lines.append(f"| Sdist root | {_md_code(artifact.sdist_root)} |")
    if artifact.wheel_tags:
        lines.append(f"| Wheel tags | {_md_escape(', '.join(artifact.wheel_tags))} |")
    if artifact.wheel_root_is_purelib is not None:
        lines.append(f"| Root-Is-Purelib | `{str(artifact.wheel_root_is_purelib).lower()}` |")
    if artifact.record_entries is not None:
        lines.append(f"| RECORD entries | {len(artifact.record_entries)} |")

    if artifact.parse_warnings:
        lines.extend(["", "### Parse Warnings", ""])
        for warning in artifact.parse_warnings:
            lines.append(f"- {_md_escape(warning)}")

    if artifact.record_issues:
        lines.extend(["", "### RECORD Issues", ""])
        for issue in artifact.record_issues:
            lines.append(f"- {_md_escape(issue)}")

    if artifact.metadata:
        lines.extend(
            [
                "",
                "### Metadata",
                "",
                "| Header | Value |",
                "| --- | --- |",
            ]
        )
        for key in sorted(artifact.metadata):
            joined = ", ".join(artifact.metadata[key])
            lines.append(f"| {_md_code(key)} | {_md_escape(joined)} |")

    lines.extend(["", "### Entries", ""])
    if not artifact.entries:
        lines.append("No entries.")
    else:
        lines.extend(
            [
                "| Path | Type | Mode | Uncompressed | Compressed | SHA-256 |",
                "| --- | --- | --- | ---: | ---: | --- |",
            ]
        )
        for entry in artifact.entries:
            path_display = (
                f"{entry.path} -> {entry.link_target}"
                if entry.link_target is not None
                else entry.path
            )
            kind_label = _entry_type_label(
                is_dir=entry.is_dir,
                is_symlink=entry.is_symlink,
                is_hardlink=entry.is_hardlink,
                is_special=entry.is_special,
            )
            mode_cell = f"`{entry.mode & 0o7777:04o}`" if entry.mode is not None else "-"
            sha_cell = _md_code(entry.sha256[:12]) if entry.sha256 else "-"
            lines.append(
                f"| {_md_code(path_display)} "
                f"| {kind_label} "
                f"| {mode_cell} "
                f"| {_format_bytes(entry.uncompressed_size)} "
                f"| {_format_bytes(entry.compressed_size)} "
                f"| {sha_cell} |"
            )

    return "\n".join(lines) + "\n"


def format_rules(rules: Sequence[RuleSpec], fmt: str = "text") -> str:
    """Format a sequence of RuleSpec entries as text, json, or markdown."""
    normalized = _validate_format(fmt, _BASE_FORMATS)
    if normalized == "json":
        payload = [
            {
                "id": rule.id,
                "title": rule.title,
                "default_severity": rule.default_severity.value,
                "category": rule.category,
                "description": rule.description,
                "remediation": rule.remediation,
                "applies_to": [kind.value for kind in rule.applies_to],
            }
            for rule in rules
        ]
        return _dump_json(payload)
    if normalized == "markdown":
        return _format_rules_markdown(rules)
    return _format_rules_text(rules)


def _format_rules_text(rules: Sequence[RuleSpec]) -> str:
    """Format RuleSpec definitions as aligned terminal text."""
    if not rules:
        return "No rules registered.\n"

    id_width = max(len(rule.id) for rule in rules)
    cat_width = max(len(rule.category) for rule in rules)
    indent = " " * (id_width + 2)
    lines: list[str] = []

    for idx, rule in enumerate(rules):
        if idx > 0:
            lines.append("")
        tag = _severity_tag(rule.default_severity, color=False, padded=True)
        applies = ", ".join(kind.value for kind in rule.applies_to)
        lines.append(
            f"{rule.id.ljust(id_width)}  {tag}  {rule.category.ljust(cat_width)}  {rule.title}"
        )
        lines.append(f"{indent}applies to:  {applies}")
        lines.append(f"{indent}description: {rule.description}")
        if rule.remediation:
            lines.append(f"{indent}remediation: {rule.remediation}")

    return "\n".join(lines) + "\n"


def _format_rules_markdown(rules: Sequence[RuleSpec]) -> str:
    """Format RuleSpec definitions as a GitHub-flavored Markdown table."""
    lines: list[str] = [f"## {_TOOL_NAME} Rules", ""]
    if not rules:
        lines.append("No rules registered.")
        return "\n".join(lines) + "\n"

    lines.extend(
        [
            "| ID | Severity | Category | Applies To | Title | Description | Remediation |",
            "| --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for rule in rules:
        applies = ", ".join(kind.value for kind in rule.applies_to)
        remediation = _md_escape(rule.remediation) if rule.remediation else "-"
        lines.append(
            f"| {_md_code(rule.id)} "
            f"| {rule.default_severity.value.upper()} "
            f"| {_md_escape(rule.category)} "
            f"| {_md_escape(applies)} "
            f"| {_md_escape(rule.title)} "
            f"| {_md_escape(rule.description)} "
            f"| {remediation} |"
        )
    return "\n".join(lines) + "\n"
