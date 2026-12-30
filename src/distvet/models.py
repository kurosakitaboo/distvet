"""Core immutable data models for distvet."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any


class Severity(StrEnum):
    """Severity levels ordered from lowest to highest."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        """Numeric rank used for threshold comparisons and sorting."""
        return _SEVERITY_RANK[self]

    @classmethod
    def parse(cls, value: str) -> Severity:
        """Parse a case-insensitive severity name."""
        normalized = value.strip().lower()
        try:
            return cls(normalized)
        except ValueError as exc:
            valid = ", ".join(s.value for s in cls)
            raise ValueError(f"Unknown severity {value!r}; expected one of: {valid}") from exc

    def __ge__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank >= other.rank

    def __gt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank > other.rank

    def __le__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank <= other.rank

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank < other.rank


_SEVERITY_RANK: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class ArtifactKind(StrEnum):
    """Supported Python distribution artifact formats."""

    WHEEL = "wheel"
    SDIST = "sdist"


@dataclass(frozen=True, slots=True)
class ArchiveEntry:
    """Metadata about a single member inside a wheel or sdist archive."""

    path: str
    compressed_size: int
    uncompressed_size: int
    mode: int | None = None
    is_dir: bool = False
    is_symlink: bool = False
    is_hardlink: bool = False
    is_special: bool = False
    link_target: str | None = None
    sha256: str | None = None
    sample: bytes = b""
    content_truncated: bool = False

    @property
    def extension(self) -> str:
        """Lowercase suffix including leading dot, or empty string."""
        name = self.path.rsplit("/", 1)[-1]
        if name.startswith(".") and "." not in name[1:]:
            return ""
        idx = name.rfind(".")
        return name[idx:].lower() if idx > 0 else ""

    @property
    def basename(self) -> str:
        """Final path component without trailing slash."""
        return self.path.rstrip("/").rsplit("/", 1)[-1]


@dataclass(frozen=True, slots=True)
class RecordEntry:
    """A single parsed row from a wheel's `.dist-info/RECORD` file."""

    path: str
    hash_algorithm: str | None
    hash_digest: str | None
    size: int | None


@dataclass(frozen=True, slots=True)
class ArtifactInfo:
    """Parsed metadata and entry listing for a Python distribution artifact."""

    path: Path
    kind: ArtifactKind
    file_size: int
    sha256: str
    entries: tuple[ArchiveEntry, ...]
    metadata: dict[str, tuple[str, ...]] = field(default_factory=dict)
    dist_info_dir: str | None = None
    sdist_root: str | None = None
    record_entries: tuple[RecordEntry, ...] | None = None
    record_issues: tuple[str, ...] = ()
    wheel_tags: tuple[str, ...] = ()
    wheel_root_is_purelib: bool | None = None
    parse_warnings: tuple[str, ...] = ()

    @property
    def name(self) -> str | None:
        """Distribution Name from METADATA / PKG-INFO, if present."""
        values = self.metadata.get("name")
        return values[0] if values else None

    @property
    def version(self) -> str | None:
        """Distribution Version from METADATA / PKG-INFO, if present."""
        values = self.metadata.get("version")
        return values[0] if values else None

    @property
    def file_entries(self) -> tuple[ArchiveEntry, ...]:
        """Non-directory archive entries."""
        return tuple(e for e in self.entries if not e.is_dir)

    @property
    def total_uncompressed_size(self) -> int:
        """Total uncompressed bytes across non-directory entries."""
        return sum(e.uncompressed_size for e in self.entries if not e.is_dir)

    def metadata_first(self, key: str) -> str | None:
        """Return first value for a lowercased header key, or None."""
        values = self.metadata.get(key.lower())
        return values[0] if values else None

    def metadata_all(self, key: str) -> tuple[str, ...]:
        """Return all values for a lowercased header key."""
        return self.metadata.get(key.lower(), ())

    def to_summary_dict(self) -> dict[str, Any]:
        """Serialize core artifact facts for JSON reports."""
        return {
            "path": str(self.path),
            "filename": self.path.name,
            "kind": self.kind.value,
            "name": self.name,
            "version": self.version,
            "file_size": self.file_size,
            "total_uncompressed_size": self.total_uncompressed_size,
            "entry_count": len(self.file_entries),
            "sha256": self.sha256,
            "wheel_tags": list(self.wheel_tags),
            "root_is_purelib": self.wheel_root_is_purelib,
        }


@dataclass(frozen=True, slots=True)
class RuleSpec:
    """Declarative specification for an audit rule."""

    id: str
    title: str
    default_severity: Severity
    category: str
    description: str
    remediation: str
    applies_to: tuple[ArtifactKind, ...] = (ArtifactKind.WHEEL, ArtifactKind.SDIST)


@dataclass(frozen=True, slots=True)
class Finding:
    """A single audit finding emitted for an artifact."""

    rule_id: str
    severity: Severity
    category: str
    message: str
    artifact: str
    location: str | None = None
    remediation: str = ""
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize finding to a JSON-compatible dictionary."""
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "category": self.category,
            "message": self.message,
            "artifact": self.artifact,
            "location": self.location,
            "remediation": self.remediation,
            "details": self.details,
        }


@dataclass(frozen=True, slots=True)
class PolicyConfig:
    """Effective audit policy loaded from defaults, config file, and CLI flags."""

    fail_on: Severity = Severity.HIGH
    ignore_rules: frozenset[str] = frozenset()
    ignore_paths: tuple[str, ...] = ()
    severity_overrides: dict[str, Severity] = field(default_factory=dict)
    max_file_bytes: int = 10 * 1024 * 1024  # 10 MiB
    max_total_bytes: int = 100 * 1024 * 1024  # 100 MiB
    max_entries: int = 5000
    max_compression_ratio: float = 200.0
    require_license_file: bool = True
    require_readme: bool = True
    require_requires_python: bool = True
    allow_pth: bool = False
    allow_native_extensions: bool = True
    allow_top_level_packages: frozenset[str] = frozenset()


@dataclass(frozen=True, slots=True)
class AuditReport:
    """Aggregated audit result across one or more artifacts."""

    artifacts: tuple[ArtifactInfo, ...]
    findings: tuple[Finding, ...]
    fail_on: Severity
    tool_version: str = "0.1.0"

    @property
    def passed(self) -> bool:
        """True if no finding meets or exceeds `fail_on`."""
        return not any(f.severity >= self.fail_on for f in self.findings)

    def counts_by_severity(self) -> dict[str, int]:
        """Return finding counts keyed by every severity level."""
        counts = {s.value: 0 for s in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        """Serialize the entire report to a JSON-compatible dictionary."""
        return {
            "tool": "distvet",
            "version": self.tool_version,
            "passed": self.passed,
            "fail_on": self.fail_on.value,
            "summary": {
                "artifacts": len(self.artifacts),
                "findings": len(self.findings),
                "by_severity": self.counts_by_severity(),
            },
            "artifacts": [a.to_summary_dict() for a in self.artifacts],
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass(frozen=True, slots=True)
class ArtifactDiff:
    """Comparison summary between a baseline and candidate distribution artifact."""

    baseline: ArtifactInfo
    candidate: ArtifactInfo
    added_files: tuple[str, ...]
    removed_files: tuple[str, ...]
    changed_files: tuple[str, ...]
    size_delta_bytes: int
    uncompressed_delta_bytes: int
    metadata_changes: dict[str, tuple[tuple[str, ...], tuple[str, ...]]]
    new_pth_files: tuple[str, ...]
    new_native_binaries: tuple[str, ...]
    new_scripts: tuple[str, ...]
    new_suspicious_files: tuple[str, ...]
    risk_findings: tuple[Finding, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize diff result to a JSON-compatible dictionary."""
        return {
            "baseline": self.baseline.to_summary_dict(),
            "candidate": self.candidate.to_summary_dict(),
            "added_files": list(self.added_files),
            "removed_files": list(self.removed_files),
            "changed_files": list(self.changed_files),
            "size_delta_bytes": self.size_delta_bytes,
            "uncompressed_delta_bytes": self.uncompressed_delta_bytes,
            "metadata_changes": {
                k: {"before": list(v[0]), "after": list(v[1])}
                for k, v in self.metadata_changes.items()
            },
            "new_pth_files": list(self.new_pth_files),
            "new_native_binaries": list(self.new_native_binaries),
            "new_scripts": list(self.new_scripts),
            "new_suspicious_files": list(self.new_suspicious_files),
            "risk_findings": [f.to_dict() for f in self.risk_findings],
        }
