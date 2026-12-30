"""distvet — zero-dependency auditor for Python wheels and sdists."""

from __future__ import annotations

__version__ = "0.1.0"

from .models import (
    ArchiveEntry,
    ArtifactDiff,
    ArtifactInfo,
    ArtifactKind,
    AuditReport,
    Finding,
    PolicyConfig,
    RecordEntry,
    RuleSpec,
    Severity,
)

__all__ = [
    "ArchiveEntry",
    "ArtifactDiff",
    "ArtifactInfo",
    "ArtifactKind",
    "AuditReport",
    "Finding",
    "PolicyConfig",
    "RecordEntry",
    "RuleSpec",
    "Severity",
    "__version__",
]
