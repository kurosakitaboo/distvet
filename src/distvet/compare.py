"""Comparison and risk-delta analysis for Python distribution artifacts."""

from __future__ import annotations

import re

from .models import ArchiveEntry, ArtifactDiff, ArtifactInfo, ArtifactKind, Finding, Severity

_TRACKED_METADATA_KEYS: tuple[str, ...] = (
    "name",
    "version",
    "summary",
    "license",
    "license-expression",
    "requires-python",
    "requires-dist",
    "classifier",
    "project-url",
    "author",
)

_NATIVE_EXTENSIONS: frozenset[str] = frozenset({".so", ".pyd", ".dylib", ".dll", ".exe", ".wasm"})
_VERSIONED_SO_RE = re.compile(r"\.so(?:\.\d+)+$")
_SCRIPT_EXTENSIONS: frozenset[str] = frozenset({".sh", ".bat", ".ps1"})
_SAFE_ENV_SUFFIXES: tuple[str, ...] = ("example", "sample", "template")
_SAFE_ENV_DOT_SUFFIXES: tuple[str, ...] = tuple(f".{safe}" for safe in _SAFE_ENV_SUFFIXES)
_SUSPICIOUS_BASENAMES: frozenset[str] = frozenset(
    {
        "id_rsa",
        "id_ed25519",
        ".pypirc",
        ".netrc",
        "credentials.json",
    }
)
_EXECUTABLE_MODE_MASK = 0o111
_SIZE_SPIKE_MIN_BYTES = 1024 * 1024  # 1 MiB


def diff_artifacts(baseline: ArtifactInfo, candidate: ArtifactInfo) -> ArtifactDiff:
    """Compare two distribution artifacts and report file, metadata, and risk deltas."""
    base_entries = _index_entries(baseline)
    cand_entries = _index_entries(candidate)

    base_paths = set(base_entries.keys())
    cand_paths = set(cand_entries.keys())

    added_files = tuple(sorted(cand_paths - base_paths))
    removed_files = tuple(sorted(base_paths - cand_paths))
    changed_files = tuple(
        path
        for path in sorted(base_paths & cand_paths)
        if _entry_changed(base_entries[path], cand_entries[path])
    )

    size_delta_bytes = candidate.file_size - baseline.file_size
    uncompressed_delta_bytes = candidate.total_uncompressed_size - baseline.total_uncompressed_size

    metadata_changes: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {}
    for key in _TRACKED_METADATA_KEYS:
        before = baseline.metadata_all(key)
        after = candidate.metadata_all(key)
        if before != after:
            metadata_changes[key] = (before, after)

    new_pth_files: list[str] = []
    new_native_binaries: list[str] = []
    new_scripts: list[str] = []
    new_suspicious_files: list[str] = []

    for path in added_files:
        entry = cand_entries[path]
        if _is_pth_file(path):
            new_pth_files.append(path)
        if _is_native_binary(entry):
            new_native_binaries.append(path)
        if _is_script_file(path, entry):
            new_scripts.append(path)
        if _is_suspicious_file(entry):
            new_suspicious_files.append(path)

    artifact_label = candidate.path.name
    risk_findings: list[Finding] = []

    for path in new_pth_files:
        entry = cand_entries[path]
        executes_code = b"import " in entry.sample or b"exec(" in entry.sample
        severity = Severity.CRITICAL if executes_code else Severity.HIGH
        detail_msg = (
            "and appears to execute code on interpreter startup"
            if executes_code
            else "which can alter sys.path or run startup hooks"
        )
        risk_findings.append(
            Finding(
                rule_id="DVDIFF01",
                severity=severity,
                category="diff",
                message=f"Newly added .pth file {path} {detail_msg}.",
                artifact=artifact_label,
                location=path,
                remediation="Verify the .pth file is intentional and contains no executable code.",
                details={"executes_code": executes_code},
            )
        )

    for path in new_native_binaries:
        risk_findings.append(
            Finding(
                rule_id="DVDIFF02",
                severity=Severity.MEDIUM,
                category="diff",
                message=f"Newly added native binary: {path}.",
                artifact=artifact_label,
                location=path,
                remediation="Confirm compiled binaries are expected and built from trusted sources.",
            )
        )

    for path in new_suspicious_files:
        risk_findings.append(
            Finding(
                rule_id="DVDIFF03",
                severity=Severity.CRITICAL,
                category="diff",
                message=f"Newly added credential or secret file: {path}.",
                artifact=artifact_label,
                location=path,
                remediation="Remove the secret file immediately, rotate exposed credentials, and rebuild.",
            )
        )

    for path in new_scripts:
        risk_findings.append(
            Finding(
                rule_id="DVDIFF04",
                severity=Severity.LOW,
                category="diff",
                message=f"Newly added script or executable file: {path}.",
                artifact=artifact_label,
                location=path,
                remediation="Review newly introduced scripts and executable permissions before publishing.",
            )
        )

    if (
        baseline.kind is ArtifactKind.WHEEL
        and candidate.kind is ArtifactKind.WHEEL
        and baseline.wheel_root_is_purelib is True
        and candidate.wheel_root_is_purelib is False
    ):
        risk_findings.append(
            Finding(
                rule_id="DVDIFF05",
                severity=Severity.HIGH,
                category="diff",
                message="Wheel changed from pure-Python (Root-Is-Purelib: true) to platform-specific (false).",
                artifact=artifact_label,
                location="<dist-info>/WHEEL",
                remediation="Verify the shift to a non-purelib wheel is intentional for this release.",
            )
        )

    base_uncompressed = baseline.total_uncompressed_size
    if (
        base_uncompressed > 0
        and uncompressed_delta_bytes > _SIZE_SPIKE_MIN_BYTES
        and uncompressed_delta_bytes * 2 > base_uncompressed
    ):
        growth_pct = round((uncompressed_delta_bytes / base_uncompressed) * 100.0, 1)
        risk_findings.append(
            Finding(
                rule_id="DVDIFF06",
                severity=Severity.MEDIUM,
                category="diff",
                message=(
                    f"Uncompressed size grew by {uncompressed_delta_bytes:,} bytes "
                    f"({growth_pct:.1f}% vs baseline)."
                ),
                artifact=artifact_label,
                location=None,
                remediation="Inspect added and changed files to confirm unexpected artifacts were not bundled.",
                details={
                    "baseline_bytes": base_uncompressed,
                    "candidate_bytes": candidate.total_uncompressed_size,
                    "delta_bytes": uncompressed_delta_bytes,
                    "growth_percent": growth_pct,
                },
            )
        )

    return ArtifactDiff(
        baseline=baseline,
        candidate=candidate,
        added_files=added_files,
        removed_files=removed_files,
        changed_files=changed_files,
        size_delta_bytes=size_delta_bytes,
        uncompressed_delta_bytes=uncompressed_delta_bytes,
        metadata_changes=metadata_changes,
        new_pth_files=tuple(new_pth_files),
        new_native_binaries=tuple(new_native_binaries),
        new_scripts=tuple(new_scripts),
        new_suspicious_files=tuple(new_suspicious_files),
        risk_findings=tuple(risk_findings),
    )


def _normalize_path(path: str, artifact: ArtifactInfo) -> str:
    if artifact.kind is ArtifactKind.SDIST and artifact.sdist_root:
        prefix = artifact.sdist_root.rstrip("/") + "/"
        if path.startswith(prefix):
            return path[len(prefix) :]
    elif artifact.kind is ArtifactKind.WHEEL and artifact.dist_info_dir:
        prefix = artifact.dist_info_dir.rstrip("/") + "/"
        if path.startswith(prefix):
            return "<dist-info>/" + path[len(prefix) :]
    return path


def _index_entries(artifact: ArtifactInfo) -> dict[str, ArchiveEntry]:
    indexed: dict[str, ArchiveEntry] = {}
    for entry in artifact.file_entries:
        indexed[_normalize_path(entry.path, artifact)] = entry
    return indexed


def _entry_changed(baseline: ArchiveEntry, candidate: ArchiveEntry) -> bool:
    if baseline.sha256 is not None and candidate.sha256 is not None:
        return baseline.sha256 != candidate.sha256
    return baseline.uncompressed_size != candidate.uncompressed_size


def _is_pth_file(path: str) -> bool:
    return path.lower().endswith(".pth")


def _is_native_binary(entry: ArchiveEntry) -> bool:
    if entry.extension in _NATIVE_EXTENSIONS:
        return True
    return bool(_VERSIONED_SO_RE.search(entry.basename.lower()))


def _is_script_file(path: str, entry: ArchiveEntry) -> bool:
    ext = entry.extension
    if ext in _SCRIPT_EXTENSIONS:
        return True
    path_lower = path.lower()
    if (
        path_lower.startswith("data/scripts/")
        or ".data/scripts/" in path_lower
        or "/data/scripts/" in path_lower
    ):
        return True
    return ext == ".py" and entry.mode is not None and (entry.mode & _EXECUTABLE_MODE_MASK) != 0


def _is_suspicious_file(entry: ArchiveEntry) -> bool:
    name = entry.basename.lower()
    if name == ".env":
        return True
    if name.startswith(".env."):
        suffix = name.removeprefix(".env.")
        return suffix not in _SAFE_ENV_SUFFIXES and not suffix.endswith(_SAFE_ENV_DOT_SUFFIXES)
    if name.endswith((".pem", ".key")):
        return True
    return name in _SUSPICIOUS_BASENAMES
