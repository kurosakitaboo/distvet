"""Security, integrity, hygiene, metadata, and layout audit rules for distvet."""

from __future__ import annotations

import fnmatch
import re
from collections.abc import Sequence
from typing import Any

from .models import (
    ArtifactInfo,
    ArtifactKind,
    AuditReport,
    Finding,
    PolicyConfig,
    RuleSpec,
    Severity,
)

_BOTH = (ArtifactKind.WHEEL, ArtifactKind.SDIST)
_WHEEL_ONLY = (ArtifactKind.WHEEL,)
_SDIST_ONLY = (ArtifactKind.SDIST,)

RULES: tuple[RuleSpec, ...] = (
    RuleSpec(
        id="DV001",
        title="Unsafe archive member path",
        default_severity=Severity.CRITICAL,
        category="security",
        description=(
            "Archive member path contains path traversal ('..'), an absolute path, a Windows "
            "drive prefix, a UNC prefix, backslash separators, or a NUL byte."
        ),
        remediation=(
            "Rebuild the distribution with clean, forward-slash relative paths confined to the "
            "archive root."
        ),
        applies_to=_BOTH,
    ),
    RuleSpec(
        id="DV002",
        title="Link or special archive entry",
        default_severity=Severity.HIGH,
        category="security",
        description="Archive contains a symlink, hardlink, or special device/FIFO member.",
        remediation="Remove symlinks, hardlinks, and special files before packaging.",
        applies_to=_BOTH,
    ),
    RuleSpec(
        id="DV003",
        title="Sensitive credential or key file",
        default_severity=Severity.CRITICAL,
        category="security",
        description=(
            "Archive contains a file matching known credential, environment, or private-key "
            "filenames (such as .env, *.pem, *.key, id_rsa, .pypirc, or credentials.json)."
        ),
        remediation=(
            "Remove the sensitive file from the artifact, exclude it via build configuration, "
            "and rotate any exposed credentials immediately."
        ),
        applies_to=_BOTH,
    ),
    RuleSpec(
        id="DV004",
        title="Potential secret or token in file content",
        default_severity=Severity.CRITICAL,
        category="security",
        description=(
            "File contents match a known cloud, VCS, registry, messaging, AI, payment, or "
            "private-key secret pattern."
        ),
        remediation=(
            "Remove the embedded secret from the package, load credentials at runtime via "
            "environment or secret managers, and rotate the exposed credential."
        ),
        applies_to=_BOTH,
    ),
    RuleSpec(
        id="DV005",
        title="Startup .pth hook file",
        default_severity=Severity.HIGH,
        category="security",
        description=(
            "Archive includes a .pth file, which Python executes during site initialization. "
            "Severity escalates to CRITICAL if executable code patterns are detected."
        ),
        remediation=(
            "Avoid shipping .pth files unless strictly required (for example, editable installs). "
            "If intentional, allow them explicitly via policy configuration."
        ),
        applies_to=_BOTH,
    ),
    RuleSpec(
        id="DV006",
        title="Suspicious compression ratio",
        default_severity=Severity.HIGH,
        category="security",
        description=(
            "A large archive member (>64 KiB uncompressed) exceeds the configured maximum "
            "compression ratio, suggesting a potential decompression bomb or anomalous blob."
        ),
        remediation=(
            "Inspect the flagged member and remove unexpected repetitive/compressed data, or "
            "raise max_compression_ratio if the artifact is verified safe."
        ),
        applies_to=_BOTH,
    ),
    RuleSpec(
        id="DV007",
        title="Missing wheel .dist-info metadata files",
        default_severity=Severity.HIGH,
        category="integrity",
        description="Wheel is missing its .dist-info directory or required METADATA/WHEEL files.",
        remediation="Rebuild the wheel using a PEP 517-compliant build backend.",
        applies_to=_WHEEL_ONLY,
    ),
    RuleSpec(
        id="DV008",
        title="Wheel RECORD integrity issue",
        default_severity=Severity.HIGH,
        category="integrity",
        description=(
            "Wheel .dist-info/RECORD is missing, corrupt, uses a weak hash algorithm, or "
            "disagrees with archive entries (hash/size mismatch, unlisted or missing files)."
        ),
        remediation="Rebuild the wheel cleanly and do not mutate archive members after building.",
        applies_to=_WHEEL_ONLY,
    ),
    RuleSpec(
        id="DV009",
        title="Duplicate or case-colliding archive path",
        default_severity=Severity.MEDIUM,
        category="integrity",
        description=(
            "Archive contains duplicate member paths or paths that collide on case-insensitive "
            "filesystems (macOS/Windows)."
        ),
        remediation="Deduplicate archive members and avoid filenames differing only by case.",
        applies_to=_BOTH,
    ),
    RuleSpec(
        id="DV010",
        title="Bytecode, cache, or junk file included",
        default_severity=Severity.MEDIUM,
        category="hygiene",
        description=(
            "Archive includes compiled bytecode, tool caches, coverage data, OS metadata, or "
            "editor swap/patch leftovers."
        ),
        remediation=(
            "Clean build trees before packaging and configure package include/exclude rules to "
            "omit bytecode, caches, and temporary files."
        ),
        applies_to=_BOTH,
    ),
    RuleSpec(
        id="DV011",
        title="VCS or CI metadata leaked",
        default_severity=Severity.MEDIUM,
        category="hygiene",
        description=(
            "Archive leaks version-control internals (.git/, .hg/, .svn/) or, in a wheel, "
            "repository files (.gitignore, .gitattributes, .github/)."
        ),
        remediation="Exclude VCS and CI metadata directories/files from built distributions.",
        applies_to=_BOTH,
    ),
    RuleSpec(
        id="DV012",
        title="Test suite or benchmarks packaged in wheel",
        default_severity=Severity.MEDIUM,
        category="hygiene",
        description=(
            "Wheel contains top-level test or benchmark directories (tests/, test/, testing/, "
            "benchmarks/) or top-level conftest.py / test_*.py modules."
        ),
        remediation="Exclude test suites and benchmark files from wheel builds.",
        applies_to=_WHEEL_ONLY,
    ),
    RuleSpec(
        id="DV013",
        title="Missing required Name or Version metadata",
        default_severity=Severity.HIGH,
        category="metadata",
        description="Distribution METADATA or PKG-INFO is missing a Name or Version header.",
        remediation="Define both project name and version in pyproject.toml or package metadata.",
        applies_to=_BOTH,
    ),
    RuleSpec(
        id="DV014",
        title="Missing Requires-Python metadata",
        default_severity=Severity.LOW,
        category="metadata",
        description="Distribution metadata does not declare Requires-Python.",
        remediation="Set requires-python in pyproject.toml (for example, '>=3.11').",
        applies_to=_BOTH,
    ),
    RuleSpec(
        id="DV015",
        title="Missing license file",
        default_severity=Severity.MEDIUM,
        category="metadata",
        description="Distribution does not ship a LICENSE, LICENCE, COPYING, or NOTICE file.",
        remediation="Include a license file in the sdist root and wheel .dist-info directory.",
        applies_to=_BOTH,
    ),
    RuleSpec(
        id="DV016",
        title="Missing README or long description",
        default_severity=Severity.LOW,
        category="metadata",
        description=(
            "Wheel is missing a long description in METADATA, or sdist is missing both a root "
            "README* file and a description in PKG-INFO."
        ),
        remediation="Configure readme in pyproject.toml and include the README in the sdist.",
        applies_to=_BOTH,
    ),
    RuleSpec(
        id="DV017",
        title="Missing recommended metadata fields",
        default_severity=Severity.LOW,
        category="metadata",
        description=(
            "Distribution metadata is missing Summary, License/License-Expression/License "
            "classifier, or Project-URL/Home-page."
        ),
        remediation="Populate description (Summary), license, and project URLs in pyproject.toml.",
        applies_to=_BOTH,
    ),
    RuleSpec(
        id="DV018",
        title="Archive entry exceeds max file size",
        default_severity=Severity.MEDIUM,
        category="size",
        description="A single archive member exceeds the policy maximum uncompressed file size.",
        remediation=(
            "Remove large assets from the package or adjust max_file_bytes if the size is expected."
        ),
        applies_to=_BOTH,
    ),
    RuleSpec(
        id="DV019",
        title="Archive exceeds total size or entry count limit",
        default_severity=Severity.MEDIUM,
        category="size",
        description=(
            "Total uncompressed size exceeds max_total_bytes or non-directory entry count exceeds "
            "max_entries."
        ),
        remediation=(
            "Trim unnecessary files from the distribution or adjust policy limits if justified."
        ),
        applies_to=_BOTH,
    ),
    RuleSpec(
        id="DV020",
        title="Native binary or extension module included",
        default_severity=Severity.INFO,
        category="security",
        description=(
            "Archive includes compiled native binaries or extension modules (.so, .pyd, .dylib, "
            ".dll, .exe, .wasm)."
        ),
        remediation=(
            "Verify native binaries are expected, built reproducibly from trusted source, and "
            "allowed by policy."
        ),
        applies_to=_BOTH,
    ),
    RuleSpec(
        id="DV021",
        title="Generic or shadowing top-level package name",
        default_severity=Severity.LOW,
        category="hygiene",
        description=(
            "Wheel installs a generic top-level package or module name (such as tests, utils, "
            "helpers, common, scripts, lib, data, or config) that can collide with other packages."
        ),
        remediation=(
            "Namespace modules under your distribution name or explicitly allow intentional "
            "top-level names via policy."
        ),
        applies_to=_WHEEL_ONLY,
    ),
    RuleSpec(
        id="DV022",
        title="Unsafe POSIX file permissions",
        default_severity=Severity.LOW,
        category="security",
        description=(
            "Archive entry has world-writable permissions (LOW) or setuid/setgid bits set (HIGH)."
        ),
        remediation="Normalize file permissions (for example, 0644 for files, 0755 for executables).",
        applies_to=_BOTH,
    ),
    RuleSpec(
        id="DV023",
        title="Placeholder/malformed version or missing wheel Tag",
        default_severity=Severity.MEDIUM,
        category="metadata",
        description=(
            "Distribution version is a placeholder or not valid PEP 440, or a wheel's WHEEL "
            "metadata file is missing a Tag header."
        ),
        remediation=(
            "Use a valid, non-placeholder PEP 440 version and ensure the build backend emits "
            "valid WHEEL Tag headers."
        ),
        applies_to=_BOTH,
    ),
    RuleSpec(
        id="DV024",
        title="Invalid sdist layout or missing manifest",
        default_severity=Severity.HIGH,
        category="structure",
        description=(
            "Source distribution does not use a single top-level root directory, is missing "
            "PKG-INFO at its root, or is missing pyproject.toml/setup.py/setup.cfg."
        ),
        remediation="Build the sdist with a PEP 517 build frontend so it follows standard layout.",
        applies_to=_SDIST_ONLY,
    ),
    RuleSpec(
        id="DV025",
        title="Archive parse warning or control character in path",
        default_severity=Severity.MEDIUM,
        category="integrity",
        description=(
            "Archive parsing emitted a warning or a member path contains ASCII control characters."
        ),
        remediation="Inspect the archive for corruption or malformed filenames and rebuild cleanly.",
        applies_to=_BOTH,
    ),
)

RULE_MAP: dict[str, RuleSpec] = {spec.id: spec for spec in RULES}

_ENV_ALLOWLIST: frozenset[str] = frozenset(
    {
        ".env.example",
        ".env.sample",
        ".env.template",
        ".env.dist",
        ".env.schema",
    }
)
_SECRET_EXTENSIONS: tuple[str, ...] = (".pem", ".key", ".p12", ".pfx", ".jks")
_SECRET_BASENAMES: frozenset[str] = frozenset(
    {
        "id_rsa",
        "id_ed25519",
        "id_dsa",
        "id_ecdsa",
        ".pypirc",
        ".netrc",
        ".npmrc",
        "credentials.json",
        "secrets.yaml",
        "secrets.yml",
        "secrets.json",
    }
)

_NATIVE_EXTENSIONS: frozenset[str] = frozenset({".so", ".pyd", ".dylib", ".dll", ".exe", ".wasm"})
_VERSIONED_SO_RE = re.compile(r"\.so(?:\.\d+)+$")
_WIN_DRIVE_RE = re.compile(r"^[A-Za-z]:[/\\]")
_PATH_SPLIT_RE = re.compile(r"[/\\]")
_PTH_EXEC_RE = re.compile(r"\bimport\s+|\bexec\s*\(|\beval\s*\(")
_DIST_NORM_RE = re.compile(r"[-_.]+")

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[bytes], str], ...] = (
    (
        "AWS Access Key ID",
        re.compile(rb"(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}(?![A-Za-z0-9])"),
        "AKIA***",
    ),
    ("GitHub Token", re.compile(rb"(?<![A-Za-z0-9])gh[pousr]_[A-Za-z0-9_]{36,}"), ""),
    (
        "GitHub Fine-Grained PAT",
        re.compile(rb"(?<![A-Za-z0-9])github_pat_[A-Za-z0-9_]{40,}"),
        "github_pat_***",
    ),
    ("PyPI API Token", re.compile(rb"(?<![A-Za-z0-9])pypi-[A-Za-z0-9_-]{50,}"), "pypi-***"),
    ("Slack Token", re.compile(rb"(?<![A-Za-z0-9])xox[baprs]-[A-Za-z0-9-]{20,}"), ""),
    ("Anthropic API Key", re.compile(rb"(?<![A-Za-z0-9])sk-ant-[A-Za-z0-9_-]{32,}"), "sk-ant-***"),
    ("OpenAI API Key", re.compile(rb"(?<![A-Za-z0-9])sk-(?!ant-)(?:proj-)?[A-Za-z0-9_-]{32,}"), ""),
    (
        "Google API Key",
        re.compile(rb"(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])"),
        "AIza***",
    ),
    (
        "Stripe Live Secret Key",
        re.compile(rb"(?<![A-Za-z0-9])sk_live_[0-9A-Za-z]{20,}"),
        "sk_live_***",
    ),
    (
        "Private Key Header",
        re.compile(rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"),
        "-----BEGIN ... PRIVATE KEY-----",
    ),
)

_JUNK_DIRS: frozenset[str] = frozenset(
    {"__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache"}
)
_JUNK_BASENAMES: frozenset[str] = frozenset({".coverage", ".ds_store", "thumbs.db"})
_JUNK_EXTENSIONS: tuple[str, ...] = (".pyc", ".pyo", ".orig", ".rej", ".swp", ".swo")

_VCS_DIRS: frozenset[str] = frozenset({".git", ".hg", ".svn"})
_WHEEL_ONLY_VCS_DIRS: frozenset[str] = frozenset({".github"})
_WHEEL_ONLY_VCS_FILES: frozenset[str] = frozenset({".gitignore", ".gitattributes"})

_TEST_DIRS: frozenset[str] = frozenset({"tests", "test", "testing", "benchmarks"})
_GENERIC_TOP_LEVEL: frozenset[str] = frozenset(
    {
        "tests",
        "test",
        "docs",
        "doc",
        "examples",
        "example",
        "scripts",
        "src",
        "build",
        "dist",
        "utils",
        "helpers",
        "common",
        "lib",
        "data",
        "conf",
        "config",
    }
)
_LICENSE_PREFIXES: tuple[str, ...] = ("license", "licence", "copying", "notice")
_NON_LICENSE_SUFFIXES: tuple[str, ...] = (".py", ".pyc", ".pyo", ".so", ".pyd")
_SDIST_MANIFESTS: frozenset[str] = frozenset({"pyproject.toml", "setup.py", "setup.cfg"})

_PLACEHOLDER_VERSIONS: frozenset[str] = frozenset(
    {"0", "0.0", "0.0.0", "0.0.0.dev0", "0.0.0a0", "0.0.0rc0", "0.0.0+unknown"}
)
_PEP440_RE = re.compile(
    r"""\A
    v?
    (?:
        (?:(?P<epoch>[0-9]+)!)?
        (?P<release>[0-9]+(?:\.[0-9]+)*)
        (?P<pre>
            [-_\.]?
            (?P<pre_l>alpha|a|beta|b|preview|pre|c|rc)
            [-_\.]?
            (?P<pre_n>[0-9]+)?
        )?
        (?P<post>
            (?:-(?P<post_n1>[0-9]+))
            |
            (?:
                [-_\.]?
                (?P<post_l>post|rev|r)
                [-_\.]?
                (?P<post_n2>[0-9]+)?
            )
        )?
        (?P<dev>
            [-_\.]?
            (?P<dev_l>dev)
            [-_\.]?
            (?P<dev_n>[0-9]+)?
        )?
    )
    (?:\+(?P<local>[a-z0-9]+(?:[-_\.][a-z0-9]+)*))?
    \Z""",
    re.IGNORECASE | re.VERBOSE,
)

_BOMBS_MIN_BYTES = 65536


def list_rules() -> tuple[RuleSpec, ...]:
    """Return all registered distvet audit rules in canonical order."""
    return RULES


def _strip_dot_slash(path: str) -> str:
    while path.startswith("./"):
        path = path[2:]
    return path


def _normalize_entry_path(path: str) -> str:
    return _strip_dot_slash(path.replace("\\", "/"))


def _normalize_dist_name(name: str) -> str:
    return _DIST_NORM_RE.sub("_", name).lower()


def is_pth_path(path: str) -> bool:
    """Return True if `path` refers to a Python `.pth` startup hook file."""
    clean = path.replace("\\", "/")
    if clean.endswith("/"):
        return False
    basename = clean.rsplit("/", 1)[-1].lower()
    return basename.endswith(".pth")


def is_native_binary_path(path: str) -> bool:
    """Return True if `path` refers to a native binary or extension module."""
    clean = path.replace("\\", "/")
    if clean.endswith("/"):
        return False
    basename = clean.rsplit("/", 1)[-1].lower()
    for ext in _NATIVE_EXTENSIONS:
        if basename.endswith(ext) and len(basename) > len(ext):
            return True
    return bool(_VERSIONED_SO_RE.search(basename))


def is_suspicious_secret_path(path: str) -> bool:
    """Return True if `path` matches a known sensitive credential or key filename."""
    clean = path.replace("\\", "/")
    if clean.endswith("/"):
        return False
    lower_clean = clean.strip("/").lower()
    if not lower_clean:
        return False
    if lower_clean == ".aws/credentials" or lower_clean.endswith("/.aws/credentials"):
        return True
    basename = lower_clean.rsplit("/", 1)[-1]
    if basename == ".env":
        return True
    if basename.startswith(".env.") and basename not in _ENV_ALLOWLIST:
        return True
    if basename.endswith(_SECRET_EXTENSIONS):
        return True
    if basename in _SECRET_BASENAMES:
        return True
    return basename.startswith("service-account") and basename.endswith(".json")


def _redact_prefix(pattern_name: str, fixed_prefix: str, matched: bytes) -> str:
    if fixed_prefix:
        return fixed_prefix
    if pattern_name == "GitHub Token":
        return matched[:4].decode("ascii", errors="replace") + "***"
    if pattern_name == "Slack Token":
        return matched[:5].decode("ascii", errors="replace") + "***"
    if pattern_name == "OpenAI API Key":
        return "sk-proj-***" if matched.startswith(b"sk-proj-") else "sk-***"
    return "***"


def _is_license_filename(name: str) -> bool:
    lower = name.lower()
    if lower.endswith(_NON_LICENSE_SUFFIXES):
        return False
    return lower.startswith(_LICENSE_PREFIXES)


def _sdist_rel_path(norm_path: str, sdist_root: str | None) -> str | None:
    if sdist_root is None:
        return norm_path
    root = _strip_dot_slash(sdist_root.replace("\\", "/")).rstrip("/")
    prefix = f"{root}/"
    if norm_path.startswith(prefix):
        return norm_path[len(prefix) :]
    return None


def _dirs_containing_files(non_dir_norm_paths: Sequence[str]) -> set[str]:
    dirs: set[str] = set()
    for path in non_dir_norm_paths:
        parts = path.split("/")
        for i in range(1, len(parts)):
            dirs.add("/".join(parts[:i]))
    return dirs


def _metadata_location(artifact: ArtifactInfo, non_dir_norm_paths: set[str]) -> str | None:
    if artifact.kind == ArtifactKind.WHEEL:
        if artifact.dist_info_dir:
            dist_info = _normalize_entry_path(artifact.dist_info_dir).rstrip("/")
            meta_path = f"{dist_info}/METADATA"
            if meta_path in non_dir_norm_paths:
                return meta_path
        return None
    if artifact.sdist_root:
        root = _normalize_entry_path(artifact.sdist_root).rstrip("/")
        pkg_info = f"{root}/PKG-INFO"
        if pkg_info in non_dir_norm_paths:
            return pkg_info
    elif "PKG-INFO" in non_dir_norm_paths:
        return "PKG-INFO"
    return None


def _finding_sort_key(finding: Finding) -> tuple[int, str, str, str]:
    return (
        -finding.severity.rank,
        finding.artifact,
        finding.rule_id,
        finding.location or "",
    )


def _emit(
    findings: list[Finding],
    rule_id: str,
    *,
    artifact_name: str,
    message: str,
    policy: PolicyConfig,
    ignore_rules: frozenset[str],
    severity_overrides: dict[str, Severity],
    location: str | None = None,
    severity: Severity | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    if rule_id in ignore_rules:
        return
    if location is not None and any(
        fnmatch.fnmatchcase(location, pattern) for pattern in policy.ignore_paths
    ):
        return
    spec = RULE_MAP[rule_id]
    base_severity = spec.default_severity if severity is None else severity
    effective_severity = severity_overrides.get(rule_id, base_severity)
    findings.append(
        Finding(
            rule_id=rule_id,
            severity=effective_severity,
            category=spec.category,
            message=message,
            artifact=artifact_name,
            location=location,
            remediation=spec.remediation,
            details={} if details is None else details,
        )
    )


def _check_entry_rules(
    artifact: ArtifactInfo,
    policy: PolicyConfig,
    findings: list[Finding],
    *,
    artifact_name: str,
    ignore_rules: frozenset[str],
    severity_overrides: dict[str, Severity],
    dirs_with_files: set[str],
) -> None:
    is_wheel = artifact.kind == ArtifactKind.WHEEL
    seen_exact: set[str] = set()
    seen_lower: dict[str, str] = {}
    wheel_test_dirs: dict[str, int] = {}
    wheel_top_generic: dict[str, str] = {}
    allowed_top_raw = {p.lower() for p in policy.allow_top_level_packages}
    allowed_top_norm = {_normalize_dist_name(p) for p in policy.allow_top_level_packages}
    dist_name_norm = _normalize_dist_name(artifact.name.strip()) if artifact.name else ""

    for entry in artifact.entries:
        raw_path = entry.path
        norm_path = _normalize_entry_path(raw_path)
        norm_no_slash = norm_path.rstrip("/")

        # DV001: Unsafe archive member path
        unsafe_reasons: list[str] = []
        if "\x00" in raw_path:
            unsafe_reasons.append("NUL byte")
        if raw_path.startswith("\\\\"):
            unsafe_reasons.append("UNC path")
        if _WIN_DRIVE_RE.match(raw_path):
            unsafe_reasons.append("Windows drive prefix")
        if raw_path.startswith("/"):
            unsafe_reasons.append("absolute path")
        if "\\" in raw_path:
            unsafe_reasons.append("backslash separator")
        if ".." in _PATH_SPLIT_RE.split(raw_path):
            unsafe_reasons.append("path traversal ('..')")
        if unsafe_reasons:
            display = (
                repr(raw_path)
                if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_path)
                else raw_path
            )
            _emit(
                findings,
                "DV001",
                artifact_name=artifact_name,
                location=raw_path,
                message=f"Unsafe archive member path ({', '.join(unsafe_reasons)}): {display}",
                policy=policy,
                ignore_rules=ignore_rules,
                severity_overrides=severity_overrides,
                details={"reasons": unsafe_reasons},
            )

        # DV025: Control characters in member paths
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_path):
            _emit(
                findings,
                "DV025",
                artifact_name=artifact_name,
                location=raw_path,
                message=f"Control character in archive member path: {raw_path!r}",
                policy=policy,
                ignore_rules=ignore_rules,
                severity_overrides=severity_overrides,
                details={"source": "control_character"},
            )

        # DV002: Symlinks, hardlinks, or special device/FIFO entries
        if entry.is_symlink or entry.is_hardlink or entry.is_special:
            if entry.is_symlink:
                link_kind = "symlink"
            elif entry.is_hardlink:
                link_kind = "hardlink"
            else:
                link_kind = "special device/FIFO"
            msg = f"Archive contains {link_kind} entry: {raw_path}"
            details: dict[str, Any] = {"entry_type": link_kind}
            if entry.link_target is not None:
                msg += f" -> {entry.link_target}"
                details["link_target"] = entry.link_target
            _emit(
                findings,
                "DV002",
                artifact_name=artifact_name,
                location=raw_path,
                message=msg,
                policy=policy,
                ignore_rules=ignore_rules,
                severity_overrides=severity_overrides,
                details=details,
            )

        # DV009: Duplicate paths or case-insensitive collisions
        if norm_no_slash:
            if norm_no_slash in seen_exact:
                _emit(
                    findings,
                    "DV009",
                    artifact_name=artifact_name,
                    location=raw_path,
                    message=f"Duplicate archive path: {raw_path}",
                    policy=policy,
                    ignore_rules=ignore_rules,
                    severity_overrides=severity_overrides,
                    details={"collision_type": "exact", "original": norm_no_slash},
                )
            else:
                seen_exact.add(norm_no_slash)
                lower_norm = norm_no_slash.lower()
                if lower_norm in seen_lower:
                    _emit(
                        findings,
                        "DV009",
                        artifact_name=artifact_name,
                        location=raw_path,
                        message=(
                            f"Case-insensitive path collision: {raw_path!r} collides with "
                            f"{seen_lower[lower_norm]!r}"
                        ),
                        policy=policy,
                        ignore_rules=ignore_rules,
                        severity_overrides=severity_overrides,
                        details={"collision_type": "case", "original": seen_lower[lower_norm]},
                    )
                else:
                    seen_lower[lower_norm] = norm_no_slash

        # DV022: Unsafe POSIX permissions
        if entry.mode is not None:
            has_suid_sgid = bool(entry.mode & 0o6000)
            is_world_writable = not entry.is_symlink and bool(entry.mode & 0o002)
            if has_suid_sgid or is_world_writable:
                flags: list[str] = []
                if entry.mode & 0o4000:
                    flags.append("setuid")
                if entry.mode & 0o2000:
                    flags.append("setgid")
                if is_world_writable:
                    flags.append("world-writable")
                perm_severity = Severity.HIGH if has_suid_sgid else Severity.LOW
                _emit(
                    findings,
                    "DV022",
                    artifact_name=artifact_name,
                    location=raw_path,
                    severity=perm_severity,
                    message=(
                        f"Unsafe POSIX permissions ({', '.join(flags)}, mode {oct(entry.mode)}) "
                        f"on {raw_path}"
                    ),
                    policy=policy,
                    ignore_rules=ignore_rules,
                    severity_overrides=severity_overrides,
                    details={"mode": oct(entry.mode), "flags": flags},
                )

        parts = [p for p in norm_no_slash.split("/") if p]
        lower_parts = [p.lower() for p in parts]
        basename_lower = lower_parts[-1] if lower_parts else ""
        is_empty_dir = entry.is_dir and norm_no_slash not in dirs_with_files

        # DV010: Bytecode, cache, editor swap, or junk files
        if not entry.is_dir or is_empty_dir:
            dir_parts = lower_parts if entry.is_dir else lower_parts[:-1]
            junk_reason: str | None = None
            for seg in dir_parts:
                if seg in _JUNK_DIRS:
                    junk_reason = f"cache directory '{seg}'"
                    break
            if junk_reason is None and not entry.is_dir:
                if basename_lower in _JUNK_BASENAMES:
                    junk_reason = f"junk file '{parts[-1]}'"
                else:
                    for ext in _JUNK_EXTENSIONS:
                        if basename_lower.endswith(ext):
                            junk_reason = f"'{ext}' file"
                            break
            if junk_reason is not None:
                _emit(
                    findings,
                    "DV010",
                    artifact_name=artifact_name,
                    location=raw_path,
                    message=f"Artifact includes {junk_reason}: {raw_path}",
                    policy=policy,
                    ignore_rules=ignore_rules,
                    severity_overrides=severity_overrides,
                    details={"reason": junk_reason},
                )

        # DV011: VCS/CI metadata leaked
        if not entry.is_dir or is_empty_dir:
            dir_parts = lower_parts if entry.is_dir else lower_parts[:-1]
            vcs_reason: str | None = None
            for seg in dir_parts:
                if seg in _VCS_DIRS:
                    vcs_reason = f"VCS directory '{seg}'"
                    break
                if is_wheel and seg in _WHEEL_ONLY_VCS_DIRS:
                    vcs_reason = f"CI directory '{seg}'"
                    break
            if (
                vcs_reason is None
                and is_wheel
                and not entry.is_dir
                and basename_lower in _WHEEL_ONLY_VCS_FILES
            ):
                vcs_reason = f"repository metadata file '{parts[-1]}'"
            if vcs_reason is not None:
                _emit(
                    findings,
                    "DV011",
                    artifact_name=artifact_name,
                    location=raw_path,
                    message=f"Artifact leaks {vcs_reason}: {raw_path}",
                    policy=policy,
                    ignore_rules=ignore_rules,
                    severity_overrides=severity_overrides,
                    details={"reason": vcs_reason},
                )

        # Wheel-only top-level checks (DV012 and DV021)
        if is_wheel and parts:
            top = parts[0]
            top_lower = lower_parts[0]
            is_dist_meta = top_lower.endswith((".dist-info", ".data"))
            if not is_dist_meta:
                # DV012: Packaged test suites/benchmarks
                if len(parts) > 1 or is_empty_dir:
                    if top_lower in _TEST_DIRS:
                        key = f"{top}/"
                        inc = 0 if entry.is_dir else 1
                        wheel_test_dirs[key] = wheel_test_dirs.get(key, 0) + inc
                elif not entry.is_dir and (
                    top_lower == "conftest.py"
                    or (top_lower.startswith("test_") and top_lower.endswith(".py"))
                ):
                    _emit(
                        findings,
                        "DV012",
                        artifact_name=artifact_name,
                        location=norm_path,
                        message=f"Wheel packages top-level test module: {norm_path}",
                        policy=policy,
                        ignore_rules=ignore_rules,
                        severity_overrides=severity_overrides,
                        details={"kind": "file"},
                    )

                # DV021: Generic/shadowing top-level package/module names
                pkg_candidate: str | None = None
                pkg_location: str | None = None
                if len(parts) > 1 or is_empty_dir:
                    pkg_candidate = top
                    pkg_location = f"{top}/"
                elif not entry.is_dir and top_lower.endswith(".py"):
                    pkg_candidate = top[:-3]
                    pkg_location = top
                if pkg_candidate is not None and pkg_location is not None:
                    cand_lower = pkg_candidate.lower()
                    cand_norm = _normalize_dist_name(pkg_candidate)
                    if (
                        cand_lower in _GENERIC_TOP_LEVEL
                        and cand_lower not in allowed_top_raw
                        and cand_norm not in allowed_top_norm
                        and cand_norm != dist_name_norm
                    ):
                        wheel_top_generic.setdefault(pkg_candidate, pkg_location)

        if entry.is_dir:
            continue

        # DV003: Sensitive credential/key file path
        if is_suspicious_secret_path(raw_path):
            _emit(
                findings,
                "DV003",
                artifact_name=artifact_name,
                location=raw_path,
                message=f"Sensitive credential or key file packaged: {raw_path}",
                policy=policy,
                ignore_rules=ignore_rules,
                severity_overrides=severity_overrides,
                details={"path": raw_path},
            )

        # DV004: Secret/token patterns inside sampled content
        if entry.sample:
            for pattern_name, regex, fixed_prefix in _SECRET_PATTERNS:
                matches = list(regex.finditer(entry.sample))
                if matches:
                    redacted = _redact_prefix(pattern_name, fixed_prefix, matches[0].group(0))
                    _emit(
                        findings,
                        "DV004",
                        artifact_name=artifact_name,
                        location=raw_path,
                        message=f"Potential {pattern_name} detected ({redacted}) in {raw_path}",
                        policy=policy,
                        ignore_rules=ignore_rules,
                        severity_overrides=severity_overrides,
                        details={
                            "pattern": pattern_name,
                            "prefix": redacted,
                            "matches": len(matches),
                        },
                    )

        # DV005: .pth startup hook
        if not policy.allow_pth and is_pth_path(raw_path):
            sample_text = entry.sample.decode("utf-8", errors="ignore")
            exec_hits = sorted(
                {m.group(0).strip().rstrip("(").strip() for m in _PTH_EXEC_RE.finditer(sample_text)}
            )
            if exec_hits:
                _emit(
                    findings,
                    "DV005",
                    artifact_name=artifact_name,
                    location=raw_path,
                    severity=Severity.CRITICAL,
                    message=(
                        f"Executable .pth startup hook contains code ({', '.join(exec_hits)}): "
                        f"{raw_path}"
                    ),
                    policy=policy,
                    ignore_rules=ignore_rules,
                    severity_overrides=severity_overrides,
                    details={"executable": True, "indicators": exec_hits},
                )
            else:
                _emit(
                    findings,
                    "DV005",
                    artifact_name=artifact_name,
                    location=raw_path,
                    severity=Severity.HIGH,
                    message=f"Artifact includes .pth startup hook file: {raw_path}",
                    policy=policy,
                    ignore_rules=ignore_rules,
                    severity_overrides=severity_overrides,
                    details={"executable": False},
                )

        # DV006: Compression bomb ratio
        if entry.uncompressed_size > _BOMBS_MIN_BYTES:
            ratio = entry.uncompressed_size / max(entry.compressed_size, 1)
            if ratio > policy.max_compression_ratio:
                _emit(
                    findings,
                    "DV006",
                    artifact_name=artifact_name,
                    location=raw_path,
                    message=(
                        f"Suspicious compression ratio ({ratio:.1f}x > "
                        f"{policy.max_compression_ratio:.1f}x) for {raw_path}"
                    ),
                    policy=policy,
                    ignore_rules=ignore_rules,
                    severity_overrides=severity_overrides,
                    details={
                        "uncompressed_size": entry.uncompressed_size,
                        "compressed_size": entry.compressed_size,
                        "ratio": round(ratio, 2),
                        "max_compression_ratio": policy.max_compression_ratio,
                    },
                )

        # DV018: Single file exceeds max_file_bytes
        if entry.uncompressed_size > policy.max_file_bytes:
            _emit(
                findings,
                "DV018",
                artifact_name=artifact_name,
                location=raw_path,
                message=(
                    f"File size {entry.uncompressed_size} bytes exceeds limit of "
                    f"{policy.max_file_bytes} bytes: {raw_path}"
                ),
                policy=policy,
                ignore_rules=ignore_rules,
                severity_overrides=severity_overrides,
                details={
                    "uncompressed_size": entry.uncompressed_size,
                    "max_file_bytes": policy.max_file_bytes,
                },
            )

        # DV020: Native binaries/extensions
        if is_native_binary_path(raw_path):
            native_sev = Severity.INFO if policy.allow_native_extensions else Severity.HIGH
            _emit(
                findings,
                "DV020",
                artifact_name=artifact_name,
                location=raw_path,
                severity=native_sev,
                message=f"Native binary/extension included: {raw_path}",
                policy=policy,
                ignore_rules=ignore_rules,
                severity_overrides=severity_overrides,
                details={
                    "extension": entry.extension,
                    "allowed": policy.allow_native_extensions,
                },
            )

    for test_dir, file_count in sorted(wheel_test_dirs.items()):
        _emit(
            findings,
            "DV012",
            artifact_name=artifact_name,
            location=test_dir,
            message=(
                f"Wheel packages top-level test/benchmark directory {test_dir} "
                f"({file_count} file(s))"
            ),
            policy=policy,
            ignore_rules=ignore_rules,
            severity_overrides=severity_overrides,
            details={"kind": "directory", "file_count": file_count},
        )

    for pkg_name, pkg_loc in sorted(wheel_top_generic.items()):
        _emit(
            findings,
            "DV021",
            artifact_name=artifact_name,
            location=pkg_loc,
            message=f"Generic/shadowing top-level package name: {pkg_name}",
            policy=policy,
            ignore_rules=ignore_rules,
            severity_overrides=severity_overrides,
            details={"package": pkg_name},
        )


def _check_artifact_structure_and_limits(
    artifact: ArtifactInfo,
    policy: PolicyConfig,
    findings: list[Finding],
    *,
    artifact_name: str,
    ignore_rules: frozenset[str],
    severity_overrides: dict[str, Severity],
    non_dir_norm_paths: set[str],
) -> None:
    # DV019: Total uncompressed size / entry count
    total_bytes = artifact.total_uncompressed_size
    if total_bytes > policy.max_total_bytes:
        _emit(
            findings,
            "DV019",
            artifact_name=artifact_name,
            message=(
                f"Total uncompressed size {total_bytes} bytes exceeds limit of "
                f"{policy.max_total_bytes} bytes"
            ),
            policy=policy,
            ignore_rules=ignore_rules,
            severity_overrides=severity_overrides,
            details={
                "total_uncompressed_size": total_bytes,
                "max_total_bytes": policy.max_total_bytes,
            },
        )
    entry_count = len(artifact.file_entries)
    if entry_count > policy.max_entries:
        _emit(
            findings,
            "DV019",
            artifact_name=artifact_name,
            message=f"Archive entry count {entry_count} exceeds limit of {policy.max_entries}",
            policy=policy,
            ignore_rules=ignore_rules,
            severity_overrides=severity_overrides,
            details={"entry_count": entry_count, "max_entries": policy.max_entries},
        )

    # DV025: Parser warnings
    for warning in artifact.parse_warnings:
        _emit(
            findings,
            "DV025",
            artifact_name=artifact_name,
            message=warning,
            policy=policy,
            ignore_rules=ignore_rules,
            severity_overrides=severity_overrides,
            details={"source": "parse_warning"},
        )

    if artifact.kind == ArtifactKind.WHEEL:
        # DV007: Missing .dist-info dir, METADATA, or WHEEL
        has_wheel_file = False
        if not artifact.dist_info_dir:
            _emit(
                findings,
                "DV007",
                artifact_name=artifact_name,
                message="Wheel is missing a .dist-info directory",
                policy=policy,
                ignore_rules=ignore_rules,
                severity_overrides=severity_overrides,
                details={"missing": ".dist-info"},
            )
        else:
            dist_info = _normalize_entry_path(artifact.dist_info_dir).rstrip("/")
            metadata_path = f"{dist_info}/METADATA"
            wheel_path = f"{dist_info}/WHEEL"
            if metadata_path not in non_dir_norm_paths:
                _emit(
                    findings,
                    "DV007",
                    artifact_name=artifact_name,
                    location=metadata_path,
                    message=f"Wheel is missing required metadata file: {metadata_path}",
                    policy=policy,
                    ignore_rules=ignore_rules,
                    severity_overrides=severity_overrides,
                    details={"missing": "METADATA"},
                )
            if wheel_path not in non_dir_norm_paths:
                _emit(
                    findings,
                    "DV007",
                    artifact_name=artifact_name,
                    location=wheel_path,
                    message=f"Wheel is missing required metadata file: {wheel_path}",
                    policy=policy,
                    ignore_rules=ignore_rules,
                    severity_overrides=severity_overrides,
                    details={"missing": "WHEEL"},
                )
            else:
                has_wheel_file = True

        # DV008: RECORD integrity issues
        record_loc = (
            f"{_normalize_entry_path(artifact.dist_info_dir).rstrip('/')}/RECORD"
            if artifact.dist_info_dir
            else None
        )
        for issue in artifact.record_issues:
            _emit(
                findings,
                "DV008",
                artifact_name=artifact_name,
                location=record_loc,
                message=issue,
                policy=policy,
                ignore_rules=ignore_rules,
                severity_overrides=severity_overrides,
                details={"issue": issue},
            )

        # DV023: Missing Tag header in WHEEL
        if has_wheel_file and not artifact.wheel_tags:
            wheel_loc = f"{_normalize_entry_path(artifact.dist_info_dir or '').rstrip('/')}/WHEEL"
            _emit(
                findings,
                "DV023",
                artifact_name=artifact_name,
                location=wheel_loc,
                message=f"Wheel metadata file is missing a Tag header: {wheel_loc}",
                policy=policy,
                ignore_rules=ignore_rules,
                severity_overrides=severity_overrides,
                details={"issue": "missing_wheel_tag"},
            )
    else:
        # DV024: Sdist single-root layout, PKG-INFO, and build manifest
        top_roots: set[str] = set()
        has_root_file = False
        for entry in artifact.entries:
            norm = _normalize_entry_path(entry.path).rstrip("/")
            if not norm:
                continue
            parts = norm.split("/")
            top_roots.add(parts[0])
            if len(parts) == 1 and not entry.is_dir:
                has_root_file = True

        if has_root_file or len(top_roots) != 1 or artifact.sdist_root is None:
            _emit(
                findings,
                "DV024",
                artifact_name=artifact_name,
                message=(
                    "Source distribution does not have a single top-level root directory "
                    f"(found roots: {sorted(top_roots)!r})"
                ),
                policy=policy,
                ignore_rules=ignore_rules,
                severity_overrides=severity_overrides,
                details={"issue": "non_single_root", "roots": sorted(top_roots)},
            )

        root_files: set[str] = set()
        for norm in non_dir_norm_paths:
            rel = _sdist_rel_path(norm, artifact.sdist_root)
            if rel is not None and "/" not in rel:
                root_files.add(rel)

        if "PKG-INFO" not in root_files:
            _emit(
                findings,
                "DV024",
                artifact_name=artifact_name,
                message="Source distribution is missing PKG-INFO at root",
                policy=policy,
                ignore_rules=ignore_rules,
                severity_overrides=severity_overrides,
                details={"issue": "missing_pkg_info"},
            )

        if not (root_files & _SDIST_MANIFESTS):
            _emit(
                findings,
                "DV024",
                artifact_name=artifact_name,
                message=(
                    "Source distribution is missing a build manifest "
                    "(pyproject.toml, setup.py, or setup.cfg) at root"
                ),
                policy=policy,
                ignore_rules=ignore_rules,
                severity_overrides=severity_overrides,
                details={"issue": "missing_build_manifest"},
            )


def _has_license_file(artifact: ArtifactInfo, non_dir_norm_paths: set[str]) -> bool:
    if artifact.kind == ArtifactKind.WHEEL:
        dist_info = (
            _normalize_entry_path(artifact.dist_info_dir).rstrip("/")
            if artifact.dist_info_dir
            else None
        )
        for norm in non_dir_norm_paths:
            lower = norm.lower()
            if lower.startswith("licenses/"):
                return True
            if dist_info and norm.startswith(f"{dist_info}/"):
                rel = norm[len(dist_info) + 1 :]
                if rel.lower().startswith("licenses/"):
                    return True
                if "/" not in rel and _is_license_filename(rel):
                    return True
        return False

    for norm in non_dir_norm_paths:
        sdist_rel = _sdist_rel_path(norm, artifact.sdist_root)
        if sdist_rel is None:
            continue
        if sdist_rel.lower().startswith("licenses/"):
            return True
        if "/" not in sdist_rel and _is_license_filename(sdist_rel):
            return True
    return False


def _has_sdist_readme(artifact: ArtifactInfo, non_dir_norm_paths: set[str]) -> bool:
    for norm in non_dir_norm_paths:
        rel = _sdist_rel_path(norm, artifact.sdist_root)
        if rel is not None and "/" not in rel and rel.lower().startswith("readme"):
            return True
    return False


def _check_metadata_rules(
    artifact: ArtifactInfo,
    policy: PolicyConfig,
    findings: list[Finding],
    *,
    artifact_name: str,
    ignore_rules: frozenset[str],
    severity_overrides: dict[str, Severity],
    non_dir_norm_paths: set[str],
) -> None:
    meta_loc = _metadata_location(artifact, non_dir_norm_paths)

    # DV013: Missing Name or Version
    name = (artifact.name or "").strip()
    version = (artifact.version or "").strip()
    if not name:
        _emit(
            findings,
            "DV013",
            artifact_name=artifact_name,
            location=meta_loc,
            message="Distribution metadata is missing required field: Name",
            policy=policy,
            ignore_rules=ignore_rules,
            severity_overrides=severity_overrides,
            details={"field": "Name"},
        )
    if not version:
        _emit(
            findings,
            "DV013",
            artifact_name=artifact_name,
            location=meta_loc,
            message="Distribution metadata is missing required field: Version",
            policy=policy,
            ignore_rules=ignore_rules,
            severity_overrides=severity_overrides,
            details={"field": "Version"},
        )
    else:
        # DV023: Placeholder or malformed PEP 440 version
        if not _PEP440_RE.match(version):
            _emit(
                findings,
                "DV023",
                artifact_name=artifact_name,
                location=meta_loc,
                message=f"Distribution version is not valid PEP 440: {version!r}",
                policy=policy,
                ignore_rules=ignore_rules,
                severity_overrides=severity_overrides,
                details={"issue": "malformed_version", "version": version},
            )
        elif version.lower() in _PLACEHOLDER_VERSIONS:
            _emit(
                findings,
                "DV023",
                artifact_name=artifact_name,
                location=meta_loc,
                message=f"Distribution uses a placeholder version: {version!r}",
                policy=policy,
                ignore_rules=ignore_rules,
                severity_overrides=severity_overrides,
                details={"issue": "placeholder_version", "version": version},
            )

    # DV014: Missing Requires-Python
    if (
        policy.require_requires_python
        and not (artifact.metadata_first("requires-python") or "").strip()
    ):
        _emit(
            findings,
            "DV014",
            artifact_name=artifact_name,
            location=meta_loc,
            message="Distribution metadata is missing Requires-Python",
            policy=policy,
            ignore_rules=ignore_rules,
            severity_overrides=severity_overrides,
            details={"field": "Requires-Python"},
        )

    # DV015: Missing license file
    if policy.require_license_file and not _has_license_file(artifact, non_dir_norm_paths):
        _emit(
            findings,
            "DV015",
            artifact_name=artifact_name,
            message="Distribution is missing a license file (LICENSE, LICENCE, COPYING, or NOTICE)",
            policy=policy,
            ignore_rules=ignore_rules,
            severity_overrides=severity_overrides,
        )

    # DV016: Missing README / long description
    if policy.require_readme:
        has_description = bool((artifact.metadata_first("description") or "").strip())
        if artifact.kind == ArtifactKind.WHEEL:
            if not has_description:
                _emit(
                    findings,
                    "DV016",
                    artifact_name=artifact_name,
                    location=meta_loc,
                    message="Wheel METADATA is missing a long description (README)",
                    policy=policy,
                    ignore_rules=ignore_rules,
                    severity_overrides=severity_overrides,
                )
        elif not has_description and not _has_sdist_readme(artifact, non_dir_norm_paths):
            _emit(
                findings,
                "DV016",
                artifact_name=artifact_name,
                message="Source distribution is missing a root README* file and description metadata",
                policy=policy,
                ignore_rules=ignore_rules,
                severity_overrides=severity_overrides,
            )

    # DV017: Missing recommended metadata fields
    if not (artifact.metadata_first("summary") or "").strip():
        _emit(
            findings,
            "DV017",
            artifact_name=artifact_name,
            location=meta_loc,
            message="Distribution metadata is missing recommended field: Summary",
            policy=policy,
            ignore_rules=ignore_rules,
            severity_overrides=severity_overrides,
            details={"field": "Summary"},
        )

    has_license_meta = (
        bool((artifact.metadata_first("license") or "").strip())
        or bool((artifact.metadata_first("license-expression") or "").strip())
        or any(c.strip().startswith("License ::") for c in artifact.metadata_all("classifier"))
    )
    if not has_license_meta:
        _emit(
            findings,
            "DV017",
            artifact_name=artifact_name,
            location=meta_loc,
            message=(
                "Distribution metadata is missing recommended field: License, "
                "License-Expression, or License classifier"
            ),
            policy=policy,
            ignore_rules=ignore_rules,
            severity_overrides=severity_overrides,
            details={"field": "License"},
        )

    has_url_meta = any(u.strip() for u in artifact.metadata_all("project-url")) or bool(
        (artifact.metadata_first("home-page") or "").strip()
    )
    if not has_url_meta:
        _emit(
            findings,
            "DV017",
            artifact_name=artifact_name,
            location=meta_loc,
            message="Distribution metadata is missing recommended field: Project-URL or Home-page",
            policy=policy,
            ignore_rules=ignore_rules,
            severity_overrides=severity_overrides,
            details={"field": "Project-URL"},
        )


def audit_artifact(artifact: ArtifactInfo, policy: PolicyConfig | None = None) -> list[Finding]:
    """Run all applicable audit rules against a single `ArtifactInfo`."""
    effective_policy = PolicyConfig() if policy is None else policy
    ignore_rules = frozenset(r.upper() for r in effective_policy.ignore_rules)
    severity_overrides = {k.upper(): v for k, v in effective_policy.severity_overrides.items()}
    artifact_name = str(artifact.path)

    non_dir_list: list[str] = [
        _normalize_entry_path(entry.path) for entry in artifact.entries if not entry.is_dir
    ]
    non_dir_norm_paths = set(non_dir_list)
    dirs_with_files = _dirs_containing_files(non_dir_list)

    findings: list[Finding] = []
    _check_entry_rules(
        artifact,
        effective_policy,
        findings,
        artifact_name=artifact_name,
        ignore_rules=ignore_rules,
        severity_overrides=severity_overrides,
        dirs_with_files=dirs_with_files,
    )
    _check_artifact_structure_and_limits(
        artifact,
        effective_policy,
        findings,
        artifact_name=artifact_name,
        ignore_rules=ignore_rules,
        severity_overrides=severity_overrides,
        non_dir_norm_paths=non_dir_norm_paths,
    )
    _check_metadata_rules(
        artifact,
        effective_policy,
        findings,
        artifact_name=artifact_name,
        ignore_rules=ignore_rules,
        severity_overrides=severity_overrides,
        non_dir_norm_paths=non_dir_norm_paths,
    )

    findings.sort(key=_finding_sort_key)
    return findings


def audit_artifacts(
    artifacts: Sequence[ArtifactInfo],
    policy: PolicyConfig | None = None,
) -> AuditReport:
    """Audit multiple artifacts and return a sorted, aggregated `AuditReport`."""
    effective_policy = PolicyConfig() if policy is None else policy
    all_findings: list[Finding] = []
    for artifact in artifacts:
        all_findings.extend(audit_artifact(artifact, effective_policy))
    all_findings.sort(key=_finding_sort_key)
    return AuditReport(
        artifacts=tuple(artifacts),
        findings=tuple(all_findings),
        fail_on=effective_policy.fail_on,
    )


__all__ = [
    "RULES",
    "RULE_MAP",
    "audit_artifact",
    "audit_artifacts",
    "is_native_binary_path",
    "is_pth_path",
    "is_suspicious_secret_path",
    "list_rules",
]
