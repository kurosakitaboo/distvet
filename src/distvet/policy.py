"""TOML policy loading, validation, merging, and default template rendering."""

from __future__ import annotations

import math
import tomllib
from collections.abc import Mapping, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any

from .models import PolicyConfig, Severity

DEFAULT_POLICY_FILENAMES: tuple[str, ...] = ("distvet.toml", ".distvet.toml")

_PYPROJECT_FILENAME = "pyproject.toml"

_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "fail_on",
        "ignore_rules",
        "ignore_paths",
        "severity_overrides",
        "max_file_bytes",
        "max_total_bytes",
        "max_entries",
        "max_compression_ratio",
        "require_license_file",
        "require_readme",
        "require_requires_python",
        "allow_pth",
        "allow_native_extensions",
        "allow_top_level_packages",
    }
)


class PolicyError(Exception):
    """Raised when a distvet policy file cannot be read, parsed, or validated."""


def load_policy(
    config_path: Path | None = None,
    *,
    search_dir: Path | None = None,
) -> PolicyConfig:
    """Load and validate a :class:`PolicyConfig` from TOML.

    When ``config_path`` is provided, the file must exist and contain valid
    TOML. Files named ``pyproject.toml`` must define a ``[tool.distvet]`` table;
    all other files are read at the top level.

    When ``config_path`` is ``None``, ``search_dir`` (defaulting to the current
    working directory) is checked in order for ``distvet.toml``,
    ``.distvet.toml``, and ``pyproject.toml`` containing ``[tool.distvet]``.
    If no policy file is found, default settings are returned.
    """
    if config_path is not None:
        if not config_path.exists():
            raise PolicyError(f"Policy file not found: {config_path}")
        if not config_path.is_file():
            raise PolicyError(f"Policy path is not a file: {config_path}")
        raw_data = _read_toml(config_path)
        if config_path.name == _PYPROJECT_FILENAME:
            table = _extract_pyproject_table(raw_data, config_path, required=True)
            assert table is not None
        else:
            table = raw_data
        return _parse_policy_table(table, config_path)

    base_dir = search_dir if search_dir is not None else Path.cwd()
    for filename in DEFAULT_POLICY_FILENAMES:
        candidate = base_dir / filename
        if candidate.is_file():
            return _parse_policy_table(_read_toml(candidate), candidate)

    pyproject = base_dir / _PYPROJECT_FILENAME
    if pyproject.is_file():
        raw_data = _read_toml(pyproject)
        table = _extract_pyproject_table(raw_data, pyproject, required=False)
        if table is not None:
            return _parse_policy_table(table, pyproject)

    return PolicyConfig()


def merge_policy(
    base: PolicyConfig,
    *,
    fail_on: Severity | None = None,
    ignore_rules: Sequence[str] = (),
    ignore_paths: Sequence[str] = (),
    allow_pth: bool | None = None,
    allow_native_extensions: bool | None = None,
) -> PolicyConfig:
    """Return a new :class:`PolicyConfig` with CLI overrides applied on top of ``base``."""
    merged_rules = base.ignore_rules | {
        rule.strip().upper() for rule in ignore_rules if rule.strip()
    }
    merged_paths = tuple(
        dict.fromkeys((*base.ignore_paths, *(path for path in ignore_paths if path.strip())))
    )
    return replace(
        base,
        fail_on=base.fail_on if fail_on is None else fail_on,
        ignore_rules=merged_rules,
        ignore_paths=merged_paths,
        severity_overrides=dict(base.severity_overrides),
        allow_pth=base.allow_pth if allow_pth is None else allow_pth,
        allow_native_extensions=(
            base.allow_native_extensions
            if allow_native_extensions is None
            else allow_native_extensions
        ),
    )


def render_default_config() -> str:
    """Render a commented default ``distvet.toml`` configuration template."""
    defaults = PolicyConfig()
    return (
        "# distvet policy configuration\n"
        "# See https://github.com/kurosakitaboo/distvet for rule documentation.\n"
        "\n"
        "# Minimum finding severity that causes a non-zero exit code:\n"
        "# info | low | medium | high | critical\n"
        f'fail_on = "{defaults.fail_on.value}"\n'
        "\n"
        '# Rule IDs to suppress (case-insensitive, e.g. ["DV301", "DV402"]).\n'
        "ignore_rules = []\n"
        "\n"
        '# Glob patterns for archive member paths to ignore (e.g. ["tests/*", "*/_vendor/*"]).\n'
        "ignore_paths = []\n"
        "\n"
        '# Per-rule severity overrides (e.g. { DV301 = "low", DV202 = "critical" }).\n'
        "severity_overrides = {}\n"
        "\n"
        "# Archive size and complexity limits.\n"
        f"max_file_bytes = {defaults.max_file_bytes}      # 10 MiB\n"
        f"max_total_bytes = {defaults.max_total_bytes}    # 100 MiB\n"
        f"max_entries = {defaults.max_entries}\n"
        f"max_compression_ratio = {defaults.max_compression_ratio}\n"
        "\n"
        "# Metadata and packaging hygiene requirements.\n"
        f"require_license_file = {_toml_bool(defaults.require_license_file)}\n"
        f"require_readme = {_toml_bool(defaults.require_readme)}\n"
        f"require_requires_python = {_toml_bool(defaults.require_requires_python)}\n"
        "\n"
        "# Risky artifact contents policy.\n"
        f"allow_pth = {_toml_bool(defaults.allow_pth)}\n"
        f"allow_native_extensions = {_toml_bool(defaults.allow_native_extensions)}\n"
        "\n"
        "# Optional allowlist of top-level packages (empty disables the restriction).\n"
        "allow_top_level_packages = []\n"
    )


def _toml_bool(value: bool) -> str:
    return "true" if value else "false"


def _read_toml(path: Path) -> dict[str, Any]:
    try:
        with path.open("rb") as handle:
            return tomllib.load(handle)
    except tomllib.TOMLDecodeError as exc:
        raise PolicyError(f"Invalid TOML in {path}: {exc}") from exc
    except OSError as exc:
        raise PolicyError(f"Unable to read policy file {path}: {exc}") from exc


def _extract_pyproject_table(
    data: Mapping[str, Any],
    path: Path,
    *,
    required: bool,
) -> dict[str, Any] | None:
    tool = data.get("tool")
    if tool is None:
        if required:
            raise PolicyError(f"Missing [tool.distvet] table in {path}")
        return None
    if not isinstance(tool, dict):
        raise PolicyError(f"Expected [tool] in {path} to be a table")

    distvet_table = tool.get("distvet")
    if distvet_table is None:
        if required:
            raise PolicyError(f"Missing [tool.distvet] table in {path}")
        return None
    if not isinstance(distvet_table, dict):
        raise PolicyError(f"Expected [tool.distvet] in {path} to be a table")
    return distvet_table


def _parse_policy_table(table: Mapping[str, Any], path: Path) -> PolicyConfig:
    unknown = sorted(set(table.keys()) - _ALLOWED_KEYS)
    if unknown:
        joined = ", ".join(unknown)
        raise PolicyError(f"Unknown policy key(s) in {path}: {joined}")

    defaults = PolicyConfig()

    fail_on = defaults.fail_on
    if "fail_on" in table:
        fail_on = _parse_severity(table["fail_on"], "fail_on", path)

    ignore_rules = defaults.ignore_rules
    if "ignore_rules" in table:
        items = _parse_str_list(table["ignore_rules"], "ignore_rules", path)
        ignore_rules = frozenset(item.strip().upper() for item in items)

    ignore_paths = defaults.ignore_paths
    if "ignore_paths" in table:
        ignore_paths = tuple(_parse_str_list(table["ignore_paths"], "ignore_paths", path))

    severity_overrides: dict[str, Severity] = {}
    if "severity_overrides" in table:
        severity_overrides = _parse_severity_overrides(table["severity_overrides"], path)

    max_file_bytes = defaults.max_file_bytes
    if "max_file_bytes" in table:
        max_file_bytes = _parse_positive_int(table["max_file_bytes"], "max_file_bytes", path)

    max_total_bytes = defaults.max_total_bytes
    if "max_total_bytes" in table:
        max_total_bytes = _parse_positive_int(table["max_total_bytes"], "max_total_bytes", path)

    max_entries = defaults.max_entries
    if "max_entries" in table:
        max_entries = _parse_positive_int(table["max_entries"], "max_entries", path)

    max_compression_ratio = defaults.max_compression_ratio
    if "max_compression_ratio" in table:
        max_compression_ratio = _parse_positive_float(
            table["max_compression_ratio"],
            "max_compression_ratio",
            path,
        )

    require_license_file = defaults.require_license_file
    if "require_license_file" in table:
        require_license_file = _parse_bool(
            table["require_license_file"],
            "require_license_file",
            path,
        )

    require_readme = defaults.require_readme
    if "require_readme" in table:
        require_readme = _parse_bool(table["require_readme"], "require_readme", path)

    require_requires_python = defaults.require_requires_python
    if "require_requires_python" in table:
        require_requires_python = _parse_bool(
            table["require_requires_python"],
            "require_requires_python",
            path,
        )

    allow_pth = defaults.allow_pth
    if "allow_pth" in table:
        allow_pth = _parse_bool(table["allow_pth"], "allow_pth", path)

    allow_native_extensions = defaults.allow_native_extensions
    if "allow_native_extensions" in table:
        allow_native_extensions = _parse_bool(
            table["allow_native_extensions"],
            "allow_native_extensions",
            path,
        )

    allow_top_level_packages = defaults.allow_top_level_packages
    if "allow_top_level_packages" in table:
        pkgs = _parse_str_list(table["allow_top_level_packages"], "allow_top_level_packages", path)
        allow_top_level_packages = frozenset(pkg.strip() for pkg in pkgs)

    return PolicyConfig(
        fail_on=fail_on,
        ignore_rules=ignore_rules,
        ignore_paths=ignore_paths,
        severity_overrides=severity_overrides,
        max_file_bytes=max_file_bytes,
        max_total_bytes=max_total_bytes,
        max_entries=max_entries,
        max_compression_ratio=max_compression_ratio,
        require_license_file=require_license_file,
        require_readme=require_readme,
        require_requires_python=require_requires_python,
        allow_pth=allow_pth,
        allow_native_extensions=allow_native_extensions,
        allow_top_level_packages=allow_top_level_packages,
    )


def _parse_severity(value: Any, key: str, path: Path) -> Severity:
    if not isinstance(value, str):
        raise PolicyError(f"Expected string for {key!r} in {path}, got {type(value).__name__}")
    try:
        return Severity.parse(value)
    except ValueError as exc:
        raise PolicyError(f"Invalid severity for {key!r} in {path}: {exc}") from exc


def _parse_str_list(value: Any, key: str, path: Path) -> list[str]:
    if not isinstance(value, list):
        raise PolicyError(
            f"Expected list of strings for {key!r} in {path}, got {type(value).__name__}"
        )
    result: list[str] = []
    for index, item in enumerate(value):
        if not isinstance(item, str):
            raise PolicyError(
                f"Expected string at {key}[{index}] in {path}, got {type(item).__name__}"
            )
        if not item.strip():
            raise PolicyError(f"Expected non-empty string at {key}[{index}] in {path}")
        result.append(item)
    return result


def _parse_severity_overrides(value: Any, path: Path) -> dict[str, Severity]:
    if not isinstance(value, dict):
        raise PolicyError(
            f"Expected table for 'severity_overrides' in {path}, got {type(value).__name__}"
        )
    overrides: dict[str, Severity] = {}
    for raw_rule_id, raw_severity in value.items():
        if not isinstance(raw_rule_id, str) or not raw_rule_id.strip():
            raise PolicyError(
                f"Expected non-empty string rule ID in 'severity_overrides' in {path}"
            )
        rule_id = raw_rule_id.strip().upper()
        if rule_id in overrides:
            raise PolicyError(
                f"Duplicate normalized rule ID {rule_id!r} in 'severity_overrides' in {path}"
            )
        overrides[rule_id] = _parse_severity(
            raw_severity,
            f"severity_overrides.{raw_rule_id}",
            path,
        )
    return overrides


def _parse_positive_int(value: Any, key: str, path: Path) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise PolicyError(
            f"Expected positive integer for {key!r} in {path}, got {type(value).__name__}"
        )
    if value <= 0:
        raise PolicyError(f"Expected positive integer for {key!r} in {path}, got {value}")
    return value


def _parse_positive_float(value: Any, key: str, path: Path) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise PolicyError(
            f"Expected positive number for {key!r} in {path}, got {type(value).__name__}"
        )
    number = float(value)
    if not math.isfinite(number) or number <= 0:
        raise PolicyError(f"Expected positive finite number for {key!r} in {path}, got {value}")
    return number


def _parse_bool(value: Any, key: str, path: Path) -> bool:
    if not isinstance(value, bool):
        raise PolicyError(f"Expected boolean for {key!r} in {path}, got {type(value).__name__}")
    return value
