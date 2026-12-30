"""Unit tests for distvet.policy."""

from __future__ import annotations

import tomllib
from pathlib import Path

import pytest

from distvet.models import PolicyConfig, Severity
from distvet.policy import (
    DEFAULT_POLICY_FILENAMES,
    PolicyError,
    load_policy,
    merge_policy,
    render_default_config,
)


def test_default_policy_filenames() -> None:
    assert DEFAULT_POLICY_FILENAMES == ("distvet.toml", ".distvet.toml")


def test_load_policy_returns_defaults_when_no_file_found(tmp_path: Path) -> None:
    assert load_policy(search_dir=tmp_path) == PolicyConfig()


def test_load_policy_uses_cwd_when_search_dir_omitted(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    (tmp_path / "distvet.toml").write_text('fail_on = "medium"\n', encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    policy = load_policy()
    assert policy.fail_on is Severity.MEDIUM


def test_load_policy_search_precedence(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[tool.distvet]\nfail_on = "info"\n',
        encoding="utf-8",
    )
    assert load_policy(search_dir=tmp_path).fail_on is Severity.INFO

    (tmp_path / ".distvet.toml").write_text('fail_on = "low"\n', encoding="utf-8")
    assert load_policy(search_dir=tmp_path).fail_on is Severity.LOW

    (tmp_path / "distvet.toml").write_text('fail_on = "critical"\n', encoding="utf-8")
    assert load_policy(search_dir=tmp_path).fail_on is Severity.CRITICAL


def test_load_policy_empty_distvet_toml_does_not_fall_through(tmp_path: Path) -> None:
    (tmp_path / "distvet.toml").write_text("", encoding="utf-8")
    (tmp_path / ".distvet.toml").write_text('fail_on = "low"\n', encoding="utf-8")
    assert load_policy(search_dir=tmp_path) == PolicyConfig()


def test_load_policy_pyproject_without_tool_distvet_returns_defaults(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "example"\n\n[tool.ruff]\nline-length = 100\n',
        encoding="utf-8",
    )
    assert load_policy(search_dir=tmp_path) == PolicyConfig()


def test_load_policy_pyproject_without_tool_table_returns_defaults(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "example"\n', encoding="utf-8")
    assert load_policy(search_dir=tmp_path) == PolicyConfig()


def test_load_policy_explicit_pyproject_requires_tool_distvet(tmp_path: Path) -> None:
    cfg = tmp_path / "pyproject.toml"
    cfg.write_text('[project]\nname = "example"\n', encoding="utf-8")
    with pytest.raises(PolicyError, match=r"\[tool\.distvet\]"):
        load_policy(cfg)

    cfg.write_text("[tool.ruff]\nline-length = 100\n", encoding="utf-8")
    with pytest.raises(PolicyError, match=r"\[tool\.distvet\]"):
        load_policy(cfg)


def test_load_policy_explicit_pyproject_reads_tool_distvet(tmp_path: Path) -> None:
    cfg = tmp_path / "pyproject.toml"
    cfg.write_text(
        """
[project]
name = "demo"

[tool.distvet]
fail_on = "MEDIUM"
ignore_rules = ["dv301", " DV402 "]
ignore_paths = ["tests/*"]
max_compression_ratio = 50
allow_pth = true

[tool.distvet.severity_overrides]
dv201 = "critical"
""",
        encoding="utf-8",
    )
    policy = load_policy(cfg)
    assert policy.fail_on is Severity.MEDIUM
    assert policy.ignore_rules == frozenset({"DV301", "DV402"})
    assert policy.ignore_paths == ("tests/*",)
    assert policy.max_compression_ratio == 50.0
    assert isinstance(policy.max_compression_ratio, float)
    assert policy.allow_pth is True
    assert policy.severity_overrides == {"DV201": Severity.CRITICAL}


def test_load_policy_all_fields(tmp_path: Path) -> None:
    cfg = tmp_path / "custom-policy.toml"
    cfg.write_text(
        """
fail_on = "low"
ignore_rules = ["dv100", "DV200"]
ignore_paths = ["tests/*", "*/_vendor/*"]
max_file_bytes = 2048
max_total_bytes = 8192
max_entries = 250
max_compression_ratio = 42.5
require_license_file = false
require_readme = false
require_requires_python = false
allow_pth = true
allow_native_extensions = false
allow_top_level_packages = ["demo_pkg", "demo_cli"]

[severity_overrides]
dv301 = "info"
DV302 = "HIGH"
""",
        encoding="utf-8",
    )
    policy = load_policy(cfg)
    assert policy == PolicyConfig(
        fail_on=Severity.LOW,
        ignore_rules=frozenset({"DV100", "DV200"}),
        ignore_paths=("tests/*", "*/_vendor/*"),
        severity_overrides={"DV301": Severity.INFO, "DV302": Severity.HIGH},
        max_file_bytes=2048,
        max_total_bytes=8192,
        max_entries=250,
        max_compression_ratio=42.5,
        require_license_file=False,
        require_readme=False,
        require_requires_python=False,
        allow_pth=True,
        allow_native_extensions=False,
        allow_top_level_packages=frozenset({"demo_pkg", "demo_cli"}),
    )


def test_load_policy_missing_file_raises(tmp_path: Path) -> None:
    with pytest.raises(PolicyError, match="not found"):
        load_policy(tmp_path / "does-not-exist.toml")


def test_load_policy_directory_raises(tmp_path: Path) -> None:
    with pytest.raises(PolicyError, match="not a file"):
        load_policy(tmp_path)


def test_load_policy_invalid_toml_raises(tmp_path: Path) -> None:
    cfg = tmp_path / "distvet.toml"
    cfg.write_text("fail_on = [unterminated\n", encoding="utf-8")
    with pytest.raises(PolicyError, match="Invalid TOML"):
        load_policy(cfg)


def test_load_policy_unknown_keys_raises(tmp_path: Path) -> None:
    cfg = tmp_path / "distvet.toml"
    cfg.write_text('fail_on = "high"\nunknown_flag = true\nextra = 1\n', encoding="utf-8")
    with pytest.raises(PolicyError, match="extra, unknown_flag"):
        load_policy(cfg)


def test_load_policy_distvet_toml_rejects_tool_table(tmp_path: Path) -> None:
    cfg = tmp_path / "distvet.toml"
    cfg.write_text('[tool.distvet]\nfail_on = "low"\n', encoding="utf-8")
    with pytest.raises(PolicyError, match="tool"):
        load_policy(cfg)


@pytest.mark.parametrize(
    ("content", "match"),
    [
        ("fail_on = 123\n", "fail_on"),
        ('fail_on = "urgent"\n', "fail_on"),
        ('ignore_rules = "DV001"\n', "ignore_rules"),
        ("ignore_rules = [123]\n", "ignore_rules"),
        ('ignore_rules = [""]\n', "ignore_rules"),
        ('ignore_paths = "tests/*"\n', "ignore_paths"),
        ("ignore_paths = [false]\n", "ignore_paths"),
        ('ignore_paths = ["   "]\n', "ignore_paths"),
        ('severity_overrides = ["DV001"]\n', "severity_overrides"),
        ("severity_overrides = { DV001 = 5 }\n", "severity_overrides"),
        ('severity_overrides = { DV001 = "bogus" }\n', "severity_overrides"),
        ('severity_overrides = { "  " = "low" }\n', "severity_overrides"),
        ('severity_overrides = { dv001 = "low", DV001 = "high" }\n', "Duplicate"),
        ("max_file_bytes = true\n", "max_file_bytes"),
        ("max_file_bytes = false\n", "max_file_bytes"),
        ("max_file_bytes = 0\n", "max_file_bytes"),
        ("max_file_bytes = -10\n", "max_file_bytes"),
        ("max_file_bytes = 10.5\n", "max_file_bytes"),
        ("max_total_bytes = true\n", "max_total_bytes"),
        ("max_total_bytes = 0\n", "max_total_bytes"),
        ("max_entries = false\n", "max_entries"),
        ("max_entries = -1\n", "max_entries"),
        ("max_entries = 1.0\n", "max_entries"),
        ("max_compression_ratio = true\n", "max_compression_ratio"),
        ("max_compression_ratio = false\n", "max_compression_ratio"),
        ("max_compression_ratio = 0\n", "max_compression_ratio"),
        ("max_compression_ratio = -2.5\n", "max_compression_ratio"),
        ("max_compression_ratio = nan\n", "max_compression_ratio"),
        ("max_compression_ratio = inf\n", "max_compression_ratio"),
        ('max_compression_ratio = "10"\n', "max_compression_ratio"),
        ('require_license_file = "true"\n', "require_license_file"),
        ("require_readme = 1\n", "require_readme"),
        ("require_requires_python = 0\n", "require_requires_python"),
        ('allow_pth = "false"\n', "allow_pth"),
        ("allow_native_extensions = []\n", "allow_native_extensions"),
        ('allow_top_level_packages = "pkg"\n', "allow_top_level_packages"),
        ("allow_top_level_packages = [1]\n", "allow_top_level_packages"),
        ('allow_top_level_packages = [""]\n', "allow_top_level_packages"),
    ],
)
def test_load_policy_validation_errors(tmp_path: Path, content: str, match: str) -> None:
    cfg = tmp_path / "distvet.toml"
    cfg.write_text(content, encoding="utf-8")
    with pytest.raises(PolicyError, match=match):
        load_policy(cfg)


def test_load_policy_rejects_non_table_tool_or_distvet(tmp_path: Path) -> None:
    cfg = tmp_path / "pyproject.toml"
    cfg.write_text('tool = "oops"\n', encoding="utf-8")
    with pytest.raises(PolicyError, match=r"\[tool\]"):
        load_policy(search_dir=tmp_path)

    cfg.write_text('[tool]\ndistvet = "oops"\n', encoding="utf-8")
    with pytest.raises(PolicyError, match=r"\[tool\.distvet\]"):
        load_policy(search_dir=tmp_path)


def test_merge_policy_applies_overrides_without_mutating_base() -> None:
    overrides = {"DV101": Severity.LOW}
    base = PolicyConfig(
        fail_on=Severity.HIGH,
        ignore_rules=frozenset({"DV001"}),
        ignore_paths=("tests/*",),
        severity_overrides=overrides,
        max_entries=123,
        allow_pth=False,
        allow_native_extensions=True,
    )
    merged = merge_policy(
        base,
        fail_on=Severity.MEDIUM,
        ignore_rules=("dv002", "DV001", "  "),
        ignore_paths=("docs/*", "tests/*", ""),
        allow_pth=True,
        allow_native_extensions=False,
    )
    assert merged.fail_on is Severity.MEDIUM
    assert merged.ignore_rules == frozenset({"DV001", "DV002"})
    assert merged.ignore_paths == ("tests/*", "docs/*")
    assert merged.allow_pth is True
    assert merged.allow_native_extensions is False
    assert merged.max_entries == 123
    assert merged.severity_overrides == {"DV101": Severity.LOW}
    assert merged.severity_overrides is not base.severity_overrides

    # Base remains unchanged.
    assert base.fail_on is Severity.HIGH
    assert base.ignore_rules == frozenset({"DV001"})
    assert base.ignore_paths == ("tests/*",)
    assert base.allow_pth is False
    assert base.allow_native_extensions is True


def test_merge_policy_noop_preserves_values() -> None:
    base = PolicyConfig(fail_on=Severity.LOW, allow_pth=True, allow_native_extensions=False)
    merged = merge_policy(base)
    assert merged == base


def test_render_default_config_round_trips_to_defaults(tmp_path: Path) -> None:
    rendered = render_default_config()
    parsed = tomllib.loads(rendered)
    assert "fail_on" in parsed
    cfg = tmp_path / "distvet.toml"
    cfg.write_text(rendered, encoding="utf-8")
    assert load_policy(cfg) == PolicyConfig()
