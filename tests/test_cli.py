"""Tests for the distvet CLI entrypoint."""

from __future__ import annotations

import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest

from distvet import __version__, cli
from distvet.archive import ArchiveError
from distvet.models import (
    ArtifactDiff,
    ArtifactInfo,
    ArtifactKind,
    AuditReport,
    Finding,
    PolicyConfig,
    Severity,
)
from distvet.policy import PolicyError, render_default_config

from .helpers import build_sdist, build_wheel


def _make_artifact(path: Path, *, kind: ArtifactKind = ArtifactKind.WHEEL) -> ArtifactInfo:
    return ArtifactInfo(
        path=path,
        kind=kind,
        file_size=128,
        sha256="0" * 64,
        entries=(),
    )


def _make_finding(
    severity: Severity = Severity.HIGH,
    rule_id: str = "DV001",
    artifact: str = "demo_pkg-1.0.0-py3-none-any.whl",
) -> Finding:
    return Finding(
        rule_id=rule_id,
        severity=severity,
        category="security",
        message="test finding",
        artifact=artifact,
        location="demo_pkg/evil.pth",
    )


def _make_diff(
    baseline: ArtifactInfo,
    candidate: ArtifactInfo,
    risk_findings: tuple[Finding, ...] = (),
) -> ArtifactDiff:
    return ArtifactDiff(
        baseline=baseline,
        candidate=candidate,
        added_files=("demo_pkg/new.py",),
        removed_files=(),
        changed_files=(),
        size_delta_bytes=10,
        uncompressed_delta_bytes=10,
        metadata_changes={},
        new_pth_files=(),
        new_native_binaries=(),
        new_scripts=(),
        new_suspicious_files=(),
        risk_findings=risk_findings,
    )


def test_version_flag(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc_info:
        cli.main(["--version"])
    assert exc_info.value.code == 0
    captured = capsys.readouterr()
    assert captured.out.strip() == f"distvet {__version__}"


def test_build_parser_parses_check_flags() -> None:
    parser = cli.build_parser()
    args = parser.parse_args(
        [
            "check",
            "dist/",
            "--format",
            "sarif",
            "--output",
            "out/report.sarif",
            "--fail-on",
            "MEDIUM",
            "--config",
            "custom.toml",
            "--ignore",
            "DV001",
            "--ignore",
            "DV002",
            "--ignore-path",
            "tests/*",
            "--ignore-path",
            "*.txt",
            "--allow-pth",
            "--disallow-native",
            "--no-color",
        ]
    )
    assert args.command == "check"
    assert args.paths == [Path("dist/")]
    assert args.format == "sarif"
    assert args.output == Path("out/report.sarif")
    assert args.fail_on == "medium"
    assert args.config == Path("custom.toml")
    assert args.ignore_rules == ["DV001", "DV002"]
    assert args.ignore_paths == ["tests/*", "*.txt"]
    assert args.allow_pth is True
    assert args.disallow_native is True
    assert args.no_color is True


def test_check_clean_wheel_and_sdist_formats(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    whl = build_wheel(tmp_path)
    sdist = build_sdist(tmp_path)

    for fmt in ("text", "json", "markdown", "sarif"):
        code = cli.main(["check", str(whl), str(sdist), "--format", fmt])
        assert code == 0
        out = capsys.readouterr().out
        assert out.strip()
        if fmt == "json":
            payload = json.loads(out)
            assert payload["passed"] is True
        elif fmt == "sarif":
            payload = json.loads(out)
            assert "runs" in payload


def test_check_empty_dir_returns_2(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    code = cli.main(["check", str(tmp_path)])
    assert code == 2
    err = capsys.readouterr().err
    assert "no wheel or sdist artifacts found" in err.lower()
    assert "Traceback" not in err


def test_check_output_creates_parent_dirs(tmp_path: Path) -> None:
    whl = build_wheel(tmp_path)
    output_file = tmp_path / "nested" / "reports" / "audit.json"

    code = cli.main(["check", str(whl), "--format", "json", "--output", str(output_file)])
    assert code == 0
    assert output_file.is_file()
    data = json.loads(output_file.read_text(encoding="utf-8"))
    assert data["passed"] is True


def test_check_failing_wheel_and_fail_on_never_and_ignore(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    whl = build_wheel(
        tmp_path,
        files={
            "demo_pkg/__init__.py": '__version__ = "1.0.0"\n',
            "demo_pkg.pth": "import os\n",
        },
    )

    code = cli.main(["check", str(whl), "--format", "json"])
    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["passed"] is False
    rule_ids = sorted({finding["rule_id"] for finding in payload["findings"]})
    assert rule_ids

    code_never = cli.main(["check", str(whl), "--fail-on", "never", "--format", "json"])
    assert code_never == 0
    assert capsys.readouterr().out.strip()

    ignore_args: list[str] = []
    for rule_id in rule_ids:
        ignore_args.extend(["--ignore", rule_id])
    code_ignored = cli.main(["check", str(whl), *ignore_args, "--format", "json"])
    assert code_ignored == 0
    assert json.loads(capsys.readouterr().out)["passed"] is True


def test_check_ignore_path_and_config_flags(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    whl = tmp_path / "demo_pkg-1.0.0-py3-none-any.whl"
    whl.write_bytes(b"placeholder")
    config_path = tmp_path / "custom.toml"
    config_path.write_text("", encoding="utf-8")

    load_calls: list[tuple[Path | None, Path | None]] = []
    merge_calls: list[dict[str, Any]] = []

    def fake_discover(targets: Sequence[Path]) -> list[Path]:
        return list(targets)

    def fake_load_policy(
        cfg: Path | None = None,
        *,
        search_dir: Path | None = None,
    ) -> PolicyConfig:
        load_calls.append((cfg, search_dir))
        return PolicyConfig()

    def fake_merge_policy(
        base: PolicyConfig,
        *,
        fail_on: Severity | None = None,
        ignore_rules: Sequence[str] = (),
        ignore_paths: Sequence[str] = (),
        allow_pth: bool | None = None,
        allow_native_extensions: bool | None = None,
    ) -> PolicyConfig:
        merge_calls.append(
            {
                "base": base,
                "fail_on": fail_on,
                "ignore_rules": list(ignore_rules),
                "ignore_paths": list(ignore_paths),
                "allow_pth": allow_pth,
                "allow_native_extensions": allow_native_extensions,
            }
        )
        return base

    monkeypatch.setattr(cli, "discover_artifacts", fake_discover)
    monkeypatch.setattr(cli, "load_policy", fake_load_policy)
    monkeypatch.setattr(cli, "merge_policy", fake_merge_policy)
    monkeypatch.setattr(cli, "load_artifact", lambda p: _make_artifact(p))
    monkeypatch.setattr(
        cli,
        "audit_artifacts",
        lambda arts, policy=None: AuditReport(
            artifacts=tuple(arts),
            findings=(),
            fail_on=policy.fail_on if policy else Severity.HIGH,
        ),
    )

    code = cli.main(
        [
            "check",
            str(whl),
            "--config",
            str(config_path),
            "--ignore",
            "DV001",
            "--ignore",
            "DV002",
            "--ignore-path",
            "tests/*",
            "--ignore-path",
            "*.pth",
        ]
    )
    assert code == 0
    assert load_calls == [(config_path, None)]
    assert merge_calls[-1]["ignore_rules"] == ["DV001", "DV002"]
    assert merge_calls[-1]["ignore_paths"] == ["tests/*", "*.pth"]
    assert merge_calls[-1]["allow_pth"] is None
    assert merge_calls[-1]["allow_native_extensions"] is None

    code = cli.main(["check", str(whl), "--allow-pth", "--disallow-native"])
    assert code == 0
    assert load_calls[-1][0] is None
    assert load_calls[-1][1] == Path.cwd()
    assert merge_calls[-1]["allow_pth"] is True
    assert merge_calls[-1]["allow_native_extensions"] is False

    code = cli.main(["check", str(whl), "--fail-on", "never"])
    assert code == 0
    assert merge_calls[-1]["fail_on"] is None

    capsys.readouterr()


def test_check_color_auto_detection(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    whl = tmp_path / "demo_pkg-1.0.0-py3-none-any.whl"
    whl.write_bytes(b"placeholder")
    observed_color: list[bool] = []

    monkeypatch.setattr(cli, "discover_artifacts", lambda targets: list(targets))
    monkeypatch.setattr(cli, "load_policy", lambda cfg=None, *, search_dir=None: PolicyConfig())
    monkeypatch.setattr(cli, "load_artifact", lambda p: _make_artifact(p))
    monkeypatch.setattr(
        cli,
        "audit_artifacts",
        lambda arts, policy=None: AuditReport(
            artifacts=tuple(arts),
            findings=(),
            fail_on=Severity.HIGH,
        ),
    )

    def fake_format(report: AuditReport, fmt: str = "text", *, color: bool = False) -> str:
        observed_color.append(color)
        return "ok"

    monkeypatch.setattr(cli, "format_report", fake_format)
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)

    assert cli.main(["check", str(whl)]) == 0
    assert observed_color[-1] is True

    assert cli.main(["check", str(whl), "--no-color"]) == 0
    assert observed_color[-1] is False

    assert cli.main(["check", str(whl), "--output", str(tmp_path / "out.txt")]) == 0
    assert observed_color[-1] is False

    assert cli.main(["check", str(whl), "--format", "json"]) == 0
    assert observed_color[-1] is False

    monkeypatch.setenv("NO_COLOR", "1")
    assert cli.main(["check", str(whl)]) == 0
    assert observed_color[-1] is False

    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: False)
    assert cli.main(["check", str(whl)]) == 0
    assert observed_color[-1] is False


@pytest.mark.parametrize(
    "exc",
    [
        ArchiveError("corrupt zip"),
        PolicyError("bad toml"),
        OSError("permission denied"),
        ValueError("invalid value"),
    ],
)
def test_check_handles_known_errors_with_exit_2(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    exc: Exception,
) -> None:
    whl = tmp_path / "demo_pkg-1.0.0-py3-none-any.whl"
    whl.write_bytes(b"placeholder")

    def boom(_targets: Sequence[Path]) -> list[Path]:
        raise exc

    monkeypatch.setattr(cli, "discover_artifacts", boom)
    code = cli.main(["check", str(whl)])
    assert code == 2
    err = capsys.readouterr().err
    assert str(exc) in err
    assert "Traceback" not in err


def test_check_missing_config_returns_2(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    whl = build_wheel(tmp_path)
    missing = tmp_path / "does_not_exist.toml"
    code = cli.main(["check", str(whl), "--config", str(missing)])
    assert code == 2
    err = capsys.readouterr().err
    assert err.strip()
    assert "Traceback" not in err


def test_inspect_formats_output_and_errors(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    whl = build_wheel(tmp_path)

    for fmt in ("text", "json", "markdown"):
        code = cli.main(["inspect", str(whl), "--format", fmt])
        assert code == 0
        out = capsys.readouterr().out
        assert out.strip()
        if fmt == "json":
            data = json.loads(out)
            assert data["kind"] == "wheel"

    out_file = tmp_path / "inspect" / "info.md"
    assert cli.main(["inspect", str(whl), "--format", "markdown", "--output", str(out_file)]) == 0
    assert out_file.is_file()
    assert out_file.read_text(encoding="utf-8").strip()

    missing = tmp_path / "missing.whl"
    code = cli.main(["inspect", str(missing)])
    assert code == 2
    err = capsys.readouterr().err
    assert err.strip()
    assert "Traceback" not in err


def test_diff_clean_risky_and_thresholds(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    baseline = build_wheel(tmp_path, filename="demo_pkg-1.0.0-py3-none-any.whl")
    clean_candidate = build_wheel(
        tmp_path,
        filename="demo_pkg-1.0.1-py3-none-any.whl",
        files={
            "demo_pkg/__init__.py": '__version__ = "1.0.1"\n',
            "demo_pkg/py.typed": "",
        },
    )
    risky_candidate = build_wheel(
        tmp_path,
        filename="demo_pkg-1.0.2-py3-none-any.whl",
        files={
            "demo_pkg/__init__.py": '__version__ = "1.0.2"\n',
            "demo_pkg.pth": "import os\n",
        },
    )

    assert cli.main(["diff", str(baseline), str(clean_candidate)]) == 0
    assert capsys.readouterr().out.strip()

    out_file = tmp_path / "diff" / "report.json"
    assert (
        cli.main(
            [
                "diff",
                str(baseline),
                str(risky_candidate),
                "--format",
                "json",
                "--output",
                str(out_file),
            ]
        )
        == 1
    )
    payload = json.loads(out_file.read_text(encoding="utf-8"))
    assert payload["risk_findings"]

    assert (
        cli.main(
            [
                "diff",
                str(baseline),
                str(risky_candidate),
                "--format",
                "markdown",
                "--fail-on",
                "never",
            ]
        )
        == 0
    )
    assert capsys.readouterr().out.strip()

    code = cli.main(["diff", str(baseline), str(tmp_path / "missing.whl")])
    assert code == 2
    assert "Traceback" not in capsys.readouterr().err


def test_diff_fail_on_severity_comparison(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    baseline = _make_artifact(tmp_path / "a.whl")
    candidate = _make_artifact(tmp_path / "b.whl")

    monkeypatch.setattr(
        cli, "load_artifact", lambda p: baseline if p.name == "a.whl" else candidate
    )
    monkeypatch.setattr(
        cli,
        "diff_artifacts",
        lambda b, c: _make_diff(b, c, risk_findings=(_make_finding(Severity.MEDIUM),)),
    )
    monkeypatch.setattr(cli, "format_diff", lambda d, fmt="text", *, color=False: "diff")

    assert cli.main(["diff", str(baseline.path), str(candidate.path)]) == 0
    assert cli.main(["diff", str(baseline.path), str(candidate.path), "--fail-on", "medium"]) == 1
    assert cli.main(["diff", str(baseline.path), str(candidate.path), "--fail-on", "low"]) == 1
    assert cli.main(["diff", str(baseline.path), str(candidate.path), "--fail-on", "high"]) == 0
    assert cli.main(["diff", str(baseline.path), str(candidate.path), "--fail-on", "never"]) == 0


def test_rules_formats_and_output(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    for fmt in ("text", "json", "markdown"):
        assert cli.main(["rules", "--format", fmt]) == 0
        out = capsys.readouterr().out
        assert out.strip()
        if fmt == "json":
            data = json.loads(out)
            assert isinstance(data, list)
            assert data

    out_file = tmp_path / "docs" / "rules.md"
    assert cli.main(["rules", "--format", "markdown", "--output", str(out_file)]) == 0
    assert out_file.is_file()
    assert out_file.read_text(encoding="utf-8").strip()


def test_init_creates_config_and_refuses_overwrite_without_force(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    default_cfg = tmp_path / "distvet.toml"

    assert cli.main(["init"]) == 0
    assert default_cfg.is_file()
    assert default_cfg.read_text(encoding="utf-8") == render_default_config()

    default_cfg.write_text("# custom\n", encoding="utf-8")
    code = cli.main(["init"])
    assert code == 2
    assert "already exists" in capsys.readouterr().err
    assert default_cfg.read_text(encoding="utf-8") == "# custom\n"

    assert cli.main(["init", "--force"]) == 0
    assert default_cfg.read_text(encoding="utf-8") == render_default_config()

    nested_cfg = tmp_path / "config" / "distvet.toml"
    assert cli.main(["init", "--output", str(nested_cfg)]) == 0
    assert nested_cfg.is_file()
    assert nested_cfg.read_text(encoding="utf-8") == render_default_config()
