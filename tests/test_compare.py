"""Unit tests for distvet.compare."""

from __future__ import annotations

from pathlib import Path

import pytest

from distvet.compare import diff_artifacts
from distvet.models import ArchiveEntry, ArtifactInfo, ArtifactKind, Severity


def _entry(
    path: str,
    *,
    size: int = 100,
    compressed_size: int = 50,
    sha256: str | None = "aaa",
    mode: int | None = 0o644,
    is_dir: bool = False,
    sample: bytes = b"",
) -> ArchiveEntry:
    return ArchiveEntry(
        path=path,
        compressed_size=compressed_size,
        uncompressed_size=size,
        mode=mode,
        is_dir=is_dir,
        sha256=sha256,
        sample=sample,
    )


def _wheel(
    entries: tuple[ArchiveEntry, ...],
    *,
    filename: str = "demo_pkg-1.0.0-py3-none-any.whl",
    dist_info_dir: str = "demo_pkg-1.0.0.dist-info",
    file_size: int = 1000,
    metadata: dict[str, tuple[str, ...]] | None = None,
    root_is_purelib: bool | None = True,
) -> ArtifactInfo:
    return ArtifactInfo(
        path=Path(filename),
        kind=ArtifactKind.WHEEL,
        file_size=file_size,
        sha256="wheel-sha",
        entries=entries,
        metadata=metadata
        if metadata is not None
        else {"name": ("demo-pkg",), "version": ("1.0.0",)},
        dist_info_dir=dist_info_dir,
        wheel_root_is_purelib=root_is_purelib,
    )


def _sdist(
    entries: tuple[ArchiveEntry, ...],
    *,
    filename: str = "demo_pkg-1.0.0.tar.gz",
    sdist_root: str = "demo_pkg-1.0.0",
    file_size: int = 1200,
    metadata: dict[str, tuple[str, ...]] | None = None,
) -> ArtifactInfo:
    return ArtifactInfo(
        path=Path(filename),
        kind=ArtifactKind.SDIST,
        file_size=file_size,
        sha256="sdist-sha",
        entries=entries,
        metadata=metadata
        if metadata is not None
        else {"name": ("demo-pkg",), "version": ("1.0.0",)},
        sdist_root=sdist_root,
    )


def test_diff_wheels_normalizes_dist_info_and_tracks_changes() -> None:
    baseline = _wheel(
        (
            _entry("demo_pkg/", is_dir=True, size=0),
            _entry("demo_pkg/__init__.py", size=100, sha256="h1"),
            _entry("demo_pkg/old.py", size=50, sha256="h2"),
            _entry("demo_pkg-1.0.0.dist-info/METADATA", size=80, sha256="m1"),
            _entry("demo_pkg-1.0.0.dist-info/WHEEL", size=40, sha256="w1"),
        ),
        dist_info_dir="demo_pkg-1.0.0.dist-info",
        file_size=500,
    )
    candidate = _wheel(
        (
            _entry("demo_pkg/", is_dir=True, size=0),
            _entry("demo_pkg/__init__.py", size=120, sha256="h1-new"),
            _entry("demo_pkg/new.py", size=60, sha256="h3"),
            _entry("demo_pkg-1.1.0.dist-info/METADATA", size=85, sha256="m2"),
            _entry("demo_pkg-1.1.0.dist-info/WHEEL", size=40, sha256="w1"),
        ),
        filename="demo_pkg-1.1.0-py3-none-any.whl",
        dist_info_dir="demo_pkg-1.1.0.dist-info",
        file_size=650,
    )

    diff = diff_artifacts(baseline, candidate)
    assert diff.added_files == ("demo_pkg/new.py",)
    assert diff.removed_files == ("demo_pkg/old.py",)
    assert diff.changed_files == ("<dist-info>/METADATA", "demo_pkg/__init__.py")
    assert diff.size_delta_bytes == 150
    assert diff.uncompressed_delta_bytes == (120 + 60 + 85 + 40) - (100 + 50 + 80 + 40)
    assert diff.risk_findings == ()
    assert diff.to_dict()["added_files"] == ["demo_pkg/new.py"]


def test_diff_sdists_strips_root_prefix() -> None:
    baseline = _sdist(
        (
            _entry("demo_pkg-1.0.0/PKG-INFO", size=40, sha256="p1"),
            _entry("demo_pkg-1.0.0/README.md", size=20, sha256="r1"),
        ),
        sdist_root="demo_pkg-1.0.0",
    )
    candidate = _sdist(
        (
            _entry("demo_pkg-2.0.0/PKG-INFO", size=40, sha256="p1"),
            _entry("demo_pkg-2.0.0/README.md", size=30, sha256="r2"),
            _entry("demo_pkg-2.0.0/CHANGELOG.md", size=50, sha256="c1"),
        ),
        filename="demo_pkg-2.0.0.tar.gz",
        sdist_root="demo_pkg-2.0.0",
    )

    diff = diff_artifacts(baseline, candidate)
    assert diff.added_files == ("CHANGELOG.md",)
    assert diff.removed_files == ()
    assert diff.changed_files == ("README.md",)


def test_diff_sdist_vs_wheel() -> None:
    baseline = _sdist((_entry("demo_pkg-1.0.0/demo_pkg/__init__.py", size=100, sha256="same"),))
    candidate = _wheel(
        (
            _entry("demo_pkg/__init__.py", size=100, sha256="same"),
            _entry("demo_pkg-1.0.0.dist-info/METADATA", size=50, sha256="m1"),
        )
    )
    diff = diff_artifacts(baseline, candidate)
    assert diff.added_files == ("<dist-info>/METADATA",)
    assert diff.removed_files == ()
    assert diff.changed_files == ()


def test_diff_changed_files_falls_back_to_uncompressed_size_without_sha256() -> None:
    baseline = _wheel(
        (
            _entry("demo_pkg/a.py", size=100, sha256=None),
            _entry("demo_pkg/b.py", size=100, sha256=None),
            _entry("demo_pkg/c.py", size=100, sha256="abc"),
        )
    )
    candidate = _wheel(
        (
            _entry("demo_pkg/a.py", size=100, sha256=None),
            _entry("demo_pkg/b.py", size=101, sha256=None),
            _entry("demo_pkg/c.py", size=100, sha256=None),
        )
    )
    diff = diff_artifacts(baseline, candidate)
    assert diff.changed_files == ("demo_pkg/b.py",)


def test_diff_metadata_changes_tracks_only_configured_keys() -> None:
    tracked_base = {
        "name": ("demo-pkg",),
        "version": ("1.0.0",),
        "summary": ("Old summary",),
        "license": ("MIT",),
        "license-expression": ("MIT",),
        "requires-python": (">=3.11",),
        "requires-dist": ("click>=8",),
        "classifier": ("License :: OSI Approved :: MIT License",),
        "project-url": ("Homepage, https://example.com",),
        "author": ("Alice",),
        "home-page": ("https://old.example.com",),  # untracked
    }
    tracked_cand = {
        "name": ("demo-pkg-renamed",),
        "version": ("1.1.0",),
        "summary": ("New summary",),
        "license": ("Apache-2.0",),
        "license-expression": ("Apache-2.0",),
        "requires-python": (">=3.12",),
        "requires-dist": ("click>=8", "httpx>=0.27"),
        "classifier": ("License :: OSI Approved :: Apache Software License",),
        "project-url": ("Homepage, https://new.example.com",),
        "author": ("Bob",),
        "home-page": ("https://new.example.com",),  # untracked
    }
    diff = diff_artifacts(
        _wheel((), metadata=tracked_base),
        _wheel((), metadata=tracked_cand),
    )
    assert set(diff.metadata_changes.keys()) == {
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
    }
    assert diff.metadata_changes["version"] == (("1.0.0",), ("1.1.0",))
    assert diff.metadata_changes["requires-dist"] == (
        ("click>=8",),
        ("click>=8", "httpx>=0.27"),
    )


@pytest.mark.parametrize(
    ("sample", "expected_severity"),
    [
        (b"/usr/local/lib/extra\n", Severity.HIGH),
        (b"import os; os.system('id')\n", Severity.CRITICAL),
        (b"exec('print(1)')\n", Severity.CRITICAL),
    ],
)
def test_diff_new_pth_file_finding(sample: bytes, expected_severity: Severity) -> None:
    baseline = _wheel((_entry("demo_pkg/__init__.py"),))
    candidate = _wheel(
        (
            _entry("demo_pkg/__init__.py"),
            _entry("evil.pth", sample=sample),
        )
    )
    diff = diff_artifacts(baseline, candidate)
    assert diff.new_pth_files == ("evil.pth",)
    findings = [f for f in diff.risk_findings if f.rule_id == "DVDIFF01"]
    assert len(findings) == 1
    assert findings[0].severity is expected_severity
    assert findings[0].location == "evil.pth"


def test_diff_new_native_binaries() -> None:
    baseline = _wheel((_entry("demo_pkg/existing.so"),))
    candidate = _wheel(
        (
            _entry("demo_pkg/existing.so"),
            _entry("demo_pkg/_accel.so"),
            _entry("demo_pkg/_win.pyd"),
            _entry("demo_pkg/liba.dylib"),
            _entry("demo_pkg/libb.dll"),
            _entry("demo_pkg/tool.exe"),
            _entry("demo_pkg/mod.wasm"),
            _entry("demo_pkg/libfoo.so.1.2"),
            _entry("demo_pkg/notes.so.txt"),
        )
    )
    diff = diff_artifacts(baseline, candidate)
    expected = (
        "demo_pkg/_accel.so",
        "demo_pkg/_win.pyd",
        "demo_pkg/liba.dylib",
        "demo_pkg/libb.dll",
        "demo_pkg/libfoo.so.1.2",
        "demo_pkg/mod.wasm",
        "demo_pkg/tool.exe",
    )
    assert diff.new_native_binaries == expected
    dv2 = [f for f in diff.risk_findings if f.rule_id == "DVDIFF02"]
    assert len(dv2) == len(expected)
    assert all(f.severity is Severity.MEDIUM for f in dv2)


def test_diff_new_scripts_and_executables() -> None:
    baseline = _wheel((_entry("demo_pkg/old.sh"),))
    candidate = _wheel(
        (
            _entry("demo_pkg/old.sh"),
            _entry("demo_pkg/install.sh"),
            _entry("demo_pkg/run.bat"),
            _entry("demo_pkg/setup.ps1"),
            _entry("demo_pkg/exec_mod.py", mode=0o755),
            _entry("demo_pkg/user_exec.py", mode=0o100),
            _entry("demo_pkg/normal.py", mode=0o644),
            _entry("demo_pkg-1.0.0.data/scripts/demo-cli", mode=0o644),
            _entry("data/scripts/helper", mode=0o644),
        )
    )
    diff = diff_artifacts(baseline, candidate)
    expected = (
        "data/scripts/helper",
        "demo_pkg-1.0.0.data/scripts/demo-cli",
        "demo_pkg/exec_mod.py",
        "demo_pkg/install.sh",
        "demo_pkg/run.bat",
        "demo_pkg/setup.ps1",
        "demo_pkg/user_exec.py",
    )
    assert diff.new_scripts == expected
    dv4 = [f for f in diff.risk_findings if f.rule_id == "DVDIFF04"]
    assert len(dv4) == len(expected)
    assert all(f.severity is Severity.LOW for f in dv4)


def test_diff_new_suspicious_files_and_env_allowlist() -> None:
    baseline = _wheel((_entry("demo_pkg/__init__.py"),))
    candidate = _wheel(
        (
            _entry("demo_pkg/__init__.py"),
            _entry(".env"),
            _entry(".env.local"),
            _entry(".env.production"),
            _entry(".env.example.local"),
            _entry(".env.example"),
            _entry(".env.sample"),
            _entry(".env.template"),
            _entry(".env.production.example"),
            _entry("certs/server.pem"),
            _entry("certs/private.key"),
            _entry("keys/id_rsa"),
            _entry("keys/id_rsa.pub"),
            _entry("keys/id_ed25519"),
            _entry(".pypirc"),
            _entry(".netrc"),
            _entry("secrets/credentials.json"),
        )
    )
    diff = diff_artifacts(baseline, candidate)
    expected = (
        ".env",
        ".env.example.local",
        ".env.local",
        ".env.production",
        ".netrc",
        ".pypirc",
        "certs/private.key",
        "certs/server.pem",
        "keys/id_ed25519",
        "keys/id_rsa",
        "secrets/credentials.json",
    )
    assert diff.new_suspicious_files == expected
    dv3 = [f for f in diff.risk_findings if f.rule_id == "DVDIFF03"]
    assert len(dv3) == len(expected)
    assert all(f.severity is Severity.CRITICAL for f in dv3)


def test_diff_purelib_transition_finding() -> None:
    base = _wheel((), root_is_purelib=True)
    cand = _wheel((), root_is_purelib=False)
    diff = diff_artifacts(base, cand)
    dv5 = [f for f in diff.risk_findings if f.rule_id == "DVDIFF05"]
    assert len(dv5) == 1
    assert dv5[0].severity is Severity.HIGH

    # Reverse transition does not emit DVDIFF05.
    reverse = diff_artifacts(cand, base)
    assert [f for f in reverse.risk_findings if f.rule_id == "DVDIFF05"] == []

    # Unknown purelib does not emit DVDIFF05.
    unknown = diff_artifacts(_wheel((), root_is_purelib=None), cand)
    assert [f for f in unknown.risk_findings if f.rule_id == "DVDIFF05"] == []

    # Sdist vs wheel does not emit DVDIFF05.
    sdist_to_wheel = diff_artifacts(_sdist(()), cand)
    assert [f for f in sdist_to_wheel.risk_findings if f.rule_id == "DVDIFF05"] == []


@pytest.mark.parametrize(
    ("base_size", "cand_size", "expect_finding"),
    [
        (0, 5 * 1024 * 1024, False),
        (100_000, 100_000 + 1024 * 1024, False),  # exactly 1 MiB delta
        (100_000, 100_000 + 1024 * 1024 + 1, True),
        (4 * 1024 * 1024, 6 * 1024 * 1024, False),  # exactly 50% growth
        (4 * 1024 * 1024, 6 * 1024 * 1024 + 1, True),
        (10 * 1024 * 1024, 12 * 1024 * 1024, False),  # > 1 MiB but only 20%
    ],
)
def test_diff_uncompressed_size_spike(
    base_size: int,
    cand_size: int,
    expect_finding: bool,
) -> None:
    base = _wheel((_entry("demo_pkg/data.bin", size=base_size, sha256="b"),))
    cand = _wheel((_entry("demo_pkg/data.bin", size=cand_size, sha256="c"),))
    diff = diff_artifacts(base, cand)
    dv6 = [f for f in diff.risk_findings if f.rule_id == "DVDIFF06"]
    assert bool(dv6) is expect_finding
    if expect_finding:
        assert dv6[0].severity is Severity.MEDIUM
        assert dv6[0].details["delta_bytes"] == cand_size - base_size
