"""Unit tests for the distvet rules engine (DV001-DV025)."""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path

import pytest

from distvet.models import (
    ArchiveEntry,
    ArtifactInfo,
    ArtifactKind,
    Finding,
    PolicyConfig,
    Severity,
)
from distvet.rules import (
    RULE_MAP,
    RULES,
    audit_artifact,
    audit_artifacts,
    is_native_binary_path,
    is_pth_path,
    is_suspicious_secret_path,
    list_rules,
)

_CLEAN_METADATA: dict[str, tuple[str, ...]] = {
    "metadata-version": ("2.1",),
    "name": ("demo-pkg",),
    "version": ("1.0.0",),
    "summary": ("Example package",),
    "requires-python": (">=3.11",),
    "license": ("MIT",),
    "project-url": ("Homepage, https://example.com/demo-pkg",),
    "description": ("# Demo Package\n\nClean description.\n",),
}


def _entry(
    path: str,
    *,
    compressed_size: int = 100,
    uncompressed_size: int = 100,
    mode: int | None = 0o644,
    is_dir: bool = False,
    is_symlink: bool = False,
    is_hardlink: bool = False,
    is_special: bool = False,
    link_target: str | None = None,
    sample: bytes = b"",
) -> ArchiveEntry:
    return ArchiveEntry(
        path=path,
        compressed_size=compressed_size,
        uncompressed_size=uncompressed_size,
        mode=mode,
        is_dir=is_dir,
        is_symlink=is_symlink,
        is_hardlink=is_hardlink,
        is_special=is_special,
        link_target=link_target,
        sample=sample,
    )


def _make_wheel(
    *,
    path: Path = Path("dist/demo_pkg-1.0.0-py3-none-any.whl"),
    extra_entries: tuple[ArchiveEntry, ...] = (),
    entries: tuple[ArchiveEntry, ...] | None = None,
    metadata: dict[str, tuple[str, ...]] | None = None,
    dist_info_dir: str | None = "demo_pkg-1.0.0.dist-info",
    record_issues: tuple[str, ...] = (),
    wheel_tags: tuple[str, ...] = ("py3-none-any",),
    parse_warnings: tuple[str, ...] = (),
) -> ArtifactInfo:
    base_entries = (
        _entry("demo_pkg/__init__.py"),
        _entry("demo_pkg-1.0.0.dist-info/METADATA"),
        _entry("demo_pkg-1.0.0.dist-info/WHEEL"),
        _entry("demo_pkg-1.0.0.dist-info/LICENSE"),
        _entry("demo_pkg-1.0.0.dist-info/RECORD"),
    )
    resolved_entries = base_entries + extra_entries if entries is None else entries
    resolved_meta = dict(_CLEAN_METADATA) if metadata is None else dict(metadata)
    return ArtifactInfo(
        path=path,
        kind=ArtifactKind.WHEEL,
        file_size=1024,
        sha256="0" * 64,
        entries=resolved_entries,
        metadata=resolved_meta,
        dist_info_dir=dist_info_dir,
        record_issues=record_issues,
        wheel_tags=wheel_tags,
        wheel_root_is_purelib=True,
        parse_warnings=parse_warnings,
    )


def _make_sdist(
    *,
    path: Path = Path("dist/demo_pkg-1.0.0.tar.gz"),
    extra_entries: tuple[ArchiveEntry, ...] = (),
    entries: tuple[ArchiveEntry, ...] | None = None,
    metadata: dict[str, tuple[str, ...]] | None = None,
    sdist_root: str | None = "demo_pkg-1.0.0",
    parse_warnings: tuple[str, ...] = (),
) -> ArtifactInfo:
    base_entries = (
        _entry("demo_pkg-1.0.0/src/demo_pkg/__init__.py"),
        _entry("demo_pkg-1.0.0/pyproject.toml"),
        _entry("demo_pkg-1.0.0/PKG-INFO"),
        _entry("demo_pkg-1.0.0/LICENSE"),
        _entry("demo_pkg-1.0.0/README.md"),
    )
    resolved_entries = base_entries + extra_entries if entries is None else entries
    resolved_meta = dict(_CLEAN_METADATA) if metadata is None else dict(metadata)
    return ArtifactInfo(
        path=path,
        kind=ArtifactKind.SDIST,
        file_size=1024,
        sha256="1" * 64,
        entries=resolved_entries,
        metadata=resolved_meta,
        sdist_root=sdist_root,
        parse_warnings=parse_warnings,
    )


def _ids(findings: Sequence[Finding]) -> list[str]:
    return [f.rule_id for f in findings]


def test_registry_contains_all_25_rules() -> None:
    expected = [f"DV{i:03d}" for i in range(1, 26)]
    assert [r.id for r in RULES] == expected
    assert list_rules() is RULES
    assert set(RULE_MAP) == set(expected)
    assert all(RULE_MAP[rid].id == rid for rid in expected)


def test_clean_wheel_and_sdist_have_no_findings() -> None:
    assert audit_artifact(_make_wheel()) == []
    assert audit_artifact(_make_sdist()) == []


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("pkg/.env", True),
        (".env", True),
        ("pkg/.env.production", True),
        ("pkg/.env.local", True),
        ("pkg/.env.example", False),
        ("pkg/.env.sample", False),
        ("pkg/.env.template", False),
        ("pkg/.env.dist", False),
        ("pkg/.env.schema", False),
        ("pkg/server.pem", True),
        ("pkg/private.key", True),
        ("pkg/cert.p12", True),
        ("pkg/cert.pfx", True),
        ("pkg/keystore.jks", True),
        ("pkg/id_rsa", True),
        ("pkg/id_ed25519", True),
        ("pkg/id_dsa", True),
        ("pkg/id_ecdsa", True),
        ("pkg/id_rsa.pub", False),
        ("pkg/.pypirc", True),
        ("pkg/.netrc", True),
        ("pkg/.npmrc", True),
        ("pkg/credentials.json", True),
        ("pkg/service-account.json", True),
        ("pkg/service-account-prod.json", True),
        (".aws/credentials", True),
        ("home/.aws/credentials", True),
        ("pkg/secrets.yaml", True),
        ("pkg/secrets.yml", True),
        ("pkg/secrets.json", True),
        ("pkg/secrets.py", False),
        ("pkg/api_key.py", False),
        ("pkg/.env/", False),
    ],
)
def test_is_suspicious_secret_path(path: str, expected: bool) -> None:
    assert is_suspicious_secret_path(path) is expected


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("pkg/_ext.cpython-311-x86_64-linux-gnu.so", True),
        ("pkg/libfoo.so.1.2", True),
        ("pkg/_ext.pyd", True),
        ("pkg/libfoo.dylib", True),
        ("pkg/foo.dll", True),
        ("pkg/tool.exe", True),
        ("pkg/mod.wasm", True),
        ("pkg/.so", False),
        ("pkg/libfoo.so.txt", False),
        ("pkg/foo.so/", False),
        ("pkg/mod.py", False),
    ],
)
def test_is_native_binary_path(path: str, expected: bool) -> None:
    assert is_native_binary_path(path) is expected


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("evil.pth", True),
        ("demo_pkg/startup.PTH", True),
        ("demo_pkg/startup.pth/", False),
        ("demo_pkg/startup.py", False),
    ],
)
def test_is_pth_path(path: str, expected: bool) -> None:
    assert is_pth_path(path) is expected


@pytest.mark.parametrize(
    "bad_path",
    [
        "../evil.py",
        "demo_pkg/../../evil.py",
        "/etc/passwd",
        "C:/Windows/win.ini",
        "C:\\Windows\\win.ini",
        "\\\\server\\share\\file.txt",
        "demo_pkg\\sub\\mod.py",
        "demo_pkg/mod\x00.py",
    ],
)
def test_dv001_unsafe_member_paths(bad_path: str) -> None:
    wheel = _make_wheel(extra_entries=(_entry(bad_path),))
    dv001 = [f for f in audit_artifact(wheel) if f.rule_id == "DV001"]
    assert len(dv001) == 1
    assert dv001[0].severity is Severity.CRITICAL
    assert dv001[0].location == bad_path


def test_dv001_allows_double_dots_inside_filename() -> None:
    wheel = _make_wheel(
        extra_entries=(_entry("demo_pkg/foo..bar.py"), _entry("demo_pkg/..hidden.py"))
    )
    assert "DV001" not in _ids(audit_artifact(wheel))


def test_dv002_links_and_special_entries() -> None:
    sdist = _make_sdist(
        extra_entries=(
            _entry("demo_pkg-1.0.0/sym", is_symlink=True, link_target="/etc/passwd", mode=0o777),
            _entry("demo_pkg-1.0.0/hard", is_hardlink=True, link_target="demo_pkg-1.0.0/LICENSE"),
            _entry("demo_pkg-1.0.0/pipe", is_special=True),
        )
    )
    findings = audit_artifact(sdist)
    dv002 = [f for f in findings if f.rule_id == "DV002"]
    assert len(dv002) == 3
    assert all(f.severity is Severity.HIGH for f in dv002)
    # Symlink mode 0o777 should not trigger DV022 world-writable false positive.
    assert "DV022" not in _ids(findings)


def test_dv003_sensitive_files_and_env_allowlist() -> None:
    wheel = _make_wheel(
        extra_entries=(
            _entry("demo_pkg/.env"),
            _entry("demo_pkg/.env.example"),
            _entry("demo_pkg/.env.prod"),
            _entry("demo_pkg/id_rsa"),
            _entry("demo_pkg/id_rsa.pub"),
            _entry("demo_pkg/.aws/credentials"),
        )
    )
    dv003 = [f for f in audit_artifact(wheel) if f.rule_id == "DV003"]
    assert {f.location for f in dv003} == {
        "demo_pkg/.env",
        "demo_pkg/.env.prod",
        "demo_pkg/id_rsa",
        "demo_pkg/.aws/credentials",
    }
    assert all(f.severity is Severity.CRITICAL for f in dv003)


def test_dv004_secret_patterns_and_redaction() -> None:
    secret_samples: list[tuple[str, str, str]] = [
        ("AWS Access Key ID", "AKIA" + "IOSFODNN7EXAMPLE", "IOSFODNN7EXAMPLE"),
        ("GitHub Token", "ghp_" + ("A1b2" * 9), "A1b2A1b2"),
        ("GitHub Fine-Grained PAT", "github_pat_" + ("Z9y8" * 10), "Z9y8Z9y8"),
        ("PyPI API Token", "pypi-" + ("AbCdEf1234" * 5), "AbCdEf1234"),
        ("Slack Token", "xoxb-" + ("1234-abcd-" * 3), "1234-abcd-"),
        ("Anthropic API Key", "sk-ant-" + ("api03" + "Q" * 30), "api03QQQ"),
        ("OpenAI API Key", "sk-proj-" + ("X" * 34), "XXXXXXXX"),
        ("OpenAI API Key", "sk-" + ("Y" * 36), "YYYYYYYY"),
        ("Google API Key", "AIza" + ("B" * 35), "BBBBBBBB"),
        ("Stripe Live Secret Key", "sk_live_" + ("9" * 24), "99999999"),
        ("Private Key Header", "-----BEGIN " + "RSA PRIVATE KEY-----", "RSA PRIVATE KEY"),
    ]
    for expected_pattern, token, secret_body in secret_samples:
        content = f'TOKEN = "{token}"\n'.encode()
        wheel = _make_wheel(extra_entries=(_entry("demo_pkg/config.py", sample=content),))
        dv004 = [f for f in audit_artifact(wheel) if f.rule_id == "DV004"]
        assert len(dv004) == 1, f"expected 1 DV004 finding for {expected_pattern}, got {dv004}"
        finding = dv004[0]
        assert finding.severity is Severity.CRITICAL
        assert finding.details["pattern"] == expected_pattern
        serialized = json.dumps(finding.to_dict())
        assert token not in serialized
        assert secret_body not in serialized


def test_dv004_no_match_on_clean_content() -> None:
    wheel = _make_wheel(
        extra_entries=(
            _entry(
                "demo_pkg/config.py",
                sample=b'PREFIX = "sk-short"\nDOC = "task-' + b"a" * 40 + b'"\n',
            ),
        )
    )
    assert "DV004" not in _ids(audit_artifact(wheel))


def test_dv005_pth_files_and_escalation() -> None:
    plain_wheel = _make_wheel(extra_entries=(_entry("demo.pth", sample=b"important_dir\n"),))
    dv005_plain = [f for f in audit_artifact(plain_wheel) if f.rule_id == "DV005"]
    assert len(dv005_plain) == 1
    assert dv005_plain[0].severity is Severity.HIGH

    exec_wheel = _make_wheel(
        extra_entries=(_entry("evil.pth", sample=b"import os; exec('print(1)')\n"),)
    )
    dv005_exec = [f for f in audit_artifact(exec_wheel) if f.rule_id == "DV005"]
    assert len(dv005_exec) == 1
    assert dv005_exec[0].severity is Severity.CRITICAL

    eval_wheel = _make_wheel(extra_entries=(_entry("eval.pth", sample=b"eval('1+1')\n"),))
    assert audit_artifact(eval_wheel)[0].severity is Severity.CRITICAL

    allowed_policy = PolicyConfig(allow_pth=True)
    assert "DV005" not in _ids(audit_artifact(exec_wheel, allowed_policy))


def test_dv006_compression_bomb_threshold() -> None:
    # At exact 65536 bytes -> not flagged; ratio exactly 200.0 -> not flagged.
    clean = _make_wheel(
        extra_entries=(
            _entry("demo_pkg/edge1.bin", compressed_size=10, uncompressed_size=65536),
            _entry("demo_pkg/edge2.bin", compressed_size=500, uncompressed_size=100_000),
        )
    )
    assert "DV006" not in _ids(audit_artifact(clean))

    bomb = _make_wheel(
        extra_entries=(_entry("demo_pkg/bomb.bin", compressed_size=0, uncompressed_size=65537),)
    )
    dv006 = [f for f in audit_artifact(bomb) if f.rule_id == "DV006"]
    assert len(dv006) == 1
    assert dv006[0].severity is Severity.HIGH


def test_dv007_missing_dist_info_and_required_files() -> None:
    no_di = _make_wheel(
        dist_info_dir=None,
        entries=(_entry("demo_pkg/__init__.py"),),
    )
    dv007_no_di = [f for f in audit_artifact(no_di) if f.rule_id == "DV007"]
    assert len(dv007_no_di) == 1
    assert dv007_no_di[0].severity is Severity.HIGH

    missing_both = _make_wheel(
        entries=(
            _entry("demo_pkg/__init__.py"),
            _entry("demo_pkg-1.0.0.dist-info/LICENSE"),
        )
    )
    dv007_missing = [f for f in audit_artifact(missing_both) if f.rule_id == "DV007"]
    assert {f.location for f in dv007_missing} == {
        "demo_pkg-1.0.0.dist-info/METADATA",
        "demo_pkg-1.0.0.dist-info/WHEEL",
    }


def test_dv008_record_issues() -> None:
    wheel = _make_wheel(
        record_issues=("Hash mismatch for demo_pkg/__init__.py", "Unlisted file: demo_pkg/x.py")
    )
    dv008 = [f for f in audit_artifact(wheel) if f.rule_id == "DV008"]
    assert len(dv008) == 2
    assert all(f.severity is Severity.HIGH for f in dv008)
    assert all(f.location == "demo_pkg-1.0.0.dist-info/RECORD" for f in dv008)


def test_dv009_duplicate_and_case_collisions() -> None:
    wheel = _make_wheel(
        extra_entries=(
            _entry("demo_pkg/mod.py"),
            _entry("demo_pkg/mod.py"),
            _entry("demo_pkg/Mod.py"),
        )
    )
    dv009 = [f for f in audit_artifact(wheel) if f.rule_id == "DV009"]
    assert len(dv009) == 2
    assert {f.details["collision_type"] for f in dv009} == {"exact", "case"}


def test_dv010_junk_and_cache_files() -> None:
    wheel = _make_wheel(
        extra_entries=(
            _entry("demo_pkg/__pycache__/", is_dir=True),
            _entry("demo_pkg/__pycache__/mod.cpython-311.pyc"),
            _entry("demo_pkg/.pytest_cache/", is_dir=True),
            _entry("demo_pkg/.mypy_cache/state"),
            _entry("demo_pkg/.ruff_cache/state"),
            _entry("demo_pkg/.coverage"),
            _entry("demo_pkg/.DS_Store"),
            _entry("demo_pkg/Thumbs.db"),
            _entry("demo_pkg/mod.pyo"),
            _entry("demo_pkg/a.orig"),
            _entry("demo_pkg/a.rej"),
            _entry("demo_pkg/.a.swp"),
            _entry("demo_pkg/.a.swo"),
        )
    )
    dv010 = [f for f in audit_artifact(wheel) if f.rule_id == "DV010"]
    # Non-empty __pycache__/ dir is suppressed in favor of its child file; empty .pytest_cache/ is flagged.
    assert len(dv010) == 12
    assert all(f.severity is Severity.MEDIUM for f in dv010)


def test_dv011_vcs_and_ci_metadata_wheel_vs_sdist() -> None:
    wheel = _make_wheel(
        extra_entries=(
            _entry(".git/HEAD"),
            _entry(".hg/store"),
            _entry(".svn/entries"),
            _entry(".gitignore"),
            _entry(".gitattributes"),
            _entry(".github/workflows/ci.yml"),
        )
    )
    assert len([f for f in audit_artifact(wheel) if f.rule_id == "DV011"]) == 6

    sdist = _make_sdist(
        extra_entries=(
            _entry("demo_pkg-1.0.0/.gitignore"),
            _entry("demo_pkg-1.0.0/.gitattributes"),
            _entry("demo_pkg-1.0.0/.github/workflows/ci.yml"),
            _entry("demo_pkg-1.0.0/.git/config"),
        )
    )
    dv011_sdist = [f for f in audit_artifact(sdist) if f.rule_id == "DV011"]
    assert [f.location for f in dv011_sdist] == ["demo_pkg-1.0.0/.git/config"]


def test_dv012_wheel_tests_and_benchmarks() -> None:
    wheel = _make_wheel(
        extra_entries=(
            _entry("tests/test_a.py"),
            _entry("tests/test_b.py"),
            _entry("test/helper.py"),
            _entry("testing/utils.py"),
            _entry("benchmarks/bench.py"),
            _entry("conftest.py"),
            _entry("test_root.py"),
            # Nested tests/ inside package must not trigger DV012.
            _entry("demo_pkg/tests/test_inner.py"),
        )
    )
    dv012 = [f for f in audit_artifact(wheel) if f.rule_id == "DV012"]
    assert {f.location for f in dv012} == {
        "tests/",
        "test/",
        "testing/",
        "benchmarks/",
        "conftest.py",
        "test_root.py",
    }

    sdist = _make_sdist(extra_entries=(_entry("demo_pkg-1.0.0/tests/test_a.py"),))
    assert "DV012" not in _ids(audit_artifact(sdist))


def test_dv013_missing_name_or_version() -> None:
    meta = dict(_CLEAN_METADATA)
    meta.pop("name")
    meta["version"] = ("   ",)
    dv013 = [f for f in audit_artifact(_make_wheel(metadata=meta)) if f.rule_id == "DV013"]
    assert {f.details["field"] for f in dv013} == {"Name", "Version"}
    assert all(f.severity is Severity.HIGH for f in dv013)


def test_dv014_missing_requires_python() -> None:
    meta = dict(_CLEAN_METADATA)
    meta.pop("requires-python")
    wheel = _make_wheel(metadata=meta)
    assert "DV014" in _ids(audit_artifact(wheel))
    assert "DV014" not in _ids(audit_artifact(wheel, PolicyConfig(require_requires_python=False)))


def test_dv015_missing_license_file() -> None:
    no_lic_wheel = _make_wheel(
        entries=(
            _entry("demo_pkg/__init__.py"),
            _entry("demo_pkg/LICENSE"),  # not inside .dist-info
            _entry("demo_pkg-1.0.0.dist-info/METADATA"),
            _entry("demo_pkg-1.0.0.dist-info/WHEEL"),
        )
    )
    assert "DV015" in _ids(audit_artifact(no_lic_wheel))
    assert "DV015" not in _ids(
        audit_artifact(no_lic_wheel, PolicyConfig(require_license_file=False))
    )

    pep639_wheel = _make_wheel(
        entries=(
            _entry("demo_pkg/__init__.py"),
            _entry("demo_pkg-1.0.0.dist-info/METADATA"),
            _entry("demo_pkg-1.0.0.dist-info/WHEEL"),
            _entry("demo_pkg-1.0.0.dist-info/licenses/MIT.txt"),
        )
    )
    assert "DV015" not in _ids(audit_artifact(pep639_wheel))

    copying_sdist = _make_sdist(
        entries=(
            _entry("demo_pkg-1.0.0/pyproject.toml"),
            _entry("demo_pkg-1.0.0/PKG-INFO"),
            _entry("demo_pkg-1.0.0/COPYING"),
            _entry("demo_pkg-1.0.0/README.md"),
        )
    )
    assert "DV015" not in _ids(audit_artifact(copying_sdist))

    notice_sdist = _make_sdist(
        entries=(
            _entry("demo_pkg-1.0.0/pyproject.toml"),
            _entry("demo_pkg-1.0.0/PKG-INFO"),
            _entry("demo_pkg-1.0.0/LICENCE.md"),
            _entry("demo_pkg-1.0.0/README.md"),
        )
    )
    assert "DV015" not in _ids(audit_artifact(notice_sdist))


def test_dv016_missing_readme_or_description() -> None:
    meta_no_desc = dict(_CLEAN_METADATA)
    meta_no_desc.pop("description")

    wheel = _make_wheel(metadata=meta_no_desc)
    assert "DV016" in _ids(audit_artifact(wheel))
    assert "DV016" not in _ids(audit_artifact(wheel, PolicyConfig(require_readme=False)))

    # sdist with root README.md passes even without description metadata
    sdist_with_readme = _make_sdist(metadata=meta_no_desc)
    assert "DV016" not in _ids(audit_artifact(sdist_with_readme))

    # sdist without root README* and without description fails
    sdist_missing_both = _make_sdist(
        metadata=meta_no_desc,
        entries=(
            _entry("demo_pkg-1.0.0/pyproject.toml"),
            _entry("demo_pkg-1.0.0/PKG-INFO"),
            _entry("demo_pkg-1.0.0/LICENSE"),
        ),
    )
    assert "DV016" in _ids(audit_artifact(sdist_missing_both))


def test_dv017_recommended_metadata_fields() -> None:
    minimal_meta = {
        "name": ("demo-pkg",),
        "version": ("1.0.0",),
        "requires-python": (">=3.11",),
        "description": ("Some docs",),
    }
    dv017 = [f for f in audit_artifact(_make_wheel(metadata=minimal_meta)) if f.rule_id == "DV017"]
    assert {f.details["field"] for f in dv017} == {"Summary", "License", "Project-URL"}

    alt_meta = {
        **minimal_meta,
        "summary": ("A summary",),
        "classifier": ("License :: OSI Approved :: Apache Software License",),
        "home-page": ("https://example.com",),
    }
    assert "DV017" not in _ids(audit_artifact(_make_wheel(metadata=alt_meta)))

    expr_meta = {
        **minimal_meta,
        "summary": ("A summary",),
        "license-expression": ("MIT",),
        "project-url": ("Source, https://example.com/src",),
    }
    assert "DV017" not in _ids(audit_artifact(_make_wheel(metadata=expr_meta)))


def test_dv018_and_dv019_size_and_count_limits() -> None:
    policy = PolicyConfig(max_file_bytes=500, max_total_bytes=1000, max_entries=5)
    wheel = _make_wheel(
        extra_entries=(
            _entry("demo_pkg/big.bin", uncompressed_size=600, compressed_size=600),
            _entry("demo_pkg/extra.py", uncompressed_size=100, compressed_size=100),
        )
    )
    findings = audit_artifact(wheel, policy)
    assert [f.location for f in findings if f.rule_id == "DV018"] == ["demo_pkg/big.bin"]
    dv019 = [f for f in findings if f.rule_id == "DV019"]
    assert len(dv019) == 2


def test_dv020_native_binaries() -> None:
    wheel = _make_wheel(extra_entries=(_entry("demo_pkg/_fast.cpython-311.so"),))
    dv020_default = [f for f in audit_artifact(wheel) if f.rule_id == "DV020"]
    assert len(dv020_default) == 1
    assert dv020_default[0].severity is Severity.INFO

    dv020_strict = [
        f
        for f in audit_artifact(wheel, PolicyConfig(allow_native_extensions=False))
        if f.rule_id == "DV020"
    ]
    assert len(dv020_strict) == 1
    assert dv020_strict[0].severity is Severity.HIGH


def test_dv021_generic_top_level_packages() -> None:
    wheel = _make_wheel(
        extra_entries=(
            _entry("utils/helpers.py"),
            _entry("config.py"),
            _entry("common/base.py"),
            _entry("data/table.txt"),
            _entry("data.txt"),  # non-.py file is not a shadowing module
        )
    )
    dv021 = [f for f in audit_artifact(wheel) if f.rule_id == "DV021"]
    assert {f.details["package"] for f in dv021} == {"utils", "config", "common", "data"}

    # Allowlisted package and normalized distribution name are exempt.
    meta_data = dict(_CLEAN_METADATA)
    meta_data["name"] = ("common",)
    wheel_exempt = _make_wheel(
        metadata=meta_data,
        extra_entries=(
            _entry("utils/helpers.py"),
            _entry("common/base.py"),
        ),
    )
    dv021_exempt = [
        f
        for f in audit_artifact(
            wheel_exempt, PolicyConfig(allow_top_level_packages=frozenset({"utils"}))
        )
        if f.rule_id == "DV021"
    ]
    assert dv021_exempt == []


def test_dv022_posix_permissions() -> None:
    wheel = _make_wheel(
        extra_entries=(
            _entry("demo_pkg/writable.py", mode=0o666),
            _entry("demo_pkg/suid_bin", mode=0o4755),
            _entry("demo_pkg/sgid_bin", mode=0o2755),
            _entry("demo_pkg/ok_exec", mode=0o755),
        )
    )
    dv022 = {f.location: f for f in audit_artifact(wheel) if f.rule_id == "DV022"}
    assert set(dv022) == {"demo_pkg/writable.py", "demo_pkg/suid_bin", "demo_pkg/sgid_bin"}
    assert dv022["demo_pkg/writable.py"].severity is Severity.LOW
    assert dv022["demo_pkg/suid_bin"].severity is Severity.HIGH
    assert dv022["demo_pkg/sgid_bin"].severity is Severity.HIGH


@pytest.mark.parametrize("bad_version", ["0.0.0", "0.0.0.dev0", "not-a-version", "1.0.0-SNAPSHOT"])
def test_dv023_bad_and_placeholder_versions(bad_version: str) -> None:
    meta = dict(_CLEAN_METADATA)
    meta["version"] = (bad_version,)
    dv023 = [f for f in audit_artifact(_make_wheel(metadata=meta)) if f.rule_id == "DV023"]
    assert len(dv023) == 1
    assert dv023[0].severity is Severity.MEDIUM


@pytest.mark.parametrize(
    "good_version", ["0.1.0", "0.0.1", "1.2.3", "2.0.0a1", "1!1.0.0.post1+abc"]
)
def test_dv023_accepts_valid_pep440_versions(good_version: str) -> None:
    meta = dict(_CLEAN_METADATA)
    meta["version"] = (good_version,)
    assert "DV023" not in _ids(audit_artifact(_make_wheel(metadata=meta)))


def test_dv023_wheel_missing_tag_header() -> None:
    wheel = _make_wheel(wheel_tags=())
    dv023 = [f for f in audit_artifact(wheel) if f.rule_id == "DV023"]
    assert len(dv023) == 1
    assert dv023[0].location == "demo_pkg-1.0.0.dist-info/WHEEL"


def test_dv024_sdist_layout_and_manifest() -> None:
    multi_root = _make_sdist(
        sdist_root=None,
        entries=(
            _entry("demo_pkg-1.0.0/PKG-INFO"),
            _entry("demo_pkg-1.0.0/pyproject.toml"),
            _entry("other/extra.txt"),
        ),
    )
    dv024_multi = [f for f in audit_artifact(multi_root) if f.rule_id == "DV024"]
    assert {f.details["issue"] for f in dv024_multi} == {
        "non_single_root",
        "missing_pkg_info",
        "missing_build_manifest",
    }

    missing_manifest = _make_sdist(
        entries=(
            _entry("demo_pkg-1.0.0/PKG-INFO"),
            _entry("demo_pkg-1.0.0/LICENSE"),
            _entry("demo_pkg-1.0.0/README.md"),
        )
    )
    dv024_man = [f for f in audit_artifact(missing_manifest) if f.rule_id == "DV024"]
    assert [f.details["issue"] for f in dv024_man] == ["missing_build_manifest"]

    setup_py_ok = _make_sdist(
        entries=(
            _entry("demo_pkg-1.0.0/PKG-INFO"),
            _entry("demo_pkg-1.0.0/setup.py"),
            _entry("demo_pkg-1.0.0/LICENSE"),
            _entry("demo_pkg-1.0.0/README.md"),
        )
    )
    assert "DV024" not in _ids(audit_artifact(setup_py_ok))


def test_dv025_parse_warnings_and_control_chars() -> None:
    wheel = _make_wheel(
        parse_warnings=("Truncated ZIP comment",),
        extra_entries=(_entry("demo_pkg/weird\nname.py"),),
    )
    dv025 = [f for f in audit_artifact(wheel) if f.rule_id == "DV025"]
    assert {f.details["source"] for f in dv025} == {"parse_warning", "control_character"}
    assert all(f.severity is Severity.MEDIUM for f in dv025)


def test_policy_ignore_rules_paths_and_severity_overrides() -> None:
    wheel = _make_wheel(
        extra_entries=(
            _entry("demo_pkg/.env"),
            _entry("demo_pkg/vendor/test.pem"),
            _entry("demo_pkg/ext.so"),
            _entry("demo_pkg/evil.pth", sample=b"import os\n"),
        )
    )
    policy = PolicyConfig(
        ignore_rules=frozenset({"dv020"}),
        ignore_paths=("demo_pkg/vendor/*.pem",),
        severity_overrides={"DV005": Severity.LOW, "DV003": Severity.MEDIUM},
    )
    findings = audit_artifact(wheel, policy)
    assert "DV020" not in _ids(findings)
    assert [f.location for f in findings if f.rule_id == "DV003"] == ["demo_pkg/.env"]
    assert [f.severity for f in findings if f.rule_id == "DV003"] == [Severity.MEDIUM]
    assert [f.severity for f in findings if f.rule_id == "DV005"] == [Severity.LOW]

    # fnmatchcase is case-sensitive.
    case_policy = PolicyConfig(ignore_paths=("DEMO_PKG/VENDOR/*.pem",))
    case_findings = audit_artifact(wheel, case_policy)
    assert "demo_pkg/vendor/test.pem" in [f.location for f in case_findings if f.rule_id == "DV003"]


def test_audit_artifacts_deterministic_sorting_and_report() -> None:
    w_b = _make_wheel(
        path=Path("dist/b.whl"),
        extra_entries=(
            _entry("b.pth", sample=b"x\n"),
            _entry("a.pth", sample=b"y\n"),
            _entry("demo_pkg/.env"),
        ),
    )
    w_a = _make_wheel(
        path=Path("dist/a.whl"),
        extra_entries=(
            _entry("demo_pkg/mod.so"),
            _entry("demo_pkg/.env.prod"),
            _entry("demo_pkg/.env"),
        ),
    )
    report = audit_artifacts([w_b, w_a], PolicyConfig(fail_on=Severity.HIGH))
    assert report.passed is False
    keys = [(-f.severity.rank, f.artifact, f.rule_id, f.location or "") for f in report.findings]
    assert keys == sorted(keys)
    counts = report.counts_by_severity()
    assert counts["critical"] == 3
    assert counts["high"] == 2
    assert counts["info"] == 1
