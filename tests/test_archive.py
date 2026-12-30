"""Unit tests for distvet.archive."""

from __future__ import annotations

import base64
import hashlib
import io
import stat
import tarfile
import zipfile
from pathlib import Path

import pytest

from distvet.archive import (
    SAMPLE_BYTES,
    ArchiveError,
    detect_kind,
    discover_artifacts,
    load_artifact,
)
from distvet.models import ArtifactKind
from tests.helpers import DEFAULT_METADATA, DEFAULT_WHEEL, build_sdist, build_wheel


def _b64url(alg: str, data: bytes) -> str:
    digest = hashlib.new(alg, data).digest()
    return f"{alg}=" + base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_detect_kind_supported_and_unsupported() -> None:
    assert detect_kind(Path("pkg-1.0.0-py3-none-any.whl")) is ArtifactKind.WHEEL
    assert detect_kind(Path("PKG-1.0.0.WHL")) is ArtifactKind.WHEEL
    assert detect_kind(Path("pkg-1.0.0.tar.gz")) is ArtifactKind.SDIST
    assert detect_kind(Path("pkg-1.0.0.TAR.GZ")) is ArtifactKind.SDIST
    assert detect_kind(Path("pkg-1.0.0.tgz")) is ArtifactKind.SDIST
    assert detect_kind(Path("pkg-1.0.0.TGZ")) is ArtifactKind.SDIST

    for bad in ("pkg.zip", "pkg.tar", "pkg.egg", "README.md", "noext"):
        with pytest.raises(ArchiveError):
            detect_kind(Path(bad))


def test_discover_artifacts_files_dirs_dedup_and_errors(tmp_path: Path) -> None:
    whl_b = build_wheel(tmp_path, "b_pkg-1.0.0-py3-none-any.whl")
    whl_a = build_wheel(tmp_path, "a_pkg-1.0.0-py3-none-any.whl")
    sdist_c = build_sdist(tmp_path, "c_pkg-1.0.0.tar.gz")
    sdist_d = build_sdist(tmp_path, "d_pkg-1.0.0.tgz")
    (tmp_path / "notes.txt").write_text("ignore me\n", encoding="utf-8")

    # Nested artifacts in subdirectories must not be picked up.
    nested = tmp_path / "sub"
    nested.mkdir()
    build_wheel(nested, "nested-1.0.0-py3-none-any.whl")

    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()

    found = discover_artifacts([tmp_path, empty_dir, whl_a, whl_b])
    assert found == [whl_a, whl_b, sdist_c, sdist_d]

    assert discover_artifacts([empty_dir]) == []

    with pytest.raises(ArchiveError, match="does not exist"):
        discover_artifacts([tmp_path / "missing.whl"])

    with pytest.raises(ArchiveError, match="Unsupported artifact format"):
        discover_artifacts([tmp_path / "notes.txt"])


def test_load_valid_wheel(tmp_path: Path) -> None:
    wheel_cfg = (
        "Wheel-Version: 1.0\n"
        "Generator: test\n"
        "Root-Is-Purelib: true\n"
        "Tag: py3-none-any\n"
        "Tag: py311-none-any\n"
    )
    large_content = b"x" * (SAMPLE_BYTES + 100)
    whl = build_wheel(
        tmp_path,
        files={
            "demo_pkg/__init__.py": "VALUE = 1\n",
            "demo_pkg/bin_tool": "#!/bin/sh\necho hi\n",
            "demo_pkg/large.bin": large_content,
        },
        wheel_file=wheel_cfg,
        entry_modes={"demo_pkg/bin_tool": 0o755},
    )

    info = load_artifact(whl)
    assert info.kind is ArtifactKind.WHEEL
    assert info.path == whl
    assert info.file_size == whl.stat().st_size
    assert info.sha256 == _file_sha256(whl)
    assert info.dist_info_dir == "demo_pkg-1.0.0.dist-info"
    assert info.name == "demo-pkg"
    assert info.version == "1.0.0"
    assert info.metadata_all("classifier") == (
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3.11",
    )
    assert (
        info.metadata_first("description") == "# Demo Package\n\nClean readme content for testing."
    )
    assert info.wheel_tags == ("py3-none-any", "py311-none-any")
    assert info.wheel_root_is_purelib is True
    assert info.record_entries is not None
    assert info.record_issues == ()
    assert info.parse_warnings == ()

    by_path = {e.path: e for e in info.entries}
    assert by_path["demo_pkg/bin_tool"].mode == 0o755
    assert by_path["demo_pkg/__init__.py"].mode == 0o644
    assert by_path["demo_pkg/__init__.py"].content_truncated is False
    assert by_path["demo_pkg/__init__.py"].sample == b"VALUE = 1\n"
    assert by_path["demo_pkg/__init__.py"].sha256 == hashlib.sha256(b"VALUE = 1\n").hexdigest()

    large_entry = by_path["demo_pkg/large.bin"]
    assert large_entry.uncompressed_size == len(large_content)
    assert len(large_entry.sample) == SAMPLE_BYTES
    assert large_entry.content_truncated is True
    assert large_entry.sha256 == hashlib.sha256(large_content).hexdigest()


def test_load_wheel_purelib_false_and_large_metadata_and_zero_attr(tmp_path: Path) -> None:
    long_readme = "A" * (SAMPLE_BYTES + 2000) + "\nEND_MARKER"
    metadata = DEFAULT_METADATA + "\n" + long_readme + "\n"
    wheel_cfg = "Wheel-Version: 1.0\nRoot-Is-Purelib: false\nTag: cp311-cp311-linux_x86_64\n"

    whl_path = tmp_path / "ext_pkg-1.0.0-cp311-cp311-linux_x86_64.whl"
    dist_info = "ext_pkg-1.0.0.dist-info"
    members = {
        "ext_pkg/__init__.py": b"",
        f"{dist_info}/METADATA": metadata.encode("utf-8"),
        f"{dist_info}/WHEEL": wheel_cfg.encode("utf-8"),
    }
    rows = [
        f"{name},{_b64url('sha256', data)},{len(data)}" for name, data in sorted(members.items())
    ]
    rows.append(f"{dist_info}/RECORD,,")
    members[f"{dist_info}/RECORD"] = ("\n".join(rows) + "\n").encode("utf-8")

    with zipfile.ZipFile(whl_path, "w") as zf:
        zf.writestr(zipfile.ZipInfo("ext_pkg/"), b"")
        for name, data in sorted(members.items()):
            zi = zipfile.ZipInfo(name)
            # Low DOS archive bit prevents ZipFile.writestr from injecting 0o600 << 16.
            zi.external_attr = 0x20
            zf.writestr(zi, data)

    info = load_artifact(whl_path)
    assert info.wheel_root_is_purelib is False
    assert info.wheel_tags == ("cp311-cp311-linux_x86_64",)
    assert info.record_issues == ()
    assert info.parse_warnings == ()
    desc = info.metadata_first("description")
    assert desc is not None
    assert desc.endswith("END_MARKER")

    by_path = {e.path: e for e in info.entries}
    assert by_path["ext_pkg/"].is_dir is True
    assert by_path["ext_pkg/__init__.py"].mode is None
    assert by_path["ext_pkg/__init__.py"].is_symlink is False
    assert by_path[f"{dist_info}/METADATA"].content_truncated is True


def test_wheel_record_missing(tmp_path: Path) -> None:
    whl_path = tmp_path / "norec-1.0.0-py3-none-any.whl"
    with zipfile.ZipFile(whl_path, "w") as zf:
        zf.writestr("norec/__init__.py", "x = 1\n")
        zf.writestr("norec-1.0.0.dist-info/METADATA", DEFAULT_METADATA)
        zf.writestr("norec-1.0.0.dist-info/WHEEL", DEFAULT_WHEEL)

    info = load_artifact(whl_path)
    assert info.record_entries is None
    assert any("Missing" in issue and "RECORD" in issue for issue in info.record_issues)

    no_dist_info = tmp_path / "nodist-1.0.0-py3-none-any.whl"
    with zipfile.ZipFile(no_dist_info, "w") as zf:
        zf.writestr("nodist/__init__.py", "x = 1\n")

    info2 = load_artifact(no_dist_info)
    assert info2.dist_info_dir is None
    assert info2.record_entries is None
    assert any(".dist-info" in issue for issue in info2.record_issues)


def test_wheel_record_tampered_hash_unlisted_missing_and_wrong_size(tmp_path: Path) -> None:
    whl = build_wheel(
        tmp_path,
        "bad_rec-1.0.0-py3-none-any.whl",
        files={
            "demo_pkg/__init__.py": "ok = True\n",
            "demo_pkg/tampered.py": "evil = True\n",
            "demo_pkg/unlisted.py": "hidden = True\n",
        },
        tamper_record_hash={"demo_pkg/tampered.py"},
        omit_from_record={"demo_pkg/unlisted.py"},
        extra_record_lines=[
            f"demo_pkg/ghost.py,{_b64url('sha256', b'ghost')},5",
        ],
    )
    info = load_artifact(whl)
    issues_text = "\n".join(info.record_issues)
    assert "Hash mismatch (sha256) for 'demo_pkg/tampered.py'" in issues_text
    assert "Archive file not listed in RECORD: 'demo_pkg/unlisted.py'" in issues_text
    assert "RECORD lists missing file: 'demo_pkg/ghost.py'" in issues_text

    # Wrong size check.
    init_data = b"hello world\n"
    dist_info = "demo_pkg-1.0.0.dist-info"
    lic_data = b"MIT License\n"
    bad_size_record = (
        "\n".join(
            [
                f"demo_pkg/__init__.py,{_b64url('sha256', init_data)},999",
                f"{dist_info}/METADATA,{_b64url('sha256', DEFAULT_METADATA.encode())},{len(DEFAULT_METADATA.encode())}",
                f"{dist_info}/WHEEL,{_b64url('sha256', DEFAULT_WHEEL.encode())},{len(DEFAULT_WHEEL.encode())}",
                f"{dist_info}/LICENSE,{_b64url('sha256', lic_data)},{len(lic_data)}",
                f"{dist_info}/RECORD,,",
            ]
        )
        + "\n"
    )
    whl_size = build_wheel(
        tmp_path,
        "bad_size-1.0.0-py3-none-any.whl",
        files={"demo_pkg/__init__.py": init_data},
        record_override=bad_size_record,
    )
    size_info = load_artifact(whl_size)
    assert any("Size mismatch for 'demo_pkg/__init__.py'" in i for i in size_info.record_issues)


def test_wheel_record_alternate_and_weak_hashes(tmp_path: Path) -> None:
    dist_info = "demo_pkg-1.0.0.dist-info"
    files_bytes = {
        "demo_pkg/a_md5.py": b"md5-content",
        "demo_pkg/b_sha1.py": b"sha1-content",
        "demo_pkg/c_sha384.py": b"sha384-content",
        "demo_pkg/d_sha512.py": b"sha512-content",
        "demo_pkg/e_blake2b.py": b"blake2b-content",
        "demo_pkg/f_unknown.py": b"unknown-content",
        f"{dist_info}/METADATA": DEFAULT_METADATA.encode("utf-8"),
        f"{dist_info}/WHEEL": DEFAULT_WHEEL.encode("utf-8"),
        f"{dist_info}/LICENSE": b"MIT License\n",
    }
    rows = [
        f"demo_pkg/a_md5.py,{_b64url('md5', files_bytes['demo_pkg/a_md5.py'])},{len(files_bytes['demo_pkg/a_md5.py'])}",
        f"demo_pkg/b_sha1.py,{_b64url('sha1', b'wrong')},{len(files_bytes['demo_pkg/b_sha1.py'])}",
        f"demo_pkg/c_sha384.py,{_b64url('sha384', files_bytes['demo_pkg/c_sha384.py'])},{len(files_bytes['demo_pkg/c_sha384.py'])}",
        f"demo_pkg/d_sha512.py,{_b64url('sha512', files_bytes['demo_pkg/d_sha512.py'])},{len(files_bytes['demo_pkg/d_sha512.py'])}",
        f"demo_pkg/e_blake2b.py,{_b64url('blake2b', files_bytes['demo_pkg/e_blake2b.py'])},{len(files_bytes['demo_pkg/e_blake2b.py'])}",
        f"demo_pkg/f_unknown.py,madeup=abcd,{len(files_bytes['demo_pkg/f_unknown.py'])}",
        f"{dist_info}/METADATA,{_b64url('sha256', files_bytes[f'{dist_info}/METADATA'])},{len(files_bytes[f'{dist_info}/METADATA'])}",
        f"{dist_info}/WHEEL,{_b64url('sha256', files_bytes[f'{dist_info}/WHEEL'])},{len(files_bytes[f'{dist_info}/WHEEL'])}",
        f"{dist_info}/LICENSE,{_b64url('sha256', files_bytes[f'{dist_info}/LICENSE'])},{len(files_bytes[f'{dist_info}/LICENSE'])}",
        f"{dist_info}/RECORD,,",
    ]
    whl = build_wheel(
        tmp_path,
        "hashes-1.0.0-py3-none-any.whl",
        files={k: v for k, v in files_bytes.items() if k.startswith("demo_pkg/")},
        record_override="\n".join(rows) + "\n",
    )
    info = load_artifact(whl)
    issues = "\n".join(info.record_issues)
    assert "Weak hash algorithm 'md5'" in issues
    assert "Hash mismatch (md5)" not in issues
    assert "Weak hash algorithm 'sha1'" in issues
    assert "Hash mismatch (sha1) for 'demo_pkg/b_sha1.py'" in issues
    assert "c_sha384.py" not in issues
    assert "d_sha512.py" not in issues
    assert "e_blake2b.py" not in issues
    assert "Unsupported hash algorithm 'madeup'" in issues


def test_wheel_record_malformed_missing_fields_and_duplicates(tmp_path: Path) -> None:
    dist_info = "demo_pkg-1.0.0.dist-info"
    meta_b = DEFAULT_METADATA.encode("utf-8")
    wheel_b = DEFAULT_WHEEL.encode("utf-8")
    lic_b = b"MIT License\n"
    init_b = b"a = 1\n"

    record = (
        "\n".join(
            [
                "only_one_column",
                ",,",
                f"demo_pkg/__init__.py,{_b64url('sha256', init_b)},{len(init_b)}",
                f"demo_pkg/__init__.py,{_b64url('sha256', init_b)},{len(init_b)}",
                f"{dist_info}/METADATA,,",
                f"{dist_info}/WHEEL,notahash,notanint",
                f"{dist_info}/LICENSE,{_b64url('sha256', lic_b)},-5",
                f"{dist_info}/RECORD,,",
            ]
        )
        + "\n"
    )
    whl_path = tmp_path / "dups-1.0.0-py3-none-any.whl"
    with zipfile.ZipFile(whl_path, "w") as zf:
        zf.writestr("demo_pkg/__init__.py", init_b)
        with pytest.warns(UserWarning, match="Duplicate name"):
            zf.writestr("demo_pkg/__init__.py", init_b)
        zf.writestr(f"{dist_info}/METADATA", meta_b)
        zf.writestr(f"{dist_info}/WHEEL", wheel_b)
        zf.writestr(f"{dist_info}/LICENSE", lic_b)
        zf.writestr(f"{dist_info}/RECORD", record.encode("utf-8"))

    info = load_artifact(whl_path)
    issues = "\n".join(info.record_issues)
    assert "expected 3 fields, got 1" in issues
    assert "empty path" in issues
    assert "Duplicate RECORD row for 'demo_pkg/__init__.py'" in issues
    assert f"Missing hash in RECORD for '{dist_info}/METADATA'" in issues
    assert f"Missing size in RECORD for '{dist_info}/METADATA'" in issues
    assert f"Malformed RECORD hash for '{dist_info}/WHEEL'" in issues
    assert f"Malformed RECORD size for '{dist_info}/WHEEL'" in issues
    assert f"Malformed RECORD size for '{dist_info}/LICENSE'" in issues
    assert "Duplicate archive entry in wheel: 'demo_pkg/__init__.py' (2 occurrences)" in issues


def test_wheel_symlinks_special_and_warnings(tmp_path: Path) -> None:
    whl_path = tmp_path / "special-1.0.0-py3-none-any.whl"
    with zipfile.ZipFile(whl_path, "w") as zf:
        sym = zipfile.ZipInfo("demo_pkg/link")
        sym.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(sym, b"../../etc/passwd")

        fifo = zipfile.ZipInfo("demo_pkg/pipe")
        fifo.external_attr = (stat.S_IFIFO | 0o644) << 16
        zf.writestr(fifo, b"")

        zf.writestr("alpha-1.0.0.dist-info/METADATA", b"\xff\xfeName: bad\n")
        zf.writestr(
            "alpha-1.0.0.dist-info/WHEEL",
            b"Wheel-Version: 1.0\nRoot-Is-Purelib: maybe\nTag: py3-none-any\n\nstray body\n",
        )
        zf.writestr("alpha-1.0.0.dist-info/RECORD", b"\xff\xfe")
        zf.writestr("beta-1.0.0.dist-info/METADATA", DEFAULT_METADATA)

    info = load_artifact(whl_path)
    by_path = {e.path: e for e in info.entries}
    assert by_path["demo_pkg/link"].is_symlink is True
    assert by_path["demo_pkg/link"].link_target == "../../etc/passwd"
    assert by_path["demo_pkg/pipe"].is_special is True
    assert info.dist_info_dir == "alpha-1.0.0.dist-info"
    assert info.wheel_root_is_purelib is None
    assert info.record_entries is None

    warnings = "\n".join(info.parse_warnings)
    assert "Multiple .dist-info directories" in warnings
    assert "not valid UTF-8" in warnings
    assert "invalid Root-Is-Purelib value" in warnings
    assert "unexpected body content" in warnings

    malformed_wheel = tmp_path / "badwhl-1.0.0-py3-none-any.whl"
    with zipfile.ZipFile(malformed_wheel, "w") as zf:
        zf.writestr("badwhl-1.0.0.dist-info/WHEEL", b"just garbage text")
    info2 = load_artifact(malformed_wheel)
    assert any("Malformed WHEEL file" in w for w in info2.parse_warnings)


def test_load_valid_sdist_and_links_and_specials(tmp_path: Path) -> None:
    sdist = build_sdist(
        tmp_path,
        "demo_pkg-1.0.0.tgz",
        symlinks={"demo_pkg-1.0.0/evil_sym": "/etc/passwd"},
        hardlinks={"demo_pkg-1.0.0/evil_hard": "demo_pkg-1.0.0/README.md"},
        special_entries={"demo_pkg-1.0.0/evil_fifo": b""},
        entry_modes={"demo_pkg-1.0.0/src/demo_pkg/__init__.py": 0o750},
    )

    info = load_artifact(sdist)
    assert info.kind is ArtifactKind.SDIST
    assert info.file_size == sdist.stat().st_size
    assert info.sha256 == _file_sha256(sdist)
    assert info.sdist_root == "demo_pkg-1.0.0"
    assert info.name == "demo-pkg"
    assert info.version == "1.0.0"
    assert (
        info.metadata_first("description") == "# Demo Package\n\nClean readme content for testing."
    )
    assert info.parse_warnings == ()

    by_path = {e.path: e for e in info.entries}
    assert by_path["demo_pkg-1.0.0/src/demo_pkg/__init__.py"].mode == 0o750
    assert by_path["demo_pkg-1.0.0/evil_sym"].is_symlink is True
    assert by_path["demo_pkg-1.0.0/evil_sym"].link_target == "/etc/passwd"
    assert by_path["demo_pkg-1.0.0/evil_hard"].is_hardlink is True
    assert by_path["demo_pkg-1.0.0/evil_hard"].link_target == "demo_pkg-1.0.0/README.md"
    assert by_path["demo_pkg-1.0.0/evil_fifo"].is_special is True


def test_sdist_root_variants_devices_and_large_pkg_info(tmp_path: Path) -> None:
    # No root dir: top-level PKG-INFO should still be parsed.
    flat = build_sdist(tmp_path, "flat-1.0.0.tar.gz", root="")
    flat_info = load_artifact(flat)
    assert flat_info.sdist_root is None
    assert flat_info.name == "demo-pkg"

    # Stray traversal path disqualifies single sdist_root.
    mixed = build_sdist(tmp_path, "mixed-1.0.0.tar.gz", raw_paths={"../escape.py": "x"})
    mixed_info = load_artifact(mixed)
    assert mixed_info.sdist_root is None

    # Leading './', chrdev, blkdev, dir entry, and PKG-INFO larger than SAMPLE_BYTES.
    sdist_path = tmp_path / "dotprefix-1.0.0.tar.gz"
    pkg_info_bytes = (DEFAULT_METADATA + "\n" + ("B" * (SAMPLE_BYTES + 500)) + "\nTAIL").encode(
        "utf-8"
    )
    with tarfile.open(sdist_path, "w:gz") as tf:
        dir_ti = tarfile.TarInfo("./dotprefix-1.0.0")
        dir_ti.type = tarfile.DIRTYPE
        dir_ti.mode = 0o755
        tf.addfile(dir_ti)

        pkg_ti = tarfile.TarInfo("./dotprefix-1.0.0/PKG-INFO")
        pkg_ti.size = len(pkg_info_bytes)
        pkg_ti.mode = 0o644
        tf.addfile(pkg_ti, io.BytesIO(pkg_info_bytes))

        chr_ti = tarfile.TarInfo("./dotprefix-1.0.0/null_dev")
        chr_ti.type = tarfile.CHRTYPE
        tf.addfile(chr_ti)

        blk_ti = tarfile.TarInfo("./dotprefix-1.0.0/blk_dev")
        blk_ti.type = tarfile.BLKTYPE
        tf.addfile(blk_ti)

    info = load_artifact(sdist_path)
    assert info.sdist_root == "dotprefix-1.0.0"
    desc = info.metadata_first("description")
    assert desc is not None
    assert desc.endswith("TAIL")
    by_path = {e.path: e for e in info.entries}
    assert by_path["./dotprefix-1.0.0"].is_dir is True
    assert by_path["./dotprefix-1.0.0/PKG-INFO"].content_truncated is True
    assert by_path["./dotprefix-1.0.0/null_dev"].is_special is True
    assert by_path["./dotprefix-1.0.0/blk_dev"].is_special is True

    # Invalid UTF-8 in PKG-INFO logs a warning.
    bad_utf8 = tmp_path / "utf8_bad-1.0.0.tar.gz"
    with tarfile.open(bad_utf8, "w:gz") as tf:
        raw = b"Name: pkg\nSummary: \xff\xfe\n"
        ti = tarfile.TarInfo("utf8_bad-1.0.0/PKG-INFO")
        ti.size = len(raw)
        tf.addfile(ti, io.BytesIO(raw))
    bad_info = load_artifact(bad_utf8)
    assert any("not valid UTF-8" in w for w in bad_info.parse_warnings)


def test_max_read_bytes_guard_wheel_and_sdist(tmp_path: Path) -> None:
    whl = build_wheel(
        tmp_path,
        "big-1.0.0-py3-none-any.whl",
        files={
            "demo_pkg/a.bin": b"A" * 1000,
            "demo_pkg/b.bin": b"B" * 1000,
            "demo_pkg/c.bin": b"C" * 1000,
        },
    )
    info = load_artifact(whl, max_read_bytes=1500)
    assert any("read limit" in w for w in info.parse_warnings)
    by_path = {e.path: e for e in info.entries}
    # Entry c.bin must have been skipped after limit was exceeded.
    assert by_path["demo_pkg/c.bin"].sha256 is None
    assert by_path["demo_pkg/c.bin"].content_truncated is True
    # Must not emit bogus hash mismatches for unread entries.
    assert not any("Hash mismatch" in issue for issue in info.record_issues)

    # Limit exceeded while reading RECORD itself.
    info_tiny = load_artifact(whl, max_read_bytes=10)
    assert info_tiny.record_entries is None
    assert any("read limit" in w for w in info_tiny.parse_warnings)
    assert any("read limit" in i for i in info_tiny.record_issues)

    # Exact boundary succeeds without warnings.
    total = sum(e.uncompressed_size for e in load_artifact(whl).file_entries)
    exact_info = load_artifact(whl, max_read_bytes=total)
    assert exact_info.parse_warnings == ()
    assert exact_info.record_issues == ()

    sdist = build_sdist(
        tmp_path,
        "big-1.0.0.tar.gz",
        files={
            "a.bin": b"A" * 1000,
            "b.bin": b"B" * 1000,
        },
    )
    sdist_info = load_artifact(sdist, max_read_bytes=500)
    assert any("read limit" in w for w in sdist_info.parse_warnings)
    s_by_path = {e.path: e for e in sdist_info.entries}
    assert s_by_path["demo_pkg-1.0.0/b.bin"].sha256 is None
    assert s_by_path["demo_pkg-1.0.0/b.bin"].content_truncated is True

    with pytest.raises(ValueError, match="non-negative"):
        load_artifact(whl, max_read_bytes=-1)


def test_corrupt_and_missing_artifacts_raise_archive_error(tmp_path: Path) -> None:
    with pytest.raises(ArchiveError):
        load_artifact(tmp_path / "does_not_exist.whl")

    with pytest.raises(ArchiveError):
        load_artifact(tmp_path / "does_not_exist.tar.gz")

    corrupt_whl = tmp_path / "corrupt-1.0.0-py3-none-any.whl"
    corrupt_whl.write_bytes(b"not a zip archive")
    with pytest.raises(ArchiveError):
        load_artifact(corrupt_whl)

    corrupt_sdist = tmp_path / "corrupt-1.0.0.tar.gz"
    corrupt_sdist.write_bytes(b"not a gzip tar archive")
    with pytest.raises(ArchiveError):
        load_artifact(corrupt_sdist)

    plain_tar = tmp_path / "plain-1.0.0.tar.gz"
    with tarfile.open(plain_tar, "w") as tf:
        ti = tarfile.TarInfo("plain-1.0.0/a.py")
        data = b"x = 1\n"
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))
    with pytest.raises(ArchiveError):
        load_artifact(plain_tar)

    # Corrupt deflate payload inside a structurally valid zip header.
    bad_deflate = tmp_path / "baddeflate-1.0.0-py3-none-any.whl"
    with zipfile.ZipFile(bad_deflate, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("demo_pkg/a.py", b"hello world " * 50)
    raw = bytearray(bad_deflate.read_bytes())
    # Flip bytes inside the compressed stream (after local file header).
    hdr_end = 30 + len("demo_pkg/a.py")
    raw[hdr_end] ^= 0xFF
    raw[hdr_end + 1] ^= 0xFF
    bad_deflate.write_bytes(bytes(raw))
    with pytest.raises(ArchiveError):
        load_artifact(bad_deflate)

    dir_whl = tmp_path / "folder.whl"
    dir_whl.mkdir()
    with pytest.raises(ArchiveError):
        load_artifact(dir_whl)
