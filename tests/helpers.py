"""Deterministic wheel and sdist builders for unit and integration tests."""

from __future__ import annotations

import base64
import hashlib
import io
import tarfile
import zipfile
from pathlib import Path

DEFAULT_METADATA = """Metadata-Version: 2.1
Name: demo-pkg
Version: 1.0.0
Summary: Example package for testing distvet
Requires-Python: >=3.11
License: MIT
Author: Demo Maintainer
Project-URL: Homepage, https://example.com/demo-pkg
Classifier: License :: OSI Approved :: MIT License
Classifier: Programming Language :: Python :: 3.11

# Demo Package

Clean readme content for testing.
"""

DEFAULT_WHEEL = """Wheel-Version: 1.0
Generator: distvet-test-helper
Root-Is-Purelib: true
Tag: py3-none-any
"""


def _record_digest(data: bytes) -> str:
    return "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode(
        "ascii"
    )


def build_wheel(
    dest_dir: Path,
    filename: str = "demo_pkg-1.0.0-py3-none-any.whl",
    *,
    files: dict[str, bytes | str] | None = None,
    metadata: str | None = DEFAULT_METADATA,
    wheel_file: str | None = DEFAULT_WHEEL,
    dist_info_dir: str = "demo_pkg-1.0.0.dist-info",
    include_license: bool = True,
    record_override: str | None = None,
    omit_from_record: set[str] | None = None,
    tamper_record_hash: set[str] | None = None,
    extra_record_lines: list[str] | None = None,
    entry_modes: dict[str, int] | None = None,
    zip_compress_type: int = zipfile.ZIP_DEFLATED,
) -> Path:
    """Create a `.whl` archive inside `dest_dir` and return its path."""
    path = dest_dir / filename
    all_files: dict[str, bytes] = {}
    default_files: dict[str, bytes | str] = {
        "demo_pkg/__init__.py": '"""Demo package."""\n__version__ = "1.0.0"\n',
        "demo_pkg/py.typed": "",
    }
    source = default_files if files is None else files
    for key, value in source.items():
        all_files[key] = value.encode("utf-8") if isinstance(value, str) else value

    if metadata is not None:
        all_files[f"{dist_info_dir}/METADATA"] = metadata.encode("utf-8")
    if wheel_file is not None:
        all_files[f"{dist_info_dir}/WHEEL"] = wheel_file.encode("utf-8")
    if include_license and not any("license" in k.lower() for k in all_files):
        all_files[f"{dist_info_dir}/LICENSE"] = b"MIT License\n"

    record_path = f"{dist_info_dir}/RECORD"
    omit = omit_from_record or set()
    tamper = tamper_record_hash or set()
    modes = entry_modes or {}

    if record_override is not None:
        all_files[record_path] = record_override.encode("utf-8")
    else:
        rows: list[str] = []
        for member_name, data in sorted(all_files.items()):
            if member_name in omit:
                continue
            digest = _record_digest(b"tampered" if member_name in tamper else data)
            rows.append(f"{member_name},{digest},{len(data)}")
        if extra_record_lines:
            rows.extend(extra_record_lines)
        rows.append(f"{record_path},,")
        all_files[record_path] = ("\n".join(rows) + "\n").encode("utf-8")

    with zipfile.ZipFile(path, "w", compression=zip_compress_type) as zf:
        for member_name, data in sorted(all_files.items()):
            info = zipfile.ZipInfo(member_name, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zip_compress_type
            mode = modes.get(member_name, 0o644)
            info.external_attr = (0o100000 | mode) << 16
            zf.writestr(info, data)
    return path


def build_sdist(
    dest_dir: Path,
    filename: str = "demo_pkg-1.0.0.tar.gz",
    *,
    root: str = "demo_pkg-1.0.0",
    files: dict[str, bytes | str] | None = None,
    pkg_info: str | None = DEFAULT_METADATA,
    include_license: bool = True,
    include_readme: bool = True,
    symlinks: dict[str, str] | None = None,
    hardlinks: dict[str, str] | None = None,
    special_entries: dict[str, bytes] | None = None,
    entry_modes: dict[str, int] | None = None,
    raw_paths: dict[str, bytes | str] | None = None,
) -> Path:
    """Create a `.tar.gz` sdist archive inside `dest_dir` and return its path."""
    path = dest_dir / filename
    all_files: dict[str, bytes] = {}
    default_files: dict[str, bytes | str] = {
        "src/demo_pkg/__init__.py": '"""Demo package."""\n__version__ = "1.0.0"\n',
        "pyproject.toml": '[project]\nname = "demo-pkg"\nversion = "1.0.0"\nrequires-python = ">=3.11"\n',
    }
    source = default_files if files is None else files
    for key, value in source.items():
        full = f"{root}/{key}" if root else key
        all_files[full] = value.encode("utf-8") if isinstance(value, str) else value

    if pkg_info is not None:
        all_files[f"{root}/PKG-INFO" if root else "PKG-INFO"] = pkg_info.encode("utf-8")
    if include_license and not any("license" in k.lower() for k in all_files):
        all_files[f"{root}/LICENSE" if root else "LICENSE"] = b"MIT License\n"
    if include_readme and not any("readme" in k.lower() for k in all_files):
        all_files[f"{root}/README.md" if root else "README.md"] = b"# Demo Package\n"
    if raw_paths:
        for key, value in raw_paths.items():
            all_files[key] = value.encode("utf-8") if isinstance(value, str) else value

    modes = entry_modes or {}
    with tarfile.open(path, "w:gz") as tf:
        for member_name, data in sorted(all_files.items()):
            ti = tarfile.TarInfo(name=member_name)
            ti.size = len(data)
            ti.mode = modes.get(member_name, 0o644)
            ti.mtime = 1767225600
            tf.addfile(ti, io.BytesIO(data))
        if symlinks:
            for name, target in symlinks.items():
                ti = tarfile.TarInfo(name=name)
                ti.type = tarfile.SYMTYPE
                ti.linkname = target
                tf.addfile(ti)
        if hardlinks:
            for name, target in hardlinks.items():
                ti = tarfile.TarInfo(name=name)
                ti.type = tarfile.LNKTYPE
                ti.linkname = target
                tf.addfile(ti)
        if special_entries:
            for name, _ in special_entries.items():
                ti = tarfile.TarInfo(name=name)
                ti.type = tarfile.FIFOTYPE
                tf.addfile(ti)
    return path
