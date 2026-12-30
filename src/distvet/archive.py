"""Safe, zero-extraction archive parser for Python wheels and sdists."""

from __future__ import annotations

import base64
import contextlib
import csv
import hashlib
import io
import stat
import tarfile
import zipfile
import zlib
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from email.parser import HeaderParser
from pathlib import Path
from typing import IO

from distvet.models import ArchiveEntry, ArtifactInfo, ArtifactKind, RecordEntry

__all__ = [
    "SAMPLE_BYTES",
    "ArchiveError",
    "detect_kind",
    "discover_artifacts",
    "load_artifact",
]

SAMPLE_BYTES = 16384
_CHUNK_SIZE = 65536
_WHEEL_SUFFIX = ".whl"
_SDIST_SUFFIXES = (".tar.gz", ".tgz")
_STRONG_HASH_ALGS = frozenset({"sha256", "sha384", "sha512", "blake2b"})
_WEAK_HASH_ALGS = frozenset({"md5", "sha1"})
_SUPPORTED_HASH_ALGS = _STRONG_HASH_ALGS | _WEAK_HASH_ALGS


class ArchiveError(Exception):
    """Raised when an artifact path or archive cannot be recognized or parsed."""


@dataclass(frozen=True, slots=True)
class _StreamResult:
    bytes_read: int
    actual_size: int | None
    sha256: str | None
    extra_digests: dict[str, str]
    sample: bytes
    full_bytes: bytes | None
    limit_exceeded: bool


def _is_supported_artifact(path: Path) -> bool:
    lower = path.name.lower()
    return lower.endswith(_WHEEL_SUFFIX) or lower.endswith(_SDIST_SUFFIXES)


def detect_kind(path: Path) -> ArtifactKind:
    """Determine artifact kind from its filename extension."""
    lower = path.name.lower()
    if lower.endswith(_WHEEL_SUFFIX):
        return ArtifactKind.WHEEL
    if lower.endswith(_SDIST_SUFFIXES):
        return ArtifactKind.SDIST
    raise ArchiveError(f"Unsupported artifact format for {path} (expected .whl, .tar.gz, or .tgz).")


def discover_artifacts(targets: Sequence[Path]) -> list[Path]:
    """Expand file and directory targets into a deduplicated list of artifacts.

    Directories are scanned non-recursively in deterministic filename order.
    Directories containing no supported artifacts are skipped. Missing targets
    or unsupported explicit files raise `ArchiveError`.
    """
    discovered: list[Path] = []
    seen: set[Path] = set()

    for target in targets:
        if not target.exists():
            raise ArchiveError(f"Target path does not exist: {target}")
        if target.is_file():
            detect_kind(target)
            candidates = [target]
        elif target.is_dir():
            try:
                children = list(target.iterdir())
            except OSError as exc:
                raise ArchiveError(f"Failed to list directory {target}: {exc}") from exc
            candidates = sorted(
                (child for child in children if child.is_file() and _is_supported_artifact(child)),
                key=lambda p: p.name,
            )
        else:
            raise ArchiveError(f"Target path is neither a regular file nor a directory: {target}")

        for candidate in candidates:
            resolved = candidate.resolve()
            if resolved not in seen:
                seen.add(resolved)
                discovered.append(candidate)

    return discovered


def _b64url_digest(raw_digest: bytes) -> str:
    return base64.urlsafe_b64encode(raw_digest).rstrip(b"=").decode("ascii")


def _hash_file(path: Path) -> tuple[int, str]:
    hasher = hashlib.sha256()
    total_size = 0
    try:
        with path.open("rb") as handle:
            while chunk := handle.read(_CHUNK_SIZE):
                total_size += len(chunk)
                hasher.update(chunk)
    except OSError as exc:
        raise ArchiveError(f"Failed to read artifact {path}: {exc}") from exc
    return total_size, hasher.hexdigest()


def _stream_entry(
    stream: IO[bytes],
    *,
    remaining_bytes: int,
    sample_bytes: int,
    capture_full: bool = False,
    extra_hash_algs: Iterable[str] = (),
) -> _StreamResult:
    """Read an archive member stream safely without writing to disk."""
    sha256_hasher = hashlib.sha256()
    extra_hashers = {alg: hashlib.new(alg) for alg in extra_hash_algs}
    sample_buf = bytearray()
    full_buf = bytearray() if capture_full else None
    sample_cap = max(0, sample_bytes)
    read_total = 0

    while True:
        budget_left = remaining_bytes - read_total
        read_size = min(_CHUNK_SIZE, budget_left + 1)
        chunk = stream.read(read_size)
        if not chunk:
            return _StreamResult(
                bytes_read=read_total,
                actual_size=read_total,
                sha256=sha256_hasher.hexdigest(),
                extra_digests={
                    alg: _b64url_digest(hasher.digest()) for alg, hasher in extra_hashers.items()
                },
                sample=bytes(sample_buf),
                full_bytes=bytes(full_buf) if full_buf is not None else None,
                limit_exceeded=False,
            )
        if len(chunk) > budget_left:
            allowed = chunk[:budget_left]
            if allowed and len(sample_buf) < sample_cap:
                sample_buf.extend(allowed[: sample_cap - len(sample_buf)])
            return _StreamResult(
                bytes_read=remaining_bytes,
                actual_size=None,
                sha256=None,
                extra_digests={},
                sample=bytes(sample_buf),
                full_bytes=None,
                limit_exceeded=True,
            )
        read_total += len(chunk)
        sha256_hasher.update(chunk)
        for hasher in extra_hashers.values():
            hasher.update(chunk)
        if len(sample_buf) < sample_cap:
            sample_buf.extend(chunk[: sample_cap - len(sample_buf)])
        if full_buf is not None:
            full_buf.extend(chunk)


def _parse_headers(
    raw_bytes: bytes,
    *,
    source_name: str,
    warnings: list[str],
) -> dict[str, tuple[str, ...]]:
    """Parse RFC 822 style distribution metadata (METADATA / PKG-INFO / WHEEL)."""
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        warnings.append(f"{source_name} is not valid UTF-8; decoded with replacement characters.")
        text = raw_bytes.decode("utf-8", errors="replace")

    msg = HeaderParser().parsestr(text)
    parsed: dict[str, list[str]] = {}
    for key, value in msg.items():
        lower_key = key.strip().lower()
        parsed.setdefault(lower_key, []).append(str(value).strip())

    payload = msg.get_payload()
    if isinstance(payload, str):
        body = payload.strip()
        if body:
            parsed.setdefault("description", []).append(body)

    return {key: tuple(values) for key, values in parsed.items()}


def _parse_wheel_file(
    raw_bytes: bytes,
    *,
    source_name: str,
    warnings: list[str],
) -> tuple[tuple[str, ...], bool | None]:
    headers = _parse_headers(raw_bytes, source_name=source_name, warnings=warnings)
    if not any(key in headers for key in ("wheel-version", "root-is-purelib", "tag")):
        warnings.append(
            f"Malformed WHEEL file {source_name!r}: "
            "missing expected Wheel-Version, Root-Is-Purelib, and Tag headers."
        )
        return (), None

    if "description" in headers:
        warnings.append(f"Malformed WHEEL file {source_name!r}: unexpected body content.")

    tags = tuple(tag for tag in headers.get("tag", ()) if tag)
    root_is_purelib: bool | None = None
    purelib_values = headers.get("root-is-purelib")
    if purelib_values:
        raw_purelib = purelib_values[0].lower()
        if raw_purelib == "true":
            root_is_purelib = True
        elif raw_purelib == "false":
            root_is_purelib = False
        else:
            warnings.append(
                f"Malformed WHEEL file {source_name!r}: "
                f"invalid Root-Is-Purelib value {purelib_values[0]!r}."
            )

    return tags, root_is_purelib


def _detect_dist_info_dir(infos: Sequence[zipfile.ZipInfo]) -> tuple[str | None, list[str]]:
    candidates: set[str] = set()
    for info in infos:
        parts = info.filename.split("/")
        if (
            (len(parts) >= 2 or info.is_dir())
            and parts[0].endswith(".dist-info")
            and parts[0] not in {"", ".", ".."}
        ):
            candidates.add(parts[0])

    if not candidates:
        return None, []
    if len(candidates) == 1:
        return next(iter(candidates)), []
    ordered = sorted(candidates)
    return ordered[0], [
        f"Multiple .dist-info directories found ({', '.join(ordered)}); using {ordered[0]!r}."
    ]


def _parse_record_rows(
    raw_bytes: bytes,
    *,
    record_member_path: str,
    warnings: list[str],
    issues: list[str],
) -> tuple[list[RecordEntry], dict[str, set[str]]] | None:
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        msg = f"{record_member_path} is not valid UTF-8 and could not be verified."
        warnings.append(msg)
        issues.append(msg)
        return None

    entries: list[RecordEntry] = []
    extra_algs_by_path: dict[str, set[str]] = {}
    seen_paths: set[str] = set()

    reader = csv.reader(io.StringIO(text, newline=""))
    try:
        for line_no, row in enumerate(reader, start=1):
            if not row:
                continue
            if len(row) != 3:
                issues.append(f"Malformed RECORD row {line_no}: expected 3 fields, got {len(row)}.")
                continue

            rec_path, hash_field, size_field = row
            if not rec_path:
                issues.append(f"Malformed RECORD row {line_no}: empty path.")
                continue

            hash_alg: str | None = None
            hash_digest: str | None = None
            if hash_field:
                if "=" not in hash_field:
                    issues.append(
                        f"Malformed RECORD hash for {rec_path!r}: "
                        f"{hash_field!r} (expected algorithm=digest)."
                    )
                else:
                    alg_raw, digest_raw = hash_field.split("=", 1)
                    alg_norm = alg_raw.strip().lower()
                    if not alg_norm or not digest_raw:
                        issues.append(f"Malformed RECORD hash for {rec_path!r}: {hash_field!r}.")
                    else:
                        hash_alg = alg_norm
                        hash_digest = digest_raw

            size: int | None = None
            if size_field:
                try:
                    parsed_size = int(size_field)
                except ValueError:
                    issues.append(f"Malformed RECORD size for {rec_path!r}: {size_field!r}.")
                else:
                    if parsed_size < 0:
                        issues.append(f"Malformed RECORD size for {rec_path!r}: {size_field!r}.")
                    else:
                        size = parsed_size

            is_record_self = rec_path == record_member_path
            if rec_path in seen_paths:
                issues.append(f"Duplicate RECORD row for {rec_path!r}.")
            seen_paths.add(rec_path)

            if not is_record_self:
                if not hash_field:
                    issues.append(f"Missing hash in RECORD for {rec_path!r}.")
                if not size_field:
                    issues.append(f"Missing size in RECORD for {rec_path!r}.")

            if hash_alg is not None:
                if hash_alg in _WEAK_HASH_ALGS:
                    issues.append(f"Weak hash algorithm {hash_alg!r} in RECORD for {rec_path!r}.")
                if hash_alg in _SUPPORTED_HASH_ALGS and hash_alg != "sha256" and not is_record_self:
                    extra_algs_by_path.setdefault(rec_path, set()).add(hash_alg)

            entries.append(
                RecordEntry(
                    path=rec_path,
                    hash_algorithm=hash_alg,
                    hash_digest=hash_digest,
                    size=size,
                )
            )
    except csv.Error as exc:
        msg = f"Malformed RECORD CSV in {record_member_path}: {exc}."
        warnings.append(msg)
        issues.append(msg)

    return entries, extra_algs_by_path


def _verify_record(
    *,
    record_entries: Sequence[RecordEntry],
    record_member_path: str,
    entries: Sequence[ArchiveEntry],
    entry_digests: dict[str, dict[str, str]],
    issues: list[str],
) -> None:
    archive_files: dict[str, ArchiveEntry] = {
        entry.path: entry for entry in entries if not entry.is_dir
    }
    listed_paths: set[str] = set()
    reported_missing: set[str] = set()

    for rec in record_entries:
        listed_paths.add(rec.path)
        if rec.path not in archive_files:
            if rec.path not in reported_missing:
                issues.append(f"RECORD lists missing file: {rec.path!r}.")
                reported_missing.add(rec.path)
            continue
        if rec.path == record_member_path:
            continue

        entry = archive_files[rec.path]
        if entry.sha256 is None:
            continue

        if rec.size is not None and rec.size != entry.uncompressed_size:
            issues.append(
                f"Size mismatch for {rec.path!r}: "
                f"RECORD has {rec.size}, archive has {entry.uncompressed_size}."
            )

        if rec.hash_algorithm is not None and rec.hash_digest is not None:
            if rec.hash_algorithm not in _SUPPORTED_HASH_ALGS:
                issues.append(
                    f"Unsupported hash algorithm {rec.hash_algorithm!r} in RECORD for {rec.path!r}."
                )
            else:
                if rec.hash_algorithm == "sha256":
                    actual_digest: str | None = _b64url_digest(bytes.fromhex(entry.sha256))
                else:
                    actual_digest = entry_digests.get(rec.path, {}).get(rec.hash_algorithm)
                if actual_digest is not None and actual_digest != rec.hash_digest:
                    issues.append(
                        f"Hash mismatch ({rec.hash_algorithm}) for {rec.path!r}: "
                        f"expected {rec.hash_digest!r}, got {actual_digest!r}."
                    )

    for filename in sorted(archive_files):
        if filename == record_member_path:
            continue
        if filename not in listed_paths:
            issues.append(f"Archive file not listed in RECORD: {filename!r}.")


def _zip_entry_attrs(info: zipfile.ZipInfo) -> tuple[int | None, bool, bool]:
    unix_attr = info.external_attr >> 16
    if unix_attr == 0:
        return None, False, False
    mode = unix_attr & 0o7777
    is_symlink = stat.S_ISLNK(unix_attr)
    is_special = stat.S_ISFIFO(unix_attr) or stat.S_ISCHR(unix_attr) or stat.S_ISBLK(unix_attr)
    return mode, is_symlink, is_special


def _load_wheel(
    path: Path,
    *,
    file_size: int,
    file_sha256: str,
    sample_bytes: int,
    max_read_bytes: int,
) -> ArtifactInfo:
    parse_warnings: list[str] = []
    record_issues: list[str] = []
    entries: list[ArchiveEntry] = []
    metadata: dict[str, tuple[str, ...]] = {}
    wheel_tags: tuple[str, ...] = ()
    wheel_root_is_purelib: bool | None = None
    record_entries: tuple[RecordEntry, ...] | None = None
    extra_algs_by_path: dict[str, set[str]] = {}
    entry_digests: dict[str, dict[str, str]] = {}
    bytes_read_total = 0
    limit_exceeded = False

    try:
        with zipfile.ZipFile(path, mode="r") as zf:
            infos = zf.infolist()
            dist_info_dir, dist_info_warnings = _detect_dist_info_dir(infos)
            parse_warnings.extend(dist_info_warnings)

            metadata_path = f"{dist_info_dir}/METADATA" if dist_info_dir is not None else None
            wheel_path = f"{dist_info_dir}/WHEEL" if dist_info_dir is not None else None
            record_path = f"{dist_info_dir}/RECORD" if dist_info_dir is not None else None

            metadata_idx: int | None = None
            wheel_idx: int | None = None
            record_idx: int | None = None
            for idx, info in enumerate(infos):
                if info.is_dir():
                    continue
                if metadata_path is not None and info.filename == metadata_path:
                    metadata_idx = idx
                elif wheel_path is not None and info.filename == wheel_path:
                    wheel_idx = idx
                elif record_path is not None and info.filename == record_path:
                    record_idx = idx

            # Read RECORD before streaming remaining entries so non-sha256
            # algorithms referenced in RECORD can be computed in a single pass.
            record_entry_obj: ArchiveEntry | None = None
            if record_idx is not None and record_path is not None:
                rec_info = infos[record_idx]
                rec_mode, rec_is_symlink, rec_is_special = _zip_entry_attrs(rec_info)
                with zf.open(rec_info) as stream:
                    rec_result = _stream_entry(
                        stream,
                        remaining_bytes=max_read_bytes - bytes_read_total,
                        sample_bytes=sample_bytes,
                        capture_full=True,
                    )
                bytes_read_total += rec_result.bytes_read
                rec_actual_size = (
                    rec_result.actual_size
                    if rec_result.actual_size is not None
                    else rec_info.file_size
                )
                rec_truncated = (
                    True if rec_result.limit_exceeded else rec_actual_size > len(rec_result.sample)
                )
                rec_link_target = (
                    rec_result.sample.decode("utf-8", errors="replace")
                    if rec_is_symlink and (rec_result.sample or not rec_result.limit_exceeded)
                    else None
                )
                record_entry_obj = ArchiveEntry(
                    path=rec_info.filename,
                    compressed_size=rec_info.compress_size,
                    uncompressed_size=rec_actual_size,
                    mode=rec_mode,
                    is_dir=False,
                    is_symlink=rec_is_symlink,
                    is_special=rec_is_special,
                    link_target=rec_link_target,
                    sha256=rec_result.sha256,
                    sample=rec_result.sample,
                    content_truncated=rec_truncated,
                )
                if rec_result.limit_exceeded:
                    limit_exceeded = True
                    parse_warnings.append(
                        f"Archive read limit of {max_read_bytes} bytes exceeded at entry "
                        f"{rec_info.filename!r}; remaining entry contents skipped."
                    )
                    record_issues.append(
                        f"Could not verify {record_path}: archive read limit exceeded."
                    )
                elif rec_result.full_bytes is not None:
                    parsed_record = _parse_record_rows(
                        rec_result.full_bytes,
                        record_member_path=record_path,
                        warnings=parse_warnings,
                        issues=record_issues,
                    )
                    if parsed_record is not None:
                        rec_rows, extra_algs_by_path = parsed_record
                        record_entries = tuple(rec_rows)

            metadata_bytes: bytes | None = None
            wheel_bytes: bytes | None = None

            for idx, info in enumerate(infos):
                if idx == record_idx and record_entry_obj is not None:
                    entries.append(record_entry_obj)
                    continue

                mode, is_symlink, is_special = _zip_entry_attrs(info)
                if info.is_dir():
                    entries.append(
                        ArchiveEntry(
                            path=info.filename,
                            compressed_size=info.compress_size,
                            uncompressed_size=info.file_size,
                            mode=mode,
                            is_dir=True,
                        )
                    )
                    continue

                if limit_exceeded:
                    entries.append(
                        ArchiveEntry(
                            path=info.filename,
                            compressed_size=info.compress_size,
                            uncompressed_size=info.file_size,
                            mode=mode,
                            is_symlink=is_symlink,
                            is_special=is_special,
                            content_truncated=info.file_size > 0,
                        )
                    )
                    continue

                capture_full = idx in (metadata_idx, wheel_idx)
                extra_algs = extra_algs_by_path.get(info.filename, ())
                with zf.open(info) as stream:
                    result = _stream_entry(
                        stream,
                        remaining_bytes=max_read_bytes - bytes_read_total,
                        sample_bytes=sample_bytes,
                        capture_full=capture_full,
                        extra_hash_algs=extra_algs,
                    )
                bytes_read_total += result.bytes_read
                if result.limit_exceeded:
                    limit_exceeded = True
                    parse_warnings.append(
                        f"Archive read limit of {max_read_bytes} bytes exceeded at entry "
                        f"{info.filename!r}; remaining entry contents skipped."
                    )

                actual_size = (
                    result.actual_size if result.actual_size is not None else info.file_size
                )
                truncated = True if result.limit_exceeded else actual_size > len(result.sample)
                link_target = (
                    result.sample.decode("utf-8", errors="replace")
                    if is_symlink and (result.sample or not result.limit_exceeded)
                    else None
                )
                if result.extra_digests:
                    entry_digests[info.filename] = result.extra_digests
                if idx == metadata_idx and result.full_bytes is not None:
                    metadata_bytes = result.full_bytes
                elif idx == wheel_idx and result.full_bytes is not None:
                    wheel_bytes = result.full_bytes

                entries.append(
                    ArchiveEntry(
                        path=info.filename,
                        compressed_size=info.compress_size,
                        uncompressed_size=actual_size,
                        mode=mode,
                        is_dir=False,
                        is_symlink=is_symlink,
                        is_special=is_special,
                        link_target=link_target,
                        sha256=result.sha256,
                        sample=result.sample,
                        content_truncated=truncated,
                    )
                )

            if metadata_bytes is not None and metadata_path is not None:
                metadata = _parse_headers(
                    metadata_bytes,
                    source_name=metadata_path,
                    warnings=parse_warnings,
                )
            if wheel_bytes is not None and wheel_path is not None:
                wheel_tags, wheel_root_is_purelib = _parse_wheel_file(
                    wheel_bytes,
                    source_name=wheel_path,
                    warnings=parse_warnings,
                )

            counts = Counter(entry.path for entry in entries)
            for filename, count in counts.items():
                if count > 1:
                    record_issues.append(
                        f"Duplicate archive entry in wheel: {filename!r} ({count} occurrences)."
                    )

            if dist_info_dir is None:
                record_issues.append("Missing .dist-info directory and RECORD file.")
            elif record_idx is None:
                record_issues.append(f"Missing {record_path} file.")
            elif record_entries is not None and record_path is not None:
                _verify_record(
                    record_entries=record_entries,
                    record_member_path=record_path,
                    entries=entries,
                    entry_digests=entry_digests,
                    issues=record_issues,
                )
    except (
        zipfile.BadZipFile,
        OSError,
        EOFError,
        zlib.error,
        RuntimeError,
        NotImplementedError,
    ) as exc:
        raise ArchiveError(f"Failed to read wheel {path}: {exc}") from exc

    return ArtifactInfo(
        path=path,
        kind=ArtifactKind.WHEEL,
        file_size=file_size,
        sha256=file_sha256,
        entries=tuple(entries),
        metadata=metadata,
        dist_info_dir=dist_info_dir,
        record_entries=record_entries,
        record_issues=tuple(record_issues),
        wheel_tags=wheel_tags,
        wheel_root_is_purelib=wheel_root_is_purelib,
        parse_warnings=tuple(parse_warnings),
    )


def _normalize_tar_path(name: str) -> str:
    norm = name.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm


def _is_pkg_info_candidate(norm_path: str) -> bool:
    if norm_path == "PKG-INFO":
        return True
    if norm_path.startswith("/"):
        return False
    parts = norm_path.split("/")
    return len(parts) == 2 and parts[1] == "PKG-INFO" and parts[0] not in {"", ".", ".."}


def _detect_sdist_root(entries: Sequence[ArchiveEntry]) -> str | None:
    roots: set[str] = set()
    for entry in entries:
        raw = entry.path.replace("\\", "/")
        if raw.startswith("/"):
            return None
        while raw.startswith("./"):
            raw = raw[2:]
        raw = raw.rstrip("/")
        if not raw or raw == ".":
            continue
        if "/" in raw:
            top = raw.split("/", 1)[0]
            if not top or top in {".", ".."}:
                return None
            roots.add(top)
        elif entry.is_dir:
            if raw in {".", ".."}:
                return None
            roots.add(raw)
        else:
            return None
    return next(iter(roots)) if len(roots) == 1 else None


def _load_sdist(
    path: Path,
    *,
    file_size: int,
    file_sha256: str,
    sample_bytes: int,
    max_read_bytes: int,
) -> ArtifactInfo:
    parse_warnings: list[str] = []
    entries: list[ArchiveEntry] = []
    pkg_info_candidates: dict[str, bytes] = {}
    bytes_read_total = 0
    limit_exceeded = False

    try:
        with tarfile.open(path, mode="r:gz") as tf:
            for member in tf:
                is_dir = member.isdir()
                is_symlink = member.issym()
                is_hardlink = member.islnk()
                is_special = member.isfifo() or member.ischr() or member.isblk()
                link_target = member.linkname if (is_symlink or is_hardlink) else None
                mode = member.mode & 0o7777

                if not member.isfile():
                    entries.append(
                        ArchiveEntry(
                            path=member.name,
                            compressed_size=0,
                            uncompressed_size=member.size,
                            mode=mode,
                            is_dir=is_dir,
                            is_symlink=is_symlink,
                            is_hardlink=is_hardlink,
                            is_special=is_special,
                            link_target=link_target,
                        )
                    )
                    continue

                if limit_exceeded:
                    entries.append(
                        ArchiveEntry(
                            path=member.name,
                            compressed_size=0,
                            uncompressed_size=member.size,
                            mode=mode,
                            content_truncated=member.size > 0,
                        )
                    )
                    continue

                stream = tf.extractfile(member)
                if stream is None:
                    entries.append(
                        ArchiveEntry(
                            path=member.name,
                            compressed_size=0,
                            uncompressed_size=member.size,
                            mode=mode,
                        )
                    )
                    continue

                norm_path = _normalize_tar_path(member.name)
                is_pkg_info = _is_pkg_info_candidate(norm_path)
                with contextlib.closing(stream):
                    result = _stream_entry(
                        stream,
                        remaining_bytes=max_read_bytes - bytes_read_total,
                        sample_bytes=sample_bytes,
                        capture_full=is_pkg_info,
                    )
                bytes_read_total += result.bytes_read
                if result.limit_exceeded:
                    limit_exceeded = True
                    parse_warnings.append(
                        f"Archive read limit of {max_read_bytes} bytes exceeded at entry "
                        f"{member.name!r}; remaining entry contents skipped."
                    )

                actual_size = result.actual_size if result.actual_size is not None else member.size
                truncated = True if result.limit_exceeded else actual_size > len(result.sample)
                if is_pkg_info and result.full_bytes is not None:
                    pkg_info_candidates[norm_path] = result.full_bytes

                entries.append(
                    ArchiveEntry(
                        path=member.name,
                        compressed_size=0,
                        uncompressed_size=actual_size,
                        mode=mode,
                        sha256=result.sha256,
                        sample=result.sample,
                        content_truncated=truncated,
                    )
                )
    except (tarfile.TarError, OSError, EOFError, zlib.error) as exc:
        raise ArchiveError(f"Failed to read sdist {path}: {exc}") from exc

    sdist_root = _detect_sdist_root(entries)
    pkg_info_key = f"{sdist_root}/PKG-INFO" if sdist_root is not None else "PKG-INFO"
    metadata: dict[str, tuple[str, ...]] = {}
    if pkg_info_key in pkg_info_candidates:
        metadata = _parse_headers(
            pkg_info_candidates[pkg_info_key],
            source_name=pkg_info_key,
            warnings=parse_warnings,
        )

    return ArtifactInfo(
        path=path,
        kind=ArtifactKind.SDIST,
        file_size=file_size,
        sha256=file_sha256,
        entries=tuple(entries),
        metadata=metadata,
        sdist_root=sdist_root,
        parse_warnings=tuple(parse_warnings),
    )


def load_artifact(
    path: Path,
    *,
    sample_bytes: int = SAMPLE_BYTES,
    max_read_bytes: int = 256 * 1024 * 1024,
) -> ArtifactInfo:
    """Parse a wheel or sdist archive into an immutable `ArtifactInfo` without extraction."""
    if max_read_bytes < 0:
        raise ValueError("max_read_bytes must be non-negative")
    kind = detect_kind(path)
    file_size, file_sha256 = _hash_file(path)

    if kind is ArtifactKind.WHEEL:
        return _load_wheel(
            path,
            file_size=file_size,
            file_sha256=file_sha256,
            sample_bytes=sample_bytes,
            max_read_bytes=max_read_bytes,
        )
    return _load_sdist(
        path,
        file_size=file_size,
        file_sha256=file_sha256,
        sample_bytes=sample_bytes,
        max_read_bytes=max_read_bytes,
    )
