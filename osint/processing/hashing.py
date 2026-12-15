"""SHA-256 of collected files, with best-effort change detection."""

from __future__ import annotations

import errno
import hashlib
import os
from pathlib import Path
import stat

from osint.processing.models import HashInfo


_CHUNK_SIZE = 1024 * 1024


class HashingError(Exception):
    """A failed file hash, with a stable machine-readable code."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _path(value: str | Path, name: str) -> Path:
    if (
        not isinstance(value, (str, Path))
        or not str(value).strip()
        or "\x00" in str(value)
    ):
        raise HashingError("HASH_INVALID_PATH", f"{name} must be a non-empty path")
    try:
        return Path(value)
    except (TypeError, ValueError) as exc:
        raise HashingError("HASH_INVALID_PATH", f"Invalid {name}") from exc


def _signature(file_stat: os.stat_result) -> tuple[int, int, int, int]:
    return (
        file_stat.st_size,
        file_stat.st_mtime_ns,
        file_stat.st_dev,
        file_stat.st_ino,
    )


def hash_file_sha256(
    path: str | Path,
    *,
    storage_dir: str | Path,
    base_dir: str | Path,
) -> HashInfo:
    """Hash a collected file within storage_dir, resolving paths like the adapter.

    base_dir is the absolute working directory used by Collection. Path checks
    and metadata comparisons are best-effort and do not provide a snapshot.
    """
    file_path = _path(path, "path")
    root = _path(storage_dir, "storage_dir")
    base = _path(base_dir, "base_dir")
    if not base.is_absolute():
        raise HashingError("HASH_INVALID_PATH", "base_dir must be absolute")

    try:
        base = base.resolve(strict=True)
        if not stat.S_ISDIR(base.stat().st_mode):
            raise HashingError("HASH_INVALID_PATH", "base_dir is not a directory")
        if not root.is_absolute():
            root = base / root
        root = root.resolve(strict=True)
        if not stat.S_ISDIR(root.stat().st_mode):
            raise HashingError("HASH_INVALID_PATH", "storage_dir is not a directory")
    except FileNotFoundError as exc:
        raise HashingError("HASH_INVALID_PATH", "base_dir or storage_dir does not exist") from exc
    except PermissionError as exc:
        raise HashingError("HASH_ACCESS_DENIED", "Cannot access base_dir or storage_dir") from exc
    except (OSError, RuntimeError, ValueError) as exc:
        raise HashingError("HASH_INVALID_PATH", "Cannot resolve base_dir or storage_dir") from exc

    if not file_path.is_absolute():
        file_path = base / file_path
    reading = False
    try:
        resolved = file_path.resolve()
        try:
            resolved.relative_to(root)
        except ValueError as exc:
            raise HashingError(
                "HASH_OUTSIDE_STORAGE_ROOT", "File is outside storage_dir"
            ) from exc
        before_path = resolved.stat()
        if not stat.S_ISREG(before_path.st_mode):
            raise HashingError("HASH_NOT_REGULAR_FILE", "Path is not a regular file")

        with resolved.open("rb") as source:
            reading = True
            before = os.fstat(source.fileno())
            if not stat.S_ISREG(before.st_mode):
                raise HashingError("HASH_NOT_REGULAR_FILE", "Opened file is not regular")
            if _signature(before_path) != _signature(before):
                raise HashingError("HASH_FILE_CHANGED", "File changed before reading")
            digest = hashlib.sha256()
            bytes_read = 0
            while True:
                chunk = source.read(_CHUNK_SIZE)
                if not chunk:
                    break
                digest.update(chunk)
                bytes_read += len(chunk)
            after = os.fstat(source.fileno())
            if _signature(before) != _signature(after) or bytes_read != before.st_size:
                raise HashingError("HASH_FILE_CHANGED", "File changed while hashing")

            reading = False
            try:
                current_path = file_path.resolve(strict=True)
                current = current_path.stat()
            except FileNotFoundError as exc:
                raise HashingError(
                    "HASH_FILE_CHANGED", "File path disappeared while hashing"
                ) from exc
            try:
                current_path.relative_to(root)
            except ValueError as exc:
                raise HashingError(
                    "HASH_FILE_CHANGED", "File path moved outside storage_dir"
                ) from exc
            if current_path != resolved or _signature(current) != _signature(after):
                raise HashingError("HASH_FILE_CHANGED", "File path changed while hashing")
    except FileNotFoundError as exc:
        raise HashingError("HASH_FILE_NOT_FOUND", "Collected file does not exist") from exc
    except PermissionError as exc:
        raise HashingError("HASH_ACCESS_DENIED", "Cannot access collected file") from exc
    except (ValueError, RuntimeError) as exc:
        raise HashingError("HASH_INVALID_PATH", "Cannot resolve collected file path") from exc
    except OSError as exc:
        if not reading and (
            exc.errno in {errno.EINVAL, errno.ENAMETOOLONG}
            or getattr(exc, "winerror", None) in {123, 161, 206}
        ):
            raise HashingError("HASH_INVALID_PATH", "Invalid collected file path") from exc
        raise HashingError("HASH_READ_FAILED", "Cannot read collected file") from exc

    return HashInfo(algorithm="sha256", value=digest.hexdigest())
