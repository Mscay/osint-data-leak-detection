"""Shared safety checks for Office Open XML parsers."""

from __future__ import annotations

from pathlib import Path
import zipfile

from osint.processing.models import CollectionInput


MAX_OFFICE_FILE_BYTES = 20_000_000
MAX_OFFICE_ARCHIVE_BYTES = 100_000_000
MAX_OFFICE_ARCHIVE_MEMBERS = 4096
MAX_OFFICE_CONTENT_UNITS = 100_000
MAX_XLSX_WORKSHEETS = 256
MAX_XLSX_CELLS = 100_000

_OLE_COMPOUND_SIGNATURE = bytes.fromhex("D0CF11E0A1B11AE1")


class OfficeInputError(Exception):
    def __init__(
        self,
        code: str,
        message: str,
        *,
        status: str = "failed",
        recoverable: bool = False,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.status = status
        self.recoverable = recoverable


def resolve_office_path(
    resource: CollectionInput,
    base_dir: Path,
    format_name: str,
) -> Path:
    if resource.storage_path is None:
        raise OfficeInputError(
            f"{format_name}_FILE_NOT_FOUND",
            "The collected Office file has no storage path",
            recoverable=True,
        )
    path = Path(resource.storage_path)
    if not path.is_absolute():
        path = base_dir / path
    try:
        path = path.resolve(strict=True)
        if not path.is_file():
            raise OfficeInputError(
                f"{format_name}_FILE_ACCESS_DENIED",
                "The collected Office path is not a regular file",
            )
        file_size = path.stat().st_size
    except FileNotFoundError as exc:
        raise OfficeInputError(
            f"{format_name}_FILE_NOT_FOUND",
            "The collected Office file does not exist",
            recoverable=True,
        ) from exc
    except PermissionError as exc:
        raise OfficeInputError(
            f"{format_name}_FILE_ACCESS_DENIED",
            "The collected Office file cannot be accessed",
            recoverable=True,
        ) from exc
    except (OSError, RuntimeError, ValueError) as exc:
        raise OfficeInputError(
            f"{format_name}_FILE_ACCESS_DENIED",
            "The collected Office path cannot be resolved or accessed",
            recoverable=True,
        ) from exc
    if file_size == 0:
        raise OfficeInputError(
            f"{format_name}_EMPTY_FILE",
            "The collected Office file is empty",
        )
    if file_size > MAX_OFFICE_FILE_BYTES:
        raise OfficeInputError(
            f"{format_name}_RESOURCE_LIMIT_EXCEEDED",
            f"The collected Office file exceeds {MAX_OFFICE_FILE_BYTES} bytes",
        )
    return path


def validate_office_archive(
    path: Path,
    format_name: str,
    required_parts: tuple[str, ...],
) -> tuple[str, ...]:
    try:
        with path.open("rb") as file:
            signature = file.read(len(_OLE_COMPOUND_SIGNATURE))
        if signature == _OLE_COMPOUND_SIGNATURE:
            raise OfficeInputError(
                f"{format_name}_ENCRYPTED_OR_LEGACY_FORMAT",
                "The file is an encrypted or legacy Office compound document",
                status="unsupported",
            )
        with zipfile.ZipFile(path) as archive:
            entries = archive.infolist()
            if len(entries) > MAX_OFFICE_ARCHIVE_MEMBERS:
                raise OfficeInputError(
                    f"{format_name}_RESOURCE_LIMIT_EXCEEDED",
                    "The Office package contains too many archive members",
                )
            if sum(entry.file_size for entry in entries) > MAX_OFFICE_ARCHIVE_BYTES:
                raise OfficeInputError(
                    f"{format_name}_RESOURCE_LIMIT_EXCEEDED",
                    "The Office package exceeds the expanded-size limit",
                )
            if any(entry.flag_bits & 0x1 for entry in entries):
                raise OfficeInputError(
                    f"{format_name}_ENCRYPTED_PACKAGE",
                    "The Office package contains encrypted archive members",
                    status="unsupported",
                )
            names = tuple(entry.filename for entry in entries)
            if len(names) != len(set(names)):
                raise OfficeInputError(
                    f"{format_name}_DUPLICATE_ARCHIVE_MEMBER",
                    "The Office package contains duplicate archive member names",
                )
            if any(part not in names for part in required_parts):
                raise OfficeInputError(
                    f"{format_name}_INVALID_FILE",
                    "The ZIP package is missing required Office document parts",
                )
            return names
    except OfficeInputError:
        raise
    except FileNotFoundError as exc:
        raise OfficeInputError(
            f"{format_name}_FILE_NOT_FOUND",
            "The collected Office file no longer exists",
            recoverable=True,
        ) from exc
    except PermissionError as exc:
        raise OfficeInputError(
            f"{format_name}_FILE_ACCESS_DENIED",
            "The collected Office file cannot be read",
            recoverable=True,
        ) from exc
    except (zipfile.BadZipFile, EOFError) as exc:
        raise OfficeInputError(
            f"{format_name}_INVALID_FILE",
            "The collected file is not a valid Office Open XML package",
        ) from exc
    except OSError as exc:
        raise OfficeInputError(
            f"{format_name}_FILE_ACCESS_ERROR",
            "An I/O error occurred while reading the Office file",
            recoverable=True,
        ) from exc


def normalize_text(value: str) -> str:
    return " ".join(value.split())
