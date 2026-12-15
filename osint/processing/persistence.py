"""Atomic, create-only JSON persistence for processing results."""

from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
from typing import Any
from uuid import UUID

from osint.processing.models import ProcessedResource


def _identifier(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("identifier must be a UUID string")
    parsed = UUID(value)
    if str(parsed) != value:
        raise ValueError("identifier must be a canonical UUID string")
    return value


def _write_new_json(path: Path, payload: str) -> None:
    """Publish a complete file atomically without replacing an existing file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", newline="\n",
            dir=path.parent, prefix=".processing-", suffix=".tmp", delete=False,
        ) as file:
            temporary = file.name
            file.write(payload)
            file.flush()
            os.fsync(file.fileno())
        # A hard link is an atomic create-only publication on the same volume.
        os.link(temporary, path)
    finally:
        if temporary is not None:
            os.unlink(temporary)


def write_resource(output_dir: str | Path, resource: ProcessedResource) -> Path:
    if not isinstance(resource, ProcessedResource):
        raise TypeError("resource must be a ProcessedResource")
    path = Path(output_dir) / "resources" / f"{_identifier(resource.resource_id)}.json"
    payload = ProcessedResource.from_dict(resource.to_dict()).to_json(indent=2)
    _write_new_json(path, payload)
    return path


def read_resource(output_dir: str | Path, resource_id: str) -> ProcessedResource:
    path = Path(output_dir) / "resources" / f"{_identifier(resource_id)}.json"
    result = ProcessedResource.from_json(path.read_text(encoding="utf-8"))
    if result.resource_id != resource_id:
        raise ValueError("resource ID does not match the file name")
    return result


def write_manifest(output_dir: str | Path, batch_id: str, manifest: dict[str, Any]) -> Path:
    if manifest.get("batch_id") != batch_id:
        raise ValueError("manifest batch_id does not match its directory")
    path = Path(output_dir) / "runs" / _identifier(batch_id) / "manifest.json"
    payload = json.dumps(manifest, ensure_ascii=False, allow_nan=False, indent=2)
    _write_new_json(path, payload)
    return path


def read_manifest(output_dir: str | Path, batch_id: str) -> dict[str, Any]:
    path = Path(output_dir) / "runs" / _identifier(batch_id) / "manifest.json"
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict) or value.get("batch_id") != batch_id:
        raise ValueError("manifest batch_id does not match its directory")
    return value
