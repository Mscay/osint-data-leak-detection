"""Validation and adaptation of Collection Output for downstream processing."""

from __future__ import annotations

import json
import stat
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any


COLLECTION_STATUSES = {
    "success",
    "failed",
    "skipped",
    "too_large",
    "redirect_rejected",
}

RESOURCE_FIELDS = (
    "source_url",
    "discovered_from",
    "discovery_method",
    "final_url",
    "collected_at",
    "http_status",
    "content_type",
    "content_length",
    "file_size",
    "resource_type",
    "file_name",
    "storage_path",
    "robots_status",
    "robots_disallowed",
    "scope_status",
    "crawl_status",
    "depth",
    "collection_status",
    "error",
)

_NULLABLE_RESOURCE_FIELDS = {
    "discovered_from",
    "discovery_method",
    "final_url",
    "http_status",
    "content_type",
    "content_length",
    "resource_type",
    "file_name",
    "storage_path",
    "scope_status",
    "crawl_status",
    "depth",
    "error",
}
_STRING_RESOURCE_FIELDS = {
    "source_url",
    "discovered_from",
    "discovery_method",
    "final_url",
    "collected_at",
    "content_type",
    "resource_type",
    "file_name",
    "storage_path",
    "robots_status",
    "scope_status",
    "crawl_status",
    "collection_status",
    "error",
}
_INTEGER_RESOURCE_FIELDS = {"http_status", "content_length", "file_size", "depth"}
_SUMMARY_COUNTERS = (
    "candidates",
    "downloads_attempted",
    "requests_sent",
    "bytes_collected",
    "succeeded",
    "failed",
    "skipped",
    "too_large",
    "redirect_rejected",
)


class CollectionInputError(Exception):
    """Raised when a Collection Output file cannot be read or decoded."""

    def __init__(self, kind: str, message: str):
        super().__init__(message)
        self.kind = kind


@dataclass
class AdaptedResource:
    """A normalized resource, retaining its original value and validation result."""

    raw: Any
    data: dict[str, Any]
    validation_errors: list[str]
    collection_status: Any
    storage_path_status: str
    eligible_for_processing: bool
    ineligibility_reasons: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "data": dict(self.data),
            "raw": self.raw,
            "validation_errors": list(self.validation_errors),
            "collection_status": self.collection_status,
            "storage_path_status": self.storage_path_status,
            "eligible_for_processing": self.eligible_for_processing,
            "ineligibility_reasons": list(self.ineligibility_reasons),
        }


@dataclass
class AdapterResult:
    """Collection metadata and all resources, including resources with errors."""

    collection_metadata: dict[str, Any]
    structure_errors: list[str]
    resources: list[AdaptedResource]

    @property
    def eligible_resources(self) -> list[AdaptedResource]:
        return [resource for resource in self.resources if resource.eligible_for_processing]

    @property
    def ineligible_resources(self) -> list[AdaptedResource]:
        return [resource for resource in self.resources if not resource.eligible_for_processing]

    @property
    def statistics(self) -> dict[str, Any]:
        collection_statuses = Counter(
            status if isinstance(status, str) else "<invalid>"
            for status in (resource.collection_status for resource in self.resources)
        )
        storage_statuses = Counter(
            resource.storage_path_status for resource in self.resources
        )
        return {
            "total_resources": len(self.resources),
            "eligible_resources": len(self.eligible_resources),
            "ineligible_resources": len(self.ineligible_resources),
            "resources_with_validation_errors": sum(
                bool(resource.validation_errors) for resource in self.resources
            ),
            "collection_structure_errors": len(self.structure_errors),
            "collection_status_counts": dict(collection_statuses),
            "storage_path_status_counts": dict(storage_statuses),
        }

    def to_dict(self) -> dict[str, Any]:
        resources = [resource.to_dict() for resource in self.resources]
        return {
            "collection": dict(self.collection_metadata),
            "structure_errors": list(self.structure_errors),
            "resources": resources,
            "eligible_resources": [
                resource for resource in resources
                if resource["eligible_for_processing"]
            ],
            "ineligible_resources": [
                resource for resource in resources
                if not resource["eligible_for_processing"]
            ],
            "statistics": self.statistics,
        }


class CollectionInputAdapter:
    """Read Collection Output using its configured storage directory as a boundary.

    ``base_dir`` must be the working directory used by Collection when it
    created relative ``storage_path`` values. If Collection ran from another
    directory, callers must pass that directory explicitly.
    """

    def __init__(
        self,
        storage_dir: str | Path,
        base_dir: str | Path,
    ):
        self.base_dir = Path(base_dir)
        if not self.base_dir.is_absolute():
            raise ValueError("base_dir must be an absolute path")
        self.base_dir = self.base_dir.resolve()

        self.storage_dir = Path(storage_dir)
        if not self.storage_dir.is_absolute():
            self.storage_dir = self.base_dir / self.storage_dir
        self.storage_dir = self.storage_dir.resolve()

    @classmethod
    def from_config(
        cls,
        config_path: str | Path,
        base_dir: str | Path,
    ) -> "CollectionInputAdapter":
        """Load Collection's storage setting using Collection's working directory.

        Pass ``base_dir`` when Collection ran from a directory other than the
        current process working directory. Collection Output does not persist
        that original working directory, so it cannot be inferred safely.
        """
        from osint.collection import CollectionConfig

        working_dir = Path(base_dir)
        if not working_dir.is_absolute():
            raise ValueError("base_dir must be an absolute path")
        working_dir = working_dir.resolve()
        resolved_config = Path(config_path)
        if not resolved_config.is_absolute():
            resolved_config = working_dir / resolved_config
        config = CollectionConfig.load(resolved_config)
        return cls(config.storage_dir, base_dir=working_dir)

    def load(self, collection_output_path: str | Path) -> AdapterResult:
        """Read and adapt a Collection Output JSON file without modifying it."""
        path = Path(collection_output_path)
        if not path.is_absolute():
            path = self.base_dir / path
        try:
            with path.open("r", encoding="utf-8") as handle:
                collection_output = json.load(handle)
        except FileNotFoundError as exc:
            raise CollectionInputError(
                "file_not_found", f"Collection Output file does not exist: {path}"
            ) from exc
        except PermissionError as exc:
            raise CollectionInputError(
                "unreadable_file", f"Collection Output file cannot be read: {path}"
            ) from exc
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise CollectionInputError(
                "invalid_json", f"Collection Output is not valid UTF-8 JSON: {path}"
            ) from exc
        except (OSError, ValueError) as exc:
            raise CollectionInputError(
                "read_error", f"Could not read Collection Output file {path}: {exc}"
            ) from exc

        return self.adapt(collection_output)

    def adapt(self, collection_output: Any) -> AdapterResult:
        """Validate an already decoded Collection Output value."""
        errors: list[str] = []
        if not isinstance(collection_output, dict):
            return AdapterResult(
                collection_metadata={},
                structure_errors=["Collection Output must be a JSON object"],
                resources=[],
            )

        for field in ("target_url", "collected_at", "discovery_input", "summary", "resources"):
            if field not in collection_output:
                errors.append(f"missing top-level field: {field}")

        target_url = collection_output.get("target_url")
        if "target_url" in collection_output and (
            not isinstance(target_url, str) or not target_url.strip()
        ):
            errors.append("target_url must be a non-empty string")

        for field in ("collected_at", "discovery_input"):
            value = collection_output.get(field)
            if field in collection_output and (
                not isinstance(value, str) or not value.strip()
            ):
                errors.append(f"{field} must be a non-empty string")

        summary = collection_output.get("summary")
        if "summary" in collection_output:
            if not isinstance(summary, dict):
                errors.append("summary must be an object")
            else:
                for field in _SUMMARY_COUNTERS:
                    value = summary.get(field)
                    if field not in summary:
                        errors.append(f"missing summary field: {field}")
                    elif type(value) is not int or value < 0:
                        errors.append(f"summary.{field} must be a non-negative integer")

        raw_resources = collection_output.get("resources")
        resources: list[AdaptedResource] = []
        if "resources" in collection_output and not isinstance(raw_resources, list):
            errors.append("resources must be a list")
        elif isinstance(raw_resources, list):
            resources = [
                self._adapt_resource(item, index)
                for index, item in enumerate(raw_resources)
            ]

        # A malformed Collection Output envelope must not feed downstream
        # processing, even when an individual resource appears valid. Keep
        # every resource for diagnostics, but mark it ineligible.
        if errors:
            for resource in resources:
                if "collection_structure_invalid" not in resource.ineligibility_reasons:
                    resource.ineligibility_reasons.append("collection_structure_invalid")
                resource.eligible_for_processing = False

        metadata = {
            key: value for key, value in collection_output.items()
            if key != "resources"
        }
        return AdapterResult(
            collection_metadata=metadata,
            structure_errors=errors,
            resources=resources,
        )

    def _adapt_resource(self, raw: Any, index: int) -> AdaptedResource:
        errors: list[str] = []
        reasons: list[str] = []
        if not isinstance(raw, dict):
            errors.append(f"resource[{index}] must be an object")
            data: dict[str, Any] = {}
        else:
            data = {field: raw.get(field) for field in RESOURCE_FIELDS}
            for field in RESOURCE_FIELDS:
                label = f"resource[{index}].{field}"
                if field not in raw:
                    errors.append(f"{label} is missing")
                    continue
                value = raw[field]
                if value is None:
                    if field in _NULLABLE_RESOURCE_FIELDS:
                        continue
                    errors.append(f"{label} must not be null")
                    continue
                if field in _STRING_RESOURCE_FIELDS:
                    if not isinstance(value, str) or (
                        field in {"source_url", "collected_at", "collection_status"}
                        and not value.strip()
                    ):
                        errors.append(f"{label} must be a non-empty string")
                elif field in _INTEGER_RESOURCE_FIELDS:
                    if type(value) is not int:
                        errors.append(
                            f"{label} must be an integer"
                            if field == "file_size"
                            else f"{label} must be an integer or null"
                        )
                    elif value < 0:
                        errors.append(f"{label} must not be negative")
                elif field == "robots_disallowed" and type(value) is not bool:
                    errors.append(f"{label} must be a boolean")

            if isinstance(raw.get("collection_status"), str):
                if raw["collection_status"] not in COLLECTION_STATUSES:
                    errors.append(
                        f"resource[{index}].collection_status is not a Collection status"
                    )

        collection_status = data.get("collection_status")
        storage_status = "not_required"

        if errors:
            reasons.append("resource_validation_failed")
        if collection_status != "success":
            reasons.append(f"collection_status:{collection_status}")
        elif isinstance(raw, dict):
            http_status = raw.get("http_status")
            if type(http_status) is not int or not 200 <= http_status < 300:
                error = f"resource[{index}].http_status must be a successful HTTP status"
                if error not in errors:
                    errors.append(error)
                if "resource_validation_failed" not in reasons:
                    reasons.append("resource_validation_failed")
            storage_status = self._check_storage_path(raw.get("storage_path"))
            if storage_status != "accessible":
                reasons.append(f"storage_path:{storage_status}")

        return AdaptedResource(
            raw=raw,
            data=data,
            validation_errors=errors,
            collection_status=collection_status,
            storage_path_status=storage_status,
            eligible_for_processing=not errors and not reasons,
            ineligibility_reasons=reasons,
        )

    def _check_storage_path(self, storage_path: Any) -> str:
        if not isinstance(storage_path, str) or not storage_path.strip():
            return "missing"

        try:
            path = Path(storage_path)
            if not path.is_absolute():
                path = self.base_dir / path
            resolved = path.resolve()
        except (OSError, RuntimeError, ValueError):
            return "invalid_path"
        try:
            resolved.relative_to(self.storage_dir)
        except ValueError:
            return "outside_storage_root"

        try:
            file_stat = resolved.stat()
        except FileNotFoundError:
            return "not_found"
        except PermissionError:
            return "unreadable"
        except (OSError, ValueError):
            return "invalid_path"

        if not stat.S_ISREG(file_stat.st_mode):
            return "not_a_file"

        try:
            with resolved.open("rb"):
                pass
        except FileNotFoundError:
            return "not_found"
        except PermissionError:
            return "unreadable"
        except (OSError, ValueError):
            return "unreadable"
        return "accessible"
