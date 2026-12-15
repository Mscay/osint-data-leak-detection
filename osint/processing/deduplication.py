"""Identify byte-content duplicates within one batch of processed resources."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
import re
from uuid import UUID

from osint.processing.models import (
    DeduplicationInfo,
    ErrorInfo,
    HashInfo,
    ProcessedResource,
)


@dataclass(frozen=True)
class DeduplicationResult:
    deduplication: DeduplicationInfo
    error: ErrorInfo | None


def _failure(status: str, code: str, message: str) -> DeduplicationResult:
    return DeduplicationResult(
        deduplication=DeduplicationInfo(
            status=status, is_duplicate=None, duplicate_of=None
        ),
        error=ErrorInfo(
            error_code=code,
            message=message,
            stage="deduplicate",
            severity="warning" if status == "skipped" else "error",
            recoverable=True,
        ),
    )


def deduplicate_resources(
    resources: Sequence[ProcessedResource],
) -> list[DeduplicationResult]:
    """Compare SHA-256 digests in input order without modifying the resources."""
    if not isinstance(resources, Sequence):
        raise TypeError("resources must be a sequence of ProcessedResource values")

    seen_ids: set[UUID] = set()
    for index, resource in enumerate(resources):
        if not isinstance(resource, ProcessedResource):
            raise TypeError(f"resources[{index}] must be a ProcessedResource")
        if not isinstance(resource.resource_id, str):
            raise ValueError(f"resources[{index}].resource_id must be a UUID string")
        try:
            resource_id = UUID(resource.resource_id)
        except ValueError as exc:
            raise ValueError(
                f"resources[{index}].resource_id must be a valid UUID"
            ) from exc
        if resource_id in seen_ids:
            raise ValueError(f"resources[{index}].resource_id is duplicated")
        seen_ids.add(resource_id)
        if not isinstance(resource.hash, HashInfo):
            raise TypeError(f"resources[{index}].hash must be a HashInfo")

    canonical_by_hash: dict[str, str] = {}
    results: list[DeduplicationResult] = []
    for resource in resources:
        algorithm = resource.hash.algorithm
        digest = resource.hash.value
        if algorithm is not None and (
            not isinstance(algorithm, str) or not algorithm.strip()
        ):
            results.append(_failure("failed", "DEDUP_INVALID_HASH", "Invalid hash algorithm"))
        elif digest is None:
            results.append(_failure("skipped", "DEDUP_HASH_MISSING", "Hash digest is missing"))
        elif algorithm is None:
            results.append(_failure("failed", "DEDUP_INVALID_HASH", "Hash algorithm is missing"))
        elif algorithm.lower() != "sha256":
            results.append(
                _failure("failed", "DEDUP_UNSUPPORTED_ALGORITHM", "Unsupported hash algorithm")
            )
        elif not isinstance(digest, str) or re.fullmatch(r"[0-9a-fA-F]{64}", digest) is None:
            results.append(_failure("failed", "DEDUP_INVALID_HASH", "Invalid SHA-256 digest"))
        else:
            key = digest.lower()
            canonical = canonical_by_hash.get(key)
            if canonical is None:
                canonical_by_hash[key] = resource.resource_id
            results.append(
                DeduplicationResult(
                    deduplication=DeduplicationInfo(
                        status="success",
                        is_duplicate=canonical is not None,
                        duplicate_of=canonical,
                    ),
                    error=None,
                )
            )
    return results


__all__ = ["DeduplicationResult", "deduplicate_resources"]
