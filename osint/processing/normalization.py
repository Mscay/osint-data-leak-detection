"""Normalize explicitly selected text without changing source extraction."""

from __future__ import annotations

from dataclasses import dataclass
import unicodedata

from osint.processing.models import ContentProjection


@dataclass(frozen=True)
class NormalizationPolicy:
    name: str
    version: str


TEXT_NFC_LF_V1 = NormalizationPolicy(name="text_nfc_lf", version="1")


@dataclass(frozen=True)
class NormalizedText:
    text: str
    policy: NormalizationPolicy


@dataclass(frozen=True)
class NormalizedProjection:
    projection: ContentProjection
    policy: NormalizationPolicy
    normalized_content_ids: tuple[str, ...]


def _validate_policy(policy: NormalizationPolicy) -> None:
    if not isinstance(policy, NormalizationPolicy):
        raise TypeError("policy must be a NormalizationPolicy")
    if policy != TEXT_NFC_LF_V1:
        raise ValueError(
            f"Unsupported normalization policy: {policy.name!r}, "
            f"version {policy.version!r}"
        )


def normalize_text(text: str, *, policy: NormalizationPolicy) -> NormalizedText:
    """Convert CRLF/CR to LF, then apply NFC; preserve all other whitespace."""
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    _validate_policy(policy)
    newline_normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    return NormalizedText(
        text=unicodedata.normalize("NFC", newline_normalized),
        policy=policy,
    )


def normalize_projection(
    projection: ContentProjection,
    *,
    content_ids: list[str] | tuple[str, ...],
    policy: NormalizationPolicy,
) -> NormalizedProjection:
    """Normalize selected prose units in a copy; locators remain raw coordinates."""
    if not isinstance(projection, ContentProjection):
        raise TypeError("projection must be a ContentProjection")
    _validate_policy(policy)
    if not isinstance(content_ids, (list, tuple)):
        raise TypeError("content_ids must be a list or tuple of strings")
    if any(not isinstance(value, str) or not value.strip() for value in content_ids):
        raise ValueError("content_ids must contain non-empty strings")
    selected = set(content_ids)
    if len(selected) != len(content_ids):
        raise ValueError("content_ids must not contain duplicates")

    copied = ContentProjection.from_dict(projection.to_dict())
    available = {unit.content_id: unit for unit in copied.units}
    missing = selected - available.keys()
    if missing:
        raise ValueError(f"Unknown content_ids: {sorted(missing)!r}")
    for unit in copied.units:
        if unit.content_id in selected:
            if unit.kind != "text" or unit.text is None:
                raise ValueError(
                    f"Selected content unit {unit.content_id!r} is not a text unit"
                )
            unit.text = normalize_text(unit.text, policy=policy).text

    return NormalizedProjection(
        projection=copied,
        policy=policy,
        normalized_content_ids=tuple(
            unit.content_id for unit in copied.units if unit.content_id in selected
        ),
    )


__all__ = [
    "NormalizationPolicy",
    "NormalizedProjection",
    "NormalizedText",
    "TEXT_NFC_LF_V1",
    "normalize_projection",
    "normalize_text",
]
