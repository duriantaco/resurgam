"""Small, deterministic confidence helpers."""

from __future__ import annotations

import math
from collections.abc import Iterable

from .nodes import EvidenceStatus


def validate_confidence(value: float) -> float:
    result = float(value)
    if not math.isfinite(result) or not 0.0 <= result <= 1.0:
        raise ValueError("confidence must be a finite number between 0 and 1")
    return result


def combine_confidences(values: Iterable[float]) -> float:
    """Combine independent supporting observations.

    The calculation is ``1 - product(1 - p)``.  It is stable, order
    independent, and gives corroborating observations diminishing returns.
    Empty evidence has zero confidence.
    """

    complement = 1.0
    found = False
    for value in values:
        found = True
        complement *= 1.0 - validate_confidence(value)
    if not found:
        return 0.0
    return min(1.0, max(0.0, 1.0 - complement))


def status_for_confidence(
    confidence: float, *, confirmed_threshold: float = 0.95
) -> EvidenceStatus:
    confidence = validate_confidence(confidence)
    threshold = validate_confidence(confirmed_threshold)
    return (
        EvidenceStatus.CONFIRMED if confidence >= threshold else EvidenceStatus.INFERRED
    )
