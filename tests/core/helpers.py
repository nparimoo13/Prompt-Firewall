from __future__ import annotations

from app.core.detectors import Detector
from app.core.types import FindingType


def matches(detector: Detector, text: str) -> list[tuple[FindingType, str]]:
    """Return ``(type, matched_text)`` for every finding, in detection order."""
    return [(f.type, text[f.span.start : f.span.end]) for f in detector.detect(text)]
