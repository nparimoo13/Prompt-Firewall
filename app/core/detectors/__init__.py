"""Tier-1 pattern detectors."""

from app.core.detectors.api_keys import api_key_detector
from app.core.detectors.base import Detector, PatternSpec, RegexDetector
from app.core.detectors.entropy import HighEntropyTokenDetector
from app.core.detectors.pii import pii_detector
from app.core.detectors.secrets import secret_detector


def default_detectors() -> tuple[Detector, ...]:
    """Detectors in execution order: most severe categories first so BLOCK short-circuits early."""
    return (api_key_detector(), secret_detector(), HighEntropyTokenDetector(), pii_detector())


__all__ = [
    "Detector",
    "HighEntropyTokenDetector",
    "PatternSpec",
    "RegexDetector",
    "api_key_detector",
    "default_detectors",
    "pii_detector",
    "secret_detector",
]
