"""Generic high-entropy token detector for credentials without a known prefix."""

from __future__ import annotations

import math
import re

from app.core.detectors.validators import looks_like_placeholder, shannon_entropy
from app.core.types import Finding, FindingType, Span

NAME = "high_entropy"

_TOKEN = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{20,}={0,2}(?![A-Za-z0-9+/=_-])")
_HEX_LIKE = re.compile(r"[0-9a-fA-F-]+")
_WORD_RUN = re.compile(r"[A-Z]?[a-z]{3,}|[A-Z]{4,}")


def word_coverage(token: str) -> float:
    """Fraction of characters inside word-like runs (``Account``, ``HTTP``)."""
    return sum(len(m.group()) for m in _WORD_RUN.finditer(token)) / len(token)


class HighEntropyTokenDetector:
    """Flags long tokens whose character distribution looks random.

    A candidate must be at least ``min_length`` chars, mix upper case, lower case and digits,
    reach ``min(entropy_factor * log2(len), entropy_cap)`` bits/char, and have less than
    ``max_word_coverage`` of its characters inside word-like runs. The coverage rule rejects
    CamelCase identifiers and file paths whose entropy overlaps random tokens.

    Hex-only strings (UUIDs, git SHAs, digests) are skipped by design: they are common in
    prompts and rarely bare secrets. Hex secrets in ``key = value`` syntax are still caught
    by the secrets detector. Default thresholds were tuned against seeded random base62
    tokens versus identifier/path samples; see ``tests/core/test_entropy_detector.py``.
    """

    def __init__(
        self,
        name: str = NAME,
        *,
        min_length: int = 20,
        entropy_factor: float = 0.85,
        entropy_cap: float = 4.2,
        max_word_coverage: float = 0.7,
        confidence: float = 0.7,
    ) -> None:
        self.name = name
        self._min_length = min_length
        self._entropy_factor = entropy_factor
        self._entropy_cap = entropy_cap
        self._max_word_coverage = max_word_coverage
        self._confidence = confidence

    def threshold(self, length: int) -> float:
        return min(self._entropy_factor * math.log2(length), self._entropy_cap)

    def is_candidate_secret(self, token: str) -> bool:
        core = token.rstrip("=")
        if len(core) < self._min_length or _HEX_LIKE.fullmatch(core):
            return False
        if not (
            any(c.isdigit() for c in core)
            and any(c.isupper() for c in core)
            and any(c.islower() for c in core)
        ):
            return False
        if looks_like_placeholder(core) or word_coverage(core) >= self._max_word_coverage:
            return False
        return shannon_entropy(core) >= self.threshold(len(core))

    def detect(self, text: str) -> list[Finding]:
        return [
            Finding(
                FindingType.HIGH_ENTROPY_TOKEN,
                Span(match.start(), match.end()),
                self._confidence,
                self.name,
            )
            for match in _TOKEN.finditer(text)
            if self.is_candidate_secret(match.group())
        ]
