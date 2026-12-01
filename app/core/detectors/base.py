"""Detector protocol and the shared precompiled-regex detector implementation."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from app.core.detectors.validators import Validator
from app.core.types import Finding, FindingType, Span


@runtime_checkable
class Detector(Protocol):
    """Synchronous, CPU-bound detector. Must be pure and thread-safe."""

    name: str

    def detect(self, text: str) -> list[Finding]: ...


@dataclass(frozen=True, slots=True)
class PatternSpec:
    finding_type: FindingType
    pattern: str
    confidence: float
    flags: re.RegexFlag = re.NOFLAG
    validator: Validator | None = None
    span_group: int | str = 0
    """Regex group whose span is reported (and later redacted)."""
    prefilter: tuple[str, ...] = ()
    """Literal substrings, at least one of which must occur for the regex to run at all."""
    prefilter_casefold: bool = False


@dataclass(frozen=True, slots=True)
class _CompiledSpec:
    spec: PatternSpec
    regex: re.Pattern[str]


class RegexDetector:
    """Runs a fixed set of patterns compiled once at construction time."""

    def __init__(self, name: str, specs: Sequence[PatternSpec]) -> None:
        self.name = name
        self._compiled = tuple(
            _CompiledSpec(spec, re.compile(spec.pattern, spec.flags)) for spec in specs
        )

    def detect(self, text: str) -> list[Finding]:
        findings: dict[tuple[FindingType, Span], Finding] = {}
        lowered: str | None = None
        for compiled in self._compiled:
            spec = compiled.spec
            if spec.prefilter:
                if spec.prefilter_casefold:
                    if lowered is None:
                        lowered = text.lower()
                    haystack = lowered
                else:
                    haystack = text
                if not any(needle in haystack for needle in spec.prefilter):
                    continue
            for match in compiled.regex.finditer(text):
                confidence = spec.confidence
                if spec.validator is not None:
                    validated = spec.validator(match, spec.confidence)
                    if validated is None:
                        continue
                    confidence = validated
                start, end = match.span(spec.span_group)
                if start < 0 or end <= start:
                    continue
                key = (spec.finding_type, Span(start, end))
                previous = findings.get(key)
                if previous is None or previous.confidence < confidence:
                    findings[key] = Finding(key[0], key[1], confidence, self.name)
        return list(findings.values())
