"""FirewallEngine: the single decision path shared by the REST and gRPC interfaces."""

from __future__ import annotations

import time
from collections.abc import Sequence

from app.core.detectors import Detector, default_detectors
from app.core.policy import Policy
from app.core.redaction import DEFAULT_PLACEHOLDER, redact
from app.core.types import Action, Decision, Finding, strictest

REDACTION_STAGE = "redaction"
TOTAL_STAGE = "total"


def _elapsed_ms(start_ns: int) -> float:
    return (time.perf_counter_ns() - start_ns) / 1_000_000


def _resolve_overlaps(findings: Sequence[Finding], policy: Policy) -> tuple[Finding, ...]:
    """Drop findings fully contained in a more confident finding with an equal or stricter action.

    This removes e.g. a generic high-entropy hit sitting inside an OpenAI key, while never
    letting deduplication weaken the overall decision.
    """
    ranked = sorted(findings, key=lambda f: (-f.confidence, -len(f.span), f.span.start))
    kept: list[tuple[Finding, int]] = []
    for finding in ranked:
        severity = policy.action_for(finding.type).severity
        if any(
            other.span.contains(finding.span) and other_severity >= severity
            for other, other_severity in kept
        ):
            continue
        kept.append((finding, severity))
    return tuple(sorted((f for f, _ in kept), key=lambda f: (f.span.start, f.span.end)))


class FirewallEngine:
    def __init__(
        self,
        detectors: Sequence[Detector] | None = None,
        *,
        placeholder: str = DEFAULT_PLACEHOLDER,
    ) -> None:
        self._detectors: tuple[Detector, ...] = (
            tuple(detectors) if detectors is not None else default_detectors()
        )
        names = [detector.name for detector in self._detectors]
        reserved = {REDACTION_STAGE, TOTAL_STAGE}
        duplicates = sorted({n for n in names if names.count(n) > 1 or n in reserved})
        if duplicates:
            raise ValueError(f"duplicate or reserved detector names: {duplicates}")
        self._placeholder = placeholder

    @property
    def detector_names(self) -> tuple[str, ...]:
        return tuple(detector.name for detector in self._detectors)

    async def check_input(self, text: str, policy: Policy) -> Decision:
        """Run the input pipeline.

        Async so later tiers (semantic KNN over Redis) can await I/O without changing the
        signature; the pattern tier itself is CPU-only and runs inline.
        """
        return self._run_pattern_tier(text, policy)

    def _run_pattern_tier(self, text: str, policy: Policy) -> Decision:
        total_start = time.perf_counter_ns()
        latency: dict[str, float] = {}
        collected: list[Finding] = []
        short_circuited_by: str | None = None

        for detector in self._detectors:
            if detector.name in policy.disabled_detectors:
                continue
            stage_start = time.perf_counter_ns()
            hits = [f for f in detector.detect(text) if f.confidence >= policy.min_confidence]
            latency[detector.name] = _elapsed_ms(stage_start)
            collected.extend(hits)
            if any(policy.action_for(f.type) is Action.BLOCK for f in hits):
                short_circuited_by = detector.name
                break

        findings = _resolve_overlaps(collected, policy)
        action = strictest(policy.action_for(f.type) for f in findings)

        stage_start = time.perf_counter_ns()
        redacted_text: str | None
        if action is Action.BLOCK:
            redacted_text = None
        elif action is Action.REDACT:
            to_mask = [f for f in findings if policy.action_for(f.type) is Action.REDACT]
            redacted_text = redact(text, to_mask, self._placeholder)
        else:
            redacted_text = text
        latency[REDACTION_STAGE] = _elapsed_ms(stage_start)
        latency[TOTAL_STAGE] = _elapsed_ms(total_start)

        return Decision(
            action=action,
            findings=findings,
            redacted_text=redacted_text,
            latency_breakdown_ms=latency,
            short_circuited_by=short_circuited_by,
        )
