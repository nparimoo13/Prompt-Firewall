"""Span masking with typed placeholders such as ``[REDACTED_AWS_KEY]``."""

from __future__ import annotations

from collections.abc import Iterable

from app.core.types import Finding

DEFAULT_PLACEHOLDER = "[REDACTED_{label}]"


def _rank(finding: Finding) -> tuple[float, int]:
    return finding.confidence, len(finding.span)


def redact(text: str, findings: Iterable[Finding], placeholder: str = DEFAULT_PLACEHOLDER) -> str:
    """Replace every finding span with a placeholder.

    Overlapping spans are merged into one placeholder labelled by the most confident
    (then longest) finding in the group. Adjacent, non-overlapping spans stay separate.
    """
    ordered = sorted(findings, key=lambda f: (f.span.start, -f.span.end))
    if not ordered:
        return text
    if max(f.span.end for f in ordered) > len(text):
        raise ValueError("finding span exceeds text length")

    parts: list[str] = []
    cursor = 0
    group_start, group_end, best = ordered[0].span.start, ordered[0].span.end, ordered[0]
    for finding in ordered[1:]:
        if finding.span.start < group_end:
            group_end = max(group_end, finding.span.end)
            if _rank(finding) > _rank(best):
                best = finding
            continue
        parts.append(text[cursor:group_start])
        parts.append(placeholder.format(label=best.type.label))
        cursor = group_end
        group_start, group_end, best = finding.span.start, finding.span.end, finding
    parts.append(text[cursor:group_start])
    parts.append(placeholder.format(label=best.type.label))
    parts.append(text[group_end:])
    return "".join(parts)
