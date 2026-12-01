from __future__ import annotations

import re

import pytest
from hypothesis import given
from hypothesis import strategies as st

from app.core.redaction import redact
from app.core.types import Finding, FindingType, Span


def finding(start: int, end: int, t: FindingType = FindingType.EMAIL, conf: float = 0.9) -> Finding:
    return Finding(t, Span(start, end), conf, "test")


def test_replaces_span_with_typed_placeholder() -> None:
    text = "key AKIA0000 end"
    assert redact(text, [finding(4, 12, FindingType.AWS_ACCESS_KEY_ID)]) == (
        "key [REDACTED_AWS_KEY] end"
    )


def test_multiple_spans_keep_surrounding_text() -> None:
    text = "a@b.co and c@d.co"
    assert redact(text, [finding(11, 17), finding(0, 6)]) == (
        "[REDACTED_EMAIL] and [REDACTED_EMAIL]"
    )


def test_overlapping_spans_merge_and_use_most_confident_label() -> None:
    text = "0123456789"
    findings = [
        finding(0, 6, FindingType.HIGH_ENTROPY_TOKEN, 0.7),
        finding(3, 10, FindingType.OPENAI_API_KEY, 0.95),
    ]
    assert redact(text, findings) == "[REDACTED_OPENAI_KEY]"


def test_adjacent_spans_are_not_merged() -> None:
    assert redact("abcd", [finding(0, 2), finding(2, 4, FindingType.SSN)]) == (
        "[REDACTED_EMAIL][REDACTED_SSN]"
    )


def test_no_findings_returns_text_unchanged() -> None:
    assert redact("hello", []) == "hello"


def test_custom_placeholder_format() -> None:
    assert redact("hi bob", [finding(3, 6)], placeholder="<{label}>") == "hi <EMAIL>"


def test_span_beyond_text_is_rejected() -> None:
    with pytest.raises(ValueError, match="exceeds"):
        redact("short", [finding(0, 10)])


@st.composite
def text_and_spans(draw: st.DrawFn) -> tuple[str, list[Finding]]:
    text = draw(st.text(alphabet="abcdef xyz012", min_size=1, max_size=80))
    spans = draw(
        st.lists(
            st.tuples(st.integers(0, len(text) - 1), st.integers(1, len(text))),
            max_size=6,
        )
    )
    findings = [finding(min(a, b), max(a, b)) for a, b in spans if min(a, b) < max(a, b)]
    return text, findings


@given(text_and_spans())
def test_redaction_removes_exactly_the_masked_characters(case: tuple[str, list[Finding]]) -> None:
    text, findings = case
    masked = {i for fd in findings for i in range(fd.span.start, fd.span.end)}
    expected_kept = "".join(c for i, c in enumerate(text) if i not in masked)
    assert re.sub(r"\[REDACTED_EMAIL\]", "", redact(text, findings)) == expected_kept
