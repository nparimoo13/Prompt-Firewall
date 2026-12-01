from __future__ import annotations

import pytest
from hypothesis import given
from hypothesis import strategies as st

from app.core.detectors.validators import looks_like_placeholder, luhn_valid, shannon_entropy
from tests import factories as f


@pytest.mark.parametrize(
    ("value", "expected"),
    [("", 0.0), ("aaaa", 0.0), ("ab", 1.0), ("abcd", 2.0), ("aabb", 1.0)],
)
def test_shannon_entropy_known_values(value: str, expected: float) -> None:
    assert shannon_entropy(value) == pytest.approx(expected)


@given(st.text(min_size=1, max_size=200))
def test_entropy_is_bounded_by_log2_of_distinct_symbols(value: str) -> None:
    import math

    assert 0.0 <= shannon_entropy(value) <= math.log2(len(set(value))) + 1e-9


@pytest.mark.parametrize(
    ("digits", "expected"),
    [
        ("79927398713", True),  # canonical Luhn example
        ("79927398710", False),
        ("0", True),
        ("", False),
        ("4111x11111111111", False),
    ],
)
def test_luhn_known_values(digits: str, expected: bool) -> None:
    assert luhn_valid(digits) is expected


@given(st.integers(min_value=0, max_value=10_000))
def test_luhn_accepts_generated_numbers_and_rejects_single_digit_changes(seed: int) -> None:
    number = f.luhn_number("4", 16, seed)
    assert luhn_valid(number)
    mutated = number[:-1] + str((int(number[-1]) + 1) % 10)
    assert not luhn_valid(mutated)


@pytest.mark.parametrize(
    "value",
    [
        "YOUR_API_KEY",
        "your-key-here",
        "xxxxxxxxxxxxxxxx",
        "EXAMPLEKEY",
        "${DB_PASSWORD}",
        "<token>",
        "********",
        "changeme",
        "password",
        "abcdefghij",
        "0123456789",
        "aaaaaa1",
    ],
)
def test_placeholders_are_recognised(value: str) -> None:
    assert looks_like_placeholder(value)


@pytest.mark.parametrize("seed", range(20))
def test_random_tokens_are_not_placeholders(seed: int) -> None:
    assert not looks_like_placeholder(f.mixed_token(40, seed))
