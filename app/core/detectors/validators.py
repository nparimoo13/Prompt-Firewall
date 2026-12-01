"""Post-match validators that cut regex false positives (entropy, Luhn, placeholder filters)."""

from __future__ import annotations

import itertools
import math
import re
from collections import Counter
from collections.abc import Callable

Validator = Callable[[re.Match[str], float], float | None]
"""Receives the regex match and the spec's base confidence.

Returns the (possibly adjusted) confidence, or ``None`` to reject the match.
"""

_PLACEHOLDER_SUBSTRINGS = (
    "example",
    "sample",
    "dummy",
    "placeholder",
    "your",
    "redacted",
    "changeme",
    "replace",
    "insert",
    "xxxx",
    "....",
    "****",
    "<",
    ">",
    "{",
    "}",
    "$",
)

_PLACEHOLDER_EXACT = frozenset(
    {
        "password",
        "passwd",
        "pass",
        "pwd",
        "secret",
        "changeme",
        "null",
        "none",
        "nil",
        "undefined",
        "true",
        "false",
        "string",
        "token",
        "apikey",
        "api_key",
        "value",
        "hidden",
        "masked",
        "default",
    }
)

_REPEATED_RUN = re.compile(r"(.)\1{5,}")
_SEQUENTIAL_RUN_LENGTH = 6


def shannon_entropy(value: str) -> float:
    """Shannon entropy in bits per character."""
    if not value:
        return 0.0
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in Counter(value).values())


def luhn_valid(digits: str) -> bool:
    if not digits.isdigit():
        return False
    total = 0
    for index, char in enumerate(reversed(digits)):
        digit = ord(char) - 48
        if index % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def _has_sequential_run(value: str) -> bool:
    streak = 1
    for previous, current in itertools.pairwise(value):
        if current.isalnum() and ord(current) - ord(previous) == 1:
            streak += 1
            if streak >= _SEQUENTIAL_RUN_LENGTH:
                return True
        else:
            streak = 1
    return False


def looks_like_placeholder(value: str) -> bool:
    """True for documentation stand-ins such as ``YOUR_API_KEY``, ``xxxx`` or ``${VAR}``."""
    lowered = value.lower()
    if lowered in _PLACEHOLDER_EXACT:
        return True
    if any(marker in lowered for marker in _PLACEHOLDER_SUBSTRINGS):
        return True
    return bool(_REPEATED_RUN.search(lowered)) or _has_sequential_run(lowered)


def is_random_body(body: str | None, min_entropy: float) -> bool:
    return (
        bool(body)
        and not looks_like_placeholder(body or "")
        and (shannon_entropy(body or "") >= min_entropy)
    )


def token_validator(min_entropy: float, group: str = "body") -> Validator:
    """Reject matches whose random part is a placeholder or too low-entropy to be a real key."""

    def validate(match: re.Match[str], confidence: float) -> float | None:
        return confidence if is_random_body(match.group(group), min_entropy) else None

    return validate
