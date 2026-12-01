"""PII detectors: emails, phone numbers, SSNs, payment cards (Luhn + IIN), IP addresses."""

from __future__ import annotations

import ipaddress
import re

from app.core.detectors.base import PatternSpec, RegexDetector
from app.core.detectors.validators import luhn_valid
from app.core.types import FindingType

NAME = "pii"

_PRIVATE_IP_CONFIDENCE = 0.6
_DOCUMENTATION_NETWORKS = tuple(
    ipaddress.ip_network(net)
    for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
)
_NON_DIGITS = re.compile(r"\D")


def _email_validator(match: re.Match[str], confidence: float) -> float | None:
    text = match.string
    token_start = max(text.rfind(" ", 0, match.start()), text.rfind("\n", 0, match.start())) + 1
    if "://" in text[token_start : match.start()]:
        return None  # userinfo inside a URI such as scheme://user:pass@host
    if match.group().lower().startswith("git@"):
        return None
    return confidence


def _phone_validator(match: re.Match[str], confidence: float) -> float | None:
    value = match.group()
    digits = _NON_DIGITS.sub("", value)
    if not 8 <= len(digits) <= 15:
        return None
    if any(pair in value for pair in ("  ", "--", "..", "((", "))")):
        return None
    return confidence


def _ssn_parts_valid(digits: str) -> bool:
    area, group, serial = digits[:3], digits[3:5], digits[5:]
    return (
        area not in {"000", "666"}
        and not area.startswith("9")
        and group != "00"
        and serial != "0000"
    )


def _ssn_validator(match: re.Match[str], confidence: float) -> float | None:
    return confidence if _ssn_parts_valid(_NON_DIGITS.sub("", match.group("ssn"))) else None


def _card_brand_valid(digits: str) -> bool:
    length = len(digits)
    p2, p3, p4, p6 = int(digits[:2]), int(digits[:3]), int(digits[:4]), int(digits[:6])
    if digits[0] == "4":
        return length in (13, 16, 19)
    if 51 <= p2 <= 55 or 2221 <= p4 <= 2720:
        return length == 16
    if p2 in (34, 37):
        return length == 15
    if p4 == 6011 or p2 == 65 or 644 <= p3 <= 649 or 622126 <= p6 <= 622925:
        return length in (16, 19)
    if 3528 <= p4 <= 3589:
        return 16 <= length <= 19
    if p2 in (36, 38, 39) or 300 <= p3 <= 305:
        return length in (14, 16, 19)
    if p2 == 62:
        return 16 <= length <= 19
    return False


def _card_validator(match: re.Match[str], confidence: float) -> float | None:
    digits = _NON_DIGITS.sub("", match.group())
    if not 13 <= len(digits) <= 19 or len(set(digits)) == 1:
        return None
    if not _card_brand_valid(digits) or not luhn_valid(digits):
        return None
    return confidence


def _ip_validator(match: re.Match[str], confidence: float) -> float | None:
    candidate = match.group()
    try:
        address = ipaddress.ip_address(candidate)
    except ValueError:
        return None
    if (
        address.is_loopback
        or address.is_unspecified
        or address.is_link_local
        or address.is_reserved
        or address.is_multicast
        or any(address in network for network in _DOCUMENTATION_NETWORKS)
    ):
        return None
    return _PRIVATE_IP_CONFIDENCE if address.is_private else confidence


# Patterns open with a character class, or a lookahead, before any lookbehind boundary check:
# CPython's regex engine can then skip non-candidate positions quickly, which measured
# 2-4x faster on 8KB prompts than leading with the lookbehind. Range checks (SSN areas,
# IPv4 octets) live in validators for the same reason.
PII_SPECS: tuple[PatternSpec, ...] = (
    PatternSpec(
        FindingType.EMAIL,
        r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@"
        r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}(?![A-Za-z0-9-])",
        confidence=0.95,
        validator=_email_validator,
        prefilter=("@",),
    ),
    PatternSpec(
        FindingType.SSN,
        r"(?P<ssn>\d(?<![\w-]\d)\d{2}(?P<sep>[- ])\d{2}(?P=sep)\d{4})(?![\w-])",
        confidence=0.9,
        validator=_ssn_validator,
    ),
    PatternSpec(
        FindingType.SSN,
        r"\b(?:ssn|social[ -]security(?:[ -]number)?)\b\D{0,20}?(?P<ssn>\d{9})(?!\d)",
        confidence=0.85,
        flags=re.IGNORECASE,
        validator=_ssn_validator,
        span_group="ssn",
        prefilter=("ssn", "social"),
        prefilter_casefold=True,
    ),
    PatternSpec(
        FindingType.CREDIT_CARD,
        r"\d(?<![\d-]\d)(?:\d{12,18}"
        r"|\d{3}(?P<s1>[ -])\d{4}(?P=s1)\d{4}(?P=s1)\d{4}(?:(?P=s1)\d{3})?"
        r"|\d{3}(?P<s2>[ -])\d{6}(?P=s2)\d{4,5})(?![\d-])",
        confidence=0.95,
        validator=_card_validator,
    ),
    PatternSpec(
        FindingType.PHONE_NUMBER,
        r"(?=[+(1-9])(?<![\w+])(?:\+?1[ .-]?)?(?:\([2-9]\d{2}\) ?|[2-9]\d{2}[ .-])"
        r"[2-9]\d{2}[ .-]\d{4}(?!\w|-\d)",
        confidence=0.85,
        validator=_phone_validator,
    ),
    PatternSpec(
        FindingType.PHONE_NUMBER,
        r"(?<![\w+])\+[1-9][\d .()-]{6,20}\d(?!\d)",
        confidence=0.8,
        validator=_phone_validator,
        prefilter=("+",),
    ),
    PatternSpec(
        FindingType.IP_ADDRESS,
        r"\d(?<![\w.]\d)\d{0,2}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?!\.?\d|\w)",
        confidence=0.9,
        validator=_ip_validator,
        prefilter=(".",),
    ),
    PatternSpec(
        FindingType.IP_ADDRESS,
        r"(?=[0-9A-Fa-f]{0,4}:[0-9A-Fa-f]{0,4}:)(?<![\w:])"
        r"(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])",
        confidence=0.9,
        validator=_ip_validator,
        prefilter=(":",),
    ),
)


def pii_detector() -> RegexDetector:
    return RegexDetector(NAME, PII_SPECS)
