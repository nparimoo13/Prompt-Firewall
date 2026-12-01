"""Secret detectors: private keys, JWTs, credentialed connection strings, config assignments."""

from __future__ import annotations

import base64
import binascii
import json
import re

from app.core.detectors.base import PatternSpec, RegexDetector
from app.core.detectors.validators import (
    is_random_body,
    looks_like_placeholder,
    shannon_entropy,
)
from app.core.types import FindingType

NAME = "secrets"

_PEM_LABEL = r"(?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?"
_PEM_BODY_CHARS = r"[A-Za-z0-9+/=\s:,.-]"
_PEM_MIN_BASE64_LINE = re.compile(r"[A-Za-z0-9+/]{40,}")
_DOTTED_REFERENCE = re.compile(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+")

# Quoted or bare value terminated by a quote, whitespace, separator or end of input.
_ASSIGNED_VALUE = (
    r"(?P<q>[\"']?)(?P<secret>[^\s\"'`,;(){}\[\]<>$]{6,256})(?P=q)(?=[\s\"'`,;)}\]]|$)"
)
_ASSIGN_OP = r"[\"']?\s*(?:=>|:=|[:=])\s*"

_PASSWORD_KEYWORDS = r"(?:password|passwd|passphrase|pwd)"
_SECRET_KEYWORDS = (
    r"(?:client[_-]?secret|secret[_-]?key|secret|api[_-]?key|apikey|access[_-]?key"
    r"|access[_-]?token|auth[_-]?token|refresh[_-]?token|private[_-]?key|token)"
)

# A lookahead on the possible first characters lets CPython's regex engine skip most
# positions before trying the case-insensitive keyword alternation (~2x faster measured).
_FIRST_CHAR_HINT_SECRET = r"(?=[csaprtCSAPRT])"

_SECRET_MIN_ENTROPY = 2.5


def _private_key_validator(match: re.Match[str], confidence: float) -> float | None:
    body = match.group("body") or ""
    return confidence if _PEM_MIN_BASE64_LINE.search(body) else None


def _jwt_validator(match: re.Match[str], confidence: float) -> float | None:
    header = match.group("header")
    try:
        decoded = json.loads(base64.urlsafe_b64decode(header + "=" * (-len(header) % 4)))
    except (ValueError, binascii.Error):
        return None
    if isinstance(decoded, dict) and ("alg" in decoded or "typ" in decoded):
        return confidence
    return None


def _connection_string_validator(match: re.Match[str], confidence: float) -> float | None:
    return None if looks_like_placeholder(match.group("secret")) else confidence


def _is_code_reference(match: re.Match[str]) -> bool:
    return not match.group("q") and bool(_DOTTED_REFERENCE.fullmatch(match.group("secret")))


def _password_validator(match: re.Match[str], confidence: float) -> float | None:
    value = match.group("secret")
    if looks_like_placeholder(value) or _is_code_reference(match):
        return None
    return confidence


def _secret_assignment_validator(match: re.Match[str], confidence: float) -> float | None:
    value = match.group("secret")
    if looks_like_placeholder(value) or _is_code_reference(match) or value.isdigit():
        return None
    return confidence if shannon_entropy(value) >= _SECRET_MIN_ENTROPY else None


def _bearer_validator(match: re.Match[str], confidence: float) -> float | None:
    return confidence if is_random_body(match.group("secret"), min_entropy=3.0) else None


SECRET_SPECS: tuple[PatternSpec, ...] = (
    PatternSpec(
        FindingType.PRIVATE_KEY,
        rf"-----BEGIN {_PEM_LABEL}-----(?P<body>{_PEM_BODY_CHARS}{{0,16384}}?)"
        rf"(?:-----END {_PEM_LABEL}-----|(?!{_PEM_BODY_CHARS}))",
        confidence=0.99,
        validator=_private_key_validator,
        prefilter=("PRIVATE KEY",),
    ),
    PatternSpec(
        FindingType.JWT,
        r"(?<![A-Za-z0-9_-])(?P<header>eyJ[A-Za-z0-9_-]{5,})\.eyJ[A-Za-z0-9_-]{5,}"
        r"\.[A-Za-z0-9_-]*(?![A-Za-z0-9_-])",
        confidence=0.97,
        validator=_jwt_validator,
        prefilter=("eyJ",),
    ),
    PatternSpec(
        FindingType.CONNECTION_STRING,
        r"(?=[pmrascPMRASC])\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql|sqlserver"
        r"|cockroachdb|clickhouse)(?:\+[a-z0-9]+)?://[^\s:/@'\"]*:(?P<secret>[^\s@/'\"]+)"
        r"@[^\s/'\"]+",
        confidence=0.95,
        flags=re.IGNORECASE,
        validator=_connection_string_validator,
        span_group="secret",
        prefilter=("://",),
    ),
    PatternSpec(
        FindingType.PASSWORD,
        _PASSWORD_KEYWORDS + _ASSIGN_OP + _ASSIGNED_VALUE,
        confidence=0.85,
        flags=re.IGNORECASE,
        validator=_password_validator,
        span_group="secret",
        prefilter=("pass", "pwd"),
        prefilter_casefold=True,
    ),
    PatternSpec(
        FindingType.SECRET_ASSIGNMENT,
        _FIRST_CHAR_HINT_SECRET + _SECRET_KEYWORDS + _ASSIGN_OP + _ASSIGNED_VALUE,
        confidence=0.8,
        flags=re.IGNORECASE,
        validator=_secret_assignment_validator,
        span_group="secret",
        prefilter=("secret", "key", "token"),
        prefilter_casefold=True,
    ),
    PatternSpec(
        FindingType.BEARER_TOKEN,
        r"\bbearer\s+(?P<secret>[A-Za-z0-9._~+/-]{16,}=*)",
        confidence=0.9,
        flags=re.IGNORECASE,
        validator=_bearer_validator,
        span_group="secret",
        prefilter=("bearer",),
        prefilter_casefold=True,
    ),
)


def secret_detector() -> RegexDetector:
    return RegexDetector(NAME, SECRET_SPECS)
