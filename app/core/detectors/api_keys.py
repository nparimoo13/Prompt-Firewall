"""Provider API key detectors (OpenAI, Anthropic, AWS, GitHub, Stripe, Slack, Google)."""

from __future__ import annotations

import re

from app.core.detectors.base import PatternSpec, RegexDetector
from app.core.detectors.validators import is_random_body, token_validator
from app.core.types import FindingType

NAME = "api_keys"

_B = r"(?<![A-Za-z0-9_-])"
_E = r"(?![A-Za-z0-9_-])"

_OPENAI_MARKER = "T3BlbkFJ"
_STRIPE_TEST_CONFIDENCE = 0.75


def _openai_validator(match: re.Match[str], confidence: float) -> float | None:
    body = match.group("body")
    if not is_random_body(body, min_entropy=3.5):
        return None
    return 0.99 if _OPENAI_MARKER in body else confidence


def _stripe_validator(match: re.Match[str], confidence: float) -> float | None:
    if not is_random_body(match.group("body"), min_entropy=3.5):
        return None
    return confidence if match.group("mode") == "live" else _STRIPE_TEST_CONFIDENCE


API_KEY_SPECS: tuple[PatternSpec, ...] = (
    PatternSpec(
        FindingType.OPENAI_API_KEY,
        _B + r"sk-(?!ant-)(?:(?:proj|svcacct|admin)-)?(?P<body>[A-Za-z0-9_-]{32,})" + _E,
        confidence=0.95,
        validator=_openai_validator,
        prefilter=("sk-",),
    ),
    PatternSpec(
        FindingType.ANTHROPIC_API_KEY,
        _B + r"sk-ant-(?:api|admin)\d{2}-(?P<body>[A-Za-z0-9_-]{32,})" + _E,
        confidence=0.99,
        validator=token_validator(3.5),
        prefilter=("sk-ant-",),
    ),
    PatternSpec(
        FindingType.AWS_ACCESS_KEY_ID,
        r"(?<![A-Za-z0-9])(?:AKIA|ASIA|ABIA|ACCA|A3T[A-Z0-9])(?P<body>[A-Z2-7]{16})(?![A-Za-z0-9])",
        confidence=0.95,
        validator=token_validator(2.5),
        prefilter=("AKIA", "ASIA", "ABIA", "ACCA", "A3T"),
    ),
    PatternSpec(
        FindingType.AWS_SECRET_ACCESS_KEY,
        r"aws[\w.-]{0,30}?(?:secret|sk)[\w.-]{0,20}?[\"']?\s*(?:=>|:=|[:=])\s*[\"']?"
        r"(?P<body>[A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])",
        confidence=0.95,
        flags=re.IGNORECASE,
        validator=token_validator(3.5),
        span_group="body",
        prefilter=("aws",),
        prefilter_casefold=True,
    ),
    PatternSpec(
        FindingType.GITHUB_TOKEN,
        r"(?<![A-Za-z0-9_])gh[pousr]_(?P<body>[A-Za-z0-9]{36,251})(?![A-Za-z0-9_])",
        confidence=0.97,
        validator=token_validator(3.5),
        prefilter=("ghp_", "gho_", "ghu_", "ghs_", "ghr_"),
    ),
    PatternSpec(
        FindingType.GITHUB_TOKEN,
        r"(?<![A-Za-z0-9_])github_pat_(?P<body>[A-Za-z0-9_]{82})(?![A-Za-z0-9_])",
        confidence=0.97,
        validator=token_validator(3.5),
        prefilter=("github_pat_",),
    ),
    PatternSpec(
        FindingType.STRIPE_KEY,
        r"(?<![A-Za-z0-9_])(?:sk|rk)_(?P<mode>live|test)_(?P<body>[A-Za-z0-9]{24,247})"
        r"(?![A-Za-z0-9_])",
        confidence=0.99,
        validator=_stripe_validator,
        prefilter=("sk_live_", "sk_test_", "rk_live_", "rk_test_"),
    ),
    PatternSpec(
        FindingType.STRIPE_WEBHOOK_SECRET,
        r"(?<![A-Za-z0-9_])whsec_(?P<body>[A-Za-z0-9+/=]{32,})(?![A-Za-z0-9+/=])",
        confidence=0.9,
        validator=token_validator(3.5),
        prefilter=("whsec_",),
    ),
    PatternSpec(
        FindingType.SLACK_TOKEN,
        r"(?<![A-Za-z0-9-])xox[abposr]-(?P<body>[A-Za-z0-9-]{10,250})(?![A-Za-z0-9-])",
        confidence=0.95,
        validator=token_validator(3.0),
        prefilter=("xox",),
    ),
    PatternSpec(
        FindingType.SLACK_TOKEN,
        r"(?<![A-Za-z0-9-])xapp-(?P<body>\d-[A-Za-z0-9-]{20,250})(?![A-Za-z0-9-])",
        confidence=0.95,
        validator=token_validator(3.0),
        prefilter=("xapp-",),
    ),
    PatternSpec(
        FindingType.SLACK_WEBHOOK,
        r"https://hooks\.slack\.com/(?:services|workflows|triggers)/(?P<body>[A-Za-z0-9_/-]{20,})",
        confidence=0.97,
        validator=token_validator(3.0),
        prefilter=("hooks.slack.com",),
    ),
    PatternSpec(
        FindingType.GOOGLE_API_KEY,
        _B + r"AIza(?P<body>[0-9A-Za-z_-]{35})" + _E,
        confidence=0.95,
        validator=token_validator(3.5),
        prefilter=("AIza",),
    ),
    PatternSpec(
        FindingType.GOOGLE_OAUTH_SECRET,
        _B + r"GOCSPX-(?P<body>[A-Za-z0-9_-]{28})" + _E,
        confidence=0.97,
        validator=token_validator(3.5),
        prefilter=("GOCSPX-",),
    ),
)


def api_key_detector() -> RegexDetector:
    return RegexDetector(NAME, API_KEY_SPECS)
