"""Core domain types shared by every firewall interface (REST, gRPC, eval, bench)."""

from __future__ import annotations

import enum
from collections.abc import Iterable, Mapping
from dataclasses import dataclass


class Action(enum.StrEnum):
    ALLOW = "ALLOW"
    REDACT = "REDACT"
    BLOCK = "BLOCK"

    @property
    def severity(self) -> int:
        return _ACTION_SEVERITY[self]


_ACTION_SEVERITY: dict[Action, int] = {Action.ALLOW: 0, Action.REDACT: 1, Action.BLOCK: 2}


def strictest(actions: Iterable[Action]) -> Action:
    return max(actions, key=lambda action: action.severity, default=Action.ALLOW)


class Category(enum.StrEnum):
    API_KEY = "api_key"
    SECRET = "secret"
    PII = "pii"


class FindingType(enum.StrEnum):
    OPENAI_API_KEY = "openai_api_key"
    ANTHROPIC_API_KEY = "anthropic_api_key"
    AWS_ACCESS_KEY_ID = "aws_access_key_id"
    AWS_SECRET_ACCESS_KEY = "aws_secret_access_key"
    GITHUB_TOKEN = "github_token"
    STRIPE_KEY = "stripe_key"
    STRIPE_WEBHOOK_SECRET = "stripe_webhook_secret"
    SLACK_TOKEN = "slack_token"
    SLACK_WEBHOOK = "slack_webhook"
    GOOGLE_API_KEY = "google_api_key"
    GOOGLE_OAUTH_SECRET = "google_oauth_secret"
    HIGH_ENTROPY_TOKEN = "high_entropy_token"

    PRIVATE_KEY = "private_key"
    JWT = "jwt"
    CONNECTION_STRING = "connection_string"
    PASSWORD = "password"
    SECRET_ASSIGNMENT = "secret_assignment"
    BEARER_TOKEN = "bearer_token"

    EMAIL = "email"
    PHONE_NUMBER = "phone_number"
    SSN = "ssn"
    CREDIT_CARD = "credit_card"
    IP_ADDRESS = "ip_address"

    @property
    def category(self) -> Category:
        return _TYPE_META[self][0]

    @property
    def label(self) -> str:
        """Short uppercase label used in redaction placeholders, e.g. ``AWS_KEY``."""
        return _TYPE_META[self][1]


_TYPE_META: dict[FindingType, tuple[Category, str]] = {
    FindingType.OPENAI_API_KEY: (Category.API_KEY, "OPENAI_KEY"),
    FindingType.ANTHROPIC_API_KEY: (Category.API_KEY, "ANTHROPIC_KEY"),
    FindingType.AWS_ACCESS_KEY_ID: (Category.API_KEY, "AWS_KEY"),
    FindingType.AWS_SECRET_ACCESS_KEY: (Category.API_KEY, "AWS_SECRET"),
    FindingType.GITHUB_TOKEN: (Category.API_KEY, "GITHUB_TOKEN"),
    FindingType.STRIPE_KEY: (Category.API_KEY, "STRIPE_KEY"),
    FindingType.STRIPE_WEBHOOK_SECRET: (Category.API_KEY, "STRIPE_WEBHOOK_SECRET"),
    FindingType.SLACK_TOKEN: (Category.API_KEY, "SLACK_TOKEN"),
    FindingType.SLACK_WEBHOOK: (Category.API_KEY, "SLACK_WEBHOOK"),
    FindingType.GOOGLE_API_KEY: (Category.API_KEY, "GOOGLE_API_KEY"),
    FindingType.GOOGLE_OAUTH_SECRET: (Category.API_KEY, "GOOGLE_OAUTH_SECRET"),
    FindingType.HIGH_ENTROPY_TOKEN: (Category.API_KEY, "SECRET_TOKEN"),
    FindingType.PRIVATE_KEY: (Category.SECRET, "PRIVATE_KEY"),
    FindingType.JWT: (Category.SECRET, "JWT"),
    FindingType.CONNECTION_STRING: (Category.SECRET, "DB_CREDENTIAL"),
    FindingType.PASSWORD: (Category.SECRET, "PASSWORD"),
    FindingType.SECRET_ASSIGNMENT: (Category.SECRET, "SECRET"),
    FindingType.BEARER_TOKEN: (Category.SECRET, "BEARER_TOKEN"),
    FindingType.EMAIL: (Category.PII, "EMAIL"),
    FindingType.PHONE_NUMBER: (Category.PII, "PHONE"),
    FindingType.SSN: (Category.PII, "SSN"),
    FindingType.CREDIT_CARD: (Category.PII, "CREDIT_CARD"),
    FindingType.IP_ADDRESS: (Category.PII, "IP_ADDRESS"),
}


@dataclass(frozen=True, slots=True, order=True)
class Span:
    """Half-open character interval ``[start, end)`` into the inspected text."""

    start: int
    end: int

    def __post_init__(self) -> None:
        if self.start < 0 or self.end <= self.start:
            raise ValueError(f"invalid span [{self.start}, {self.end})")

    def __len__(self) -> int:
        return self.end - self.start

    def contains(self, other: Span) -> bool:
        return self.start <= other.start and other.end <= self.end

    def overlaps(self, other: Span) -> bool:
        return self.start < other.end and other.start < self.end


@dataclass(frozen=True, slots=True)
class Finding:
    """A detector hit. Deliberately carries no matched text so it is safe to log and persist."""

    type: FindingType
    span: Span
    confidence: float
    detector_name: str

    @property
    def category(self) -> Category:
        return self.type.category


@dataclass(frozen=True, slots=True)
class Decision:
    """Outcome of an input check.

    ``redacted_text`` is the text that may be forwarded to the model: the original text on
    ALLOW, the masked text on REDACT, and ``None`` on BLOCK. On BLOCK the findings list is
    partial when ``short_circuited_by`` is set, because later detectors never ran.
    """

    action: Action
    findings: tuple[Finding, ...]
    redacted_text: str | None
    latency_breakdown_ms: Mapping[str, float]
    short_circuited_by: str | None = None
