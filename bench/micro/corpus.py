"""Deterministic benchmark prompts of an exact byte size.

Filler is realistic technical-support text that deliberately includes false-positive bait
(UUIDs, git SHAs, paths, identifiers, timestamps) so the "clean" scenario exercises every
validator rather than just scanning plain prose.
"""

from __future__ import annotations

import random
from enum import StrEnum

from tests import factories as f

_FILLER = (
    "Our deploy pipeline fails intermittently after the cache warm-up step finishes.",
    "The job id is 550e8400-e29b-41d4-a716-446655440000 and it ran on commit 9fceb02d0ae5.",
    "Stack trace points at /srv/app/handlers/OrderSettlementHandler.py line 212.",
    "We call getUserAccountSettingsById2024 before the retry loop kicks in.",
    "Logs show the request started at 2024-12-01T08:07:00Z and timed out after 30s.",
    "Can you suggest a backoff strategy that keeps p99 latency under 250 ms?",
    "The pod api-deployment-7d9f8b6c5d-x2kqp restarted three times overnight.",
    "Please rewrite the function so that it is idempotent and easier to test.",
    "Version 3.12.4 of the runtime fixed a similar issue according to the changelog.",
    "Explain the trade-offs between optimistic and pessimistic locking here.",
)


class Scenario(StrEnum):
    CLEAN = "clean"
    PII = "pii"
    SECRET = "secret"
    MIXED = "mixed"


def _sensitive_items(scenario: Scenario, seed: int) -> list[str]:
    pii = [
        "Reach me at alice.nguyen@example.com or (415) 555-0132.",
        f"My card {f.group_digits(f.luhn_number('4', 16, seed), (4, 4, 4, 4))} was charged.",
        "The customer SSN on file is 536-22-1234.",
        "The upstream host is 93.184.216.34.",
    ]
    secrets = [
        f"Here is the key we use: {f.openai_project_key(seed)}",
        f"aws_secret_access_key = {f.aws_secret_access_key(seed)}",
        f"DATABASE_URL=postgres://app:{f.mixed_token(16, seed)}@db.internal:5432/orders",
    ]
    if scenario is Scenario.PII:
        return pii
    if scenario is Scenario.SECRET:
        return secrets
    if scenario is Scenario.MIXED:
        return [item for pair in zip(pii, secrets, strict=False) for item in pair] + pii[3:]
    return []


def build_prompt(size_bytes: int, scenario: Scenario, seed: int = 1234) -> str:
    """Return an ASCII prompt of exactly ``size_bytes`` with sensitive items spread through it."""
    rng = random.Random(seed)
    items = _sensitive_items(scenario, seed)
    sentences: list[str] = []
    length = sum(len(item) + 1 for item in items)
    while length < size_bytes:
        sentence = rng.choice(_FILLER)
        sentences.append(sentence)
        length += len(sentence) + 1
    # Spread items evenly over the first 80% so trimming the tail never cuts one off.
    span = max(int(len(sentences) * 0.8), 1)
    for k, item in reversed(list(enumerate(items))):
        sentences.insert(k * span // len(items), item)
    prompt = " ".join(sentences)[:size_bytes]
    if any(item not in prompt for item in items):
        raise ValueError(f"size {size_bytes} too small for scenario {scenario}")
    if len(prompt.encode()) != size_bytes:
        raise AssertionError("corpus must be ASCII")
    return prompt
