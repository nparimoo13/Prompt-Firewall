from __future__ import annotations

import dataclasses

import pytest
from pydantic import ValidationError

from app.core import Action, Category, Finding, FindingType, FirewallEngine, Policy, Span
from app.core.detectors import Detector, default_detectors
from tests import factories as f


class SpyDetector:
    def __init__(self, name: str, findings: list[Finding] | None = None) -> None:
        self.name = name
        self._findings = findings or []
        self.calls = 0

    def detect(self, text: str) -> list[Finding]:
        self.calls += 1
        return list(self._findings)


@pytest.fixture(scope="module")
def engine() -> FirewallEngine:
    return FirewallEngine()


async def test_clean_prompt_is_allowed_unchanged(engine: FirewallEngine) -> None:
    text = "Summarise the attached meeting notes in three bullet points."
    decision = await engine.check_input(text, Policy())
    assert decision.action is Action.ALLOW
    assert decision.findings == ()
    assert decision.redacted_text == text
    assert decision.short_circuited_by is None


async def test_pii_is_redacted_with_typed_placeholders(engine: FirewallEngine) -> None:
    text = "Email alice@example.com or call (415) 555-0132 about the refund."
    decision = await engine.check_input(text, Policy())
    assert decision.action is Action.REDACT
    assert decision.redacted_text == (
        "Email [REDACTED_EMAIL] or call [REDACTED_PHONE] about the refund."
    )
    assert {fd.type for fd in decision.findings} == {FindingType.EMAIL, FindingType.PHONE_NUMBER}


async def test_api_key_blocks_and_short_circuits(engine: FirewallEngine) -> None:
    decision = await engine.check_input(
        f"Why does {f.aws_access_key_id()} fail? I'm alice@example.com", Policy()
    )
    assert decision.action is Action.BLOCK
    assert decision.redacted_text is None
    assert decision.short_circuited_by == "api_keys"
    assert "pii" not in decision.latency_breakdown_ms
    assert [fd.type for fd in decision.findings] == [FindingType.AWS_ACCESS_KEY_ID]


async def test_short_circuit_skips_later_detectors() -> None:
    blocking = SpyDetector("first", [Finding(FindingType.PRIVATE_KEY, Span(0, 3), 0.99, "first")])
    later = SpyDetector("second")
    decision = await FirewallEngine([blocking, later]).check_input("abcdef", Policy())
    assert decision.action is Action.BLOCK
    assert (blocking.calls, later.calls) == (1, 0)


async def test_redact_findings_do_not_short_circuit() -> None:
    first = SpyDetector("first", [Finding(FindingType.EMAIL, Span(0, 3), 0.9, "first")])
    second = SpyDetector("second")
    await FirewallEngine([first, second]).check_input("abcdef", Policy())
    assert second.calls == 1


async def test_policy_can_downgrade_secrets_to_redaction(engine: FirewallEngine) -> None:
    key = f.openai_project_key()
    policy = Policy(category_actions={Category.API_KEY: Action.REDACT})
    decision = await engine.check_input(f"use {key} please", policy)
    assert decision.action is Action.REDACT
    assert decision.redacted_text == "use [REDACTED_OPENAI_KEY] please"


async def test_overlapping_generic_hit_is_deduplicated(engine: FirewallEngine) -> None:
    policy = Policy(category_actions={Category.API_KEY: Action.REDACT})
    decision = await engine.check_input(f"key {f.openai_project_key()}", policy)
    assert [fd.type for fd in decision.findings] == [FindingType.OPENAI_API_KEY]


async def test_dedupe_never_weakens_the_decision() -> None:
    outer = Finding(FindingType.EMAIL, Span(0, 10), 0.99, "a")
    inner = Finding(FindingType.HIGH_ENTROPY_TOKEN, Span(2, 8), 0.7, "b")
    policy = Policy(type_actions={FindingType.HIGH_ENTROPY_TOKEN: Action.BLOCK})
    engine = FirewallEngine([SpyDetector("a", [outer]), SpyDetector("b", [inner])])
    decision = await engine.check_input("0123456789", policy)
    assert decision.action is Action.BLOCK
    assert len(decision.findings) == 2


async def test_pii_can_be_escalated_to_block(engine: FirewallEngine) -> None:
    policy = Policy(category_actions={Category.PII: Action.BLOCK})
    decision = await engine.check_input("ssn 536-22-1234", policy)
    assert decision.action is Action.BLOCK


async def test_type_override_beats_category(engine: FirewallEngine) -> None:
    policy = Policy(type_actions={FindingType.IP_ADDRESS: Action.ALLOW})
    decision = await engine.check_input("ping 93.184.216.34", policy)
    assert decision.action is Action.ALLOW
    assert decision.redacted_text == "ping 93.184.216.34"
    assert [fd.type for fd in decision.findings] == [FindingType.IP_ADDRESS]


async def test_allowed_findings_are_left_unmasked_in_redact_decisions(
    engine: FirewallEngine,
) -> None:
    policy = Policy(type_actions={FindingType.IP_ADDRESS: Action.ALLOW})
    decision = await engine.check_input("bob@corp.io from 93.184.216.34", policy)
    assert decision.redacted_text == "[REDACTED_EMAIL] from 93.184.216.34"


async def test_min_confidence_filters_weak_findings(engine: FirewallEngine) -> None:
    text = f"test key {f.stripe_secret_key(mode='test')}"
    assert (await engine.check_input(text, Policy())).action is Action.BLOCK
    strict = Policy(min_confidence=0.8, disabled_detectors=frozenset({"high_entropy"}))
    assert (await engine.check_input(text, strict)).action is Action.ALLOW


async def test_disabled_detectors_do_not_run(engine: FirewallEngine) -> None:
    policy = Policy(disabled_detectors=frozenset({"pii"}))
    decision = await engine.check_input("alice@example.com", policy)
    assert decision.action is Action.ALLOW
    assert "pii" not in decision.latency_breakdown_ms


async def test_latency_breakdown_covers_every_stage(engine: FirewallEngine) -> None:
    decision = await engine.check_input("hello alice@example.com", Policy())
    assert set(decision.latency_breakdown_ms) == {*engine.detector_names, "redaction", "total"}
    assert all(v >= 0 for v in decision.latency_breakdown_ms.values())
    stages = sum(v for k, v in decision.latency_breakdown_ms.items() if k != "total")
    assert decision.latency_breakdown_ms["total"] >= stages


async def test_empty_prompt_is_allowed(engine: FirewallEngine) -> None:
    decision = await engine.check_input("", Policy())
    assert decision.action is Action.ALLOW
    assert decision.redacted_text == ""


def test_duplicate_or_reserved_detector_names_are_rejected() -> None:
    with pytest.raises(ValueError, match="duplicate"):
        FirewallEngine([SpyDetector("x"), SpyDetector("x")])
    with pytest.raises(ValueError, match="reserved"):
        FirewallEngine([SpyDetector("total")])


def test_default_detectors_satisfy_protocol() -> None:
    for detector in default_detectors():
        assert isinstance(detector, Detector)


def test_findings_carry_no_matched_text() -> None:
    assert {fl.name for fl in dataclasses.fields(Finding)} == {
        "type",
        "span",
        "confidence",
        "detector_name",
    }


def test_every_finding_type_has_category_and_label() -> None:
    for finding_type in FindingType:
        assert isinstance(finding_type.category, Category)
        assert finding_type.label.isupper()


class TestPolicy:
    def test_partial_overrides_merge_with_defaults(self) -> None:
        policy = Policy.model_validate({"category_actions": {"pii": "BLOCK"}})
        assert policy.action_for(FindingType.EMAIL) is Action.BLOCK
        assert policy.action_for(FindingType.AWS_ACCESS_KEY_ID) is Action.BLOCK
        assert policy.action_for(FindingType.HIGH_ENTROPY_TOKEN) is Action.REDACT

    def test_rejects_unknown_fields_and_bad_confidence(self) -> None:
        with pytest.raises(ValidationError):
            Policy.model_validate({"unknown": True})
        with pytest.raises(ValidationError):
            Policy(min_confidence=1.5)

    def test_is_immutable(self) -> None:
        with pytest.raises(ValidationError):
            Policy().name = "changed"  # type: ignore[misc]
