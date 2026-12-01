"""pytest-benchmark micro-benchmarks for FirewallEngine.check_input.

Run via ``uv run python -m bench.micro.run`` so results land in bench/results/.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator

import pytest
from pytest_benchmark.fixture import BenchmarkFixture

from app.core import Action, Category, Decision, FirewallEngine, Policy
from bench.micro.corpus import Scenario, build_prompt

SIZES = {"1KB": 1024, "8KB": 8192}

REDACT_EVERYTHING = Policy(
    name="redact-everything",
    category_actions=dict.fromkeys(Category, Action.REDACT),
)

# scenario -> (policy, expected action). MIXED uses a REDACT-only policy so that no detector
# short-circuits: it is the worst case where every detector runs and redaction does real work.
SCENARIOS: dict[Scenario, tuple[Policy, Action]] = {
    Scenario.CLEAN: (Policy(), Action.ALLOW),
    Scenario.PII: (Policy(), Action.REDACT),
    Scenario.SECRET: (Policy(), Action.BLOCK),
    Scenario.MIXED: (REDACT_EVERYTHING, Action.REDACT),
}


@pytest.fixture(scope="module")
def engine() -> FirewallEngine:
    return FirewallEngine()


@pytest.fixture(scope="module")
def loop() -> Iterator[asyncio.AbstractEventLoop]:
    event_loop = asyncio.new_event_loop()
    yield event_loop
    event_loop.close()


@pytest.mark.parametrize("scenario", list(SCENARIOS))
@pytest.mark.parametrize("size", list(SIZES))
def test_check_input(
    benchmark: BenchmarkFixture,
    engine: FirewallEngine,
    loop: asyncio.AbstractEventLoop,
    size: str,
    scenario: Scenario,
) -> None:
    prompt = build_prompt(SIZES[size], scenario)
    policy, expected = SCENARIOS[scenario]

    def run() -> Decision:
        return loop.run_until_complete(engine.check_input(prompt, policy))

    benchmark.group = f"check_input {size}"
    benchmark.extra_info.update(
        {"size_bytes": SIZES[size], "scenario": scenario.value, "policy": policy.name}
    )
    decision = benchmark(run)
    benchmark.extra_info["action"] = decision.action.value
    benchmark.extra_info["findings"] = len(decision.findings)
    benchmark.extra_info["short_circuited_by"] = decision.short_circuited_by
    assert decision.action is expected
