from __future__ import annotations

import pytest

from app.core.detectors import HighEntropyTokenDetector
from app.core.types import FindingType as T
from tests import factories as f
from tests.core.helpers import matches

DETECTOR = HighEntropyTokenDetector()

# Measured recall floor for seeded random base62 tokens (see test_recall_on_random_tokens).
MIN_RECALL = 0.95


@pytest.mark.parametrize("length", [20, 32, 40, 64])
def test_recall_on_random_tokens(length: int) -> None:
    tokens = [f.mixed_token(length, seed) for seed in range(500)]
    recall = sum(bool(DETECTOR.detect(t)) for t in tokens) / len(tokens)
    assert recall >= MIN_RECALL


@pytest.mark.parametrize(
    "token",
    [
        pytest.param(f.mixed_token(32, 1), id="base62"),
        pytest.param(f.mixed_token(40, 2, f.BASE64) + "==", id="base64-padded"),
        pytest.param(f.mixed_token(28, 3, f.URLSAFE), id="urlsafe"),
    ],
)
def test_detects_unprefixed_secrets_in_context(token: str) -> None:
    text = f"use the token {token} for the staging deploy"
    assert matches(DETECTOR, text) == [(T.HIGH_ENTROPY_TOKEN, token)]


@pytest.mark.parametrize(
    "text",
    [
        pytest.param("550e8400-e29b-41d4-a716-446655440000", id="uuid-lower"),
        pytest.param("550E8400-E29B-41D4-A716-446655440000", id="uuid-upper"),
        pytest.param("9fceb02d0ae598e95dc970b74767f19372d61af8", id="git-sha1"),
        pytest.param("git checkout 9fceb02", id="git-short-sha"),
        pytest.param(
            "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            id="sha256-digest",
        ),
        pytest.param("d41d8cd98f00b204e9800998ecf8427e", id="md5"),
        pytest.param("getUserAccountSettingsById2024", id="camelcase-identifier"),
        pytest.param("MyVeryLongClassName2ForTesting", id="pascalcase-identifier"),
        pytest.param("AwsLambdaFunctionHandlerV2ForS3Events", id="long-identifier"),
        pytest.param("SomeService_v2_HandlerFactory", id="snake-pascal-identifier"),
        pytest.param("/Users/alice/Desktop/Code2024/Project", id="file-path"),
        pytest.param("com/example/MyApp2/MainActivity", id="java-path"),
        pytest.param("api-deployment-7d9f8b6c5d-x2kqp", id="k8s-pod-name"),
        pytest.param("XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX", id="placeholder-x"),
        pytest.param("YOUR_SECRET_TOKEN_GOES_HERE_2024", id="placeholder-your"),
        pytest.param("2024-12-01T08:07:00.000000Z", id="iso-timestamp"),
        pytest.param("The quick brown fox jumps over the lazy dog 1234 times.", id="prose"),
        pytest.param("short1Ab", id="too-short"),
        pytest.param("abcdefghijklmnopqrstuvwxyz0123456789", id="lowercase-only"),
    ],
)
def test_ignores_common_lookalikes(text: str) -> None:
    assert DETECTOR.detect(text) == []


def test_threshold_is_capped_for_long_tokens() -> None:
    assert DETECTOR.threshold(20) < DETECTOR.threshold(30)
    assert DETECTOR.threshold(200) == DETECTOR.threshold(1000)


def test_thresholds_are_configurable() -> None:
    strict = HighEntropyTokenDetector(min_length=40)
    assert strict.detect(f.mixed_token(32)) == []
    assert strict.detect(f.mixed_token(48))
