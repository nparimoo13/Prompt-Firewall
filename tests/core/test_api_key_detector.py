from __future__ import annotations

import pytest

from app.core.detectors import api_key_detector
from app.core.types import FindingType as T
from tests import factories as f
from tests.core.helpers import matches

DETECTOR = api_key_detector()


@pytest.mark.parametrize(
    ("token", "expected"),
    [
        pytest.param(f.openai_project_key(), T.OPENAI_API_KEY, id="openai-project"),
        pytest.param(f.openai_legacy_key(), T.OPENAI_API_KEY, id="openai-legacy"),
        pytest.param(f.anthropic_key(), T.ANTHROPIC_API_KEY, id="anthropic"),
        pytest.param(f.aws_access_key_id(), T.AWS_ACCESS_KEY_ID, id="aws-access-key-id"),
        pytest.param(f.github_classic_token(), T.GITHUB_TOKEN, id="github-classic-pat"),
        pytest.param(f.github_classic_token(prefix="s"), T.GITHUB_TOKEN, id="github-app"),
        pytest.param(f.github_fine_grained_token(), T.GITHUB_TOKEN, id="github-fine-grained"),
        pytest.param(f.stripe_secret_key(), T.STRIPE_KEY, id="stripe-live"),
        pytest.param(f.stripe_webhook_secret(), T.STRIPE_WEBHOOK_SECRET, id="stripe-webhook"),
        pytest.param(f.slack_bot_token(), T.SLACK_TOKEN, id="slack-bot"),
        pytest.param(f.slack_app_token(), T.SLACK_TOKEN, id="slack-app"),
        pytest.param(f.slack_webhook_url(), T.SLACK_WEBHOOK, id="slack-webhook"),
        pytest.param(f.google_api_key(), T.GOOGLE_API_KEY, id="google-api-key"),
        pytest.param(f.google_oauth_secret(), T.GOOGLE_OAUTH_SECRET, id="google-oauth"),
    ],
)
@pytest.mark.parametrize(
    "template",
    ["{}", "my key is {} thanks", 'config = {{"key": "{}"}}', "export TOKEN={}\n"],
    ids=["bare", "prose", "json", "shell"],
)
def test_detects_provider_keys(token: str, expected: T, template: str) -> None:
    text = template.format(token)
    assert matches(DETECTOR, text) == [(expected, token)]


def test_openai_legacy_marker_raises_confidence() -> None:
    (finding,) = DETECTOR.detect(f.openai_legacy_key())
    assert finding.confidence == pytest.approx(0.99)


def test_stripe_test_keys_are_lower_confidence_than_live() -> None:
    (live,) = DETECTOR.detect(f.stripe_secret_key(mode="live"))
    (test,) = DETECTOR.detect(f.stripe_secret_key(mode="test"))
    assert test.confidence < live.confidence


def test_anthropic_key_is_not_reported_as_openai() -> None:
    assert [t for t, _ in matches(DETECTOR, f.anthropic_key())] == [T.ANTHROPIC_API_KEY]


@pytest.mark.parametrize(
    "template",
    [
        "aws_secret_access_key = {}",
        'AWS_SECRET_ACCESS_KEY="{}"',
        "aws_secret_key: '{}'",
        '"awsSecretAccessKey": "{}"',
    ],
)
def test_detects_aws_secret_key_in_context_and_reports_only_the_value(template: str) -> None:
    secret = f.aws_secret_access_key()
    assert matches(DETECTOR, template.format(secret)) == [(T.AWS_SECRET_ACCESS_KEY, secret)]


def test_multiple_keys_in_one_prompt() -> None:
    text = f"primary {f.openai_project_key()} and backup {f.github_classic_token()}"
    assert [t for t, _ in matches(DETECTOR, text)] == [T.OPENAI_API_KEY, T.GITHUB_TOKEN]


@pytest.mark.parametrize(
    "text",
    [
        # AWS documentation example credentials.
        "AKIA" + "IOSFODNN7EXAMPLE",
        "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCY" + "EXAMPLEKEY",
        # Placeholders from READMEs and tutorials.
        "OPENAI_API_KEY=sk-" + "your-api-key-here-xxxxxxxxxxxxxxxxxxxxxxxx",
        "sk-" + "x" * 48,
        "sk-" + "abcdefghijklmnopqrstuvwxyz0123456789",
        "sk-...",
        "gh" + "p_" + "x" * 36,
        "https://hooks.slack.com/services/T00000000/B00000000/" + "X" * 24,
        "AI" + "za" + "<YOUR_GOOGLE_API_KEY_GOES_HERE_PLEASE>",
        "sk_" + "live_" + "0" * 24,
        # Wrong shape: too short, publishable (public) Stripe key, embedded in identifiers.
        "sk-abc123",
        "pk_" + "live_" + f.mixed_token(24),
        "risk-" + f.mixed_token(40),
        "task_sk-" + f.mixed_token(40),
        "XAKIA" + f.rand(16, f.AWS_BASE32) + "Z",
        # Look-alikes that are not credentials.
        "550e8400-e29b-41d4-a716-446655440000",
        "commit 9fceb02d0ae598e95dc970b74767f19372d61af8",
        "aws region us-east-1, see docs for the secret manager",
        "",
    ],
)
def test_ignores_examples_placeholders_and_lookalikes(text: str) -> None:
    assert DETECTOR.detect(text) == []
