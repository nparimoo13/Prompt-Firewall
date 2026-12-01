"""Deterministic synthetic credentials and PII for tests and benchmarks.

Every value is assembled at runtime from fragments and seeded randomness so that no literal
credential-shaped string lives in the repository (keeps secret scanners and push protection
quiet) and every run sees the same inputs.
"""

from __future__ import annotations

import base64
import json
import random
import string

ALNUM = string.ascii_letters + string.digits
BASE64 = ALNUM + "+/"
URLSAFE = ALNUM + "_-"
UPPER_DIGITS = string.ascii_uppercase + string.digits
AWS_BASE32 = string.ascii_uppercase + "234567"


def rand(length: int, alphabet: str = ALNUM, seed: int = 0) -> str:
    rng = random.Random(f"{seed}:{length}:{alphabet}")
    return "".join(rng.choice(alphabet) for _ in range(length))


def mixed_token(length: int = 32, seed: int = 0, alphabet: str = ALNUM) -> str:
    """Random token guaranteed to contain upper, lower and digit characters."""
    attempt = 0
    while True:
        token = rand(length, alphabet, seed=seed * 1000 + attempt)
        if (
            any(c.isupper() for c in token)
            and any(c.islower() for c in token)
            and any(c.isdigit() for c in token)
        ):
            return token
        attempt += 1


def openai_project_key(seed: int = 1) -> str:
    return "sk-" + "proj-" + mixed_token(48, seed, URLSAFE)


def openai_legacy_key(seed: int = 2) -> str:
    return "sk-" + rand(20, ALNUM, seed) + "T3Blbk" + "FJ" + rand(20, ALNUM, seed + 1)


def anthropic_key(seed: int = 3) -> str:
    return "sk-" + "ant-" + "api03-" + mixed_token(93, seed, URLSAFE) + "AA"


def aws_access_key_id(seed: int = 4) -> str:
    return "AK" + "IA" + rand(16, AWS_BASE32, seed)


def aws_secret_access_key(seed: int = 5) -> str:
    return mixed_token(40, seed, BASE64)


def github_classic_token(seed: int = 6, prefix: str = "p") -> str:
    return "gh" + prefix + "_" + mixed_token(36, seed)


def github_fine_grained_token(seed: int = 7) -> str:
    return "github_" + "pat_" + mixed_token(22, seed) + "_" + mixed_token(59, seed + 1)


def stripe_secret_key(seed: int = 8, mode: str = "live") -> str:
    return "sk_" + mode + "_" + mixed_token(24, seed)


def stripe_webhook_secret(seed: int = 9) -> str:
    return "wh" + "sec_" + mixed_token(32, seed)


def slack_bot_token(seed: int = 10) -> str:
    digits = string.digits
    return (
        "xo"
        + "xb-"
        + rand(12, digits, seed)
        + "-"
        + rand(13, digits, seed + 1)
        + "-"
        + mixed_token(24, seed)
    )


def slack_app_token(seed: int = 11) -> str:
    return (
        "xa"
        + "pp-1-"
        + rand(11, UPPER_DIGITS, seed)
        + "-"
        + rand(13, string.digits, seed)
        + "-"
        + rand(64, string.ascii_lowercase + string.digits, seed)
    )


def slack_webhook_url(seed: int = 12) -> str:
    return (
        "https://hooks.slack.com/services/"
        + "T"
        + rand(8, UPPER_DIGITS, seed)
        + "/B"
        + rand(10, UPPER_DIGITS, seed)
        + "/"
        + mixed_token(24, seed)
    )


def google_api_key(seed: int = 13) -> str:
    return "AI" + "za" + mixed_token(35, seed, URLSAFE)


def google_oauth_secret(seed: int = 14) -> str:
    return "GOC" + "SPX-" + mixed_token(28, seed, URLSAFE)


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def jwt(seed: int = 15) -> str:
    header = _b64url(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    payload = _b64url(json.dumps({"sub": rand(12, ALNUM, seed), "iat": 1_700_000_000}).encode())
    return f"{header}.{payload}.{rand(43, URLSAFE, seed)}"


def private_key_pem(kind: str = "RSA", lines: int = 8, seed: int = 16) -> str:
    label = (kind + " " if kind else "") + "PRIVATE" + " KEY"
    body = "\n".join(rand(64, BASE64, seed + i) for i in range(lines))
    return f"-----BEGIN {label}-----\n{body}\n-----END {label}-----"


def luhn_number(prefix: str, length: int, seed: int = 17) -> str:
    """Payment-card-shaped number with a valid Luhn check digit."""
    body = prefix + rand(length - len(prefix) - 1, string.digits, seed)
    for check in string.digits:
        candidate = body + check
        total = 0
        for index, char in enumerate(reversed(candidate)):
            digit = int(char)
            if index % 2 == 1:
                digit = digit * 2 - 9 if digit > 4 else digit * 2
            total += digit
        if total % 10 == 0:
            return candidate
    raise AssertionError("unreachable")


def group_digits(number: str, sizes: tuple[int, ...], sep: str = " ") -> str:
    parts, cursor = [], 0
    for size in sizes:
        parts.append(number[cursor : cursor + size])
        cursor += size
    return sep.join(parts)
