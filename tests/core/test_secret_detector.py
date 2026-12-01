from __future__ import annotations

import base64
import json

import pytest

from app.core.detectors import secret_detector
from app.core.types import FindingType as T
from tests import factories as f
from tests.core.helpers import matches

DETECTOR = secret_detector()

BEGIN_PRIVATE = "-----BEGIN " + "PRIVATE KEY-----"
END_PRIVATE = "-----END " + "PRIVATE KEY-----"


class TestPrivateKeys:
    @pytest.mark.parametrize("kind", ["RSA", "EC", "OPENSSH", "ENCRYPTED", "DSA", ""])
    def test_detects_full_pem_block(self, kind: str) -> None:
        pem = f.private_key_pem(kind)
        text = f"here is my key:\n{pem}\nwhat is wrong with it?"
        assert matches(DETECTOR, text) == [(T.PRIVATE_KEY, pem)]

    def test_detects_truncated_key_without_end_marker(self) -> None:
        pem = f.private_key_pem("RSA")
        truncated = pem[: pem.index("-----END")].rstrip()
        assert [t for t, _ in matches(DETECTOR, truncated)] == [T.PRIVATE_KEY]

    def test_detects_pgp_private_key_block(self) -> None:
        label = "PGP PRIVATE KEY" + " BLOCK"
        body = "\n".join(f.rand(64, f.BASE64, i) for i in range(4))
        block = f"-----BEGIN {label}-----\n\n{body}\n-----END {label}-----"
        assert matches(DETECTOR, block) == [(T.PRIVATE_KEY, block)]

    @pytest.mark.parametrize(
        "text",
        [
            "-----BEGIN PUBLIC KEY-----\n" + f.rand(64, f.BASE64) + "\n-----END PUBLIC KEY-----",
            "-----BEGIN CERTIFICATE-----\n" + f.rand(64, f.BASE64) + "\n-----END CERTIFICATE-----",
            f"{BEGIN_PRIVATE}\n...\n{END_PRIVATE}",
            f"{BEGIN_PRIVATE}\n<paste your key here>\n{END_PRIVATE}",
            f"Files usually start with {BEGIN_PRIVATE} and end with the END marker.",
        ],
        ids=["public-key", "certificate", "ellipsis-placeholder", "doc-placeholder", "prose"],
    )
    def test_ignores_public_material_and_placeholders(self, text: str) -> None:
        assert DETECTOR.detect(text) == []


class TestJwt:
    def test_detects_jwt(self) -> None:
        token = f.jwt()
        assert matches(DETECTOR, f"the session {token} expired.") == [(T.JWT, token)]

    def test_detects_unsigned_jwt(self) -> None:
        header, payload, _ = f.jwt().split(".")
        token = f"{header}.{payload}."
        assert matches(DETECTOR, token) == [(T.JWT, token)]

    def test_rejects_eyj_strings_that_are_not_jwt_headers(self) -> None:
        not_header = base64.urlsafe_b64encode(json.dumps({"foo": 1}).encode()).decode()
        payload = f.jwt().split(".")[1]
        assert DETECTOR.detect(f"{not_header.rstrip('=')}.{payload}.sig") == []

    def test_rejects_two_segment_strings(self) -> None:
        header, payload, _ = f.jwt().split(".")
        assert DETECTOR.detect(f"{header} and {payload}") == []


class TestConnectionStrings:
    @pytest.mark.parametrize(
        "template",
        [
            "postgres://app:{}@db.internal:5432/orders",
            "postgresql+asyncpg://app:{}@10.0.0.5/orders",
            "mongodb+srv://svc:{}@cluster0.mongodb.net/test?retryWrites=true",
            "redis://:{}@cache:6379/0",
            "DATABASE_URL='mysql://root:{}@localhost/app'",
        ],
    )
    def test_reports_only_the_password(self, template: str) -> None:
        password = f.mixed_token(16)
        assert matches(DETECTOR, template.format(password)) == [(T.CONNECTION_STRING, password)]

    @pytest.mark.parametrize(
        "text",
        [
            "postgres://localhost:5432/orders",
            "postgres://user:password@localhost/db",
            "postgres://user:pass@localhost/db",
            "postgres://app:${DB_PASSWORD}@db/orders",
            "postgres://app:<password>@db/orders",
            "https://user:hunter2abc@example.com",  # not a datastore scheme
        ],
    )
    def test_ignores_credential_free_and_placeholder_uris(self, text: str) -> None:
        assert DETECTOR.detect(text) == []


class TestPasswordAssignments:
    @pytest.mark.parametrize(
        ("text", "value"),
        [
            ("DB_PASSWORD=Tr0ub4dor&3", "Tr0ub4dor&3"),
            ('{"password": "c0rrect-h0rse"}', "c0rrect-h0rse"),
            ("password: s3cr3tValue!", "s3cr3tValue!"),
            ("self.password = 'hunter2x'", "hunter2x"),
            ("Server=db;Database=app;User Id=sa;Pwd=Str0ngP@ss;", "Str0ngP@ss"),
            ("--passphrase=Wq9!zLm2", "Wq9!zLm2"),
            ("userPassword := 'Xy7#kq92'", "Xy7#kq92"),
        ],
    )
    def test_detects_password_values(self, text: str, value: str) -> None:
        assert matches(DETECTOR, text) == [(T.PASSWORD, value)]

    @pytest.mark.parametrize(
        "text",
        [
            'password = os.environ["DB_PASSWORD"]',
            "password = get_password()",
            "password: ${DB_PASSWORD}",
            "password = settings.db_password",
            'password_hash = "pbkdf2:sha256:abc"',
            '"password": "********"',
            "password = 'changeme'",
            "password=password",
            "passwords are required for every account",
            "PASSWORD_FILE=/run/secrets/db",
            "pwd = 'abc'",
        ],
    )
    def test_ignores_references_placeholders_and_prose(self, text: str) -> None:
        assert DETECTOR.detect(text) == []


class TestSecretAssignments:
    @pytest.mark.parametrize(
        "template",
        [
            "api_key = '{}'",
            "CLIENT_SECRET={}",
            '"auth_token": "{}"',
            "secret_key: {}",
            "refresh-token={}",
        ],
    )
    def test_detects_secret_values(self, template: str) -> None:
        value = f.mixed_token(18)
        assert matches(DETECTOR, template.format(value)) == [(T.SECRET_ASSIGNMENT, value)]

    def test_detects_hex_secret_values(self) -> None:
        value = f.rand(40, "0123456789abcdef")
        assert matches(DETECTOR, f"secret = '{value}'") == [(T.SECRET_ASSIGNMENT, value)]

    @pytest.mark.parametrize(
        "text",
        [
            "max_tokens = 4096",
            'api_key = os.getenv("API_KEY")',
            "api_key = settings.openai.api_key",
            "token_type = 'bearer'",
            "secret_name = 'prod-db'",
            "api_key: YOUR_API_KEY",
            "token = 12345678901",
            "access_key = '<access-key>'",
        ],
    )
    def test_ignores_non_secret_assignments(self, text: str) -> None:
        assert DETECTOR.detect(text) == []


class TestBearerTokens:
    def test_detects_opaque_bearer_token(self) -> None:
        token = f.mixed_token(32, alphabet=f.URLSAFE)
        assert matches(DETECTOR, f"Authorization: Bearer {token}") == [(T.BEARER_TOKEN, token)]

    def test_bearer_jwt_reports_both_for_engine_dedupe(self) -> None:
        token = f.jwt()
        assert sorted(t for t, _ in matches(DETECTOR, f"Authorization: Bearer {token}")) == [
            T.BEARER_TOKEN,
            T.JWT,
        ]

    @pytest.mark.parametrize(
        "text",
        [
            "Authorization: Bearer <token>",
            "Authorization: Bearer YOUR_ACCESS_TOKEN_HERE",
            "Authorization: Bearer $TOKEN",
            "the bearer of bad news",
        ],
    )
    def test_ignores_placeholders(self, text: str) -> None:
        assert DETECTOR.detect(text) == []
