from __future__ import annotations

import pytest

from app.core.detectors import pii_detector
from app.core.types import FindingType as T
from tests import factories as f
from tests.core.helpers import matches

DETECTOR = pii_detector()


def found(text: str, finding_type: T) -> list[str]:
    return [value for t, value in matches(DETECTOR, text) if t is finding_type]


class TestEmail:
    @pytest.mark.parametrize(
        "email",
        [
            "alice@example.com",
            "Bob.Smith+billing@mail.corp-domain.co.uk",
            "x@y.io",
            "first_last%dept@sub.domain.org",
        ],
    )
    def test_detects_emails(self, email: str) -> None:
        assert found(f"contact {email}, thanks", T.EMAIL) == [email]

    @pytest.mark.parametrize(
        "text",
        [
            "postgres://app:s3cret@db.internal.com:5432/orders",
            "git@github.com:org/repo.git",
            "user@localhost",
            "@app.get('/healthz')",
            "npm install left-pad@1.3.0",
        ],
    )
    def test_ignores_non_emails(self, text: str) -> None:
        assert found(text, T.EMAIL) == []


class TestPhone:
    @pytest.mark.parametrize(
        "phone",
        [
            "(415) 555-0132",
            "415-555-0132",
            "415.555.0132",
            "+1 415 555 0132",
            "1-415-555-0132",
            "+44 20 7946 0958",
            "+14155550132",
        ],
    )
    def test_detects_phone_numbers(self, phone: str) -> None:
        assert found(f"call me at {phone} today", T.PHONE_NUMBER) == [phone]

    @pytest.mark.parametrize(
        "text",
        [
            "released on 2024-01-15",
            "version 1.2.3",
            "order 4155550132",
            "server 192.168.1.1",
            "at 10:30:45",
            "+12",
            "SSN 536-22-1234",
            "ISBN 978-3-16-148410-0",
            "id 123-456-78901",
        ],
    )
    def test_ignores_non_phone_numbers(self, text: str) -> None:
        assert found(text, T.PHONE_NUMBER) == []


class TestSsn:
    @pytest.mark.parametrize(
        ("text", "value"),
        [
            ("my ssn is 536-22-1234.", "536-22-1234"),
            ("SSN 536 22 1234", "536 22 1234"),
            ("SSN: 536221234", "536221234"),
            ("social security number #536221234", "536221234"),
        ],
    )
    def test_detects_ssns(self, text: str, value: str) -> None:
        assert found(text, T.SSN) == [value]

    @pytest.mark.parametrize(
        "text",
        [
            "000-12-3456",
            "666-12-3456",
            "900-12-3456",
            "536-00-1234",
            "536-22-0000",
            "536-22 1234",
            "account 536221234",
            "SSN: 000221234",
            "415-555-0132",
            "ref 1536-22-12345",
        ],
    )
    def test_ignores_invalid_or_context_free_numbers(self, text: str) -> None:
        assert found(text, T.SSN) == []


class TestCreditCard:
    @pytest.mark.parametrize(
        "number",
        [
            pytest.param(f.luhn_number("4", 16), id="visa"),
            pytest.param(f.luhn_number("4", 13), id="visa-13"),
            pytest.param(f.luhn_number("51", 16), id="mastercard"),
            pytest.param(f.luhn_number("2221", 16), id="mastercard-2series"),
            pytest.param(f.luhn_number("34", 15), id="amex"),
            pytest.param(f.luhn_number("6011", 16), id="discover"),
            pytest.param(f.luhn_number("3528", 16), id="jcb"),
            pytest.param(f.luhn_number("36", 14), id="diners"),
        ],
    )
    def test_detects_contiguous_cards(self, number: str) -> None:
        assert found(f"card {number} exp 12/29", T.CREDIT_CARD) == [number]

    @pytest.mark.parametrize("sep", [" ", "-"])
    def test_detects_grouped_cards(self, sep: str) -> None:
        visa = f.group_digits(f.luhn_number("4", 16), (4, 4, 4, 4), sep)
        amex = f.group_digits(f.luhn_number("37", 15), (4, 6, 5), sep)
        assert found(f"{visa} and {amex}", T.CREDIT_CARD) == [visa, amex]

    def test_rejects_luhn_failures(self) -> None:
        valid = f.luhn_number("4", 16)
        broken = valid[:-1] + str((int(valid[-1]) + 1) % 10)
        assert found(broken, T.CREDIT_CARD) == []

    @pytest.mark.parametrize(
        "text",
        [
            pytest.param("0000000000000000", id="all-zeros-passes-luhn"),
            pytest.param(f.luhn_number("1", 16), id="unknown-iin"),
            pytest.param(f.luhn_number("34", 16), id="amex-wrong-length"),
            pytest.param("1733040000000", id="ms-timestamp"),
            pytest.param("4111-1111 1111-1111", id="mixed-separators"),
            pytest.param("4111 1111 1111", id="too-short"),
            pytest.param("12345678901234567890123", id="too-long"),
        ],
    )
    def test_ignores_non_cards(self, text: str) -> None:
        assert found(text, T.CREDIT_CARD) == []


class TestIpAddress:
    @pytest.mark.parametrize(
        "ip",
        ["93.184.216.34", "8.8.8.8", "10.0.0.12", "172.16.4.20", "2606:4700:4700::1111"],
    )
    def test_detects_ips(self, ip: str) -> None:
        assert found(f"connect to {ip}.", T.IP_ADDRESS) == [ip]

    def test_private_ips_get_lower_confidence(self) -> None:
        (public,) = DETECTOR.detect("93.184.216.34")
        (private,) = DETECTOR.detect("10.0.0.12")
        assert private.confidence < public.confidence

    @pytest.mark.parametrize(
        "text",
        [
            "127.0.0.1",
            "0.0.0.0",
            "192.0.2.1",
            "2001:db8::1",
            "::1",
            "255.255.255.0",
            "1.2.3.4.5",
            "256.1.1.1",
            "at 12:30:45",
            "mac 00:1A:2B:3C:4D:5E",
            "std::vector",
            "version v1.2.3",
        ],
    )
    def test_ignores_non_routable_and_lookalikes(self, text: str) -> None:
        assert found(text, T.IP_ADDRESS) == []
