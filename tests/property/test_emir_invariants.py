"""Property-based invariant tests for LEI, UPI, and canonical SHA-256 receipts."""

from __future__ import annotations

import random
import string

from emir_iso20022_upi_gate.engine import (
    compute_lei_check_digits,
    compute_upi_check_digit,
    validate_auth030_xml,
    validate_lei,
    validate_upi,
)
from tests.unit.test_emir_rules import VALID_AUTH030_XML


def test_property_lei_mod97_generation_and_single_digit_perturbation() -> None:
    rng = random.Random(20260728)
    alphabet = string.digits + string.ascii_uppercase
    for _ in range(30):
        prefix18 = "".join(rng.choice(alphabet) for _ in range(18))
        lei = prefix18 + compute_lei_check_digits(prefix18)
        assert validate_lei(lei) is True
        flipped = lei[:18] + str((int(lei[18]) + 1) % 10) + lei[19]
        assert validate_lei(flipped) is False


def test_property_upi_luhn_generation_and_check_digit_perturbation() -> None:
    rng = random.Random(4914)
    alphabet = string.digits + string.ascii_uppercase
    for _ in range(30):
        body9 = "".join(rng.choice(alphabet) for _ in range(9))
        prefix11 = "QZ" + body9
        upi = prefix11 + compute_upi_check_digit(prefix11)
        assert validate_upi(upi) is True
        bad_digit = str((int(upi[11]) + 1) % 10)
        assert validate_upi(prefix11 + bad_digit) is False


def test_property_receipt_determinism() -> None:
    first = validate_auth030_xml(VALID_AUTH030_XML)
    for _ in range(10):
        nxt = validate_auth030_xml(VALID_AUTH030_XML)
        assert nxt.receipt_sha256 == first.receipt_sha256
        assert nxt.findings == first.findings
