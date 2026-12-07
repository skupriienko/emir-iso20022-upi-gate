"""Fuzz tests for XML security and MCP 4 MiB payload guard."""

from __future__ import annotations

import random
import string

from emir_iso20022_upi_gate.engine import validate_auth030_xml
from emir_iso20022_upi_gate.mcp_server import MAX_PAYLOAD_BYTES, handle_raw_line


def test_fuzz_xxe_doctype_rejected() -> None:
    xxe_payloads = [
        '<?xml version="1.0"?><!DOCTYPE doc [<!ENTITY e SYSTEM "file:///etc/passwd">]><Document/>',
        "<!doctype Document><Document/>",
    ]
    for payload in xxe_payloads:
        report = validate_auth030_xml(payload)
        assert report.valid is False
        assert any(f.rule_id == "EMIR-XML-01" for f in report.findings)


def test_fuzz_random_malformed_xml_never_crashes() -> None:
    rng = random.Random(123456)
    alphabet = string.ascii_letters + string.digits + "<>/=\"' \n"
    for _ in range(40):
        blob = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 200)))
        report = validate_auth030_xml(blob)
        assert report.valid is False
        assert len(report.receipt_sha256) == 64


def test_fuzz_mcp_oversized_payload_guard() -> None:
    oversized = '{"jsonrpc":"2.0","id":1,"method":"ping","params":{"pad":"' + (
        "A" * (MAX_PAYLOAD_BYTES + 64)
    ) + '"}}'
    resp = handle_raw_line(oversized)
    assert resp is not None
    assert resp["error"]["code"] == -32600
