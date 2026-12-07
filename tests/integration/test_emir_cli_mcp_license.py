"""Integration tests for CLI, MCP 2026-07-28 stdio server, and offline license guard."""

from __future__ import annotations

import datetime as dt
import io
import json
from pathlib import Path

from emir_iso20022_upi_gate.cli import main as cli_main
from emir_iso20022_upi_gate.engine import validate_auth030_xml
from emir_iso20022_upi_gate.license_guard import check_license_status, create_license_key
from emir_iso20022_upi_gate.mcp_server import MCP_PROTOCOL_VERSION, serve_stdio
from tests.unit.test_emir_rules import VALID_AUTH030_XML, VALID_LEI_1, VALID_UPI, VALID_UTI


def test_integration_cli_end_to_end(tmp_path: Path) -> None:
    xml_file = tmp_path / "auth030.xml"
    xml_file.write_text(VALID_AUTH030_XML, encoding="utf-8")

    assert cli_main(["validate", str(xml_file), "--format", "json"]) == 0
    report = validate_auth030_xml(VALID_AUTH030_XML)
    assert cli_main(["verify-receipt", str(xml_file), report.receipt_sha256]) == 0
    assert (
        cli_main(["check-ids", "--lei", VALID_LEI_1, "--uti", VALID_UTI, "--upi", VALID_UPI]) == 0
    )
    assert cli_main(["reconcile-cdm", "--action", "NEWT", "--event", "TRAD"]) == 0


def test_integration_mcp_stdio_2026_07_28() -> None:
    requests = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": MCP_PROTOCOL_VERSION},
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "ping"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "validate_auth030_xml",
                "arguments": {"xml": VALID_AUTH030_XML},
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "check_emir_identifiers",
                "arguments": {"lei": VALID_LEI_1, "uti": VALID_UTI, "upi": VALID_UPI},
            },
        },
    ]
    stdin_buf = io.StringIO("\n".join(json.dumps(r) for r in requests) + "\n")
    stdout_buf = io.StringIO()
    assert serve_stdio(stdin=stdin_buf, stdout=stdout_buf) == 0

    lines = [json.loads(line) for line in stdout_buf.getvalue().splitlines() if line.strip()]
    assert len(lines) == 5
    assert lines[0]["result"]["protocolVersion"] == MCP_PROTOCOL_VERSION
    assert len(lines[2]["result"]["tools"]) >= 4
    assert json.loads(lines[3]["result"]["content"][0]["text"])["valid"] is True
    assert json.loads(lines[4]["result"]["content"][0]["text"])["valid"] is True


def test_integration_offline_hmac_license_guard(tmp_path: Path) -> None:
    comm = check_license_status(employees=100, arr_usd=5_000_000, license_path=tmp_path / "no.key")
    assert comm.licensed is True
    assert comm.tier == "community"

    req_ent = check_license_status(
        employees=200, arr_usd=1_000_000, license_path=tmp_path / "no.key"
    )
    assert req_ent.licensed is False
    assert req_ent.tier == "enterprise_required"

    key = create_license_key("Derivatives Bank", "2028-12-31", seats=250)
    lic_file = tmp_path / "license.key"
    lic_file.write_text(key, encoding="utf-8")
    ent = check_license_status(
        license_path=lic_file, employees=250, arr_usd=50_000_000, today=dt.date(2026, 6, 1)
    )
    assert ent.licensed is True
    assert ent.tier == "enterprise"
