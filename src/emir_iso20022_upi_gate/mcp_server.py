"""MCP 2026-07-28 stdio JSON-RPC 2.0 server for emir-iso20022-upi-gate."""

from __future__ import annotations

import json
import sys
from typing import Any, TextIO

from .engine import (
    reconcile_cdm_lifecycle,
    validate_auth030_xml,
    validate_lei,
    validate_upi,
    validate_uti,
    verify_canonical_receipt,
)
from .license_guard import check_license_status
from .models import CdmTradeState

MCP_PROTOCOL_VERSION = "2026-07-28"
SERVER_NAME = "emir-iso20022-upi-gate-mcp"
SERVER_VERSION = "0.1.0"
MAX_PAYLOAD_BYTES = 4 * 1024 * 1024  # 4 MiB payload guard

TOOLS: list[dict[str, Any]] = [
    {
        "name": "validate_auth030_xml",
        "description": (
            "Validate an ESMA/FCA EMIR Refit ISO 20022 auth.030 XML report against LEI/UTI/UPI "
            "and ISDA CDM lifecycle reconciliation rules."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "xml": {"type": "string"},
                "prior_cdm_state": {
                    "type": "string",
                    "enum": ["None", "Active", "Terminated", "Cancelled", "Matured"],
                    "default": "None",
                },
            },
            "required": ["xml"],
        },
    },
    {
        "name": "check_emir_identifiers",
        "description": "Validate ISO 17442 LEI (mod-97), ISO 23897 UTI, and ISO 4914 ANNA DSB UPI.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "lei": {"type": "string"},
                "uti": {"type": "string"},
                "upi": {"type": "string"},
            },
        },
    },
    {
        "name": "reconcile_cdm_lifecycle",
        "description": "Reconcile EMIR Refit ActionType and EventType with ISDA CDM trade state.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action_type": {"type": "string"},
                "event_type": {"type": "string"},
                "prior_state": {
                    "type": "string",
                    "enum": ["None", "Active", "Terminated", "Cancelled", "Matured"],
                    "default": "None",
                },
                "has_valuation": {"type": "boolean", "default": False},
            },
            "required": ["action_type"],
        },
    },
    {
        "name": "verify_audit_receipt",
        "description": (
            "Recompute and verify the canonical SHA-256 audit receipt for an auth.030 XML report."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "xml": {"type": "string"},
                "expected_sha256": {"type": "string"},
            },
            "required": ["xml", "expected_sha256"],
        },
    },
    {
        "name": "check_license_status",
        "description": "Check offline commercial/community license status.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "license_key": {"type": "string"},
                "employees": {"type": "integer"},
                "arr_usd": {"type": "integer"},
            },
        },
    },
]


def _jsonrpc_result(req_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _tool_text_response(data: dict[str, Any], is_error: bool = False) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": json.dumps(data, sort_keys=True)}],
        "isError": is_error,
    }


def _dispatch_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    if name == "validate_auth030_xml":
        xml_text = arguments.get("xml")
        if not isinstance(xml_text, str) or not xml_text.strip():
            return _tool_text_response({"error": "Missing or empty 'xml' string"}, is_error=True)
        prior_raw = arguments.get("prior_cdm_state", "None")
        if not isinstance(prior_raw, str):
            return _tool_text_response(
                {"error": "'prior_cdm_state' must be a string"}, is_error=True
            )
        try:
            prior_state = CdmTradeState(prior_raw)
        except ValueError:
            return _tool_text_response(
                {"error": f"Invalid prior_cdm_state '{prior_raw}'"}, is_error=True
            )
        report = validate_auth030_xml(xml_text, prior_cdm_state=prior_state)
        return _tool_text_response(report.to_dict(), is_error=not report.valid)

    if name == "check_emir_identifiers":
        out: dict[str, Any] = {}
        if isinstance(arguments.get("lei"), str):
            out["lei_valid"] = validate_lei(arguments["lei"])
        if isinstance(arguments.get("uti"), str):
            out["uti_valid"] = validate_uti(arguments["uti"])
        if isinstance(arguments.get("upi"), str):
            out["upi_valid"] = validate_upi(arguments["upi"])
        all_ok = bool(out) and all(bool(v) for v in out.values())
        out["valid"] = all_ok
        return _tool_text_response(out, is_error=not all_ok)

    if name == "reconcile_cdm_lifecycle":
        act = arguments.get("action_type")
        if not isinstance(act, str):
            return _tool_text_response({"error": "'action_type' string required"}, is_error=True)
        evt = arguments.get("event_type", "")
        prior_raw = arguments.get("prior_state", "None")
        has_val = bool(arguments.get("has_valuation", False))
        try:
            prior_state = CdmTradeState(str(prior_raw))
        except ValueError:
            return _tool_text_response(
                {"error": f"Invalid prior_state '{prior_raw}'"}, is_error=True
            )
        cdm = reconcile_cdm_lifecycle(
            action_type=act,
            event_type=evt if isinstance(evt, str) else "",
            prior_state=prior_state,
            has_valuation=has_val,
        )
        return _tool_text_response(cdm.to_dict(), is_error=not cdm.compatible)

    if name == "verify_audit_receipt":
        xml_text = arguments.get("xml")
        expected = arguments.get("expected_sha256")
        if not isinstance(xml_text, str) or not isinstance(expected, str):
            return _tool_text_response(
                {"error": "'xml' and 'expected_sha256' strings required"}, is_error=True
            )
        matched = verify_canonical_receipt(xml_text, expected)
        return _tool_text_response({"matched": matched, "expected_sha256": expected})

    if name == "check_license_status":
        lic_key = arguments.get("license_key")
        employees = arguments.get("employees")
        arr_usd = arguments.get("arr_usd")
        status = check_license_status(
            license_key=lic_key if isinstance(lic_key, str) else None,
            employees=employees if isinstance(employees, int) else None,
            arr_usd=arr_usd if isinstance(arr_usd, int) else None,
        )
        return _tool_text_response(status.to_dict(), is_error=not status.licensed)

    raise KeyError(name)


def handle_raw_line(raw_line: str) -> dict[str, Any] | None:
    """Process a single JSON-RPC 2.0 request line with a 4 MiB payload guard."""
    encoded_len = len(raw_line.encode("utf-8"))
    if encoded_len > MAX_PAYLOAD_BYTES:
        return _jsonrpc_error(
            None,
            -32600,
            f"Payload exceeds 4 MiB limit ({encoded_len} bytes > {MAX_PAYLOAD_BYTES})",
        )
    try:
        req = json.loads(raw_line)
    except json.JSONDecodeError as exc:
        return _jsonrpc_error(None, -32700, f"Parse error: {exc}")

    if not isinstance(req, dict) or req.get("jsonrpc") != "2.0":
        return _jsonrpc_error(None, -32600, "Invalid JSON-RPC 2.0 request")

    req_id = req.get("id")
    method = req.get("method")
    params = req.get("params") or {}
    if not isinstance(method, str):
        return _jsonrpc_error(req_id, -32600, "Missing method name")

    if req_id is None and method.startswith("notifications/"):
        return None

    if method == "initialize":
        return _jsonrpc_result(
            req_id,
            {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            },
        )

    if method == "ping":
        return _jsonrpc_result(req_id, {})

    if method == "tools/list":
        return _jsonrpc_result(req_id, {"tools": TOOLS})

    if method == "tools/call":
        if not isinstance(params, dict):
            return _jsonrpc_error(req_id, -32602, "params must be an object")
        tool_name = params.get("name")
        arguments = params.get("arguments") or {}
        if not isinstance(tool_name, str) or not isinstance(arguments, dict):
            return _jsonrpc_error(req_id, -32602, "Invalid tool name or arguments")
        try:
            res = _dispatch_tool(tool_name, arguments)
            return _jsonrpc_result(req_id, res)
        except KeyError:
            return _jsonrpc_error(req_id, -32602, f"Unknown tool: {tool_name}")

    return _jsonrpc_error(req_id, -32601, f"Method not found: {method}")


def serve_stdio(stdin: TextIO | None = None, stdout: TextIO | None = None) -> int:
    """Run blocking stdio JSON-RPC 2.0 loop."""
    in_stream = stdin or sys.stdin
    out_stream = stdout or sys.stdout
    for line in in_stream:
        stripped = line.strip()
        if not stripped:
            continue
        response = handle_raw_line(stripped)
        if response is not None:
            out_stream.write(json.dumps(response, separators=(",", ":")) + "\n")
            out_stream.flush()
    return 0


def main() -> int:
    """MCP server entrypoint."""
    return serve_stdio()


if __name__ == "__main__":
    raise SystemExit(main())
