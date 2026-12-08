# `emir-upi`

![Version](https://img.shields.io/badge/version-0.1.1-blue)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](https://www.python.org/downloads/)

**EMIR Refit ISO 20022 auth.030 & UPI Gate** — Stop ESMA/FCA EMIR Refit trade repository rejections before T+1 deadlines. Validates ISO 20022 auth.030 XML, UTI/LEI mod-97, ANNA DSB UPI check digits, and ISDA CDM reconciliation.

## Why This Exists

Derivatives reporting desks breach T+1 EMIR Refit obligations when ISO 20022 auth.030 XML messages carry malformed UTIs, invalid ANNA DSB UPI check digits, or unreconciled ISDA CDM lifecycle states. Trade repository NACKs trigger regulatory scrutiny.

## Quickstart & Verified Examples

Install editable or from source in Python 3.11+:

```bash
pip install -e .
emir-upi license --json
python examples/quickstart.py
```

Key capabilities:

- **Zero Runtime Python Dependencies:** Runs on Python `>=3.11` standard library.
- **Deterministic Validation:** Repeatable pass/fail outputs suited for CI/CD gates and pre-flight audits.
- **MCP Server (`emir-upi-mcp`):** Exposes deterministic validation tools over stdio MCP.

## Technical Architecture & Specialist Reference

See [docs/spec.md](docs/spec.md) for the full technical specification, schema rules, and exit codes.

- `src/emir_upi/__init__.py`: Public Python API (21 exported symbols).
- `src/emir_upi/cli.py`: CLI entrypoint supporting `validate, verify-receipt, check-ids, reconcile-cdm, license` subcommands.
- `src/emir_upi/mcp_server.py`: Stdio MCP server entrypoint (`emir-upi-mcp`).
- `examples/quickstart.py`: Runnable end-to-end verification script.
- `tests/`: Unit, integration, property, and mutation/fuzz test suites.

## When NOT to Use

- **Not a Trade Repository Submitter:** Validates XML and CDM payloads locally; it does not connect to DTCC, Regis-TR, or UnaVista.
- **Not a Live ANNA DSB Registry:** Verifies UPI syntax and check digits offline without querying paid ANNA DSB APIs.
- **Not a Derivatives Pricing Engine:** Audits reporting fields and lifecycle state consistency only.

## Maintainer

Serhii Kupriienko (@skupriienko) — https://github.com/skupriienko · https://skupriienko.github.io/