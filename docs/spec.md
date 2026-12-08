# `emir-upi` Specification (v0.1.1)

## Overview

Stop ESMA/FCA EMIR Refit trade repository rejections before T+1 deadlines. Validates ISO 20022 auth.030 XML, UTI/LEI mod-97, ANNA DSB UPI check digits, and ISDA CDM reconciliation.

## Problem Statement

Derivatives reporting desks breach T+1 EMIR Refit obligations when ISO 20022 auth.030 XML messages carry malformed UTIs, invalid ANNA DSB UPI check digits, or unreconciled ISDA CDM lifecycle states. Trade repository NACKs trigger regulatory scrutiny.

## Public Python API (`emir_upi`)

- `CdmBusinessEvent`
- `CdmReconciliation`
- `CdmTradeState`
- `EmirTradeReport`
- `LicenseStatus`
- `RuleFinding`
- `Severity`
- `ValidationReport`
- `__version__`
- `check_license_status`
- `compute_canonical_receipt`
- `compute_lei_check_digits`
- `compute_upi_check_digit`
- `create_license_key`
- `parse_auth030_xml`
- `reconcile_cdm_lifecycle`
- `validate_auth030_xml`
- `validate_lei`
- `validate_upi`
- `validate_uti`
- `verify_canonical_receipt`

## CLI Interface

Primary entrypoint: `emir-upi`

Subcommands:

- `validate`
- `verify-receipt`
- `check-ids`
- `reconcile-cdm`
- `license`

Exit codes:
- `0`: Validation passed or informational command succeeded.
- `1`: Validation failed (errors detected) or invalid arguments.

## MCP Server

Run `emir-upi-mcp` for stdio Model Context Protocol integration.

## Security & Determinism

- Zero `#![forbid(unsafe_code)]` violations across Python and Rust sources.
- Zero hardcoded credentials or secret tokens.
- Offline-first deterministic validation by default.
