---
name: emir-iso20022-upi-gate
description: Deterministic ESMA/FCA EMIR Refit ISO 20022 auth.030 Derivatives XML, UTI/LEI mod-97, ANNA DSB UPI, and ISDA CDM lifecycle reconciliation gate.
---

# emir-iso20022-upi-gate

Validate ESMA/FCA EMIR Refit ISO 20022 `auth.030` derivatives XML reports, ISO 17442 LEIs, ISO 23897 UTIs, ISO 4914 ANNA DSB UPIs, and ISDA CDM lifecycle transitions with zero runtime dependencies.

## CLI Usage

```bash
# Validate an ISO 20022 auth.030 XML report
emir-iso20022-upi-gate validate report.xml --format json

# Check LEI (mod-97), UTI (ISO 23897), and UPI (ISO 4914)
emir-iso20022-upi-gate check-ids --lei 5493001KJTIIGC8Y1R12 --uti 5493001KJTIIGC8Y1R12TX001 --upi QZ1234567891

# Reconcile EMIR Action/Event with ISDA CDM state
emir-iso20022-upi-gate reconcile-cdm --action NEWT --event TRAD --prior-state None

# Start MCP stdio JSON-RPC 2.0 server (protocol 2026-07-28)
emir-iso20022-upi-gate-mcp
```

## Deterministic Rules

1. `EMIR-XML-01`: Safe ISO 20022 `auth.030` (`DerivsTradRpt`) XML parsing with XXE/DOCTYPE guard.
2. `EMIR-LEI-02`: ISO 17442 20-char LEI mod-97-10 checksum validation for counterparties & reporting entity.
3. `EMIR-UTI-03`: ISO 23897 Unique Transaction Identifier (`1..52` uppercase alphanumeric) validation.
4. `EMIR-UPI-04`: ISO 4914 ANNA DSB UPI (`QZ` + 9 alnum + Luhn check digit) validation.
5. `EMIR-ACT-05`: EMIR Refit ActionType, EventType, AssetClass, ContractType, and notional/currency checks.
6. `CDM-REC-06`: Consolidated ISDA CDM `TradeState` / `BusinessEvent` lifecycle reconciliation.
7. `AUDIT-SHA-07`: Deterministic canonical SHA-256 audit receipt generation and verification.

## MCP Tools (`2026-07-28`)

- `validate_auth030_xml`: Validate EMIR Refit `auth.030` XML and return findings + SHA-256 receipt.
- `check_emir_identifiers`: Validate LEI (mod-97), UTI (ISO 23897), and ANNA DSB UPI (ISO 4914).
- `reconcile_cdm_lifecycle`: Reconcile EMIR `ActionType` + `EventType` against ISDA CDM trade state.
- `verify_audit_receipt`: Recompute and verify canonical SHA-256 receipt for an `auth.030` XML report.
- `check_license_status`: Inspect offline commercial/community license status.
