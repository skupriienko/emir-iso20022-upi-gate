# emir-iso20022-upi-gate

Deterministic compliance gate for **ESMA/FCA EMIR Refit ISO 20022 `auth.030`** derivatives reporting, **ISO 17442 LEI** mod-97, **ISO 23897 UTI**, **ISO 4914 ANNA DSB UPI**, and consolidated **ISDA CDM** trade-state/lifecycle event reconciliation.

## Features

- **Zero Third-Party Runtime Dependencies**: Pure Python 3.11+ standard library.
- **7 Deterministic Rule Families**:
  1. `EMIR-XML-01`: Safe ISO 20022 `auth.030` (`DerivsTradRpt`) XML parsing with DOCTYPE/ENTITY XXE rejection.
  2. `EMIR-LEI-02`: ISO 17442 LEI mod-97-10 checksum validation for Counterparty 1, Counterparty 2, and Reporting Entity.
  3. `EMIR-UTI-03`: ISO 23897 UTI (`1..52` uppercase alphanumeric) validation.
  4. `EMIR-UPI-04`: ISO 4914 ANNA DSB UPI (`QZ` + 9 alnum + Luhn check digit) validation.
  5. `EMIR-ACT-05`: EMIR Refit `ActionType`, `EventType`, `AssetClass`, `ContractType`, notional, and ISO 4217 currency checks.
  6. `CDM-REC-06`: Consolidated ISDA CDM `TradeState` / `BusinessEvent` lifecycle reconciliation.
  7. `AUDIT-SHA-07`: Deterministic canonical SHA-256 audit receipt generation and verification.
- **MCP 2026-07-28 Stdio Server**: 4 MiB payload guard, `initialize`, `ping`, `tools/list`, and `tools/call` with 5 domain tools.
- **Offline Commercial License Guard**: Free for organizations with `<200` employees and `<$10M` ARR; offline HMAC-SHA256 license key support for enterprise deployments.

## Quick Start

```bash
PYTHONPATH=src python3 -m emir_iso20022_upi_gate.cli validate report.xml
PYTHONPATH=src python3 -m emir_iso20022_upi_gate.mcp_server
PYTHONPATH=src pytest -W error
```

## License

Dual-licensed under Apache-2.0 (`LICENSE`) and Commercial Enterprise Terms (`LICENSE-COMMERCIAL.md`).
