"""Data models for emir-iso20022-upi-gate."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class Severity(StrEnum):
    """Finding severity levels."""

    ERROR = "error"
    WARNING = "warning"
    INFO = "info"


class CdmTradeState(StrEnum):
    """ISDA CDM normalized trade lifecycle states."""

    NONE = "None"
    ACTIVE = "Active"
    TERMINATED = "Terminated"
    CANCELLED = "Cancelled"
    MATURED = "Matured"


class CdmBusinessEvent(StrEnum):
    """ISDA CDM business event types."""

    EXECUTION = "Execution"
    AMENDMENT = "Amendment"
    CORRECTION = "Correction"
    TERMINATION = "Termination"
    NOVATION = "Novation"
    COMPRESSION = "Compression"
    CLEARING = "Clearing"
    EXERCISE = "Exercise"
    ALLOCATION = "Allocation"
    VALUATION_UPDATE = "ValuationUpdate"
    REVIVAL = "Revival"
    ERROR = "Error"


@dataclass(frozen=True, slots=True)
class EmirTradeReport:
    """Normalized ISO 20022 auth.030 Derivatives Trade Report."""

    message_id: str | None
    reporting_entity_lei: str | None
    counterparty1_lei: str | None
    counterparty2_lei: str | None
    uti: str | None
    upi: str | None
    action_type: str | None
    event_type: str | None
    asset_class: str | None
    contract_type: str | None
    notional_amount: float | None
    notional_currency: str | None
    execution_timestamp: str | None
    expiration_date: str | None
    valuation_amount: float | None = None
    valuation_currency: str | None = None
    valuation_timestamp: str | None = None


@dataclass(frozen=True, slots=True)
class CdmReconciliation:
    """Result of ISDA CDM trade-state and lifecycle event reconciliation."""

    compatible: bool
    prior_state: CdmTradeState
    business_event: CdmBusinessEvent | None
    resulting_state: CdmTradeState | None
    reason: str

    def to_dict(self) -> dict[str, Any]:
        """Convert reconciliation result to a JSON-serializable dictionary."""
        return {
            "compatible": self.compatible,
            "prior_state": self.prior_state.value,
            "business_event": self.business_event.value if self.business_event else None,
            "resulting_state": self.resulting_state.value if self.resulting_state else None,
            "reason": self.reason,
        }


@dataclass(frozen=True, slots=True)
class RuleFinding:
    """Single deterministic compliance finding."""

    rule_id: str
    severity: Severity
    message: str
    field_path: str = "document"

    def to_dict(self) -> dict[str, Any]:
        """Convert finding to a JSON-serializable dictionary."""
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "message": self.message,
            "field_path": self.field_path,
        }


@dataclass(frozen=True, slots=True)
class ValidationReport:
    """Complete deterministic validation report with canonical SHA-256 receipt."""

    valid: bool
    uti: str | None
    upi: str | None
    action_type: str | None
    event_type: str | None
    cdm_reconciliation: CdmReconciliation | None
    findings: tuple[RuleFinding, ...] = field(default_factory=tuple)
    receipt_sha256: str = ""
    rules_evaluated: tuple[str, ...] = field(default_factory=tuple)

    @property
    def error_count(self) -> int:
        """Count error-level findings."""
        return sum(1 for f in self.findings if f.severity == Severity.ERROR)

    def to_dict(self) -> dict[str, Any]:
        """Convert report to a JSON-serializable dictionary."""
        return {
            "valid": self.valid,
            "uti": self.uti,
            "upi": self.upi,
            "action_type": self.action_type,
            "event_type": self.event_type,
            "error_count": self.error_count,
            "cdm_reconciliation": (
                self.cdm_reconciliation.to_dict() if self.cdm_reconciliation else None
            ),
            "rules_evaluated": list(self.rules_evaluated),
            "findings": [f.to_dict() for f in self.findings],
            "receipt_sha256": self.receipt_sha256,
        }
