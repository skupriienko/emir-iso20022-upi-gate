"""Deterministic EMIR Refit auth.030, LEI/UTI/UPI, and ISDA CDM validation engine."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import math
import re
import xml.etree.ElementTree as ET
from typing import Any

from .models import (
    CdmBusinessEvent,
    CdmReconciliation,
    CdmTradeState,
    EmirTradeReport,
    RuleFinding,
    Severity,
    ValidationReport,
)

RULE_ENGINE_VERSION = "1.0.0"

RULES_EVALUATED: tuple[str, ...] = (
    "EMIR-XML-01",
    "EMIR-LEI-02",
    "EMIR-UTI-03",
    "EMIR-UPI-04",
    "EMIR-ACT-05",
    "CDM-REC-06",
    "AUDIT-SHA-07",
)

VALID_ACTION_TYPES: frozenset[str] = frozenset(
    {"NEWT", "MODI", "CORR", "TERM", "EROR", "REVI", "VALU", "POSC"}
)
VALID_EVENT_TYPES: frozenset[str] = frozenset(
    {"TRAD", "NOVA", "COMP", "ETRM", "CLRG", "EXER", "ALOC", "CREV", "UPDT", "PTNG"}
)
VALID_ASSET_CLASSES: frozenset[str] = frozenset({"INTR", "CRDT", "EQUI", "COMM", "CURR", "OTHR"})
VALID_CONTRACT_TYPES: frozenset[str] = frozenset(
    {"CFDS", "FRAS", "FUTR", "FORW", "OPTN", "OTHR", "SWPT", "SWAP", "SPDB"}
)

LEI_RE = re.compile(r"^[0-9A-Z]{18}[0-9]{2}$")
UTI_RE = re.compile(r"^[A-Z0-9]{1,52}$")
UPI_RE = re.compile(r"^QZ[A-Z0-9]{9}[0-9]$")
ISO4217_RE = re.compile(r"^[A-Z]{3}$")


def _alnum_to_digits(value: str) -> str:
    parts: list[str] = []
    for ch in value:
        if ch.isdigit():
            parts.append(ch)
        else:
            parts.append(str(ord(ch) - ord("A") + 10))
    return "".join(parts)


def compute_lei_check_digits(prefix18: str) -> str:
    """Compute ISO 17442 mod-97-10 check digits for an 18-character LEI prefix."""
    cleaned = prefix18.strip().upper()
    if len(cleaned) != 18 or not cleaned.isalnum() or not cleaned.isascii():
        raise ValueError("LEI prefix must be 18 ASCII alphanumeric characters")
    numeric = int(_alnum_to_digits(cleaned + "00"))
    check = 98 - (numeric % 97)
    return f"{check:02d}"


def validate_lei(raw: str) -> bool:
    """Validate an ISO 17442 Legal Entity Identifier (20 chars, mod-97-10 == 1)."""
    lei = raw.strip().upper()
    if not LEI_RE.match(lei):
        return False
    numeric = int(_alnum_to_digits(lei))
    return (numeric % 97) == 1


def validate_uti(raw: str) -> bool:
    """Validate an ISO 23897 Unique Transaction Identifier (1..52 uppercase alnum)."""
    uti = raw.strip()
    return bool(UTI_RE.match(uti))


def compute_upi_check_digit(prefix11: str) -> str:
    """Compute ISO 4914 / ISO 6166 Luhn check digit for an 11-char UPI prefix."""
    cleaned = prefix11.strip().upper()
    if len(cleaned) != 11 or not cleaned.startswith("QZ") or not cleaned.isalnum():
        raise ValueError("UPI prefix must be 11 alphanumeric chars starting with 'QZ'")
    digits = _alnum_to_digits(cleaned)
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        d = int(ch)
        if idx % 2 == 0:
            doubled = d * 2
            total += (doubled // 10) + (doubled % 10)
        else:
            total += d
    return str((10 - (total % 10)) % 10)


def validate_upi(raw: str) -> bool:
    """Validate an ISO 4914 / ANNA DSB Unique Product Identifier (QZ + 9 alnum + check digit)."""
    upi = raw.strip().upper()
    if not UPI_RE.match(upi):
        return False
    return compute_upi_check_digit(upi[:11]) == upi[11]


def reconcile_cdm_lifecycle(
    action_type: str | None,
    event_type: str | None,
    prior_state: CdmTradeState = CdmTradeState.NONE,
    has_valuation: bool = False,
) -> CdmReconciliation:
    """Reconcile EMIR Refit ActionType/EventType with ISDA CDM TradeState & BusinessEvent."""
    act = (action_type or "").strip().upper()
    evt = (event_type or "").strip().upper()

    if act == "NEWT":
        if evt in {"", "TRAD", "NOVA", "COMP", "CLRG", "ALOC", "EXER"}:
            evt_map = {
                "": CdmBusinessEvent.EXECUTION,
                "TRAD": CdmBusinessEvent.EXECUTION,
                "NOVA": CdmBusinessEvent.NOVATION,
                "COMP": CdmBusinessEvent.COMPRESSION,
                "CLRG": CdmBusinessEvent.CLEARING,
                "ALOC": CdmBusinessEvent.ALLOCATION,
                "EXER": CdmBusinessEvent.EXERCISE,
            }
            if prior_state not in {CdmTradeState.NONE, CdmTradeState.ACTIVE}:
                return CdmReconciliation(
                    compatible=False,
                    prior_state=prior_state,
                    business_event=evt_map[evt],
                    resulting_state=None,
                    reason=f"Cannot execute NEWT from prior CDM state {prior_state.value}",
                )
            return CdmReconciliation(
                compatible=True,
                prior_state=prior_state,
                business_event=evt_map[evt],
                resulting_state=CdmTradeState.ACTIVE,
                reason="NEWT maps to active CDM trade execution/creation",
            )
        return CdmReconciliation(
            compatible=False,
            prior_state=prior_state,
            business_event=None,
            resulting_state=None,
            reason=f"ActionType NEWT incompatible with EventType '{evt}'",
        )

    if act in {"MODI", "CORR"}:
        if evt in {"ETRM", "CLRG"} and act == "MODI":
            return CdmReconciliation(
                compatible=False,
                prior_state=prior_state,
                business_event=None,
                resulting_state=None,
                reason=f"ActionType MODI incompatible with EventType '{evt}'",
            )
        if prior_state in {CdmTradeState.TERMINATED, CdmTradeState.CANCELLED} and act == "MODI":
            return CdmReconciliation(
                compatible=False,
                prior_state=prior_state,
                business_event=CdmBusinessEvent.AMENDMENT,
                resulting_state=None,
                reason=f"Cannot MODI a {prior_state.value} CDM trade",
            )
        be = CdmBusinessEvent.AMENDMENT if act == "MODI" else CdmBusinessEvent.CORRECTION
        return CdmReconciliation(
            compatible=True,
            prior_state=prior_state,
            business_event=be,
            resulting_state=CdmTradeState.ACTIVE,
            reason=f"{act} reconciled with CDM {be.value}",
        )

    if act == "TERM":
        if evt not in {"", "ETRM", "COMP", "NOVA", "EXER"}:
            return CdmReconciliation(
                compatible=False,
                prior_state=prior_state,
                business_event=None,
                resulting_state=None,
                reason=f"ActionType TERM incompatible with EventType '{evt}'",
            )
        if prior_state in {CdmTradeState.TERMINATED, CdmTradeState.CANCELLED}:
            return CdmReconciliation(
                compatible=False,
                prior_state=prior_state,
                business_event=CdmBusinessEvent.TERMINATION,
                resulting_state=None,
                reason=f"Trade already in terminal state {prior_state.value}",
            )
        return CdmReconciliation(
            compatible=True,
            prior_state=prior_state,
            business_event=CdmBusinessEvent.TERMINATION,
            resulting_state=CdmTradeState.TERMINATED,
            reason="TERM reconciled with CDM Termination",
        )

    if act == "EROR":
        return CdmReconciliation(
            compatible=True,
            prior_state=prior_state,
            business_event=CdmBusinessEvent.ERROR,
            resulting_state=CdmTradeState.CANCELLED,
            reason="EROR reconciled with CDM Error cancellation",
        )

    if act == "REVI":
        if prior_state not in {
            CdmTradeState.NONE,
            CdmTradeState.TERMINATED,
            CdmTradeState.CANCELLED,
        }:
            return CdmReconciliation(
                compatible=False,
                prior_state=prior_state,
                business_event=CdmBusinessEvent.REVIVAL,
                resulting_state=None,
                reason=f"REVI requires terminal prior state, got {prior_state.value}",
            )
        return CdmReconciliation(
            compatible=True,
            prior_state=prior_state,
            business_event=CdmBusinessEvent.REVIVAL,
            resulting_state=CdmTradeState.ACTIVE,
            reason="REVI reconciled with CDM Revival to Active",
        )

    if act == "VALU":
        if not has_valuation:
            return CdmReconciliation(
                compatible=False,
                prior_state=prior_state,
                business_event=CdmBusinessEvent.VALUATION_UPDATE,
                resulting_state=None,
                reason="VALU action requires ValtnData contract valuation amount",
            )
        return CdmReconciliation(
            compatible=True,
            prior_state=prior_state,
            business_event=CdmBusinessEvent.VALUATION_UPDATE,
            resulting_state=CdmTradeState.ACTIVE,
            reason="VALU reconciled with CDM ValuationUpdate",
        )

    if act == "POSC":
        return CdmReconciliation(
            compatible=True,
            prior_state=prior_state,
            business_event=CdmBusinessEvent.COMPRESSION,
            resulting_state=CdmTradeState.ACTIVE,
            reason="POSC position component reconciled with CDM Compression/Position",
        )

    return CdmReconciliation(
        compatible=False,
        prior_state=prior_state,
        business_event=None,
        resulting_state=None,
        reason=f"Unsupported EMIR ActionType '{act}'",
    )


def _local_name(tag: str) -> str:
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


def _find_child(elem: ET.Element | None, name: str) -> ET.Element | None:
    if elem is None:
        return None
    for child in elem:
        if _local_name(child.tag) == name:
            return child
    return None


def _child_text(elem: ET.Element | None, *path: str) -> str | None:
    cur = elem
    for step in path:
        if cur is None:
            return None
        cur = _find_child(cur, step)
    if cur is None or cur.text is None:
        return None
    stripped = cur.text.strip()
    return stripped if stripped else None


def _child_elem(elem: ET.Element | None, *path: str) -> ET.Element | None:
    cur = elem
    for step in path:
        if cur is None:
            return None
        cur = _find_child(cur, step)
    return cur


def _parse_float(raw: str | None) -> float | None:
    if raw is None:
        return None
    try:
        val = float(raw)
        return val if math.isfinite(val) else None
    except ValueError:
        return None


def parse_auth030_xml(xml_text: str) -> EmirTradeReport:
    """Safely parse ISO 20022 auth.030 DerivativesTradeReport XML."""
    lowered = xml_text.lower()
    if "<!doctype" in lowered or "<!entity" in lowered:
        raise ValueError("XML DOCTYPE and ENTITY declarations are forbidden (XXE guard)")
    root = ET.fromstring(xml_text)
    root_name = _local_name(root.tag)
    if root_name == "Document":
        rpt = _find_child(root, "DerivsTradRpt")
        if rpt is None:
            raise ValueError("Document missing DerivsTradRpt element (auth.030)")
    elif root_name == "DerivsTradRpt":
        rpt = root
    else:
        raise ValueError(
            f"Unsupported root element '{root_name}' (expected Document/DerivsTradRpt)"
        )

    hdr = _find_child(rpt, "RptHdr")
    msg_id = _child_text(hdr, "MsgId") or _child_text(hdr, "NbRcrds")

    trad_data = _find_child(rpt, "TradData")
    rpt_node = _find_child(trad_data, "Rpt")
    if rpt_node is None:
        # Support New/Mod/Term/Valtn wrapper elements inside TradData
        for wrapper in ("New", "Mod", "Crrctn", "Termntn", "ValtnUpd", "Err", "Rvv"):
            candidate = _find_child(trad_data, wrapper)
            if candidate is not None:
                rpt_node = candidate
                break
    if rpt_node is None:
        rpt_node = trad_data

    ctr_pty = _find_child(rpt_node, "CtrPtySpcfcData")
    rptg_lei = _child_text(ctr_pty, "RptgNtty", "LEI") or _child_text(
        ctr_pty, "CtrPty", "RptgCtrPty", "Id", "Lgl", "Id", "LEI"
    )
    cp1_lei = _child_text(ctr_pty, "CtrPty1", "LEI") or _child_text(
        ctr_pty, "CtrPty", "RptgCtrPty", "Id", "Lgl", "Id", "LEI"
    )
    cp2_lei = _child_text(ctr_pty, "CtrPty2", "LEI") or _child_text(
        ctr_pty, "CtrPty", "OthrCtrPty", "IdTp", "Lgl", "Id", "LEI"
    )

    cmon = _find_child(rpt_node, "CmonTradData")
    ctrct = _find_child(cmon, "CtrctData")
    tx = _find_child(cmon, "TxData")

    uti = _child_text(tx, "TxId", "UnqTxIdr") or _child_text(tx, "UnqTxIdr")
    upi = _child_text(ctrct, "PdctId", "UnqPdctIdr") or _child_text(ctrct, "UnqPdctIdr")
    asset_class = _child_text(ctrct, "AsstClss")
    contract_type = _child_text(ctrct, "CtrctTp")

    tech = _find_child(rpt_node, "TechAttrbts")
    action_type = _child_text(tech, "ActnTp") or _child_text(rpt_node, "ActnTp")
    event_type = _child_text(tx, "EvtTp", "Tp") or _child_text(tx, "EvtTp")

    ntnl_amt_el = _child_elem(tx, "NtnlAmt", "Amt")
    ntnl_el = ntnl_amt_el if ntnl_amt_el is not None else _child_elem(tx, "NtnlAmt")
    notional_amount = (
        _parse_float(ntnl_el.text.strip())
        if ntnl_el is not None and ntnl_el.text
        else None
    )
    notional_currency = ntnl_el.attrib.get("Ccy") if ntnl_el is not None else None

    exec_ts = _child_text(tx, "ExctnTmStmp")
    exp_dt = _child_text(tx, "XprtnDt")

    val_data_node = _find_child(rpt_node, "ValtnData")
    val_node = val_data_node if val_data_node is not None else _find_child(ctr_pty, "Valtn")
    val_ctrct_el = _child_elem(val_node, "CtrctVal", "Amt")
    val_amt_el = val_ctrct_el if val_ctrct_el is not None else _child_elem(val_node, "Amt")
    val_amt = (
        _parse_float(val_amt_el.text.strip())
        if val_amt_el is not None and val_amt_el.text
        else None
    )
    val_ccy = val_amt_el.attrib.get("Ccy") if val_amt_el is not None else None
    val_ts = _child_text(val_node, "TmStmp")

    return EmirTradeReport(
        message_id=msg_id,
        reporting_entity_lei=rptg_lei,
        counterparty1_lei=cp1_lei,
        counterparty2_lei=cp2_lei,
        uti=uti,
        upi=upi,
        action_type=action_type,
        event_type=event_type,
        asset_class=asset_class,
        contract_type=contract_type,
        notional_amount=notional_amount,
        notional_currency=notional_currency,
        execution_timestamp=exec_ts,
        expiration_date=exp_dt,
        valuation_amount=val_amt,
        valuation_currency=val_ccy,
        valuation_timestamp=val_ts,
    )


def compute_canonical_receipt(
    report_data: EmirTradeReport,
    cdm: CdmReconciliation | None,
    findings: tuple[RuleFinding, ...],
) -> str:
    """Compute deterministic canonical SHA-256 audit receipt."""
    payload: dict[str, Any] = {
        "engine_version": RULE_ENGINE_VERSION,
        "uti": report_data.uti,
        "upi": report_data.upi,
        "counterparty1_lei": report_data.counterparty1_lei,
        "counterparty2_lei": report_data.counterparty2_lei,
        "action_type": report_data.action_type,
        "event_type": report_data.event_type,
        "notional_amount": report_data.notional_amount,
        "notional_currency": report_data.notional_currency,
        "cdm": cdm.to_dict() if cdm else None,
        "findings": [
            {
                "rule_id": f.rule_id,
                "severity": f.severity.value,
                "field_path": f.field_path,
                "message": f.message,
            }
            for f in findings
        ],
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def validate_auth030_xml(
    xml_text: str,
    prior_cdm_state: CdmTradeState = CdmTradeState.NONE,
) -> ValidationReport:
    """Validate an ISO 20022 auth.030 Derivatives Trade Report XML."""
    findings: list[RuleFinding] = []
    try:
        doc = parse_auth030_xml(xml_text)
    except (ET.ParseError, ValueError) as exc:
        findings.append(
            RuleFinding("EMIR-XML-01", Severity.ERROR, f"XML parsing/security failure: {exc}")
        )
        empty = EmirTradeReport(
            None, None, None, None, None, None, None, None, None, None, None, None, None, None
        )
        receipt = compute_canonical_receipt(empty, None, tuple(findings))
        return ValidationReport(
            valid=False,
            uti=None,
            upi=None,
            action_type=None,
            event_type=None,
            cdm_reconciliation=None,
            findings=tuple(findings),
            receipt_sha256=receipt,
            rules_evaluated=RULES_EVALUATED,
        )

    # EMIR-LEI-02
    if not doc.counterparty1_lei or not validate_lei(doc.counterparty1_lei):
        findings.append(
            RuleFinding(
                "EMIR-LEI-02",
                Severity.ERROR,
                f"Missing or invalid Counterparty 1 LEI '{doc.counterparty1_lei}'",
                "CtrPtySpcfcData/CtrPty1/LEI",
            )
        )
    if not doc.counterparty2_lei or not validate_lei(doc.counterparty2_lei):
        findings.append(
            RuleFinding(
                "EMIR-LEI-02",
                Severity.ERROR,
                f"Missing or invalid Counterparty 2 LEI '{doc.counterparty2_lei}'",
                "CtrPtySpcfcData/CtrPty2/LEI",
            )
        )
    if doc.reporting_entity_lei and not validate_lei(doc.reporting_entity_lei):
        findings.append(
            RuleFinding(
                "EMIR-LEI-02",
                Severity.ERROR,
                f"Invalid Reporting Entity LEI '{doc.reporting_entity_lei}'",
                "CtrPtySpcfcData/RptgNtty/LEI",
            )
        )

    # EMIR-UTI-03
    if not doc.uti or not validate_uti(doc.uti):
        findings.append(
            RuleFinding(
                "EMIR-UTI-03",
                Severity.ERROR,
                f"Missing or invalid ISO 23897 UTI '{doc.uti}'",
                "CmonTradData/TxData/TxId/UnqTxIdr",
            )
        )

    # EMIR-UPI-04
    if not doc.upi or not validate_upi(doc.upi):
        findings.append(
            RuleFinding(
                "EMIR-UPI-04",
                Severity.ERROR,
                f"Missing or invalid ISO 4914 ANNA DSB UPI '{doc.upi}'",
                "CmonTradData/CtrctData/PdctId/UnqPdctIdr",
            )
        )

    # EMIR-ACT-05
    if not doc.action_type or doc.action_type.upper() not in VALID_ACTION_TYPES:
        findings.append(
            RuleFinding(
                "EMIR-ACT-05",
                Severity.ERROR,
                f"Invalid EMIR Refit ActionType '{doc.action_type}'",
                "TechAttrbts/ActnTp",
            )
        )
    if doc.event_type and doc.event_type.upper() not in VALID_EVENT_TYPES:
        findings.append(
            RuleFinding(
                "EMIR-ACT-05",
                Severity.ERROR,
                f"Invalid EMIR Refit EventType '{doc.event_type}'",
                "CmonTradData/TxData/EvtTp",
            )
        )
    if not doc.asset_class or doc.asset_class.upper() not in VALID_ASSET_CLASSES:
        findings.append(
            RuleFinding(
                "EMIR-ACT-05",
                Severity.ERROR,
                f"Missing or invalid AssetClass '{doc.asset_class}'",
                "CmonTradData/CtrctData/AsstClss",
            )
        )
    if not doc.contract_type or doc.contract_type.upper() not in VALID_CONTRACT_TYPES:
        findings.append(
            RuleFinding(
                "EMIR-ACT-05",
                Severity.ERROR,
                f"Missing or invalid ContractType '{doc.contract_type}'",
                "CmonTradData/CtrctData/CtrctTp",
            )
        )
    if doc.notional_amount is not None and doc.notional_amount < 0.0:
        findings.append(
            RuleFinding(
                "EMIR-ACT-05",
                Severity.ERROR,
                f"Notional amount cannot be negative ({doc.notional_amount})",
                "CmonTradData/TxData/NtnlAmt/Amt",
            )
        )
    if doc.notional_currency and not ISO4217_RE.match(doc.notional_currency):
        findings.append(
            RuleFinding(
                "EMIR-ACT-05",
                Severity.ERROR,
                f"Invalid ISO 4217 notional currency '{doc.notional_currency}'",
                "CmonTradData/TxData/NtnlAmt/Amt/@Ccy",
            )
        )
    if doc.execution_timestamp and doc.expiration_date:
        try:
            exec_dt = dt.date.fromisoformat(doc.execution_timestamp[:10])
            exp_dt = dt.date.fromisoformat(doc.expiration_date[:10])
            if exp_dt < exec_dt:
                findings.append(
                    RuleFinding(
                        "EMIR-ACT-05",
                        Severity.ERROR,
                        "Expiration date precedes execution timestamp",
                        "CmonTradData/TxData/XprtnDt",
                    )
                )
        except ValueError:
            findings.append(
                RuleFinding(
                    "EMIR-ACT-05",
                    Severity.ERROR,
                    "Invalid ISO-8601 date in ExctnTmStmp or XprtnDt",
                    "CmonTradData/TxData",
                )
            )

    # CDM-REC-06
    cdm = reconcile_cdm_lifecycle(
        action_type=doc.action_type,
        event_type=doc.event_type,
        prior_state=prior_cdm_state,
        has_valuation=doc.valuation_amount is not None,
    )
    if not cdm.compatible:
        findings.append(
            RuleFinding(
                "CDM-REC-06",
                Severity.ERROR,
                f"ISDA CDM reconciliation failure: {cdm.reason}",
                "CDM/Lifecycle",
            )
        )

    ordered_findings = tuple(findings)
    receipt = compute_canonical_receipt(doc, cdm, ordered_findings)
    is_valid = not any(f.severity == Severity.ERROR for f in ordered_findings)
    return ValidationReport(
        valid=is_valid,
        uti=doc.uti,
        upi=doc.upi,
        action_type=doc.action_type,
        event_type=doc.event_type,
        cdm_reconciliation=cdm,
        findings=ordered_findings,
        receipt_sha256=receipt,
        rules_evaluated=RULES_EVALUATED,
    )


def verify_canonical_receipt(
    xml_text: str,
    expected_sha256: str,
    prior_cdm_state: CdmTradeState = CdmTradeState.NONE,
) -> bool:
    """Recompute canonical SHA-256 receipt and compare."""
    cleaned = expected_sha256.strip().lower()
    if len(cleaned) != 64:
        return False
    report = validate_auth030_xml(xml_text, prior_cdm_state=prior_cdm_state)
    return report.receipt_sha256 == cleaned
