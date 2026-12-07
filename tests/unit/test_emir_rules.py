"""Unit tests for EMIR Refit auth.030, LEI/UTI/UPI, and ISDA CDM reconciliation."""

from __future__ import annotations

from emir_iso20022_upi_gate.engine import (
    compute_lei_check_digits,
    compute_upi_check_digit,
    reconcile_cdm_lifecycle,
    validate_auth030_xml,
    validate_lei,
    validate_upi,
    validate_uti,
    verify_canonical_receipt,
)
from emir_iso20022_upi_gate.models import CdmBusinessEvent, CdmTradeState

VALID_LEI_1 = "5493001KJTIIGC8Y1R" + compute_lei_check_digits("5493001KJTIIGC8Y1R")
VALID_LEI_2 = "529900T8BM49AURSDO" + compute_lei_check_digits("529900T8BM49AURSDO")
VALID_UPI = "QZ123456789" + compute_upi_check_digit("QZ123456789")
VALID_UTI = VALID_LEI_1 + "TX202605010001"

VALID_AUTH030_XML = f"""<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:auth.030.001.03">
  <DerivsTradRpt>
    <RptHdr>
      <MsgId>MSG-2026-001</MsgId>
    </RptHdr>
    <TradData>
      <Rpt>
        <CtrPtySpcfcData>
          <RptgNtty><LEI>{VALID_LEI_1}</LEI></RptgNtty>
          <CtrPty1><LEI>{VALID_LEI_1}</LEI></CtrPty1>
          <CtrPty2><LEI>{VALID_LEI_2}</LEI></CtrPty2>
        </CtrPtySpcfcData>
        <CmonTradData>
          <CtrctData>
            <PdctId><UnqPdctIdr>{VALID_UPI}</UnqPdctIdr></PdctId>
            <AsstClss>INTR</AsstClss>
            <CtrctTp>SWAP</CtrctTp>
          </CtrctData>
          <TxData>
            <TxId><UnqTxIdr>{VALID_UTI}</UnqTxIdr></TxId>
            <EvtTp><Tp>TRAD</Tp></EvtTp>
            <NtnlAmt><Amt Ccy="EUR">1000000.00</Amt></NtnlAmt>
            <ExctnTmStmp>2026-05-01T10:15:00Z</ExctnTmStmp>
            <XprtnDt>2031-05-01</XprtnDt>
          </TxData>
        </CmonTradData>
        <TechAttrbts>
          <ActnTp>NEWT</ActnTp>
        </TechAttrbts>
      </Rpt>
    </TradData>
  </DerivsTradRpt>
</Document>
"""


def test_valid_auth030_xml_passes_all_rules() -> None:
    report = validate_auth030_xml(VALID_AUTH030_XML, prior_cdm_state=CdmTradeState.NONE)
    assert report.valid is True
    assert report.error_count == 0
    assert report.cdm_reconciliation is not None
    assert report.cdm_reconciliation.resulting_state == CdmTradeState.ACTIVE
    assert report.cdm_reconciliation.business_event == CdmBusinessEvent.EXECUTION
    assert len(report.receipt_sha256) == 64
    assert verify_canonical_receipt(VALID_AUTH030_XML, report.receipt_sha256) is True


def test_lei_uti_upi_validators() -> None:
    assert validate_lei(VALID_LEI_1) is True
    assert validate_lei("5493001KJTIIGC8Y1R99") is False
    assert validate_uti(VALID_UTI) is True
    assert validate_uti("BAD-UTI!") is False
    assert validate_uti("A" * 53) is False
    assert validate_upi(VALID_UPI) is True
    assert validate_upi("XX1234567890") is False


def test_cdm_lifecycle_reconciliation_matrix() -> None:
    res_term = reconcile_cdm_lifecycle("TERM", "ETRM", prior_state=CdmTradeState.ACTIVE)
    assert res_term.compatible is True
    assert res_term.resulting_state == CdmTradeState.TERMINATED

    res_valu_bad = reconcile_cdm_lifecycle(
        "VALU", "UPDT", prior_state=CdmTradeState.ACTIVE, has_valuation=False
    )
    assert res_valu_bad.compatible is False

    res_valu_ok = reconcile_cdm_lifecycle(
        "VALU", "UPDT", prior_state=CdmTradeState.ACTIVE, has_valuation=True
    )
    assert res_valu_ok.compatible is True
    assert res_valu_ok.business_event == CdmBusinessEvent.VALUATION_UPDATE
