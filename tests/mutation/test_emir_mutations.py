"""Mutation tests verifying each EMIR/CDM rule catches targeted faults."""

from __future__ import annotations

from emir_iso20022_upi_gate.engine import validate_auth030_xml
from emir_iso20022_upi_gate.models import CdmTradeState
from tests.unit.test_emir_rules import VALID_AUTH030_XML, VALID_LEI_2, VALID_UPI, VALID_UTI


def test_mutation_bad_lei_triggers_emir_lei_02() -> None:
    mutated = VALID_AUTH030_XML.replace(VALID_LEI_2, "529900T8BM49AURSDO99")
    report = validate_auth030_xml(mutated)
    assert report.valid is False
    assert any(f.rule_id == "EMIR-LEI-02" for f in report.findings)


def test_mutation_bad_uti_triggers_emir_uti_03() -> None:
    mutated = VALID_AUTH030_XML.replace(VALID_UTI, "INVALID-UTI!")
    report = validate_auth030_xml(mutated)
    assert report.valid is False
    assert any(f.rule_id == "EMIR-UTI-03" for f in report.findings)


def test_mutation_bad_upi_triggers_emir_upi_04() -> None:
    bad_upi = VALID_UPI[:-1] + str((int(VALID_UPI[-1]) + 1) % 10)
    mutated = VALID_AUTH030_XML.replace(VALID_UPI, bad_upi)
    report = validate_auth030_xml(mutated)
    assert report.valid is False
    assert any(f.rule_id == "EMIR-UPI-04" for f in report.findings)


def test_mutation_date_order_and_negative_notional_trigger_act_05() -> None:
    mutated = VALID_AUTH030_XML.replace("2031-05-01", "2020-01-01")
    mutated = mutated.replace("1000000.00", "-100.00")
    report = validate_auth030_xml(mutated)
    assert report.valid is False
    act_findings = [f for f in report.findings if f.rule_id == "EMIR-ACT-05"]
    assert len(act_findings) >= 2


def test_mutation_cdm_incompatible_action_event_triggers_cdm_rec_06() -> None:
    mutated = VALID_AUTH030_XML.replace("<Tp>TRAD</Tp>", "<Tp>ETRM</Tp>")
    report = validate_auth030_xml(mutated, prior_cdm_state=CdmTradeState.NONE)
    assert report.valid is False
    assert any(f.rule_id == "CDM-REC-06" for f in report.findings)
