"""CLI entrypoint for emir-iso20022-upi-gate."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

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


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="emir-iso20022-upi-gate",
        description="ESMA/FCA EMIR Refit ISO 20022 auth.030, UTI/LEI, UPI & ISDA CDM gate",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_val = sub.add_parser("validate", help="Validate an ISO 20022 auth.030 XML file")
    p_val.add_argument("xml_file", type=Path, help="Path to auth.030 XML file")
    p_val.add_argument(
        "--prior-state",
        choices=[s.value for s in CdmTradeState],
        default=CdmTradeState.NONE.value,
        help="Prior ISDA CDM trade state",
    )
    p_val.add_argument("--format", choices=["json", "text"], default="json")

    p_rec = sub.add_parser("verify-receipt", help="Verify canonical SHA-256 audit receipt")
    p_rec.add_argument("xml_file", type=Path, help="Path to auth.030 XML file")
    p_rec.add_argument("sha256", help="Expected 64-character hex SHA-256 receipt")

    p_ids = sub.add_parser("check-ids", help="Validate LEI (mod-97), UTI, and ANNA DSB UPI")
    p_ids.add_argument("--lei", default=None)
    p_ids.add_argument("--uti", default=None)
    p_ids.add_argument("--upi", default=None)

    p_cdm = sub.add_parser("reconcile-cdm", help="Reconcile EMIR Action/Event with ISDA CDM")
    p_cdm.add_argument("--action", required=True)
    p_cdm.add_argument("--event", default="")
    p_cdm.add_argument(
        "--prior-state",
        choices=[s.value for s in CdmTradeState],
        default=CdmTradeState.NONE.value,
    )
    p_cdm.add_argument("--has-valuation", action="store_true")

    p_lic = sub.add_parser("license", help="Check offline commercial/community license status")
    p_lic.add_argument("--license-key", default=None)
    p_lic.add_argument("--employees", type=int, default=None)
    p_lic.add_argument("--arr-usd", type=int, default=None)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run CLI and return POSIX exit code."""
    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.command == "validate":
        xml_path: Path = args.xml_file
        if not xml_path.is_file():
            print(json.dumps({"error": f"File not found: {xml_path}"}), file=sys.stderr)
            return 2
        xml_text = xml_path.read_text(encoding="utf-8")
        report = validate_auth030_xml(xml_text, prior_cdm_state=CdmTradeState(args.prior_state))
        if args.format == "json":
            print(json.dumps(report.to_dict(), indent=2))
        else:
            status = "VALID" if report.valid else "INVALID"
            print(f"{status} errors={report.error_count} receipt={report.receipt_sha256}")
            for finding in report.findings:
                print(
                    f"  - [{finding.severity.value}] {finding.rule_id} "
                    f"({finding.field_path}): {finding.message}"
                )
        return 0 if report.valid else 1

    if args.command == "verify-receipt":
        xml_path = args.xml_file
        if not xml_path.is_file():
            print(json.dumps({"error": f"File not found: {xml_path}"}), file=sys.stderr)
            return 2
        xml_text = xml_path.read_text(encoding="utf-8")
        matched = verify_canonical_receipt(xml_text, args.sha256)
        print(json.dumps({"matched": matched, "expected": args.sha256}))
        return 0 if matched else 1

    if args.command == "check-ids":
        results: dict[str, bool] = {}
        if args.lei is not None:
            results["lei"] = validate_lei(args.lei)
        if args.uti is not None:
            results["uti"] = validate_uti(args.uti)
        if args.upi is not None:
            results["upi"] = validate_upi(args.upi)
        print(json.dumps(results, indent=2))
        return 0 if bool(results) and all(results.values()) else 1

    if args.command == "reconcile-cdm":
        cdm = reconcile_cdm_lifecycle(
            action_type=args.action,
            event_type=args.event,
            prior_state=CdmTradeState(args.prior_state),
            has_valuation=bool(args.has_valuation),
        )
        print(json.dumps(cdm.to_dict(), indent=2))
        return 0 if cdm.compatible else 1

    if args.command == "license":
        lic = check_license_status(
            license_key=args.license_key,
            employees=args.employees,
            arr_usd=args.arr_usd,
        )
        print(json.dumps(lic.to_dict(), indent=2))
        return 0 if lic.licensed else 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
