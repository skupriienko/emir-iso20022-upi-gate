"""Offline commercial/community license guard for emir-iso20022-upi-gate."""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

KEY_PREFIX = "EMIR-ENT-V1"
ENV_LICENSE_KEY = "EMIR_ISO20022_UPI_GATE_LICENSE_KEY"
ENV_LICENSE_SECRET = "EMIR_ISO20022_UPI_GATE_HMAC_SECRET"
DEFAULT_PUBLIC_VERIFY_SECRET = "emir-iso20022-upi-gate-offline-v1-hmac-key"


@dataclass(frozen=True, slots=True)
class LicenseStatus:
    """Result of offline license evaluation."""

    licensed: bool
    tier: str
    reason: str
    organization: str | None = None
    expires_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize license status to dictionary."""
        return {
            "licensed": self.licensed,
            "tier": self.tier,
            "reason": self.reason,
            "organization": self.organization,
            "expires_at": self.expires_at,
        }


def default_license_path() -> Path:
    """Return the default user-level license file path."""
    return Path.home() / ".config" / "emir-iso20022-upi-gate" / "license.key"


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode((data + padding).encode("ascii"))


def create_license_key(
    organization: str,
    expires_at: str,
    secret: str | None = None,
    seats: int | None = None,
) -> str:
    """Create an offline HMAC-SHA256 signed enterprise license key."""
    hmac_secret = secret or os.environ.get(ENV_LICENSE_SECRET, DEFAULT_PUBLIC_VERIFY_SECRET)
    payload: dict[str, Any] = {
        "org": organization.strip(),
        "exp": expires_at.strip(),
    }
    if seats is not None:
        payload["seats"] = seats
    encoded_payload = _b64url_encode(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    )
    sig = hmac.new(
        hmac_secret.encode("utf-8"),
        encoded_payload.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()
    return f"{KEY_PREFIX}.{encoded_payload}.{sig}"


def verify_license_key(
    license_key: str,
    secret: str | None = None,
    today: dt.date | None = None,
) -> LicenseStatus:
    """Verify an offline HMAC-SHA256 enterprise license key."""
    parts = license_key.strip().split(".")
    if len(parts) != 3 or parts[0] != KEY_PREFIX:
        return LicenseStatus(
            licensed=False,
            tier="invalid",
            reason="Malformed enterprise license key prefix or structure",
        )
    _, encoded_payload, provided_sig = parts
    hmac_secret = secret or os.environ.get(ENV_LICENSE_SECRET, DEFAULT_PUBLIC_VERIFY_SECRET)
    expected_sig = hmac.new(
        hmac_secret.encode("utf-8"),
        encoded_payload.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(provided_sig.lower(), expected_sig.lower()):
        return LicenseStatus(
            licensed=False,
            tier="invalid",
            reason="Invalid offline HMAC-SHA256 license signature",
        )
    try:
        payload_bytes = _b64url_decode(encoded_payload)
        payload = json.loads(payload_bytes.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return LicenseStatus(
            licensed=False,
            tier="invalid",
            reason="Corrupted license payload encoding",
        )
    if not isinstance(payload, dict):
        return LicenseStatus(
            licensed=False,
            tier="invalid",
            reason="License payload must be a JSON object",
        )
    org = payload.get("org")
    exp = payload.get("exp")
    if not isinstance(org, str) or not org.strip() or not isinstance(exp, str):
        return LicenseStatus(
            licensed=False,
            tier="invalid",
            reason="Missing required organization or expiration field",
        )
    try:
        exp_date = dt.date.fromisoformat(exp)
    except ValueError:
        return LicenseStatus(
            licensed=False,
            tier="invalid",
            reason="Invalid ISO-8601 expiration date in license key",
        )
    ref_date = today or dt.date.today()
    if exp_date < ref_date:
        return LicenseStatus(
            licensed=False,
            tier="expired",
            reason=f"Enterprise license expired on {exp}",
            organization=org,
            expires_at=exp,
        )
    return LicenseStatus(
        licensed=True,
        tier="enterprise",
        reason="Valid offline HMAC-SHA256 enterprise license",
        organization=org,
        expires_at=exp,
    )


def check_license_status(
    license_key: str | None = None,
    license_path: Path | None = None,
    employees: int | None = None,
    arr_usd: int | None = None,
    secret: str | None = None,
    today: dt.date | None = None,
) -> LicenseStatus:
    """Evaluate license status: offline enterprise key or community tier (<200 emp & <$10M ARR)."""
    candidate_key = license_key or os.environ.get(ENV_LICENSE_KEY)
    if not candidate_key:
        path = license_path or default_license_path()
        if path.is_file():
            candidate_key = path.read_text(encoding="utf-8").strip()

    if candidate_key:
        return verify_license_key(candidate_key, secret=secret, today=today)

    if employees is not None and employees >= 200:
        return LicenseStatus(
            licensed=False,
            tier="enterprise_required",
            reason="Organizations with >=200 employees require an offline enterprise license key",
        )
    if arr_usd is not None and arr_usd >= 10_000_000:
        return LicenseStatus(
            licensed=False,
            tier="enterprise_required",
            reason="Organizations with >=$10M ARR require an offline enterprise license key",
        )
    return LicenseStatus(
        licensed=True,
        tier="community",
        reason="Community tier (<200 employees and <$10M ARR) under Apache-2.0",
    )
