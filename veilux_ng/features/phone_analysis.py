"""
VEILUX-NG Feature 4: Nigerian Phone Number Analysis
NDPA Basis: Operator taken from NCC's public Mobile Number Allocation Table (Section 31).
No real-time location tracking. No personal data stored.

Region accuracy notes:
- Mobile numbers: no region is given. Mobile prefixes identify the network
  that was allocated the number, not a place.
- Landline numbers: area taken from the area code, using the phonenumbers
  library's data. Old-style numbers are converted to the current format first.
"""

import re
from dataclasses import dataclass
from typing import Optional

import phonenumbers
from phonenumbers import geocoder, carrier, timezone as pn_timezone

from veilux_ng.core.logger import get_logger
from veilux_ng.core.result import ModuleResult
from veilux_ng.utils.constants import NCC_ALLOCATION, NCC_SPECIAL_SERVICES
from veilux_ng.utils.helpers import safe_request
from veilux_ng.utils.validators import OLD_LANDLINE, validate_phone

logger = get_logger("phone_analysis")

_NIGERIA_CODE = "NG"
_VERIPHONE_URL = "https://api.veriphone.io/v2/verify"

_OWNER_NOTE = (
    "Not looked up. SIM registration records are confidential, and operators may "
    "release them only with the subscriber's written consent (NCC Registration of "
    "Telephone Subscribers Regulations 2021, reg. 9 and 10)."
)


@dataclass
class PhoneReport(ModuleResult):
    raw_input: str = ""
    normalized: str = ""
    is_valid: bool = False
    carrier_name: Optional[str] = None
    network_type: str = "Mobile"
    country: Optional[str] = None
    region: Optional[str] = None
    region_note: str = ""
    prefix: Optional[str] = None
    timezones: Optional[list] = None
    carrier_source: str = ""
    local_format: str = ""
    international_format: str = ""
    owner_note: str = ""
    veriphone_valid: Optional[bool] = None
    veriphone_line_type: Optional[str] = None
    veriphone_carrier: Optional[str] = None
    veriphone_country: Optional[str] = None
    notes: str = ""


class PhoneAnalysis:
    """
    Analyses Nigerian phone numbers using public NCC prefix data.
    Region is given for landlines only, from their area code.
    """

    def analyze(self, phone_number: str) -> PhoneReport:
        raw = phone_number.strip()

        if not validate_phone(raw):
            return PhoneReport(
                module="phone_analysis",
                input_value=raw,
                raw_input=raw,
                normalized=raw,
                is_valid=False,
                notes="Does not match Nigerian phone number format.",
            )

        normalized = self._normalize(raw)
        local = self._to_local(normalized)
        is_landline = normalized.startswith("+2342")
        prefix_4 = local[:4]

        parsed = phonenumbers.parse(normalized, _NIGERIA_CODE)
        is_valid = phonenumbers.is_valid_number(parsed)
        timezones = list(pn_timezone.time_zones_for_number(parsed))

        # --- Operator ---
        notes = ""
        if is_landline:
            carrier_name, carrier_source, network_type = "Landline", "", "Landline"
        elif prefix_4 in NCC_SPECIAL_SERVICES:
            carrier_name, network_type = NCC_SPECIAL_SERVICES[prefix_4], "Special service"
            carrier_source = "NCC allocation table"
        else:
            network_type = "Mobile"
            carrier_name, carrier_source = self._operator(local, parsed)
            if carrier_name is None:
                carrier_name, is_valid = "Not allocated", False
                notes = "NCC lists this number block as withdrawn, returned or not allocated."

        # --- Region resolution ---
        region, region_note = self._resolve_region(parsed, is_landline)

        vp_valid, vp_line_type, vp_carrier, vp_country = self._check_veriphone(normalized)

        report = PhoneReport(
            module="phone_analysis",
            input_value=raw,
            raw_input=raw,
            normalized=normalized,
            is_valid=is_valid,
            carrier_name=carrier_name,
            carrier_source=carrier_source,
            network_type=network_type,
            local_format=phonenumbers.format_number(
                parsed, phonenumbers.PhoneNumberFormat.NATIONAL),
            international_format=phonenumbers.format_number(
                parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL),
            owner_note=_OWNER_NOTE,
            country="Nigeria",
            region=region,
            region_note=region_note,
            prefix=prefix_4,
            timezones=timezones,
            notes=notes,
            veriphone_valid=vp_valid,
            veriphone_line_type=vp_line_type,
            veriphone_carrier=vp_carrier,
            veriphone_country=vp_country,
        )
        logger.info(
            "Phone analysis complete: carrier=%s", report.carrier_name,
        )
        return report

    # ------------------------------------------------------------------
    # Operator
    # ------------------------------------------------------------------

    @staticmethod
    def _operator(local: str, parsed: phonenumbers.PhoneNumber) -> tuple[Optional[str], str]:
        """Return (operator, source); operator is None if NCC has not allocated the block."""
        for length in (5, 4):
            if local[:length] in NCC_ALLOCATION:
                return NCC_ALLOCATION[local[:length]], "NCC allocation table"
        # Ranges opened since NCC last updated the table
        name = carrier.name_for_number(parsed, "en")
        return (name, "phonenumbers library") if name else ("Unknown", "")

    # ------------------------------------------------------------------
    # Region resolution
    # ------------------------------------------------------------------

    @staticmethod
    def _resolve_region(
        parsed: phonenumbers.PhoneNumber, is_landline: bool
    ) -> tuple[Optional[str], str]:
        """Returns (region_string, note_about_accuracy)."""
        if not is_landline:
            return None, "Region cannot be determined from a mobile number."

        area = geocoder.description_for_number(parsed, "en")
        if area and area != "Nigeria":   # "Nigeria" means the area code is unknown
            return area, "Based on the landline area code (phonenumbers library data)."
        return None, "Region could not be determined from public data."

    # ------------------------------------------------------------------
    # Normalisation helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _normalize(phone: str) -> str:
        """Convert to E.164, bringing old-style landlines to the current format."""
        cleaned = re.sub(r"[\s\-()+]", "", phone)
        if re.match(OLD_LANDLINE, cleaned):
            return "+23420" + cleaned[1:]
        if cleaned.startswith("234"):
            return "+" + cleaned
        if cleaned.startswith("0"):
            return "+234" + cleaned[1:]
        return "+" + cleaned

    @staticmethod
    def _to_local(normalized: str) -> str:
        """Convert E.164 to local format (0XXXXXXXXXX)."""
        if normalized.startswith("+234"):
            return "0" + normalized[4:]
        return normalized

    # ------------------------------------------------------------------
    # Veriphone enrichment
    # ------------------------------------------------------------------

    @staticmethod
    def _check_veriphone(normalized: str) -> tuple[Optional[bool], Optional[str], Optional[str], Optional[str]]:
        from config.settings import settings
        if not settings.VERIPHONE_API_KEY:
            return None, None, None, None
        params = {"phone": normalized, "key": settings.VERIPHONE_API_KEY}
        resp = safe_request(_VERIPHONE_URL, params=params, timeout=8)
        if resp and resp.status_code == 200:
            try:
                d = resp.json()
                if d.get("status") == "success":
                    return (
                        d.get("phone_valid"),
                        d.get("phone_type"),
                        d.get("carrier") or None,
                        d.get("country") or None,
                    )
            except Exception:
                pass
        return None, None, None, None

