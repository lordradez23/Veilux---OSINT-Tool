"""
VEILUX-NG Constants
Sources: NCC public allocation tables (https://www.ncc.gov.ng)
         NCC State Code Directory (https://www.ncc.gov.ng/technical/numbering)
"""

# ---------------------------------------------------------------------------
# Operator per number block, from NCC's Mobile Number Allocation Table
# https://ncc.gov.ng/operators/mobile-number-allocation-table (December 2023,
# page updated 25 November 2024). The longest matching prefix wins; None means
# NCC lists the block as withdrawn, returned or not yet allocated.
# ---------------------------------------------------------------------------
NCC_ALLOCATION: dict[str, str | None] = {
    # MTN
    "0703": "MTN", "0704": "MTN", "0706": "MTN", "0707": "MTN",
    "0803": "MTN", "0806": "MTN", "0810": "MTN", "0813": "MTN",
    "0814": "MTN", "0816": "MTN", "0903": "MTN", "0906": "MTN",
    "0913": "MTN", "0916": "MTN",
    # Airtel
    "0701": "Airtel", "0708": "Airtel", "0802": "Airtel", "0808": "Airtel",
    "0812": "Airtel", "0901": "Airtel", "0902": "Airtel", "0904": "Airtel",
    "0907": "Airtel", "0911": "Airtel", "0912": "Airtel",
    # Glo
    "0705": "Glo", "0805": "Glo", "0807": "Glo", "0811": "Glo",
    "0815": "Glo", "0905": "Glo", "0915": "Glo",
    # 9mobile
    "0809": "9mobile", "0817": "9mobile", "0818": "9mobile", "0908": "9mobile",
    "0909": "9mobile",
    # Smaller operators, and prefixes split between several
    "0804": "M-Tel",
    "0801": None, "08010": "MAFAB",
    "0702": None, "07020": "Smile", "07022": "ICN / Openskys",
    "07025": "MTN (formerly Visafone)", "07026": "MTN (formerly Visafone)",
    "0709": None, "0819": None,
}

# Ranges shared by many licensees, so no single operator can be named
NCC_SPECIAL_SERVICES: dict[str, str] = {
    "0700": "Special number services (shared)",
    "0800": "Toll-free services (shared)",
    "0900": "Vanity numbers (reserved)",
}

# ---------------------------------------------------------------------------
# Well-known brands targeted by phishing (for typosquatting detection)
# ---------------------------------------------------------------------------
KNOWN_BRANDS: list[str] = [
    "google", "facebook", "instagram", "twitter", "x",
    "paypal", "apple", "microsoft", "amazon", "netflix",
    "gtbank", "accessbank", "zenithbank", "firstbank", "uba",
    "stanbic", "fidelitybank", "unionbank", "sterlingbank",
    "opay", "palmpay", "kuda", "moniepoint", "flutterwave",
    "paystack", "mtn", "airtel", "glo", "9mobile",
    "dhl", "fedex", "ups", "nipost",
    "efcc", "firs", "cbn", "ncc",
    "yahoo", "gmail", "outlook", "linkedin", "tiktok",
    "whatsapp", "telegram", "snapchat",
]
