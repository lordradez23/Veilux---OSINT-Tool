"""
VEILUX-NG Constants
Sources: NCC public allocation tables (https://www.ncc.gov.ng)
         NCC State Code Directory (https://www.ncc.gov.ng/technical/numbering)
"""

# ---------------------------------------------------------------------------
# Carrier prefix → carrier name  (NCC-allocated 4-digit 0XXX prefixes)
# ---------------------------------------------------------------------------
NIGERIAN_CARRIER_MAP: dict[str, str] = {
    # MTN Nigeria
    "0700": "MTN",  "0703": "MTN",  "0706": "MTN",
    "0803": "MTN",  "0806": "MTN",  "0810": "MTN",
    "0813": "MTN",  "0814": "MTN",  "0816": "MTN",
    "0903": "MTN",  "0906": "MTN",  "0913": "MTN",  "0916": "MTN",
    # Glo Mobile
    "0705": "Glo",  "0805": "Glo",  "0807": "Glo",
    "0811": "Glo",  "0815": "Glo",  "0905": "Glo",
    # Airtel Nigeria
    "0701": "Airtel", "0708": "Airtel", "0802": "Airtel", "0808": "Airtel",
    "0812": "Airtel", "0901": "Airtel", "0902": "Airtel", "0907": "Airtel",
    "0911": "Airtel", "0912": "Airtel",
    # 9mobile (formerly Etisalat)
    "0809": "9mobile", "0817": "9mobile", "0818": "9mobile",
    "0908": "9mobile", "0909": "9mobile",
    # Ntel
    "0804": "Ntel",
    # Smile Communications
    "0702": "Smile",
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
