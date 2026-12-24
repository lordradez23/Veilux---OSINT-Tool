"""
VEILUX-NG Input Validators
All user-supplied inputs are sanitised here before reaching the five modules.
"""

import re
import ipaddress
from urllib.parse import urlparse

# Landline as dialled before Nigeria put 020 in front of every area code (01..., 042..., 084...)
OLD_LANDLINE = r"^(0[1-7]\d{6,8}|0[89]\d{7})$"


def validate_ip(ip: str) -> bool:
    """Return True if ip is a valid IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(ip.strip())
        return True
    except ValueError:
        return False


def validate_phone(phone: str) -> bool:
    """
    Return True if phone matches a Nigerian mobile OR landline number.
    Mobile : 08031234567 | +2348031234567 | 2348031234567
    Landline: 02012345678 | +2342012345678 | old style 012345678, 042234567
    """
    cleaned = re.sub(r"[\s\-()]", "", phone)
    # Mobile: starts with 0[7-9] and is 11 digits, or +234/234 prefix
    mobile = r"^(\+?234|0)[789]\d{9}$"
    landline = r"^(\+?234|0)2\d{9}$"
    return any(re.match(p, cleaned) for p in (mobile, landline, OLD_LANDLINE))


def validate_url(url: str) -> bool:
    """Return True if url has a valid http/https scheme and netloc."""
    try:
        parsed = urlparse(url)
        return parsed.scheme in ("http", "https") and bool(parsed.netloc)
    except Exception:
        return False


def validate_domain(domain: str) -> bool:
    """Return True if domain is a syntactically valid hostname."""
    pattern = r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
    return bool(re.match(pattern, domain.strip()))


def validate_username(username: str) -> bool:
    """Return True if username contains only safe alphanumeric/underscore chars."""
    return bool(re.match(r"^[a-zA-Z0-9_.\-]{1,50}$", username))

