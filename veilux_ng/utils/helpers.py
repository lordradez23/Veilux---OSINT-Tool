"""
VEILUX-NG Helper Utilities
Shared helpers used across the five intelligence modules.
"""

import ipaddress
import socket
import time
from typing import Optional
from urllib.parse import urlparse

import requests
from config.settings import settings
from requests import Response
from requests.adapters import HTTPAdapter
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
from urllib3.exceptions import NewConnectionError

from veilux_ng.core.exceptions import ValidationError
from veilux_ng.core.logger import get_logger
from veilux_ng.core.scan import check_aborted

logger = get_logger("helpers")

_DEFAULT_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/124.0.0.0 Safari/537.36"
    ),
    "Accept-Language": "en-US,en;q=0.9",
}


def resolve_public(host: str) -> list[str]:
    """
    Resolve host to its IPs. Raises ValidationError if any is not a public
    address (loopback, LAN, link-local, ...) and OSError if it does not resolve.
    """
    ips = list(dict.fromkeys(
        info[4][0] for info in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    ))
    for ip in ips:
        addr = ipaddress.ip_address(ip)
        addr = getattr(addr, "ipv4_mapped", None) or addr
        if not addr.is_global or addr.is_multicast:
            raise ValidationError(f"Blocked: '{host}' points to a non-public address ({ip}).")
    return ips


def public_connection(host: str, port: int, timeout: float) -> socket.socket:
    """Open a TCP connection, but only to a public address."""
    error: OSError = OSError(f"No address found for {host}")
    # Connect to the checked IP, not the name: a second lookup could return another address.
    for ip in resolve_public(host):
        try:
            return socket.create_connection((ip, port), timeout=timeout)
        except OSError as exc:
            error = exc
    raise error


class _PublicOnlyMixin:
    def _new_conn(self):
        try:
            return public_connection(self.host, self.port, self.timeout)
        except OSError as exc:
            raise NewConnectionError(self, str(exc)) from exc


class _PublicHTTPConnection(_PublicOnlyMixin, HTTPConnection):
    pass


class _PublicHTTPSConnection(_PublicOnlyMixin, HTTPSConnection):
    pass


class _PublicHTTPPool(HTTPConnectionPool):
    ConnectionCls = _PublicHTTPConnection


class _PublicHTTPSPool(HTTPSConnectionPool):
    ConnectionCls = _PublicHTTPSConnection


class _PublicOnlyAdapter(HTTPAdapter):
    """Checks every connection, so redirect hops are covered too."""

    # shortcut: requests sent through an HTTP(S)_PROXY are not checked, filter at the proxy if one is used
    def init_poolmanager(self, *args, **kwargs):
        super().init_poolmanager(*args, **kwargs)
        self.poolmanager.pool_classes_by_scheme = {
            "http": _PublicHTTPPool, "https": _PublicHTTPSPool,
        }


def safe_request(
    url: str,
    method: str = "GET",
    timeout: int = 10,
    retries: Optional[int] = None,
    **kwargs,
) -> Optional[Response]:
    """
    Perform an HTTP request with retry logic and a consistent User-Agent.
    Returns the response for any HTTP status code — callers check status_code.
    Returns None on network/connection failure after all retries, or if the
    URL or a redirect leads to a non-public address. Retries default to MAX_RETRIES.
    """
    headers = {**_DEFAULT_HEADERS, **kwargs.pop("headers", {})}
    if retries is None:
        retries = settings.MAX_RETRIES
    for attempt in range(retries + 1):
        check_aborted()
        try:
            with requests.Session() as session:
                session.mount("http://", _PublicOnlyAdapter())
                session.mount("https://", _PublicOnlyAdapter())
                return session.request(
                    method, url, headers=headers, timeout=timeout, **kwargs
                )
        except ValidationError:
            logger.warning("Request refused: non-public address", stacklevel=2)
            return None
        except requests.exceptions.RequestException as exc:
            logger.warning(
                "Request failed (%s), attempt %d/%d",
                type(exc).__name__, attempt + 1, retries + 1,
                stacklevel=2,   # name the calling function, since the URL is not logged
            )
            if attempt < retries:
                time.sleep(1.5 ** attempt)
    return None


def extract_domain(url: str) -> str:
    """Return the bare host from a URL (strips www., port and credentials)."""
    parsed = urlparse(url if "://" in url else f"http://{url}")
    return (parsed.hostname or "").removeprefix("www.")


def levenshtein(s1: str, s2: str) -> int:
    """Compute Levenshtein edit distance between two strings."""
    if len(s1) < len(s2):
        return levenshtein(s2, s1)
    if not s2:
        return len(s1)
    prev = list(range(len(s2) + 1))
    for i, c1 in enumerate(s1):
        curr = [i + 1]
        for j, c2 in enumerate(s2):
            curr.append(min(prev[j + 1] + 1, curr[j] + 1, prev[j] + (c1 != c2)))
        prev = curr
    return prev[-1]
