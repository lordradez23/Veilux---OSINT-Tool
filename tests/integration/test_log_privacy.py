"""
Integration tests — logs never hold API keys or what was searched for
"""

import logging

import pytest
import requests
from config.settings import settings
from veilux_ng import VeiluxEngine
from veilux_ng.features import url_intelligence
from veilux_ng.utils import helpers

_KEYS = ("SERPAPI_KEY", "IPREGISTRY_API_KEY", "VERIPHONE_API_KEY", "IPINFO_TOKEN",
         "SPUR_API_TOKEN", "MAXMIND_ACCOUNT_ID", "MAXMIND_LICENSE_KEY", "URLHAUS_AUTH_KEY",
         "GOOGLE_SAFE_BROWSING_KEY")


def _refuse(self, method, url, **kwargs):
    # requests puts the full URL, query string included, in its error text
    full = requests.Request(method, url, params=kwargs.get("params")).prepare().url
    raise requests.exceptions.ConnectionError(f"Max retries exceeded with url: {full}")


def _garbage(self, method, url, **kwargs):
    resp = requests.Response()
    resp.status_code, resp.url, resp._content = 200, url, f"not json {url}".encode()
    return resp


def _raise(*args, **kwargs):
    raise OSError(f"failed for {args}")


@pytest.mark.parametrize("respond", [_refuse, _garbage])
@pytest.mark.parametrize("feature,identifier,needle", [
    ("phone_analysis",   "08031234567",                   "8031234567"),
    ("ip_intelligence",  "8.8.4.4",                       "8.8.4.4"),
    ("ip_intelligence",  "192.168.7.7",                   "192.168.7.7"),
    ("social_discovery", "canary_user",                   "canary_user"),
    ("social_discovery", "canary user!",                  "canary user"),
    ("url_intelligence", "https://canary-site.com/a?t=1", "canary-site"),
    ("url_intelligence", "http://127.0.0.1/canary",       "127.0.0.1"),
    ("google_dorking",   "canary_user",                   "canary_user"),
    ("auto",             "canary_user",                   "canary_user"),
])
def test_failures_do_not_log_keys_or_input(monkeypatch, feature, identifier, needle, respond):
    for key in _KEYS:
        monkeypatch.setattr(type(settings), key, "SECRETKEY")
    for module in ("phone_analysis", "ip_intelligence", "social_discovery",
                   "url_intelligence", "google_dorking"):
        monkeypatch.setattr(f"veilux_ng.features.{module}.safe_request", helpers.safe_request)
    monkeypatch.setattr(requests.Session, "request", respond)
    monkeypatch.setattr(helpers.time, "sleep", lambda s: None)
    monkeypatch.setattr(url_intelligence.whois, "whois", _raise)
    monkeypatch.setattr(url_intelligence, "public_connection", _raise)
    if "127.0.0.1" in identifier:
        monkeypatch.setattr(url_intelligence, "resolve_public", helpers.resolve_public)
    # class-level feed cache: keep this test's fake feed out of the others
    monkeypatch.setattr(url_intelligence.URLIntelligence, "_openphish_cache", set())
    monkeypatch.setattr(url_intelligence.URLIntelligence, "_cache_expires", 0.0)

    lines = []
    handler = logging.Handler()
    handler.emit = lambda record: lines.append(handler.format(record))
    root = logging.getLogger("veilux")
    root.addHandler(handler)
    try:
        VeiluxEngine().investigate(identifier, feature=feature)
    finally:
        root.removeHandler(handler)

    assert lines
    leaked = [line for line in lines if "SECRETKEY" in line or needle in line]
    assert leaked == []
    if respond is _refuse and feature == "phone_analysis":
        assert any("Request failed (ConnectionError), attempt 1/" in line for line in lines)
