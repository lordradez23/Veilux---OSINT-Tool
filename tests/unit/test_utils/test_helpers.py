"""
Unit tests — Helpers
"""

import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest.mock import patch

import pytest

from veilux_ng.core.exceptions import ValidationError
from veilux_ng.features.url_intelligence import URLIntelligence
from veilux_ng.utils import helpers
from veilux_ng.utils.helpers import levenshtein, extract_domain, resolve_public, safe_request


class TestLevenshtein:
    def test_identical(self):
        assert levenshtein("paypal", "paypal") == 0

    def test_one_edit(self):
        assert levenshtein("paypal", "paypa1") == 1

    def test_empty(self):
        assert levenshtein("", "abc") == 3


class TestExtractDomain:
    def test_strips_www(self):
        assert extract_domain("https://www.example.com/path") == "example.com"

    def test_no_www(self):
        assert extract_domain("https://example.com") == "example.com"

    def test_keeps_leading_w_of_real_name(self):
        assert extract_domain("https://wikipedia.org") == "wikipedia.org"

    def test_strips_port_and_credentials(self):
        assert extract_domain("http://legit.com@evil.com:8080/path") == "evil.com"


class TestSafeRequest:
    def test_accepts_allow_redirects(self):
        with patch("veilux_ng.utils.helpers.requests.Session.request") as req:
            assert safe_request("https://example.com", allow_redirects=True) is req.return_value
        assert req.call_args.kwargs["allow_redirects"] is True


@pytest.fixture
def local_server():
    """A real server on loopback; .hits records the paths it was asked for."""
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.server.hits.append(self.path)
            self.send_response(302 if self.path == "/redirect" else 200)
            if self.path == "/redirect":
                self.send_header("Location", f"http://127.0.0.1:{self.server.server_port}/secret")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    server.hits = []
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server
    server.shutdown()
    server.server_close()


class TestNonPublicAddressesBlocked:
    @pytest.mark.parametrize("host", [
        "127.0.0.1", "localhost", "10.0.0.1", "192.168.1.1", "172.16.0.1",
        "169.254.169.254", "100.64.0.1", "0.0.0.0", "224.0.0.1",
        "::1", "fe80::1", "fd00::1", "::ffff:127.0.0.1",
    ])
    def test_non_public_refused(self, host):
        with pytest.raises(ValidationError, match="non-public"):
            resolve_public(host)

    def test_decimal_loopback_refused(self):
        # Linux resolves this to 127.0.0.1 (blocked); Windows does not resolve it at all.
        with pytest.raises((ValidationError, OSError)):
            resolve_public("2130706433")

    @pytest.mark.parametrize("host", ["8.8.8.8", "2001:4860:4860::8888"])
    def test_public_allowed(self, host):
        assert resolve_public(host) == [host]

    def test_name_with_any_private_address_refused(self):
        infos = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0)) for ip in ("8.8.8.8", "10.0.0.1")]
        with patch("veilux_ng.utils.helpers.socket.getaddrinfo", return_value=infos):
            with pytest.raises(ValidationError):
                resolve_public("mixed.example")

    def test_direct_request_never_reaches_server(self, local_server):
        assert safe_request(f"http://127.0.0.1:{local_server.server_port}/secret") is None
        assert local_server.hits == []

    def test_redirect_to_internal_address_blocked(self, local_server):
        """Only the first hop is let through; the redirect must hit the real check."""
        real = helpers.resolve_public
        with patch("veilux_ng.utils.helpers.resolve_public",
                   side_effect=lambda h: ["127.0.0.1"] if h == "public.example" else real(h)):
            resp = safe_request(f"http://public.example:{local_server.server_port}/redirect")
        assert resp is None
        assert local_server.hits == ["/redirect"]

    def test_url_scan_refuses_internal_target(self, monkeypatch):
        monkeypatch.setattr("veilux_ng.features.url_intelligence.resolve_public", resolve_public)
        with pytest.raises(ValidationError, match="non-public"):
            URLIntelligence().analyze("http://127.0.0.1:5000/")


@pytest.mark.parametrize("env,attempts", [("0", 1), ("1", 2), ("", 3)])
def test_max_retries_setting_is_used(monkeypatch, env, attempts):
    monkeypatch.setenv("MAX_RETRIES", env)
    monkeypatch.setattr(helpers.time, "sleep", lambda s: None)
    with patch("veilux_ng.utils.helpers.requests.Session.request",
               side_effect=helpers.requests.ConnectionError) as req:
        assert safe_request("https://example.com") is None
    assert req.call_count == attempts
