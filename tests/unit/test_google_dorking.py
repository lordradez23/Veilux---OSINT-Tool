"""
Unit tests — Google Dorking
"""

from unittest.mock import MagicMock, patch

import pytest
from veilux_ng.features.google_dorking import GoogleDorking

_HIT = '<div class="g"><a href="https://a.example/"><h3>Title</h3></a></div>'


@pytest.fixture(autouse=True)
def _no_serpapi_key(monkeypatch):
    monkeypatch.setenv("SERPAPI_KEY", "")


def _run(*responses):
    with patch("veilux_ng.features.google_dorking.safe_request", side_effect=responses) as req:
        return GoogleDorking().analyze("example.com", "domain"), req


def _page(text, status=200):
    return MagicMock(status_code=status, text=text)


def test_block_is_reported_and_stops():
    report, req = _run(_page("", 429))
    assert len(report.search_links) == 4
    assert report.search_links[0]["url"].endswith("?q=site%3Aexample.com")
    assert "429" in report.error
    assert report.queries_run == [] and report.data_sources == []
    assert req.call_count == 1


def test_explicit_feature_still_detects_type():
    from veilux_ng import VeiluxEngine
    report = VeiluxEngine().investigate("example.com", feature="google_dorking")
    assert report.results["google_dorking"].identifier_type == "domain"


def test_unreadable_page_is_an_error():
    assert _run(_page("<html>enable javascript</html>"))[0].error


def test_genuine_no_results_is_not_an_error():
    report, _ = _run(*[_page("Your search did not match any documents.")] * 4)
    assert report.error is None
    assert report.total_results == 0 and len(report.queries_run) == 4


def test_earlier_results_kept_when_blocked():
    report, _ = _run(_page(_HIT), _page("", 429))
    assert report.total_results == 1 and report.error


def test_serpapi_quota_error_reported(monkeypatch):
    monkeypatch.setenv("SERPAPI_KEY", "test-key")
    report, _ = _run(_page("", 429))
    assert "SerpAPI" in report.error and "test-key" not in report.error
