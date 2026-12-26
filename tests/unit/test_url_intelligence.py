"""
Unit tests — URL Intelligence
"""

import json

import pytest
import requests
from unittest.mock import MagicMock, patch
from veilux_ng.features.url_intelligence import URLIntelligence

_analyzer = URLIntelligence()


class TestValidation:
    def test_invalid_url_raises(self):
        with pytest.raises(ValueError):
            _analyzer.analyze("not-a-url")

    def test_no_scheme_raises(self):
        with pytest.raises(ValueError):
            _analyzer.analyze("example.com")

    def test_empty_raises(self):
        with pytest.raises(ValueError):
            _analyzer.analyze("")


class TestModuleResultBase:
    @patch("veilux_ng.features.url_intelligence.URLIntelligence._check_ssl", return_value=(True, "CA", None, None))
    @patch("veilux_ng.features.url_intelligence.URLIntelligence._check_domain_age", return_value=(500, "Reg", None))
    @patch("veilux_ng.features.url_intelligence.URLIntelligence._check_all_threat_intel", return_value=(False, False, None, None, None, None))
    def test_module_field(self, _ti, _age, _ssl):
        r = _analyzer.analyze("https://example.com")
        assert r.module == "url_intelligence"

    @patch("veilux_ng.features.url_intelligence.URLIntelligence._check_ssl", return_value=(True, "CA", None, None))
    @patch("veilux_ng.features.url_intelligence.URLIntelligence._check_domain_age", return_value=(500, "Reg", None))
    @patch("veilux_ng.features.url_intelligence.URLIntelligence._check_all_threat_intel", return_value=(False, False, None, None, None, None))
    def test_input_value_field(self, _ti, _age, _ssl):
        r = _analyzer.analyze("https://example.com")
        assert r.input_value == "https://example.com"


class TestRiskScoring:
    @patch("veilux_ng.features.url_intelligence.URLIntelligence._check_ssl", return_value=(True, "Let's Encrypt", None, None))
    @patch("veilux_ng.features.url_intelligence.URLIntelligence._check_domain_age", return_value=(1200, "GoDaddy", None))
    @patch("veilux_ng.features.url_intelligence.URLIntelligence._check_all_threat_intel", return_value=(False, False, None, None, None, None))
    def test_legitimate_url_low_risk(self, _ti, _age, _ssl):
        report = _analyzer.analyze("https://www.google.com/search?q=test")
        assert report.risk_score < 45
        assert report.risk_level in ("LOW", "MEDIUM")

    @patch("veilux_ng.features.url_intelligence.URLIntelligence._check_ssl", return_value=(False, None, None, "No SSL found"))
    @patch("veilux_ng.features.url_intelligence.URLIntelligence._check_domain_age", return_value=(2, "Namecheap", None))
    @patch("veilux_ng.features.url_intelligence.URLIntelligence._check_all_threat_intel", return_value=(False, False, None, None, None, None))
    def test_new_domain_no_ssl_high_risk(self, _ti, _age, _ssl):
        report = _analyzer.analyze("http://g00gle-login.xyz/verify")
        assert report.risk_score >= 45

    @patch("veilux_ng.features.url_intelligence.URLIntelligence._check_ssl", return_value=(True, "DigiCert", None, None))
    @patch("veilux_ng.features.url_intelligence.URLIntelligence._check_domain_age", return_value=(500, "Registrar", None))
    @patch("veilux_ng.features.url_intelligence.URLIntelligence._check_all_threat_intel", return_value=(True, False, None, None, None, None))
    def test_threat_intel_hit_is_critical(self, _ti, _age, _ssl):
        report = _analyzer.analyze("https://confirmed-phish.example.com/login")
        assert report.threat_intel_hit is True
        assert report.risk_score >= 40
        assert "CONFIRMED THREAT" in report.verdict

    @patch("veilux_ng.features.url_intelligence.URLIntelligence._check_ssl", return_value=(True, "CA", None, None))
    @patch("veilux_ng.features.url_intelligence.URLIntelligence._check_domain_age", return_value=(300, "Reg", None))
    @patch("veilux_ng.features.url_intelligence.URLIntelligence._check_all_threat_intel", return_value=(False, False, None, None, None, None))
    def test_at_symbol_flagged(self, _ti, _age, _ssl):
        report = _analyzer.analyze("http://legit.com@evil.com/path")
        flags_text = " ".join(report.flags)
        assert "@" in flags_text or "symbol" in flags_text.lower()

    @patch("veilux_ng.features.url_intelligence.URLIntelligence._check_ssl", return_value=(True, "CA", None, None))
    @patch("veilux_ng.features.url_intelligence.URLIntelligence._check_domain_age", return_value=(300, "Reg", None))
    @patch("veilux_ng.features.url_intelligence.URLIntelligence._check_all_threat_intel", return_value=(False, False, None, None, None, None))
    def test_brand_impersonation_detected(self, _ti, _age, _ssl):
        report = _analyzer.analyze("https://paypa1.com/login")
        assert report.impersonated_brand is not None

    def test_score_levels_correct(self):
        assert _analyzer._score_to_level(75) == "CRITICAL"
        assert _analyzer._score_to_level(50) == "HIGH"
        assert _analyzer._score_to_level(30) == "MEDIUM"
        assert _analyzer._score_to_level(5)  == "LOW"

    @patch("veilux_ng.features.url_intelligence.URLIntelligence._check_ssl", return_value=(True, "CA", None, None))
    @patch("veilux_ng.features.url_intelligence.URLIntelligence._check_domain_age", return_value=(300, "Reg", None))
    @patch("veilux_ng.features.url_intelligence.URLIntelligence._check_all_threat_intel", return_value=(False, False, None, None, None, None))
    def test_verdict_not_definitive_for_heuristic(self, _ti, _age, _ssl):
        """Heuristic scores must not claim confirmed malice without TI hit."""
        report = _analyzer.analyze("http://g00gle-login.xyz/verify")
        assert "CONFIRMED" not in report.verdict

    @patch("veilux_ng.features.url_intelligence.URLIntelligence._check_ssl", return_value=(None, None, None, None))
    @patch("veilux_ng.features.url_intelligence.URLIntelligence._check_domain_age", return_value=(None, None, None))
    @patch("veilux_ng.features.url_intelligence.URLIntelligence._check_all_threat_intel", return_value=(False, False, None, None, None, None))
    def test_unavailable_checks_do_not_crash(self, _ti, _age, _ssl):
        report = _analyzer.analyze("https://example.com")
        assert report is not None
        assert report.risk_score >= 0


def _response(url, body=b"", status=200, history=()):
    resp = requests.Response()
    resp.url, resp.status_code, resp._content = url, status, body
    resp.headers["Content-Type"] = "text/html"
    resp.history = list(history)
    resp.request = requests.Request("GET", url).prepare()
    return resp


@patch("veilux_ng.features.url_intelligence.URLIntelligence._check_ssl", return_value=(True, "CA", 90, None))
@patch("veilux_ng.features.url_intelligence.URLIntelligence._check_domain_age", return_value=(500, "Reg", None))
@patch("veilux_ng.features.url_intelligence.URLIntelligence._check_all_threat_intel", return_value=(False, False, None, None, None, None))
class TestLivePageScan:
    def test_page_redirect_and_links_analysed(self, _ti, _age, _ssl):
        body = (b"<title>Home</title><form><input type='password'></form>"
                b"<a href='https://other.example/a'>Other</a>")
        page = _response("https://final.example/", body,
                         history=[_response("https://start.example/", status=302)])

        with patch("veilux_ng.features.url_intelligence.safe_request",
                   side_effect=lambda url, **k: page if "start" in url else None):
            r = _analyzer.analyze("https://start.example/")

        assert r.http_status == 200
        assert r.page_title == "Home"
        assert r.has_password_field is True
        assert r.final_url == "https://final.example/"
        assert r.redirect_count == 1
        assert r.cross_domain_redirect is True
        assert any("Cross-domain redirect" in f for f in r.flags)
        assert [link.domain for link in r.extracted_links] == ["other.example"]

    @pytest.mark.parametrize("title,flagged", [("PayPal login", True), ("Welcome", False)])
    def test_title_flag_requires_brand_in_title(self, _ti, _age, _ssl, title, flagged):
        page = _response("https://paypa1.com/", f"<title>{title}</title>".encode())
        with patch("veilux_ng.features.url_intelligence.safe_request", return_value=page):
            r = _analyzer.analyze("https://paypa1.com/")
        assert any("Page title references" in f for f in r.flags) is flagged

class TestBrandCheck:
    @pytest.mark.parametrize("domain,brand", [
        ("paypa1.com", "paypal"), ("g00gle.com", "google"), ("googel.com", "google"),
        ("faceboook.com", "facebook"), ("gl0.com", "glo"),
        ("paypal.evil-site.com", "paypal"), ("paypal.com.evil-site.com", "paypal"),
        ("login.paypa1.evil-site.com", "paypal"), ("gtbank.evil-site.com.ng", "gtbank"),
        ("login.paypa1.com", "paypal"),
    ])
    def test_typosquat_detected(self, domain, brand):
        assert _analyzer._check_brand_impersonation(domain) == brand

    @pytest.mark.parametrize("domain", [
        "blog.python.org", "peps.python.org", "docs.python.org", "google.com", "uba.com",
        "instagram.google.com", "ibank.gtbank.com", "accessbank.com.ng", "mail.google.co.uk",
        "outlook.live.com", "apple.stackexchange.com", "apply.example.com", "ups.example.com",
        "8.8.8.8", "localhost",
    ])
    def test_ordinary_domain_not_flagged(self, domain):
        assert _analyzer._check_brand_impersonation(domain) is None

    def test_at_symbol_in_path_not_flagged(self):
        _, flags = _analyzer._check_url_structure("https://medium.com/@user", "medium.com", 0, [])
        assert flags == []


class TestThreatFeeds:
    @staticmethod
    def _json(payload, status=200):
        resp = requests.Response()
        resp.status_code, resp._content = status, json.dumps(payload).encode()
        return resp

    def _urlhaus(self, monkeypatch, resp, key="k"):
        monkeypatch.setenv("URLHAUS_AUTH_KEY", key)
        monkeypatch.setattr("veilux_ng.features.url_intelligence.safe_request", lambda *a, **k: resp)
        return _analyzer._check_urlhaus("https://example.com")

    def test_urlhaus_states(self, monkeypatch):
        hit = self._json({"query_status": "ok", "threat": "malware_download"})
        assert self._urlhaus(monkeypatch, hit) == (True, "malware_download")
        assert self._urlhaus(monkeypatch, self._json({"query_status": "no_results"})) == (False, None)
        assert self._urlhaus(monkeypatch, self._json({}, 401)) == (None, None)
        assert self._urlhaus(monkeypatch, None) == (None, None)
        assert self._urlhaus(monkeypatch, hit, key="") == (None, None)

    def test_openphish_failure_is_not_clean_and_is_retried(self, monkeypatch):
        monkeypatch.setattr(URLIntelligence, "_cache_expires", 0.0)
        monkeypatch.setattr(URLIntelligence, "_openphish_cache", set())
        assert _analyzer._check_openphish("http://bad.example/") is None
        feed = _response("https://openphish.com/feed.txt", b"http://bad.example/\n")
        monkeypatch.setattr("veilux_ng.features.url_intelligence.safe_request", lambda *a, **k: feed)
        assert _analyzer._check_openphish("http://bad.example/") is True

    @pytest.mark.parametrize("ttl,downloads", [("3600", 1), ("0", 2)])
    def test_openphish_is_downloaded_again_after_cache_ttl(self, monkeypatch, ttl, downloads):
        monkeypatch.setenv("CACHE_TTL", ttl)
        monkeypatch.setattr(URLIntelligence, "_cache_expires", 0.0)
        monkeypatch.setattr(URLIntelligence, "_openphish_cache", set())
        fetch = MagicMock(return_value=_response("https://openphish.com/feed.txt", b"http://bad.example/\n"))
        monkeypatch.setattr("veilux_ng.features.url_intelligence.safe_request", fetch)
        for _ in range(2):
            _analyzer._check_openphish("http://bad.example/")
        assert fetch.call_count == downloads

    def _google(self, monkeypatch, resp, key="k"):
        monkeypatch.setenv("GOOGLE_SAFE_BROWSING_KEY", key)
        monkeypatch.setattr(URLIntelligence, "_safe_browsing_cache", {})
        fetch = MagicMock(return_value=resp)
        monkeypatch.setattr("veilux_ng.features.url_intelligence.safe_request", fetch)
        return fetch

    @pytest.mark.parametrize("payload,status,expected", [
        ({"threats": [{"url": "a", "threatTypes": ["SOCIAL_ENGINEERING"]},
                      {"url": "b", "threatTypes": ["MALWARE"]}]}, 200, (True, "malware, phishing")),
        ({"cacheDuration": "300s"}, 200, (False, None)),
        ({"threats": [{"threatTypes": ["THREAT_TYPE_UNSPECIFIED"]}]}, 200, (False, None)),
        ({"error": {"code": 400}}, 400, (None, None)),
        ([], 200, (None, None)),
    ])
    def test_safe_browsing_states(self, monkeypatch, payload, status, expected):
        self._google(monkeypatch, self._json(payload, status))
        assert _analyzer._check_safe_browsing("https://example.com") == expected

    def test_safe_browsing_without_key_sends_nothing(self, monkeypatch):
        fetch = self._google(monkeypatch, None, key="")
        assert _analyzer._check_safe_browsing("https://example.com") == (None, None)
        fetch.assert_not_called()

    @pytest.mark.parametrize("duration,requests_sent", [("300s", 1), ("0s", 2)])
    def test_safe_browsing_answer_is_cached(self, monkeypatch, duration, requests_sent):
        fetch = self._google(monkeypatch, self._json(
            {"threats": [{"threatTypes": ["MALWARE"]}], "cacheDuration": duration}))
        for _ in range(2):
            assert _analyzer._check_safe_browsing("https://example.com") == (True, "malware")
        assert fetch.call_count == requests_sent
        assert "k" not in fetch.call_args.kwargs["params"].values()   # key goes in a header

    def test_safe_browsing_hit_is_suspected_and_credited(self, monkeypatch):
        with patch.object(_analyzer, "_check_ssl", return_value=(True, "CA", 90, None)), \
             patch.object(_analyzer, "_check_domain_age", return_value=(500, "Reg", None)), \
             patch.object(_analyzer, "_check_all_threat_intel",
                          return_value=(False, False, None, None, True, "phishing")):
            r = _analyzer.analyze("https://example.com")
        assert r.risk_level == "CRITICAL" and r.verdict.startswith("LIKELY")
        assert any("suspected phishing" in f for f in r.flags)
        assert any("Advisory provided by Google" in w for w in r.warnings)

    def test_safe_browsing_marks_dead_link_dangerous(self, monkeypatch):
        monkeypatch.setattr(_analyzer, "_check_safe_browsing", lambda url: (True, "malware"))
        assert _analyzer._probe_link("https://example.com/x", "example.com", "").disposition == "DANGEROUS"

    @pytest.mark.parametrize("malicious,verdict", [(True, "malicious"), (False, "clean")])
    def test_urlscan_reads_full_result(self, monkeypatch, malicious, verdict):
        replies = {"search": self._json({"results": [{"_id": "abc"}]}),
                   "result/abc": self._json({"verdicts": {"overall": {"malicious": malicious}}})}
        monkeypatch.setattr("veilux_ng.features.url_intelligence.safe_request",
                            lambda url, **k: next(v for key, v in replies.items() if key in url))
        assert _analyzer._check_urlscan("https://example.com") == verdict

    def test_urlscan_without_result_is_none(self, monkeypatch):
        monkeypatch.setattr("veilux_ng.features.url_intelligence.safe_request",
                            lambda url, **k: self._json({"results": [{"_id": "abc"}]}) if "search" in url else None)
        assert _analyzer._check_urlscan("https://example.com") is None

    @patch("veilux_ng.features.url_intelligence.URLIntelligence._check_ssl", return_value=(True, "CA", 90, None))
    @patch("veilux_ng.features.url_intelligence.URLIntelligence._check_domain_age", return_value=(500, "Reg", None))
    @patch("veilux_ng.features.url_intelligence.URLIntelligence._check_all_threat_intel", return_value=(None, None, None, None, None, None))
    def test_unchecked_feeds_reported(self, _ti, _age, _ssl):
        r = _analyzer.analyze("https://example.com")
        assert r.urlhaus_hit is None and r.threat_intel_hit is None
        assert any("URLhaus" in w for w in r.warnings) and any("OpenPhish" in w for w in r.warnings)
        assert "urlhaus" not in r.data_sources


@pytest.mark.parametrize("field,expected", [("text", False), ("password", True)])
def test_only_a_password_form_is_a_login_form(field, expected):
    resp = MagicMock(status_code=200, url="https://example.com/", history=[],
                     content=f'<form><input type="{field}"></form>'.encode(),
                     headers={"Content-Type": "text/html", "Referrer-Policy": "no-referrer"})
    with patch("veilux_ng.features.url_intelligence.safe_request", return_value=resp):
        result = URLIntelligence()._fetch_and_analyse("https://example.com/", "example.com")
    assert result[6] is expected
    assert "Referrer-Policy" not in result[-1] and "Content-Security-Policy" in result[-1]


def test_error_page_is_still_analysed():
    resp = requests.Response()   # falsy for 4xx/5xx, unlike a mock
    resp.status_code, resp.url, resp._content = 403, "https://example.com/", b"<title>Denied</title>"
    resp.headers["Content-Type"] = "text/html"
    with patch("veilux_ng.features.url_intelligence.safe_request", return_value=resp):
        result = URLIntelligence()._fetch_and_analyse("https://example.com/", "example.com")
    assert (result[0], result[3]) == (403, "Denied")


def test_certificate_checked_for_the_name_in_the_url():
    analyzer = URLIntelligence()
    with patch.object(analyzer, "_check_ssl", return_value=(True, "CA", 90, None)) as check, \
         patch.object(analyzer, "_check_domain_age", return_value=(500, "Reg", None)):
        analyzer.analyze("https://www.example.com:443/")
    check.assert_called_once_with("www.example.com")
