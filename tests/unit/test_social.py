"""
Unit tests — Social Discovery
"""

import pytest
from unittest.mock import patch, MagicMock
from veilux_ng.features.social_discovery import SocialDiscovery

_discovery = SocialDiscovery()


def _mock_response(status_code: int, text: str = "") -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    resp.text = text
    return resp


class TestValidation:
    def test_invalid_username_raises(self):
        with pytest.raises(ValueError):
            _discovery.discover("user name with spaces!")

    def test_username_too_long_raises(self):
        with pytest.raises(ValueError):
            _discovery.discover("a" * 51)

    def test_empty_username_raises(self):
        with pytest.raises(ValueError):
            _discovery.discover("")


class TestModuleResultBase:
    @patch("veilux_ng.features.social_discovery.safe_request")
    def test_module_field(self, mock_req):
        mock_req.return_value = _mock_response(404)
        r = _discovery.discover("testuser")
        assert r.module == "social_discovery"

    @patch("veilux_ng.features.social_discovery.safe_request")
    def test_input_value_field(self, mock_req):
        mock_req.return_value = _mock_response(404)
        r = _discovery.discover("testuser")
        assert r.input_value == "testuser"

    @patch("veilux_ng.features.social_discovery.safe_request")
    def test_username_preserved(self, mock_req):
        mock_req.return_value = _mock_response(404)
        r = _discovery.discover("lordradeez")
        assert r.username == "lordradeez"


class TestDiscovery:
    @patch("veilux_ng.features.social_discovery.safe_request")
    def test_found_profile_on_200(self, mock_req):
        mock_req.return_value = _mock_response(200, "<title>testuser (Test User)</title>")
        report = _discovery.discover("testuser")
        assert report.total_found > 0

    @patch("veilux_ng.features.social_discovery.safe_request")
    def test_not_found_on_404(self, mock_req):
        mock_req.return_value = _mock_response(404)
        report = _discovery.discover("testuser")
        assert report.total_found == 0
        assert len(report.not_found) > 0

    @patch("veilux_ng.features.social_discovery.safe_request")
    def test_request_failure_goes_to_errors(self, mock_req):
        mock_req.return_value = None
        report = _discovery.discover("testuser")
        assert len(report.errors) > 0

    @patch("veilux_ng.features.social_discovery.safe_request")
    def test_reddit_ghost_200_not_counted_as_found(self, mock_req):
        mock_req.return_value = _mock_response(
            200, "Sorry, nobody on Reddit goes by that name."
        )
        report = _discovery.discover("definitelynotarealuser99999")
        reddit_found = [r for r in report.found if r.platform == "Reddit"]
        assert len(reddit_found) == 0

    @patch("veilux_ng.features.social_discovery.safe_request")
    def test_uncertain_result_not_in_found(self, mock_req):
        mock_req.return_value = _mock_response(403)
        report = _discovery.discover("testuser")
        assert report.total_found == 0
        assert report.not_found == []
        assert len(report.unverified) > 0

    @pytest.mark.parametrize("body", ["<title>Instagram</title>", "", "<title>testuser2 page</title>"])
    @patch("veilux_ng.features.social_discovery.safe_request")
    def test_200_without_username_is_unverified(self, mock_req, body):
        mock_req.return_value = _mock_response(200, body)
        report = _discovery.discover("testuser")
        assert report.found == []
        assert len(report.unverified) > 0

    @patch("veilux_ng.features.social_discovery.safe_request")
    def test_site_name_is_not_taken_for_the_username(self, mock_req):
        mock_req.return_value = _mock_response(200, "<title>Twitch</title>")
        report = _discovery.discover("twitch")
        assert "Twitch" in [r.platform for r in report.unverified]


def _json_response(status_code, data):
    resp = _mock_response(status_code)
    resp.json.return_value = data
    return resp


class TestPublishedNames:
    def _discover(self, answers):
        def fake(url, **kwargs):
            return next((r for part, r in answers.items() if part in url), _mock_response(404))
        with patch("veilux_ng.features.social_discovery.safe_request", side_effect=fake):
            return _discovery.discover("testuser")

    def test_same_name_is_grouped_across_platforms(self):
        report = self._discover({
            "api.github.com": _json_response(200, {"name": "Ada <b>Obi</b> &amp; Co"}),
            "gitlab.com/api": _json_response(200, [{"name": "ada obi & co"}]),
            "dev.to/api":     _json_response(200, {"name": "Someone Else"}),
        })
        assert [(len(n["platforms"]), n["name"]) for n in report.names] == [
            (2, "Ada Obi & Co"), (1, "Someone Else")]

    def test_name_equal_to_username_adds_nothing(self):
        report = self._discover({"api.github.com": _json_response(200, {"name": "TestUser"})})
        assert [p.platform for p in report.found] == ["GitHub"]
        assert report.names == []

    @pytest.mark.parametrize("url,answer", [
        ("gitlab.com/api", []), ("keybase.io/_", {"them": [None]}),
    ])
    def test_empty_api_answer_means_not_found(self, url, answer):
        assert self._discover({url: _json_response(200, answer)}).found == []

    def test_rate_limited_api_falls_back_to_the_page(self):
        report = self._discover({
            "api.github.com": _mock_response(403),
            "github.com/testuser": _mock_response(200, "<title>testuser (Test)</title>"),
        })
        assert [p.platform for p in report.found] == ["GitHub"]

    def test_telegram_contact_page_does_not_prove_an_account(self):
        page = "<title>Telegram: Contact @testuser</title>"
        report = self._discover({"t.me": _mock_response(200, page)})
        assert [p.platform for p in report.unverified] == ["Telegram"]
        page += '<div class="tgme_page_title" dir="auto">\n<span dir="auto">Ada Obi</span></div>'
        report = self._discover({"t.me": _mock_response(200, page)})
        assert report.names == [{"name": "Ada Obi", "platforms": ["Telegram"]}]
