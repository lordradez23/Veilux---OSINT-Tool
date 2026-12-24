"""
VEILUX-NG Feature 3: Public Social Discovery
NDPA Basis: Only publicly visible profiles are indexed (Section 31).
Private/locked profiles are never accessed.
"""

import re
import time
from concurrent.futures import as_completed
from dataclasses import dataclass, field
from typing import Optional

from veilux_ng.core.exceptions import ValidationError
from veilux_ng.core.logger import get_logger
from veilux_ng.core.result import ModuleResult
from veilux_ng.core.scan import ScanPool
from veilux_ng.utils.helpers import safe_request
from veilux_ng.utils.validators import validate_username

logger = get_logger("social_discovery")

# Platform registry: name → (url_template, found_status_codes, not_found_status_codes)
_PLATFORMS: dict[str, dict] = {
    "GitHub":       {"url": "https://github.com/{}", "found": [200], "not_found": [404]},
    "Twitter/X":    {"url": "https://twitter.com/{}", "found": [200], "not_found": [404]},
    "Instagram":    {"url": "https://www.instagram.com/{}/", "found": [200], "not_found": [404]},
    "TikTok":       {"url": "https://www.tiktok.com/@{}", "found": [200], "not_found": [404]},
    "Reddit":       {"url": "https://www.reddit.com/user/{}", "found": [200], "not_found": [404]},
    "YouTube":      {"url": "https://www.youtube.com/@{}", "found": [200], "not_found": [404]},
    "LinkedIn":     {"url": "https://www.linkedin.com/in/{}", "found": [200], "not_found": [404]},
    "Pinterest":    {"url": "https://www.pinterest.com/{}/", "found": [200], "not_found": [404]},
    "Snapchat":     {"url": "https://www.snapchat.com/add/{}", "found": [200], "not_found": [404]},
    "Nairaland":    {"url": "https://www.nairaland.com/{}", "found": [200], "not_found": [404]},
    "Twitch":       {"url": "https://www.twitch.tv/{}", "found": [200], "not_found": [404]},
    "Medium":       {"url": "https://medium.com/@{}", "found": [200], "not_found": [404]},
    "Dev.to":       {"url": "https://dev.to/{}", "found": [200], "not_found": [404]},
    "Keybase":      {"url": "https://keybase.io/{}", "found": [200], "not_found": [404]},
    "HackerNews":   {"url": "https://news.ycombinator.com/user?id={}", "found": [200], "not_found": [404]},
}

_REQUEST_DELAY = 0.1   # per-thread courtesy delay (was 0.5s sequential = 7.5s total)
_MAX_WORKERS   = 8     # concurrent platform checks


@dataclass
class ProfileResult:
    platform: str
    username: str
    url: str
    found: bool
    status_code: Optional[int] = None
    note: str = ""
    unverified: bool = False


@dataclass
class SocialDiscoveryReport(ModuleResult):
    username: str = ""
    found: list[ProfileResult] = field(default_factory=list)
    not_found: list[ProfileResult] = field(default_factory=list)
    errors: list[ProfileResult] = field(default_factory=list)
    # The site answered but did not reveal whether the profile exists
    unverified: list[ProfileResult] = field(default_factory=list)

    @property
    def total_found(self) -> int:
        return len(self.found)


class SocialDiscovery:
    """
    Searches for a username across major public social platforms.
    Only checks publicly accessible profile URLs — no authentication used.
    Respects rate limits with inter-request delays.
    """

    def discover(self, username: str) -> SocialDiscoveryReport:
        if not validate_username(username):
            raise ValidationError(f"Invalid username: '{username}'. Use alphanumeric/underscore only.")

        report = SocialDiscoveryReport(
            module="social_discovery",
            input_value=username,
            username=username,
        )
        logger.info("Starting social discovery for username: %s", username)

        def _check(item):
            platform, config = item
            url = config["url"].format(username)
            time.sleep(_REQUEST_DELAY)
            return self._check_platform(platform, username, url, config)

        with ScanPool(max_workers=_MAX_WORKERS) as pool:
            futures = {pool.submit(_check, item): item[0] for item in _PLATFORMS.items()}
            for future in as_completed(futures):
                result = future.result()
                if result.found:
                    report.found.append(result)
                elif result.status_code is None:
                    report.errors.append(result)
                elif result.unverified:
                    report.unverified.append(result)
                else:
                    report.not_found.append(result)

        logger.info(
            "Social discovery complete for '%s': %d/%d platforms found.",
            username, report.total_found, len(_PLATFORMS),
        )
        return report

    def _check_platform(
        self, platform: str, username: str, url: str, config: dict
    ) -> ProfileResult:
        resp = safe_request(url, timeout=8)

        if resp is None:
            return ProfileResult(platform=platform, username=username, url=url,
                                 found=False, note="Request failed / timeout")

        if resp.status_code in config["found"]:
            if self._is_ghost_200(platform, resp.text):
                return ProfileResult(platform=platform, username=username, url=url,
                                     found=False, status_code=resp.status_code,
                                     note="Profile page returned 200 but appears empty")
            # Many platforms answer 200 for any name (login wall, app shell), but
            # real profile pages carry the username in their title.
            if not self._names_user(platform, username, resp.text):
                return ProfileResult(platform=platform, username=username, url=url,
                                     found=False, status_code=resp.status_code,
                                     note="Site does not show whether this profile exists",
                                     unverified=True)
            return ProfileResult(platform=platform, username=username, url=url,
                                 found=True, status_code=resp.status_code)

        if resp.status_code in config["not_found"]:
            return ProfileResult(platform=platform, username=username, url=url,
                                 found=False, status_code=resp.status_code)

        return ProfileResult(platform=platform, username=username, url=url,
                             found=False, status_code=resp.status_code,
                             note=f"Site refused the check (HTTP {resp.status_code})",
                             unverified=True)

    @staticmethod
    def _names_user(platform: str, username: str, body: str) -> bool:
        """True if the page's <title> or og:title mentions the username."""
        if username.lower() in platform.lower():
            return False   # the site's own name in the title would match
        titles = re.findall(
            r'<title[^>]*>(.*?)</title>|og:title"[^>]*content="([^"]*)', body, re.S | re.I
        )
        name = rf"(?<!\w){re.escape(username)}(?!\w)"
        return any(re.search(name, " ".join(t), re.I) for t in titles)

    @staticmethod
    def _is_ghost_200(platform: str, body: str) -> bool:
        """Detect platforms that return HTTP 200 for missing users."""
        ghost_patterns = {
            "Reddit":    "Sorry, nobody on Reddit goes by that name.",
            "HackerNews": "No such user.",
            "Keybase":   "\"them\":[]",
        }
        pattern = ghost_patterns.get(platform)
        return bool(pattern and pattern in body)
