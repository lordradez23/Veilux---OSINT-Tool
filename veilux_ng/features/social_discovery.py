"""
VEILUX-NG Feature 3: Public Social Discovery
NDPA Basis: Only publicly visible profiles are indexed (Section 31).
Private/locked profiles are never accessed.
"""

import html
import re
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
    "GitLab":       {"url": "https://gitlab.com/{}", "found": [200], "not_found": [404]},
    "Docker Hub":   {"url": "https://hub.docker.com/u/{}", "found": [200], "not_found": [404]},
    "Mastodon":     {"url": "https://mastodon.social/@{}", "found": [200], "not_found": [404]},
    "Bluesky":      {"url": "https://bsky.app/profile/{}.bsky.social", "found": [200], "not_found": [404]},
    "Lichess":      {"url": "https://lichess.org/@/{}", "found": [200], "not_found": [404]},
    "Telegram":     {"url": "https://t.me/{}", "found": [200], "not_found": [404]},
}

# Official public APIs, which say for certain whether an account exists and give the
# name its owner chose to publish: platform → (url_template, get_user, get_name)
_APIS: dict[str, tuple] = {
    "GitHub":     ("https://api.github.com/users/{}", lambda d: d, lambda u: u["name"]),
    "GitLab":     ("https://gitlab.com/api/v4/users?username={}", lambda d: d[0], lambda u: u["name"]),
    "Docker Hub": ("https://hub.docker.com/v2/users/{}/", lambda d: d, lambda u: u["full_name"]),
    "Dev.to":     ("https://dev.to/api/users/by_username?url={}", lambda d: d, lambda u: u["name"]),
    "Mastodon":   ("https://mastodon.social/api/v1/accounts/lookup?acct={}", lambda d: d, lambda u: u["display_name"]),
    "Bluesky":    ("https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor={}.bsky.social",
                   lambda d: d, lambda u: u["displayName"]),
    "Lichess":    ("https://lichess.org/api/user/{}", lambda d: d, lambda u: u["profile"]["realName"]),
    "Keybase":    ("https://keybase.io/_/api/1.0/user/lookup.json?usernames={}&fields=profile",
                   lambda d: d["them"][0], lambda u: u["profile"]["full_name"]),
}

_MAX_WORKERS = len(_PLATFORMS)   # every platform is a different host, so check all at once


@dataclass
class ProfileResult:
    platform: str
    username: str
    url: str
    found: bool
    status_code: Optional[int] = None
    note: str = ""
    unverified: bool = False
    display_name: Optional[str] = None   # as published on the profile


@dataclass
class SocialDiscoveryReport(ModuleResult):
    username: str = ""
    found: list[ProfileResult] = field(default_factory=list)
    not_found: list[ProfileResult] = field(default_factory=list)
    errors: list[ProfileResult] = field(default_factory=list)
    # The site answered but did not reveal whether the profile exists
    unverified: list[ProfileResult] = field(default_factory=list)
    # [{"name": ..., "platforms": [...]}], most widely used first
    names: list[dict] = field(default_factory=list)

    @property
    def total_found(self) -> int:
        return len(self.found)


class SocialDiscovery:
    """
    Searches for a username across major public social platforms.
    Only checks publicly accessible profile URLs — no authentication used.
    Sends each platform one or two requests per search.
    """

    def discover(self, username: str) -> SocialDiscoveryReport:
        if not validate_username(username):
            raise ValidationError(f"Invalid username: '{username}'. Use alphanumeric/underscore only.")

        report = SocialDiscoveryReport(
            module="social_discovery",
            input_value=username,
            username=username,
        )
        logger.info("Starting social discovery.")

        def _check(item):
            platform, config = item
            url = config["url"].format(username)
            return self._check_platform(platform, username, url, config)

        with ScanPool(max_workers=_MAX_WORKERS) as pool:
            futures = {pool.submit(_check, item): item[0] for item in _PLATFORMS.items()}
            for future in as_completed(futures):
                result = future.result()
                if result.found:
                    group, outcome = report.found, "found"
                elif result.status_code is None:
                    group, outcome = report.errors, "no response"
                elif result.unverified:
                    group, outcome = report.unverified, "cannot tell"
                else:
                    group, outcome = report.not_found, "not found"
                group.append(result)
                logger.info("%s: %s", result.platform, outcome)

        report.names = self._collect_names(report.found)

        logger.info(
            "Social discovery complete: %d/%d platforms found.",
            report.total_found, len(_PLATFORMS),
        )
        return report

    def _check_platform(
        self, platform: str, username: str, url: str, config: dict
    ) -> ProfileResult:
        result = self._check_api(platform, username, url)
        if result:
            return result

        resp = safe_request(url, timeout=6, retries=1)

        if resp is None:
            return ProfileResult(platform=platform, username=username, url=url,
                                 found=False, note="Request failed / timeout")

        if resp.status_code in config["found"]:
            if platform == "Telegram":
                # Its page title repeats any username, but only real accounts show a name.
                name = re.search(r'class="tgme_page_title".*?<span[^>]*>(.*?)</span>', resp.text, re.S)
                return ProfileResult(platform=platform, username=username, url=url,
                                     found=bool(name), status_code=resp.status_code,
                                     note="" if name else "Telegram shows no public profile for this name",
                                     unverified=not name,
                                     display_name=self._clean_name(name and name[1], username))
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

    def _check_api(self, platform: str, username: str, url: str) -> Optional[ProfileResult]:
        """Ask the platform's public API; None if there is none or it gave no clear answer."""
        if platform not in _APIS:
            return None
        api_url, get_user, get_name = _APIS[platform]
        resp = safe_request(api_url.format(username), timeout=6, retries=0)
        if resp is None:
            return None
        missing = ProfileResult(platform=platform, username=username, url=url,
                                found=False, status_code=resp.status_code)
        if resp.status_code == 404 or (platform == "Bluesky" and resp.status_code == 400):
            return missing
        if resp.status_code != 200:
            return None   # rate limited or down: fall back to the profile page
        try:
            data = resp.json()
        except ValueError:
            return None
        if data == []:
            return missing
        try:
            user = get_user(data)
        except (KeyError, IndexError, TypeError):
            return None
        if user is None:
            return missing
        if not isinstance(user, dict):
            return None
        try:
            name = get_name(user)
        except (KeyError, TypeError):
            name = None
        return ProfileResult(platform=platform, username=username, url=url, found=True,
                             status_code=200, display_name=self._clean_name(name, username))

    @staticmethod
    def _clean_name(name: Optional[str], username: str) -> Optional[str]:
        """Plain text, or None if it says no more than the username does."""
        if not isinstance(name, str):
            return None
        name = " ".join(html.unescape(re.sub(r"<[^>]+>", "", name)).split())[:100]
        return name if name and name.lower() != username.lower() else None

    @staticmethod
    def _collect_names(found: list[ProfileResult]) -> list[dict]:
        names: dict[str, dict] = {}
        for p in sorted(found, key=lambda p: p.platform):
            if p.display_name:
                entry = names.setdefault(p.display_name.lower(), {"name": p.display_name, "platforms": []})
                entry["platforms"].append(p.platform)
        return sorted(names.values(), key=lambda n: -len(n["platforms"]))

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
