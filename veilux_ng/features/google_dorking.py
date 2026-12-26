"""
VEILUX-NG Feature 5: Google Dorking Intelligence
Runs structured Google dork queries against any identifier type.
NDPA Basis: Queries only publicly indexed information (Section 31).

Backend priority:
  1. SerpAPI (SERPAPI_KEY set) — clean JSON, no scraping, 100 free/month
  2. Direct Google HTML scrape — fallback, no API key required
"""

import re
import time
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import quote_plus, urlparse

from veilux_ng.core.exceptions import NetworkError, ValidationError
from veilux_ng.core.logger import get_logger
from veilux_ng.core.result import ModuleResult
from veilux_ng.utils.helpers import safe_request

logger = get_logger("google_dorking")

_SERPAPI_URL = "https://serpapi.com/search.json"
_GOOGLE_URL  = "https://www.google.com/search"

# Dork templates per identifier type.
# {q} is replaced with the identifier.
_DORK_TEMPLATES: dict[str, list[str]] = {
    "phone": [
        '"{q}"',
        '"{q}" site:truecaller.com OR site:whocallsme.com OR site:shouldianswer.net',
        '"{q}" scam OR fraud OR complaint',
        '"{q}" Nigeria',
    ],
    "ip": [
        '"{q}"',
        '"{q}" site:shodan.io OR site:censys.io',
        '"{q}" abuse OR malware OR spam',
        '"{q}" inurl:report',
    ],
    "username": [
        '"{q}" site:github.com OR site:twitter.com OR site:linkedin.com',
        '"{q}" site:reddit.com OR site:medium.com',
        '"{q}" email OR contact OR profile',
        'intitle:"{q}"',
    ],
    "domain": [
        'site:{q}',
        'inurl:{q} login OR admin OR dashboard',
        '"{q}" email OR contact OR "about us"',
        'site:{q} filetype:pdf OR filetype:xlsx OR filetype:docx',
    ],
    "url": [
        'site:{q}',
        'inurl:{q}',
        '"{q}" review OR scam OR phishing',
        '"{q}" -site:{q}',
    ],
}


@dataclass
class DorkResult:
    query: str
    title: str
    url: str
    snippet: str
    position: int


@dataclass
class GoogleDorkReport(ModuleResult):
    identifier: str = ""
    identifier_type: str = ""
    # Every query as a link to open by hand: [{"query": ..., "url": ...}]
    search_links: list[dict] = field(default_factory=list)
    results: list[DorkResult] = field(default_factory=list)
    queries_run: list[str] = field(default_factory=list)
    total_results: int = 0
    backend: str = ""          # "serpapi" or "scrape"
    error: Optional[str] = None


class GoogleDorking:
    """
    Runs targeted Google dork queries for any identifier type.
    Uses SerpAPI if SERPAPI_KEY is configured, otherwise falls back
    to direct HTML scraping of Google search results.
    """

    def analyze(self, identifier: str, identifier_type: Optional[str] = None) -> GoogleDorkReport:
        if not identifier.strip():
            raise ValidationError("Identifier cannot be empty.")

        # The engine passes the feature name when dorking is chosen explicitly
        id_type = identifier_type if identifier_type in _DORK_TEMPLATES else self._detect_type(identifier)
        templates = _DORK_TEMPLATES[id_type]

        report = GoogleDorkReport(
            module="google_dorking",
            input_value=identifier,
            identifier=identifier,
            identifier_type=id_type,
        )

        from config.settings import settings
        use_serpapi = bool(settings.SERPAPI_KEY)
        report.backend = "serpapi" if use_serpapi else "scrape"

        all_results: list[DorkResult] = []
        queries_run: list[str] = []
        position = 1

        # For domain/url types strip the scheme for cleaner dorks
        target = identifier
        if id_type in ("domain", "url"):
            parsed = urlparse(identifier if "://" in identifier else f"http://{identifier}")
            target = parsed.netloc or identifier
        queries = [template.replace("{q}", target) for template in templates]
        report.search_links = [
            {"query": q, "url": f"{_GOOGLE_URL}?q={quote_plus(q)}"} for q in queries
        ]

        for number, query in enumerate(queries, 1):
            logger.info("Search %d of %d", number, len(queries))
            try:
                if use_serpapi:
                    results = self._serpapi_search(query, settings.SERPAPI_KEY)
                else:
                    if number > 1:
                        time.sleep(1.5)   # courtesy delay between scrape requests
                    results = self._scrape_search(query)

                for r in results:
                    r.position = position
                    position += 1
                all_results.extend(results)
                queries_run.append(query)

            except NetworkError as exc:
                # Blocked or out of quota: the remaining queries would fail too.
                logger.warning("Google dorking stopped: %s", exc)
                report.error = str(exc)
                break
            except Exception as exc:
                report.error = f"Query failed: {query}"
                logger.warning("Dork query failed (%s).", type(exc).__name__)

        report.results = all_results
        report.queries_run = queries_run
        report.total_results = len(all_results)
        report.data_sources = [] if not queries_run else ["serpapi" if use_serpapi else "google_scrape"]

        logger.info(
            "Google dorking complete (%s): %d results across %d queries.",
            id_type, report.total_results, len(queries_run),
        )
        return report

    # ------------------------------------------------------------------
    # SerpAPI backend
    # ------------------------------------------------------------------

    @staticmethod
    def _serpapi_search(query: str, api_key: str) -> list[DorkResult]:
        resp = safe_request(
            _SERPAPI_URL,
            params={"q": query, "api_key": api_key, "num": 5, "hl": "en", "gl": "ng"},
            timeout=12,
        )
        if resp is None:
            raise NetworkError("SerpAPI could not be reached.")
        if resp.status_code != 200:
            raise NetworkError(
                f"SerpAPI refused the search (HTTP {resp.status_code}). Check SERPAPI_KEY and its quota."
            )
        data = resp.json()
        results = []
        for item in data.get("organic_results", [])[:5]:
            results.append(DorkResult(
                query=query,
                title=item.get("title", ""),
                url=item.get("link", ""),
                snippet=item.get("snippet", ""),
                position=0,
            ))
        return results

    # ------------------------------------------------------------------
    # HTML scrape fallback
    # ------------------------------------------------------------------

    @staticmethod
    def _scrape_search(query: str) -> list[DorkResult]:
        try:
            from bs4 import BeautifulSoup
        except ImportError:
            raise NetworkError("beautifulsoup4 not installed — scrape fallback unavailable.")

        url = f"{_GOOGLE_URL}?q={quote_plus(query)}&num=5&hl=en&gl=ng"
        resp = safe_request(
            url,
            headers={
                "User-Agent": (
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) "
                    "Chrome/124.0.0.0 Safari/537.36"
                ),
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Accept-Language": "en-US,en;q=0.9",
                "Referer": "https://www.google.com/",
            },
            timeout=12,
        )
        if resp is None:
            raise NetworkError("Google could not be reached.")
        if resp.status_code != 200:
            raise NetworkError(
                f"Google blocked the search (HTTP {resp.status_code}). "
                "Set SERPAPI_KEY for reliable results."
            )

        soup = BeautifulSoup(resp.text, "html.parser")
        results = []

        # Google's result containers — class "g" wraps each organic result
        for block in soup.select("div.g")[:5]:
            a_tag = block.select_one("a[href]")
            h3    = block.select_one("h3")
            snip  = block.select_one("div.VwiC3b, span.aCOpRe, div[data-sncf]")

            href = a_tag["href"] if a_tag else ""
            # Strip Google redirect wrapper /url?q=...
            if href.startswith("/url?q="):
                href = href[7:].split("&")[0]

            title   = h3.get_text(strip=True) if h3 else ""
            snippet = snip.get_text(strip=True) if snip else ""

            if href and title:
                results.append(DorkResult(
                    query=query,
                    title=title,
                    url=href,
                    snippet=snippet,
                    position=0,
                ))

        if not results and "did not match any documents" not in resp.text:
            raise NetworkError(
                "Google returned a page without readable results. "
                "Set SERPAPI_KEY for reliable results."
            )
        return results

    # ------------------------------------------------------------------
    # Type detection (mirrors engine logic, kept local to avoid circular)
    # ------------------------------------------------------------------

    @staticmethod
    def _detect_type(identifier: str) -> str:
        cleaned = re.sub(r"[\s\-()+]", "", identifier)
        if re.match(r"^(\+?234|0)[2789]\d{9}$", cleaned):
            return "phone"
        try:
            import ipaddress
            ipaddress.ip_address(identifier.strip())
            return "ip"
        except ValueError:
            pass
        if identifier.startswith(("http://", "https://")):
            return "url"
        domain_pat = r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
        if re.match(domain_pat, identifier.strip()):
            return "domain"
        return "username"
