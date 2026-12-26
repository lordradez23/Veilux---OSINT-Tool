"""
VEILUX-NG Feature: URL Intelligence
Deep web scanning — fetches the page, traces redirects, extracts and scores
all embedded links, fingerprints the server, and cross-references multiple
public threat feeds.

NDPA Basis: Analyses publicly accessible URLs and domain registration records
(Section 31). No personal data collected or stored.
"""

import ssl
import socket
import re
import threading
import time
from concurrent.futures import as_completed
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urlparse, urljoin, quote

import whois

from config.settings import settings
from veilux_ng.core.exceptions import ValidationError
from veilux_ng.core.logger import get_logger
from veilux_ng.core.result import ModuleResult
from veilux_ng.core.scan import ScanPool
from veilux_ng.utils.helpers import (
    safe_request, extract_domain, levenshtein, public_connection, resolve_public,
)
from veilux_ng.utils.constants import KNOWN_BRANDS
from veilux_ng.utils.validators import validate_url

logger = get_logger("url_intelligence")

_SECURITY_HEADERS = (
    "Strict-Transport-Security", "Content-Security-Policy", "X-Content-Type-Options",
    "X-Frame-Options", "Referrer-Policy",
)

# ---------------------------------------------------------------------------
# Risk weights
# ---------------------------------------------------------------------------
_WEIGHTS = {
    "domain_age_new":        25,
    "domain_age_very_new":   15,
    "no_ssl":                20,
    "ssl_mismatch":          15,
    "brand_impersonation":   30,
    "suspicious_tld":        10,
    "ip_in_url":             15,
    "excessive_subdomains":  10,
    "long_url":               5,
    "at_symbol":             20,
    "double_slash_redirect": 15,
    "threat_intel_hit":      40,   # OpenPhish
    "urlhaus_hit":           45,   # URLhaus malware feed
    "safe_browsing_hit":     70,   # Google Safe Browsing: enough for "likely malicious" by itself
    "urlscan_malicious":     35,   # URLScan verdict
    "redirect_chain_long":   10,   # 3+ hops
    "cross_domain_redirect": 15,   # redirects to different domain
    "login_form_no_ssl":     25,   # password field on HTTP page
    "suspicious_page_title": 15,   # title contains brand but domain doesn't match
    "hidden_iframe":         20,   # hidden iframes in page
    "obfuscated_js":         15,   # eval/unescape patterns in JS
    "external_link_risk":     5,   # per high-risk outbound link (capped)
}

_SUSPICIOUS_TLDS = {
    ".xyz", ".tk", ".ml", ".ga", ".cf", ".gq",
    ".top", ".click", ".loan", ".work", ".zip", ".mov",
}

_URLHAUS_API   = "https://urlhaus-api.abuse.ch/v1/url/"
_URLSCAN_API   = "https://urlscan.io/api/v1/search/"
_URLSCAN_RESULT = "https://urlscan.io/api/v1/result/{}/"
_OPENPHISH_URL = "https://openphish.com/feed.txt"
_SAFE_BROWSING_URL = "https://safebrowsing.googleapis.com/v5/urls:search"

_SAFE_BROWSING_THREATS = {
    "MALWARE": "malware", "SOCIAL_ENGINEERING": "phishing",
    "UNWANTED_SOFTWARE": "unwanted software",
    "POTENTIALLY_HARMFUL_APPLICATION": "harmful application",
}
# Google's terms require this notice, and "suspected" wording, wherever a match is shown
_SAFE_BROWSING_NOTICE = (
    "Advisory provided by Google (https://developers.google.com/safe-browsing/v4/advisory). "
    "Its list can be wrong: some risky sites are missed and some safe sites are listed in error."
)

# Digits commonly swapped for look-alike letters (paypa1, g00gle)
_LOOKALIKES = str.maketrans("01345", "oleas")

# Middle part of two-part endings such as .com.ng and .co.uk
_SECOND_LEVEL = {"com", "co", "org", "net", "gov", "edu", "ac"}

# Domains that really do use a brand's name as a subdomain (outlook.live.com)
_BRAND_SUBDOMAIN_OK = {"live.com", "office.com", "office365.com", "stackexchange.com"}


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

@dataclass
class RedirectHop:
    url: str
    status_code: int
    domain: str


@dataclass
class ExtractedLink:
    url: str
    domain: str
    text: str
    # Web-evidence based fields
    disposition: str = "CLEAN"        # CLEAN / CAUTION / SUSPICIOUS / DANGEROUS
    confidence: str = "LOW"           # LOW / MEDIUM / HIGH / CONFIRMED
    evidence: list[str] = field(default_factory=list)   # what the scrape found
    http_status: Optional[int] = None
    has_ssl: Optional[bool] = None
    redirects: bool = False
    # kept for backward compat with JS risk_flags key
    risk_flags: list[str] = field(default_factory=list)
    risk_score: int = 0               # derived from evidence count, used internally


@dataclass
class URLIntelligenceReport(ModuleResult):
    url: str = ""
    final_url: str = ""                        # after redirect chain
    domain: str = ""
    risk_score: int = 0
    risk_level: str = "LOW"
    flags: list[str] = field(default_factory=list)

    # SSL
    ssl_valid: Optional[bool] = None
    ssl_issuer: Optional[str] = None
    ssl_expiry_days: Optional[int] = None

    # WHOIS
    domain_age_days: Optional[int] = None
    host_ips: list[str] = field(default_factory=list)
    # Recommended headers the site does not send; None if the page was not fetched
    missing_security_headers: Optional[list[str]] = None
    whois_registrar: Optional[str] = None
    whois_country: Optional[str] = None

    # HTTP fingerprint
    http_status: Optional[int] = None
    server_header: Optional[str] = None
    content_type: Optional[str] = None
    page_title: Optional[str] = None
    response_size_kb: Optional[float] = None

    # Redirect chain
    redirect_chain: list[RedirectHop] = field(default_factory=list)
    redirect_count: int = 0
    cross_domain_redirect: bool = False

    # Page content analysis
    has_login_form: bool = False
    has_password_field: bool = False
    has_hidden_iframe: bool = False
    has_obfuscated_js: bool = False
    extracted_links: list[ExtractedLink] = field(default_factory=list)
    external_link_count: int = 0
    suspicious_link_count: int = 0

    # Threat intelligence — None means the feed could not be checked
    threat_intel_hit: Optional[bool] = None          # OpenPhish
    urlhaus_hit: Optional[bool] = None
    urlhaus_threat: Optional[str] = None
    safe_browsing_hit: Optional[bool] = None
    safe_browsing_threat: Optional[str] = None
    urlscan_verdict: Optional[str] = None
    impersonated_brand: Optional[str] = None

    verdict: str = ""


# ---------------------------------------------------------------------------
# Main class
# ---------------------------------------------------------------------------

class URLIntelligence:
    """
    Deep URL intelligence — fetches the live page, traces the full redirect
    chain, extracts and scores all embedded links, fingerprints the server,
    and cross-references OpenPhish, URLhaus, and URLScan threat feeds.
    """

    _openphish_cache: set[str] = set()
    _cache_expires: float = 0.0   # time.monotonic() value
    _cache_lock: threading.Lock = threading.Lock()
    # url -> (expiry, hit, threat); Google requires answers to be cached
    _safe_browsing_cache: dict[str, tuple[float, bool, Optional[str]]] = {}

    def analyze(self, url: str) -> URLIntelligenceReport:
        if not validate_url(url):
            raise ValidationError(f"Invalid URL: {url}")

        domain = extract_domain(url)
        host_ips: list[str] = []
        try:
            host_ips = resolve_public(domain)
        except OSError:
            pass   # unresolvable (e.g. taken-down phishing site): still worth analysing
        flags: list[str] = []
        score = 0

        # 1. Structural checks (instant, no network)
        score, flags = self._check_url_structure(url, domain, score, flags)

        # 2. Parallel network checks
        ssl_result, whois_result, ti_results, http_result = self._run_parallel(url, domain)

        ssl_valid, ssl_issuer, ssl_expiry_days, ssl_flag = ssl_result
        if ssl_flag:
            flags.append(ssl_flag)
            score += _WEIGHTS["no_ssl"] if not ssl_valid else _WEIGHTS["ssl_mismatch"]

        age_days, registrar, whois_country = whois_result
        if age_days is not None:
            if age_days < 30:
                flags.append(f"Domain registered only {age_days} day(s) ago")
                score += _WEIGHTS["domain_age_new"]
            elif age_days < 90:
                flags.append(f"Domain is relatively new ({age_days} days old)")
                score += _WEIGHTS["domain_age_very_new"]

        openphish_hit, urlhaus_hit, urlhaus_threat, urlscan_verdict, google_hit, google_threat = ti_results
        warnings: list[str] = []
        if openphish_hit is None:
            warnings.append("OpenPhish could not be checked.")
        if urlhaus_hit is None:
            warnings.append(
                "URLhaus could not be checked." if settings.URLHAUS_AUTH_KEY
                else "URLhaus was not checked: set URLHAUS_AUTH_KEY (free) to enable it."
            )
        if google_hit is None:
            warnings.append(
                "Google Safe Browsing could not be checked." if settings.GOOGLE_SAFE_BROWSING_KEY
                else "Google Safe Browsing was not checked: set GOOGLE_SAFE_BROWSING_KEY (free) to enable it."
            )
        if google_hit:
            flags.append(f"Listed by Google Safe Browsing as suspected {google_threat}")
            score += _WEIGHTS["safe_browsing_hit"]
        if openphish_hit:
            flags.append("URL found in OpenPhish phishing feed")
            score += _WEIGHTS["threat_intel_hit"]
        if urlhaus_hit:
            flags.append(f"URL found in URLhaus malware feed ({urlhaus_threat or 'malware'})")
            score += _WEIGHTS["urlhaus_hit"]
        if urlscan_verdict and urlscan_verdict.lower() in ("malicious", "phishing"):
            flags.append(f"URLScan verdict: {urlscan_verdict}")
            score += _WEIGHTS["urlscan_malicious"]

        (
            http_status, server_header, content_type, page_title,
            response_size_kb, redirect_chain, has_login_form,
            has_password_field, has_hidden_iframe, has_obfuscated_js,
            extracted_links, http_flags, missing_headers,
        ) = http_result

        flags.extend(http_flags)
        for f in http_flags:
            if "redirect" in f.lower():
                score += _WEIGHTS["redirect_chain_long"] if f.startswith("Long") else _WEIGHTS["cross_domain_redirect"]
            if "login form" in f.lower():
                score += _WEIGHTS["login_form_no_ssl"]
            if "iframe" in f.lower():
                score += _WEIGHTS["hidden_iframe"]
            if "obfuscat" in f.lower():
                score += _WEIGHTS["obfuscated_js"]

        # Brand impersonation
        brand = self._check_brand_impersonation(domain)
        if brand:
            flags.append(f"Possible impersonation of '{brand}'")
            score += _WEIGHTS["brand_impersonation"]

        # Page title brand mismatch
        if page_title and brand and brand in page_title.lower():
            flags.append(f"Page title references '{brand}' but domain does not match")
            score += _WEIGHTS["suspicious_page_title"]

        if google_hit or any("Google Safe Browsing" in e for l in extracted_links for e in l.evidence):
            warnings.append(_SAFE_BROWSING_NOTICE)

        # Outbound link risk
        suspicious_links = [l for l in extracted_links if l.disposition in ("SUSPICIOUS", "DANGEROUS")]
        link_penalty = min(len(suspicious_links) * _WEIGHTS["external_link_risk"], 20)
        if link_penalty:
            flags.append(f"{len(suspicious_links)} suspicious outbound link(s) detected")
            score += link_penalty

        cross_domain = any(
            h.domain != domain for h in redirect_chain if h.domain
        ) if redirect_chain else False

        score = min(score, 100)
        risk_level = self._score_to_level(score)

        sources = ["structure"]
        if age_days is not None:    sources.append("whois")
        if ssl_valid is not None:   sources.append("ssl")
        if openphish_hit is not None: sources.append("openphish")
        if urlhaus_hit is not None: sources.append("urlhaus")
        if google_hit is not None:  sources.append("google_safe_browsing")
        if urlscan_verdict:         sources.append("urlscan")
        if http_status is not None: sources.append("http_fetch")

        final_url = redirect_chain[-1].url if redirect_chain else url

        report = URLIntelligenceReport(
            module="url_intelligence",
            input_value=url,
            url=url,
            final_url=final_url,
            domain=domain,
            risk_score=score,
            risk_level=risk_level,
            flags=flags,
            ssl_valid=ssl_valid,
            ssl_issuer=ssl_issuer,
            ssl_expiry_days=ssl_expiry_days,
            domain_age_days=age_days,
            host_ips=host_ips,
            missing_security_headers=missing_headers,
            whois_registrar=registrar,
            whois_country=whois_country,
            http_status=http_status,
            server_header=server_header,
            content_type=content_type,
            page_title=page_title,
            response_size_kb=response_size_kb,
            redirect_chain=redirect_chain,
            redirect_count=max(len(redirect_chain) - 1, 0),  # last entry is the final page
            cross_domain_redirect=cross_domain,
            has_login_form=has_login_form,
            has_password_field=has_password_field,
            has_hidden_iframe=has_hidden_iframe,
            has_obfuscated_js=has_obfuscated_js,
            extracted_links=extracted_links[:30],   # cap at 30 for serialisation
            external_link_count=len(extracted_links),
            suspicious_link_count=len(suspicious_links),
            threat_intel_hit=openphish_hit,
            urlhaus_hit=urlhaus_hit,
            urlhaus_threat=urlhaus_threat,
            safe_browsing_hit=google_hit,
            safe_browsing_threat=google_threat,
            urlscan_verdict=urlscan_verdict,
            impersonated_brand=brand,
            verdict=self._verdict(score, openphish_hit or urlhaus_hit),
            data_sources=sources,
            warnings=warnings,
        )
        logger.info("URL intelligence complete: score=%d (%s) links=%d",
                    score, risk_level, len(extracted_links))
        return report

    # ------------------------------------------------------------------
    # Parallel execution
    # ------------------------------------------------------------------

    def _run_parallel(self, url: str, domain: str):
        with ScanPool(max_workers=4) as pool:
            f_ssl    = pool.submit(self._check_ssl, urlparse(url).hostname)   # with www., which may be the only name served
            f_whois  = pool.submit(self._check_domain_age, domain)
            f_ti     = pool.submit(self._check_all_threat_intel, url)
            f_http   = pool.submit(self._fetch_and_analyse, url, domain)
            steps = {f_ssl: "Certificate", f_whois: "Domain registration",
                     f_ti: "Threat feeds", f_http: "Page and links"}
            for done in as_completed(steps):
                logger.info("%s: checked", steps[done])
            return f_ssl.result(), f_whois.result(), f_ti.result(), f_http.result()

    # ------------------------------------------------------------------
    # Structural checks
    # ------------------------------------------------------------------

    def _check_url_structure(self, url: str, domain: str, score: int, flags: list):
        if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", domain):
            flags.append("Raw IP address used instead of domain name")
            score += _WEIGHTS["ip_in_url"]
        if "@" in urlparse(url).netloc:
            flags.append("'@' symbol in URL (classic phishing redirect)")
            score += _WEIGHTS["at_symbol"]
        if re.search(r"https?://[^/]+/.*//", url):
            flags.append("Double-slash redirect pattern in URL path")
            score += _WEIGHTS["double_slash_redirect"]
        if domain.count(".") >= 4:
            flags.append(f"Excessive subdomains ({domain.count('.')} dots)")
            score += _WEIGHTS["excessive_subdomains"]
        if len(url) > 100:
            flags.append(f"Unusually long URL ({len(url)} chars)")
            score += _WEIGHTS["long_url"]
        tld = "." + domain.rsplit(".", 1)[-1].lower() if "." in domain else ""
        if tld in _SUSPICIOUS_TLDS:
            flags.append(f"Suspicious TLD: {tld}")
            score += _WEIGHTS["suspicious_tld"]
        return score, flags

    # ------------------------------------------------------------------
    # SSL
    # ------------------------------------------------------------------

    def _check_ssl(self, domain: str):
        try:
            ctx = ssl.create_default_context()
            with ctx.wrap_socket(
                public_connection(domain, 443, timeout=6),
                server_hostname=domain,
            ) as s:
                cert = s.getpeercert()
                issuer = dict(x[0] for x in cert.get("issuer", []))
                not_after = cert.get("notAfter", "")
                expiry_days = None
                if not_after:
                    expiry_days = int((ssl.cert_time_to_seconds(not_after) - time.time()) // 86400)
                return (
                    True,
                    issuer.get("organizationName", "Unknown CA"),
                    expiry_days,
                    None,
                )
        except ssl.CertificateError:
            return False, None, None, "SSL certificate does not match domain"
        except (socket.timeout, ConnectionRefusedError, OSError):
            return False, None, None, "No valid SSL/TLS certificate (HTTP only)"
        except Exception:
            return None, None, None, None

    # ------------------------------------------------------------------
    # WHOIS
    # ------------------------------------------------------------------

    def _check_domain_age(self, domain: str):
        try:
            w = whois.whois(domain)
            creation = w.creation_date
            if isinstance(creation, list):
                creation = creation[0]
            if creation:
                if creation.tzinfo is None:
                    creation = creation.replace(tzinfo=timezone.utc)
                age = (datetime.now(timezone.utc) - creation).days
                country = getattr(w, "country", None)
                if isinstance(country, list):
                    country = country[0]
                return age, w.registrar, country
        except Exception as exc:
            logger.debug("WHOIS failed: %s", type(exc).__name__)
        return None, None, None

    # ------------------------------------------------------------------
    # Threat intelligence (all feeds)
    # ------------------------------------------------------------------

    def _check_all_threat_intel(self, url: str):
        with ScanPool(max_workers=4) as pool:
            f_op  = pool.submit(self._check_openphish, url)
            f_uh  = pool.submit(self._check_urlhaus, url)
            f_us  = pool.submit(self._check_urlscan, url)
            f_gsb = pool.submit(self._check_safe_browsing, url)
            op    = f_op.result()
            uh_hit, uh_threat = f_uh.result()
            us_verdict = f_us.result()
        return op, uh_hit, uh_threat, us_verdict, *f_gsb.result()

    def _check_openphish(self, url: str) -> Optional[bool]:
        with self.__class__._cache_lock:
            if time.monotonic() >= self.__class__._cache_expires:
                resp = safe_request(_OPENPHISH_URL, timeout=8)
                if resp is None or resp.status_code != 200:
                    return None   # not cached, so the next scan tries again
                self.__class__._openphish_cache = set(resp.text.strip().splitlines())
                logger.info("OpenPhish loaded: %d entries", len(self.__class__._openphish_cache))
                self.__class__._cache_expires = time.monotonic() + settings.CACHE_TTL
        return url.strip() in self.__class__._openphish_cache

    def _check_urlhaus(self, url: str) -> tuple[Optional[bool], Optional[str]]:
        """Return (hit, threat); hit is None when the feed could not be checked."""
        if not settings.URLHAUS_AUTH_KEY:
            return None, None
        try:
            resp = safe_request(
                _URLHAUS_API,
                method="POST",
                data={"url": url},
                headers={"Auth-Key": settings.URLHAUS_AUTH_KEY},
                timeout=8,
            )
            if resp and resp.status_code == 200:
                data = resp.json()
                if data.get("query_status") == "ok":
                    return True, data.get("threat") or (data.get("tags") or ["malware"])[0]
                if data.get("query_status") == "no_results":
                    return False, None
        except Exception as exc:
            logger.debug("URLhaus check failed: %s", type(exc).__name__)
        return None, None

    def _check_safe_browsing(self, url: str) -> tuple[Optional[bool], Optional[str]]:
        """Return (hit, threat); hit is None when Google could not be asked."""
        if not settings.GOOGLE_SAFE_BROWSING_KEY:
            return None, None
        cache, now = self._safe_browsing_cache, time.monotonic()
        expires, hit, threat = cache.get(url, (0.0, False, None))
        if now < expires:
            return hit, threat
        try:
            resp = safe_request(
                _SAFE_BROWSING_URL,
                params={"urls": url},
                headers={"X-Goog-Api-Key": settings.GOOGLE_SAFE_BROWSING_KEY},
                timeout=8,
            )
            if resp is None or resp.status_code != 200:
                return None, None
            data = resp.json()
            found = {t for match in data.get("threats", []) for t in match.get("threatTypes", [])}
            threat = ", ".join(label for t, label in _SAFE_BROWSING_THREATS.items() if t in found) or None
            ttl = float(data.get("cacheDuration", "0s").rstrip("s"))
        except Exception as exc:
            logger.debug("Safe Browsing check failed: %s", type(exc).__name__)
            return None, None
        for old in [u for u, entry in list(cache.items()) if entry[0] <= now]:
            cache.pop(old, None)
        cache[url] = (now + ttl, threat is not None, threat)
        return threat is not None, threat

    def _check_urlscan(self, url: str) -> Optional[str]:
        """Verdict of the latest public scan, or None if there is none to read."""
        try:
            resp = safe_request(
                _URLSCAN_API,
                params={"q": f"page.url:\"{url}\"", "size": 1},
                timeout=8,
            )
            if resp and resp.status_code == 200:
                results = resp.json().get("results", [])
                if results:
                    # Search hits carry no verdict; it is only in the full result.
                    scan = safe_request(_URLSCAN_RESULT.format(results[0]["_id"]), timeout=8)
                    if scan is not None and scan.status_code == 200:
                        malicious = scan.json()["verdicts"]["overall"]["malicious"]
                        return "malicious" if malicious else "clean"
        except Exception as exc:
            logger.debug("URLScan check failed: %s", type(exc).__name__)
        return None

    # ------------------------------------------------------------------
    # HTTP fetch + page analysis
    # ------------------------------------------------------------------

    def _fetch_and_analyse(self, url: str, base_domain: str):
        empty = (None, None, None, None, None, [], False, False, False, False, [], [], None)
        try:
            resp = safe_request(url, timeout=12, allow_redirects=True)
        except Exception:
            return empty

        if resp is None:   # a 4xx/5xx Response is falsy, but still worth analysing
            return empty

        # Redirect chain from response history
        redirect_chain: list[RedirectHop] = []
        for r in resp.history:
            redirect_chain.append(RedirectHop(
                url=r.url,
                status_code=r.status_code,
                domain=extract_domain(r.url),
            ))
        # Final hop
        redirect_chain.append(RedirectHop(
            url=resp.url,
            status_code=resp.status_code,
            domain=extract_domain(resp.url),
        ))

        http_flags: list[str] = []
        if len(resp.history) >= 3:
            http_flags.append(f"Long redirect chain: {len(resp.history) + 1} hops")
        if any(hop.domain != base_domain for hop in redirect_chain):
            http_flags.append(f"Cross-domain redirect detected (original: {base_domain})")

        server  = resp.headers.get("Server", None)
        ctype   = resp.headers.get("Content-Type", "").split(";")[0].strip()
        size_kb = round(len(resp.content) / 1024, 1)

        # Only parse HTML
        body = ""
        title = None
        has_login = has_password = has_hidden_iframe = has_obfuscated_js = False
        extracted_links: list[ExtractedLink] = []

        if "html" in ctype.lower() and len(resp.content) < 2_000_000:
            try:
                from bs4 import BeautifulSoup
                soup = BeautifulSoup(resp.content, "html.parser")

                title_tag = soup.find("title")
                title = title_tag.get_text(strip=True)[:200] if title_tag else None

                # Form analysis
                for form in soup.find_all("form"):
                    if form.find("input", {"type": "password"}):
                        has_login = has_password = True
                        if not resp.url.startswith("https://"):
                            http_flags.append("Login form with password field on non-HTTPS page")

                # Hidden iframes
                for iframe in soup.find_all("iframe"):
                    style = iframe.get("style", "")
                    w = iframe.get("width", "1")
                    h = iframe.get("height", "1")
                    if "display:none" in style.replace(" ", "") or \
                       "visibility:hidden" in style.replace(" ", "") or \
                       (str(w) in ("0", "1") and str(h) in ("0", "1")):
                        has_hidden_iframe = True
                        http_flags.append("Hidden iframe detected in page")
                        break

                # Obfuscated JS
                scripts = " ".join(s.get_text() for s in soup.find_all("script"))
                if re.search(r"\beval\s*\(|unescape\s*\(|String\.fromCharCode\s*\(", scripts):
                    has_obfuscated_js = True
                    http_flags.append("Obfuscated JavaScript detected (eval/unescape/fromCharCode)")

                # Link extraction + live probing
                seen = set()
                links_to_probe: list[tuple[str, str, str]] = []
                for a in soup.find_all("a", href=True):
                    href = a["href"].strip()
                    if not href or href.startswith(("#", "mailto:", "tel:", "javascript:")):
                        continue
                    abs_url = urljoin(resp.url, href)
                    if not abs_url.startswith(("http://", "https://")):
                        continue
                    if abs_url in seen:
                        continue
                    seen.add(abs_url)
                    link_domain = extract_domain(abs_url)
                    if link_domain == base_domain:
                        continue
                    text = a.get_text(strip=True)[:80]
                    links_to_probe.append((abs_url, link_domain, text))
                    if len(links_to_probe) >= 30:
                        break

                logger.info("Page loaded, checking %d outgoing links", len(links_to_probe))

                # Probe links concurrently (HEAD requests, fast)
                with ScanPool(max_workers=15) as lpool:
                    futures = {
                        lpool.submit(self._probe_link, u, d, t): (u, d, t)
                        for u, d, t in links_to_probe
                    }
                    for fut in as_completed(futures):
                        try:
                            extracted_links.append(fut.result())
                        except Exception:
                            pass

            except ImportError:
                logger.debug("beautifulsoup4 not installed — page analysis skipped")
            except Exception as exc:
                logger.debug("Page parse error: %s", type(exc).__name__)

        return (
            resp.status_code, server, ctype, title, size_kb,
            redirect_chain, has_login, has_password,
            has_hidden_iframe, has_obfuscated_js,
            extracted_links, http_flags,
            [h for h in _SECURITY_HEADERS if h not in resp.headers],
        )

    def _probe_link(self, url: str, domain: str, text: str) -> ExtractedLink:
        """
        Fetch the link (HEAD, then GET on failure) and build a confidence-based
        verdict from real web evidence rather than structural guesses.

        Evidence sources (each one that fires raises confidence):
          structural  — TLD, IP, brand typosquatting, @ symbol (always available)
          http        — status code, redirect, final domain drift
          ssl         — certificate present / absent
          content     — page title brand mismatch, login form, obfuscated JS
          threat_feed — URLhaus hit
        """
        evidence: list[str] = []
        risk_points = 0
        http_status = None
        has_ssl = None
        redirects = False

        # ── 1. Structural signals (zero network cost) ──────────────────
        tld = "." + domain.rsplit(".", 1)[-1].lower() if "." in domain else ""
        if tld in _SUSPICIOUS_TLDS:
            evidence.append(f"suspicious TLD ({tld})")
            risk_points += 1
        if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", domain):
            evidence.append("raw IP address as domain")
            risk_points += 2
        if "@" in urlparse(url).netloc:
            evidence.append("@ symbol in URL")
            risk_points += 2
        brand = self._check_brand_impersonation(domain)
        if brand:
            evidence.append(f"domain resembles '{brand}'")
            risk_points += 3

        # ── 2. Live HTTP probe ─────────────────────────────────────────
        resp = safe_request(url, method="HEAD", timeout=5, retries=0, allow_redirects=True)
        if resp is None:
            # HEAD blocked — try GET with small range
            resp = safe_request(
                url, method="GET", timeout=5, retries=0, allow_redirects=True,
                headers={"Range": "bytes=0-4095"},
            )

        if resp is not None:
            http_status = resp.status_code
            redirects   = len(resp.history) > 0
            final_domain = extract_domain(resp.url)

            if resp.status_code in (403, 404, 410):
                evidence.append(f"HTTP {resp.status_code} — page unavailable")
                # not a risk signal, just informational
            elif resp.status_code >= 500:
                evidence.append(f"HTTP {resp.status_code} — server error")
                risk_points += 1

            if redirects:
                evidence.append(f"redirects ({len(resp.history)} hop(s))")
                if final_domain != domain:
                    evidence.append(f"cross-domain redirect to {final_domain}")
                    risk_points += 2

            # SSL check on final domain
            try:
                # An HTTPS response means the certificate was already checked
                if not resp.url.startswith("https://"):
                    ctx = ssl.create_default_context()
                    with ctx.wrap_socket(
                        public_connection(final_domain, 443, timeout=4),
                        server_hostname=final_domain,
                    ):
                        pass
                has_ssl = True
                evidence.append("SSL certificate valid")
            except ssl.CertificateError:
                has_ssl = False
                evidence.append("SSL certificate mismatch")
                risk_points += 2
            except Exception:
                # Port 443 not open — check if it's HTTP only
                if url.startswith("http://"):
                    has_ssl = False
                    evidence.append("no SSL (HTTP only)")
                    risk_points += 1

            # Content probe — only on GET responses with HTML body
            if resp.request.method == "GET" and resp.content:
                ctype = resp.headers.get("Content-Type", "")
                if "html" in ctype.lower() and len(resp.content) < 500_000:
                    try:
                        from bs4 import BeautifulSoup
                        soup = BeautifulSoup(resp.content, "html.parser")

                        # Page title brand check
                        title_tag = soup.find("title")
                        if title_tag:
                            title_text = title_tag.get_text(strip=True).lower()
                            for brand in KNOWN_BRANDS:
                                if len(brand) >= 5 and brand in title_text and brand not in domain.lower():
                                    evidence.append(f"page title references '{brand}' but domain doesn't match")
                                    risk_points += 3
                                    break

                        # Password field without SSL
                        if not has_ssl and soup.find("input", {"type": "password"}):
                            evidence.append("password field on non-HTTPS page")
                            risk_points += 3

                        # Obfuscated JS
                        scripts = " ".join(s.get_text() for s in soup.find_all("script"))
                        if re.search(r"\beval\s*\(|unescape\s*\(|String\.fromCharCode\s*\(", scripts):
                            evidence.append("obfuscated JavaScript (eval/unescape)")
                            risk_points += 2

                    except Exception:
                        pass

            # ── 3. URLhaus threat feed check ──────────────────────────
            uh_hit, uh_threat = self._check_urlhaus(url)
            if uh_hit:
                evidence.append(f"confirmed in URLhaus feed ({uh_threat or 'malware'})")
                risk_points += 5   # hard evidence — jumps straight to CONFIRMED
        else:
            evidence.append("unreachable — no response")

        google_hit, google_threat = self._check_safe_browsing(url)   # works for dead links too
        if google_hit:
            evidence.append(f"listed by Google Safe Browsing as suspected {google_threat}")
            risk_points += 5

        # ── 4. Derive disposition + confidence from evidence ───────────
        #
        # risk_points scale:
        #   0       → CLEAN
        #   1-2     → CAUTION
        #   3-4     → SUSPICIOUS
        #   5+      → DANGEROUS
        #
        # confidence = how many independent sources contributed evidence:
        #   1 source  → LOW
        #   2 sources → MEDIUM
        #   3 sources → HIGH
        #   threat feed hit or 4+ sources → CONFIRMED
        #
        source_types = set()
        for e in evidence:
            if any(k in e for k in ("TLD", "IP", "@", "resembles", "suspicious TLD", "raw IP", "symbol")):
                source_types.add("structural")
            if any(k in e for k in ("HTTP", "redirect", "hop")):
                source_types.add("http")
            if any(k in e for k in ("SSL", "ssl", "HTTPS", "certificate")):
                source_types.add("ssl")
            if any(k in e for k in ("title", "password", "obfuscated", "JavaScript")):
                source_types.add("content")
            if "URLhaus" in e or "urlhaus" in e.lower() or "confirmed in" in e:
                source_types.add("threat_feed")

        n_sources = len(source_types)
        threat_feed_hit = "threat_feed" in source_types

        if threat_feed_hit or risk_points >= 5:
            disposition = "DANGEROUS"
            confidence  = "CONFIRMED" if threat_feed_hit else "HIGH"
        elif risk_points >= 3:
            disposition = "SUSPICIOUS"
            confidence  = "HIGH" if n_sources >= 3 else "MEDIUM" if n_sources >= 2 else "LOW"
        elif risk_points >= 1:
            disposition = "CAUTION"
            confidence  = "MEDIUM" if n_sources >= 2 else "LOW"
        else:
            disposition = "CLEAN"
            confidence  = "HIGH" if n_sources >= 3 else "MEDIUM" if n_sources >= 2 else "LOW"

        return ExtractedLink(
            url=url,
            domain=domain,
            text=text,
            disposition=disposition,
            confidence=confidence,
            evidence=evidence,
            http_status=http_status,
            has_ssl=has_ssl,
            redirects=redirects,
            risk_flags=evidence,   # alias so JS risk_flags key still works
            risk_score=min(risk_points * 15, 100),
        )

    # ------------------------------------------------------------------
    # Brand impersonation
    # ------------------------------------------------------------------

    def _check_brand_impersonation(self, domain: str) -> Optional[str]:
        # shortcut: only common two-part endings are known, use the Public Suffix List if more are needed
        labels = domain.lower().split(".")
        two_part = len(labels) > 2 and len(labels[-1]) == 2 and labels[-2] in _SECOND_LEVEL
        *subdomains, bare = labels[:-2 if two_part else -1] or labels
        if bare in KNOWN_BRANDS or ".".join(labels[-2:]) in _BRAND_SUBDOMAIN_OK:
            return None
        # Someone else's domain with a brand in front: paypal.evil-site.com
        for label in subdomains:
            label = label.translate(_LOOKALIKES)
            if len(label) >= 5 and label in KNOWN_BRANDS:   # "x" or "ups" can be anyone's subdomain
                return label
        plain = bare.translate(_LOOKALIKES)
        for brand in KNOWN_BRANDS:
            if plain == brand:
                return brand
            # Short brands ("glo", "ups") are one or two edits from ordinary words.
            if len(brand) >= 5 and (
                levenshtein(plain, brand) <= 1 or sorted(plain) == sorted(brand)
            ):
                return brand
        return None

    # ------------------------------------------------------------------
    # Scoring helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _score_to_level(score: int) -> str:
        if score >= 70: return "CRITICAL"
        if score >= 45: return "HIGH"
        if score >= 20: return "MEDIUM"
        return "LOW"

    @staticmethod
    def _verdict(score: int, confirmed_threat: bool) -> str:
        if confirmed_threat:
            return "CONFIRMED THREAT — present in active threat intelligence feed."
        if score >= 70:
            return "LIKELY MALICIOUS — multiple high-risk indicators detected."
        if score >= 45:
            return "SUSPICIOUS — manual review strongly recommended."
        if score >= 20:
            return "LOW RISK — minor indicators present."
        return "CLEAN — no significant threat indicators detected."
