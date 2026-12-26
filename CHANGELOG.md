# Changelog

## [Unreleased]

### Added
- URL Intelligence checks the URL and the page's links with Google Safe Browsing when `GOOGLE_SAFE_BROWSING_KEY` is set

### Changed
- Auto-detect runs the matching module and Google Dorking at the same time
- `LOG_LEVEL`, `MAX_RETRIES` and `CACHE_TTL` now take effect; `REQUEST_TIMEOUT` was never used and is gone
- The OpenPhish feed is downloaded again after `CACHE_TTL` seconds instead of once per run
- Closing the web page stops its scan
- URL Intelligence flags brand names used as subdomains of other sites, such as `paypal.evil-site.com`

### Fixed
- Batch mode writes into the `--output` folder, with one numbered file per target (`8.8.8.8` and `8.8.8.9` used to overwrite each other)
- URL Intelligence analyses pages that answer 4xx or 5xx instead of saying they did not load
- The certificate check uses the full host name, so sites served only on `www.` are not marked as having no SSL
- `beautifulsoup4` is installed with the package, so page analysis is no longer silently skipped

### Security
- The web interface only accepts scan requests sent as JSON, so other websites cannot start scans

## [3.1.0] — 2026

### Changed
- New web interface: results lead with the main findings, and the terminal stays beside them
- Operators come from NCC's Mobile Number Allocation Table, including withdrawn blocks
- Social Discovery covers 21 platforms, uses official APIs where they exist, and lists the names shown on profiles
- IP Intelligence shows open ports, host names and known CVEs from Shodan InternetDB
- URL Intelligence shows server IPs and missing security headers, and checks links faster
- Google Dorking gives every search as a link, for when Google blocks automated searches

### Fixed
- Removed the scam report count: the service rejects requests without a key, which was shown as 0 reports
- "Login form" now means a form with a password field
- Live page scanning, bare domains and `www.` handling in URL Intelligence
- Social Discovery no longer reports a profile unless the page names the user; the rest are listed as `unverified`
- URLhaus and OpenPhish report "not checked" instead of "clean" when the feed is unavailable; URLhaus now uses `URLHAUS_AUTH_KEY`
- URLScan verdict is read from the full scan result
- Google Dorking reports blocked searches instead of "no results"
- Phone Intelligence no longer shows a state for mobile numbers: the mapping had no real source
- Landline areas come from the `phonenumbers` library (most of the old table was wrong); current `02…` landline numbers are accepted
- Fewer false typosquatting matches on short brand names
- Aborting a web scan stops it, and concurrent scans no longer share logs

### Security
- Logs no longer contain API keys, URLs or anything that was searched for
- URL Intelligence refuses internal (non-public) addresses, including through redirects and page links

## [3.0.0] — 2025

### Added
- `ip_intelligence` wired into `VeiluxEngine` — auto-detection, dispatch, compliance
- `ModuleResult` shared base dataclass (`core/result.py`) — all four results carry `module`, `input_value`, `timestamp`, `warnings`, `data_sources`
- `InvestigationReport.timestamp` field (ISO 8601 UTC)
- IPv4 and IPv6 detection in `_detect_type()` — IPs no longer misclassified as domains
- `url_intelligence` module (renamed from `phishing_detector`) with `URLIntelligenceReport`
- Explicit feature validation — unsupported feature keys raise `ValueError` with a clear message
- Unified test suite under `tests/` (unit + integration)
- Save-report prompt in interactive CLI menu

### Changed
- Feature key `phishing_detector` → `url_intelligence` (breaking)
- CLI menu restructured: 4 modules + compliance report
- `config/settings.py` trimmed — removed unused keys
- `requirements.txt` / `setup.py` — removed `Pillow`, `dnspython`
- `veilux_ng/version.py` bumped to 3.0.0

### Removed
- `domain_analysis` module and all references (breaking)
- `image_analysis` module and all references (breaking)
- `url_shortener` module and all references (breaking)
- `engine.shorten_url()` method (breaking)
- `veilux_ng/tests/` directory — tests moved to `tests/unit/`
- `veilux_urls.db` committed database file
- `anonymize_ip()`, `parse_user_agent()` removed from helpers (url_shortener-only utilities); `parse_user_agent()` re-added as a general utility
- `validate_mac()` removed from validators (unused)
- `NIGERIAN_STATE_MAP` backwards-compat alias removed from constants
- Unused settings: `DATABASE_PATH`, `URL_SHORTENER_BASE`, `SHODAN_API_KEY`, `ABUSEIPDB_API_KEY`, `DOMSCAN_API_KEY`, `AHREFS_API_KEY`, `APININJAS_API_KEY`

---

## [2.0.0] — 2024
### Added
- Complete rewrite as `veilux_ng` modular package
- 7 features: URL Shortener, Phishing Detector, Social Discovery, Phone Analysis, Domain Analysis, Image Analysis, IP Intelligence
- NDPA 2023 compliance engine
- Structured logging, SQLite URL shortener, CLI, NCC prefix maps

### Removed
- Legacy `modules/` directory, `Veilux.py`, `gui.py`

## [1.0.0] — 2023
- Initial release
