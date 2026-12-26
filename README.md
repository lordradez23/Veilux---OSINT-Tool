# VEILUX-NG — Integrated OSINT Framework

[![Python](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue?style=flat-square)](https://github.com/lordradez23/Veilux---OSINT-Tool)
[![License](https://img.shields.io/github/license/lordradez23/Veilux---OSINT-Tool?style=flat-square)](LICENSE)

**Version 3.1.0 | By Lordradeez.exe | NDPA 2023 Compliant**

```
██╗   ██╗███████╗██╗██╗     ██╗   ██╗██╗  ██╗     /\___/\
██║   ██║██╔════╝██║██║     ██║   ██║╚██╗██╔╝    (@ @)
██║   ██║█████╗  ██║██║     ██║   ██║ ╚███╔╝      )===(
╚██╗ ██╔╝██╔══╝  ██║██║     ██║   ██║ ██╔██╗     /|   |\
 ╚████╔╝ ███████╗██║███████╗╚██████╔╝██╔╝ ██╗   / | | | \
  ╚═══╝  ╚══════╝╚═╝╚══════╝ ╚═════╝ ╚═╝  ╚═╝  *  * *  *
```

> Modular, legally compliant OSINT reconnaissance across five intelligence domains — now with a full cyberpunk web UI.

---

## Modules

| # | Module | Input | Description |
|---|--------|-------|-------------|
| 1 | Phone Intelligence | Nigerian phone number | Operator from NCC's Mobile Number Allocation Table; area for landlines (phonenumbers library) |
| 2 | IP Intelligence | IPv4 or IPv6 address | Geolocation, ISP, ASN, proxy/VPN/Tor detection |
| 3 | Social Discovery | Username | Public profile search across 21 platforms, with the names shown on them |
| 4 | URL Intelligence | URL | Full live web scan — SSL, WHOIS, redirect chain, page content, threat feeds, link probing |
| 5 | Google Dorking | Any identifier | Targeted Google dork queries via SerpAPI or HTML scrape fallback |

---

## Web UI

A full browser-based interface is included in `web/`. Run it with:

```powershell
python web/app.py
```

Then open `http://localhost:5000` in your browser.

Features:
- Cyberpunk aesthetic — black background, green/purple/cyan palette, JetBrains Mono, matrix rain, ambient orbs
- Live execution terminal streamed via SSE (Server-Sent Events)
- ABORT button — stops the scan mid-execution and clears the terminal
- Module pills: AUTO / PHONE / IP INTEL / SOCIAL / URL INTEL / GOOGLE DORK / COMPLIANCE
- URL Intelligence card: redirect chain, extracted link table with disposition + confidence badges
- Google Dork card: results grouped by query with title, URL, and snippet
- NDPA 2023 compliance panel

---

## Installation

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Optional: configure API keys
copy config\.env.example config\.env
```

---

## Quick Start

```python
from veilux_ng import VeiluxEngine

engine = VeiluxEngine()

# Auto-detect input type — runs primary module + Google Dorking
report = engine.investigate("08031234567")
print(report.results["phone_analysis"].carrier_name)

# Explicit module
report = engine.investigate("8.8.8.8", feature="ip_intelligence")
print(report.results["ip_intelligence"].country)

# URL intelligence — full live web scan
report = engine.investigate("https://paypa1.com/login", feature="url_intelligence")
print(report.results["url_intelligence"].risk_level)   # LOW / MEDIUM / HIGH / CRITICAL
print(report.results["url_intelligence"].verdict)

# Google Dorking
report = engine.investigate("08031234567", feature="google_dorking")
print(report.results["google_dorking"].total_results)
```

---

## CLI Usage

```powershell
# Interactive menu
python main.py

# Single target (auto-detect)
python main.py 08031234567

# Explicit module
python main.py 8.8.8.8 --feature ip_intelligence

# Google Dorking
python main.py johndoe --feature google_dorking

# Save report
python main.py https://example.com --feature url_intelligence --output report.json

# Batch mode
python main.py --batch targets.txt --output reports/
```

---

## URL Intelligence — What It Scans

The URL Intelligence module performs a full live web scan, not just structural analysis:

- Parallel SSL certificate check, WHOIS domain age lookup, and HTTP fetch
- Full redirect chain tracing with per-hop status codes
- Page content analysis: login forms, password fields, hidden iframes, obfuscated JavaScript
- External link extraction — up to 30 links probed concurrently via `ThreadPoolExecutor`
- Per-link disposition badge: CLEAN / CAUTION / SUSPICIOUS / DANGEROUS
- Per-link confidence level: LOW / MEDIUM / HIGH / CONFIRMED — derived from how many independent evidence source types fired (structural, http, ssl, content, threat_feed)
- Threat feed cross-reference: OpenPhish, URLhaus, Google Safe Browsing, URLScan

---

## Google Dorking — How It Works

Runs 4 targeted dork queries per identifier type:

| Type | Example queries |
|------|----------------|
| phone | `"08031234567"`, `site:truecaller.com`, scam/fraud search |
| ip | `"1.2.3.4"`, `site:shodan.io`, abuse/malware search |
| username | `site:github.com OR twitter.com`, `intitle:"username"` |
| domain | `site:domain.com`, `inurl:login`, `related:domain.com` |
| url | `site:`, `inurl:`, phishing/review search, `cache:` |

Backend priority:
1. **SerpAPI** — clean JSON, no scraping, 100 free searches/month (`SERPAPI_KEY` set)
2. **Google HTML scrape** — BeautifulSoup fallback, no API key required

Google Dorking runs automatically alongside every auto-detect scan.

---

## Project Structure

```
├── config/
│   ├── settings.py        # Environment-based configuration
│   └── .env.example       # API key template
├── docs/
│   ├── API.md             # Full API reference
│   └── LEGAL.md           # NDPA 2023 compliance guide
├── scripts/
│   └── demo.py            # Runs all modules with safe test data
├── tests/
│   ├── integration/
│   │   └── test_engine_workflow.py
│   └── unit/
│       ├── test_utils/
│       │   ├── test_helpers.py
│       │   └── test_validators.py
│       ├── test_phone.py
│       ├── test_ip.py
│       ├── test_social.py
│       └── test_url_intelligence.py
├── web/
│   ├── app.py             # Flask backend — SSE streaming, abort endpoint
│   ├── static/
│   │   ├── app.js         # Frontend logic — scan lifecycle, card renderers
│   │   └── style.css      # Cyberpunk aesthetic
│   └── templates/
│       └── index.html     # Single-page UI
└── veilux_ng/
    ├── cli/
    │   ├── commands.py    # Interactive menu + argparse CLI
    │   └── formatters.py  # Colour terminal output
    ├── core/
    │   ├── engine.py      # VeiluxEngine — central orchestrator (5 modules)
    │   ├── compliance.py  # NDPA 2023 compliance checks
    │   ├── result.py      # ModuleResult shared base dataclass
    │   ├── exceptions.py  # Custom exception hierarchy
    │   ├── reporter.py    # JSON / TXT export
    │   └── logger.py      # Structured logging
    ├── features/
    │   ├── phone_analysis.py
    │   ├── ip_intelligence.py
    │   ├── social_discovery.py
    │   ├── url_intelligence.py
    │   └── google_dorking.py  # NEW — feature 5
    ├── utils/
    │   ├── validators.py  # Input sanitisation
    │   ├── helpers.py     # Shared utilities (levenshtein, safe_request)
    │   └── constants.py   # Nigerian carrier map, KNOWN_BRANDS list
    ├── main.py            # CLI entry point
    └── version.py         # Version: 3.1.0
```

---

## Running Tests

```powershell
# All tests
python -m pytest tests/ -v

# Unit tests only
python -m pytest tests/unit/ -v

# Integration tests only
python -m pytest tests/integration/ -v
```

---

## Environment Variables

See `config/.env.example`. All keys are optional — the system degrades gracefully without them.

| Variable | Module | Purpose |
|---|---|---|
| `SERPAPI_KEY` | Google Dorking | SerpAPI backend — 100 free searches/month. Falls back to HTML scrape without this. |
| `URLHAUS_AUTH_KEY` | URL Intelligence | URLhaus malware feed — free key from https://auth.abuse.ch. Reported as "not checked" without it. |
| `GOOGLE_SAFE_BROWSING_KEY` | URL Intelligence | Google Safe Browsing: enable "Safe Browsing API" in [Google Cloud](https://console.cloud.google.com) and create a key. Free, non-commercial use only. Scanned URLs and page links are sent to Google. Its list can miss sites or contain errors ([advisory](https://developers.google.com/safe-browsing/v4/advisory)). |
| `IPINFO_TOKEN` | IP Intelligence | Geolocation, company, ASN, privacy |
| `IPREGISTRY_API_KEY` | IP Intelligence | Threat levels, carrier data |
| `MAXMIND_ACCOUNT_ID` / `MAXMIND_LICENSE_KEY` | IP Intelligence | GeoIP2 Insights |
| `SPUR_API_TOKEN` | IP Intelligence | VPN/proxy/residential proxy context |
| `VERIPHONE_API_KEY` | Phone Intelligence | Line type, carrier, validity enrichment |

---

## Legal

All modules operate exclusively on **publicly available data** under NDPA 2023 Section 31.
No personal data is stored. See [LEGAL.md](docs/LEGAL.md).

---

## Changelog

### v3.1.0
- Added Google Dorking module (feature 5) — SerpAPI + HTML scrape fallback
- Rewrote URL Intelligence with full live web scanning, redirect chain tracing, concurrent link probing, and confidence-based disposition badges
- Added web UI — Flask SSE backend, cyberpunk frontend, ABORT button
- Added `SERPAPI_KEY` to config and `beautifulsoup4` to dependencies

### v3.0.0
- `phishing_detector` renamed to `url_intelligence`
- `domain_analysis`, `image_analysis`, `url_shortener` modules removed
- Tests consolidated from `veilux_ng/tests/` into `tests/`
- `Pillow` and `dnspython` removed from dependencies

---

*Powered by Lordradeez.exe*
