# VEILUX-NG API Reference
> Developer reference for the five intelligence modules.

---

## VeiluxEngine

### `investigate(identifier, feature=None) → InvestigationReport`

| Parameter | Type | Description |
|-----------|------|-------------|
| `identifier` | `str` | Phone number, IP address, URL, or username |
| `feature` | `str \| None` | Force a specific module (see keys below) |

**Feature keys:** `phone_analysis`, `ip_intelligence`, `social_discovery`, `url_intelligence`

**Auto-detection priority:**
1. Nigerian phone number → `phone_analysis`
2. IPv4 / IPv6 address → `ip_intelligence`
3. `http://` or `https://` URL → `url_intelligence`
4. Domain name → `url_intelligence`
5. Anything else → `social_discovery`

**Returns:** `InvestigationReport`
```python
@dataclass
class InvestigationReport:
    identifier: str
    detected_type: str
    timestamp: str              # ISO 8601 UTC
    results: dict[str, Any]    # keyed by module name
    compliance: dict[str, Any] # legal basis per module
    errors: dict[str, str]     # module-level errors
```

### `compliance_report() → list[ComplianceResult]`
Returns NDPA 2023 compliance status for all five modules.

---

## ModuleResult (shared base)

All five result dataclasses inherit from `ModuleResult`:

```python
@dataclass
class ModuleResult:
    module: str          # module name
    input_value: str     # original input
    timestamp: str       # ISO 8601 UTC
    warnings: list[str]
    data_sources: list[str]
```

---

## Phone Intelligence

### `PhoneAnalysis.analyze(phone_number) → PhoneReport`

**PhoneReport fields:**

| Field | Type | Description |
|-------|------|-------------|
| `normalized` | `str` | E.164 format (+2348031234567) |
| `is_valid` | `bool` | Whether the number is valid |
| `network_type` | `str` | Mobile, Landline or Special service |
| `carrier_name` | `str \| None` | Operator the number block was allocated to, or `Not allocated` |
| `carrier_source` | `str` | NCC allocation table, or phonenumbers library for newer ranges |
| `local_format`, `international_format` | `str` | Number as normally written |
| `owner_note` | `str` | Why the subscriber's name is not looked up |
| `country` | `str \| None` | Country name |
| `region` | `str \| None` | Landline area; always `None` for mobile numbers |
| `region_note` | `str` | How the region was found, or why there is none |
| `prefix` | `str \| None` | 4-digit NCC prefix |
| `timezones` | `list \| None` | IANA timezone(s) |

---

## IP Intelligence

### `IPIntelligence.analyze(ip) → IPReport`

**IPReport fields:**

| Field | Type | Description |
|-------|------|-------------|
| `ip` | `str` | Input IP address |
| `is_valid` | `bool` | Whether the IP is valid |
| `is_private` | `bool` | Private/loopback/reserved range |
| `country` | `str \| None` | Country name |
| `region` | `str \| None` | Region/state |
| `city` | `str \| None` | City |
| `isp` | `str \| None` | Internet Service Provider |
| `asn` | `str \| None` | Autonomous System Number |
| `is_vpn` | `bool` | VPN detected |
| `is_proxy` | `bool` | Proxy detected |
| `is_tor` | `bool` | Tor exit node |
| `is_hosting` | `bool` | Datacenter/cloud infrastructure |
| `is_mobile` | `bool` | Mobile network connection |
| `open_ports` | `list[int] \| None` | Ports in Shodan InternetDB; `None` if not checked |
| `host_names` | `list[str]` | Host names in Shodan InternetDB |
| `known_vulns` | `list[str]` | CVEs matched by software version, not confirmed |
| `risk_score` | `int` | 0–100 composite risk score |
| `risk_flags` | `list[str]` | Risk indicators |
| `maps_url` | `str \| None` | Google Maps link |

**Provider priority:** IPinfo → Ipregistry → MaxMind → Spur → ip-api.com → ipwho.is

---

## Social Discovery

### `SocialDiscovery.discover(username) → SocialDiscoveryReport`

**SocialDiscoveryReport fields:**

| Field | Type | Description |
|-------|------|-------------|
| `username` | `str` | Input username |
| `found` | `list[ProfileResult]` | Confirmed public profiles |
| `not_found` | `list[ProfileResult]` | Platforms where profile was absent |
| `errors` | `list[ProfileResult]` | Platforms that gave no response |
| `unverified` | `list[ProfileResult]` | Platforms that answered without revealing whether the profile exists |
| `names` | `list[dict]` | Names shown on found profiles, each with its `platforms` |
| `total_found` | `int` | Count of confirmed profiles |

**Platforms checked (21):** GitHub, Twitter/X, Instagram, TikTok, Reddit, YouTube, LinkedIn, Pinterest, Snapchat, Nairaland, Twitch, Medium, Dev.to, Keybase, HackerNews, GitLab, Docker Hub, Mastodon, Bluesky, Lichess, Telegram

---

## URL Intelligence

### `URLIntelligence.analyze(url) → URLIntelligenceReport`

**URLIntelligenceReport fields:**

| Field | Type | Description |
|-------|------|-------------|
| `url` | `str` | Input URL |
| `domain` | `str` | Extracted domain |
| `risk_score` | `int` | 0–100 heuristic score |
| `risk_level` | `str` | LOW / MEDIUM / HIGH / CRITICAL |
| `flags` | `list[str]` | Specific indicators triggered |
| `domain_age_days` | `int \| None` | Days since domain registration |
| `ssl_valid` | `bool \| None` | SSL certificate validity |
| `impersonated_brand` | `str \| None` | Brand the domain imitates, by look-alike spelling or as a subdomain |
| `threat_intel_hit` | `bool \| None` | Found in OpenPhish feed; `None` = not checked |
| `urlhaus_hit` | `bool \| None` | Found in URLhaus feed; `None` = not checked (needs `URLHAUS_AUTH_KEY`) |
| `safe_browsing_hit` | `bool \| None` | Listed by Google Safe Browsing; `None` = not checked (needs `GOOGLE_SAFE_BROWSING_KEY`) |
| `safe_browsing_threat` | `str \| None` | Suspected threat, such as `phishing` or `malware` |
| `warnings` | `list[str]` | Checks that could not be run |
| `verdict` | `str` | Human-readable summary |

**Note:** Risk scores are heuristic indicators. Only `threat_intel_hit=True` or `urlhaus_hit=True` constitutes a confirmed threat feed match. All other findings require human review.
