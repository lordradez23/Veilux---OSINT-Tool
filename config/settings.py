"""
VEILUX-NG Root Configuration
Loads from environment / .env file.
"""

import os
from pathlib import Path
from dotenv import load_dotenv

load_dotenv(Path(__file__).parent.parent / ".env")
load_dotenv(Path(__file__).parent / ".env")   # where the README says to put it

BASE_DIR = Path(__file__).resolve().parent.parent


class Settings:
    BASE_DIR: Path = BASE_DIR
    LOGS_DIR: Path = BASE_DIR / "logs"

    # IP Intelligence — optional premium providers
    @property
    def IPINFO_TOKEN(self) -> str:        return os.getenv("IPINFO_TOKEN", "")
    @property
    def IPREGISTRY_API_KEY(self) -> str:  return os.getenv("IPREGISTRY_API_KEY", "")
    @property
    def MAXMIND_ACCOUNT_ID(self) -> str:  return os.getenv("MAXMIND_ACCOUNT_ID", "")
    @property
    def MAXMIND_LICENSE_KEY(self) -> str: return os.getenv("MAXMIND_LICENSE_KEY", "")
    @property
    def SPUR_API_TOKEN(self) -> str:      return os.getenv("SPUR_API_TOKEN", "")

    # Phone Intelligence — optional
    @property
    def VERIPHONE_API_KEY(self) -> str:   return os.getenv("VERIPHONE_API_KEY", "")

    # URL Intelligence — optional (abuse.ch)
    @property
    def URLHAUS_AUTH_KEY(self) -> str:    return os.getenv("URLHAUS_AUTH_KEY", "")

    # URL Intelligence — optional (Google Safe Browsing)
    @property
    def GOOGLE_SAFE_BROWSING_KEY(self) -> str: return os.getenv("GOOGLE_SAFE_BROWSING_KEY", "")

    # Google Dorking — optional (SerpAPI)
    @property
    def SERPAPI_KEY(self) -> str:         return os.getenv("SERPAPI_KEY", "")

    # Logging
    @property
    def LOG_LEVEL(self) -> str:           return os.getenv("LOG_LEVEL") or "INFO"

    # Request settings
    @property
    def MAX_RETRIES(self) -> int:         return int(os.getenv("MAX_RETRIES") or 2)
    @property
    def CACHE_TTL(self) -> int:           return int(os.getenv("CACHE_TTL") or 3600)


settings = Settings()
