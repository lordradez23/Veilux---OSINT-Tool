"""
VEILUX-NG Pytest Configuration & Shared Fixtures
"""

import sys
from pathlib import Path
from unittest.mock import MagicMock
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


@pytest.fixture
def sample_phone():
    return "08031234567"

@pytest.fixture
def sample_username():
    return "torvalds"

@pytest.fixture
def sample_ip():
    return "8.8.8.8"

@pytest.fixture
def sample_url():
    return "https://www.example.com/path?q=1"

@pytest.fixture
def phishing_url():
    return "http://paypa1.com/login"


@pytest.fixture(autouse=True)
def _offline(monkeypatch):
    """Keep tests off the network; a test that needs a response patches its own."""
    for module in ("phone_analysis", "ip_intelligence", "social_discovery",
                   "url_intelligence", "google_dorking"):
        monkeypatch.setattr(f"veilux_ng.features.{module}.safe_request", lambda *a, **k: None)
    monkeypatch.setattr("veilux_ng.features.url_intelligence.resolve_public", lambda host: [])
    monkeypatch.setattr("veilux_ng.features.google_dorking.time", MagicMock())
