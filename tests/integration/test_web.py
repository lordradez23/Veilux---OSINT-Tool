"""
Integration tests — web scan lifecycle: abort and log separation
"""

import json
import logging
import threading

import pytest
from veilux_ng.core.scan import ScanPool, check_aborted
from veilux_ng.utils.helpers import safe_request
from web import app as web


@pytest.fixture
def client():
    return web.app.test_client()


def _start(client, scan_id):
    resp = client.post("/api/investigate", json={"identifier": scan_id, "scan_id": scan_id})
    assert resp.status_code == 202


def _events(client, scan_id):
    body = client.get(f"/api/logs/{scan_id}").get_data(as_text=True)
    return [json.loads(line[6:]) for line in body.splitlines() if line.startswith("data: ")]


def test_abort_stops_scan_before_its_next_request(client, monkeypatch):
    started, release, stopped, sent = (threading.Event() for _ in range(4))

    def investigate(identifier, feature=None):
        started.set()
        release.wait(5)
        try:
            with ScanPool(max_workers=1) as pool:   # modules make their requests from pools
                pool.submit(safe_request, "https://example.com").result()
        except Exception:
            pytest.fail("abort was swallowed by `except Exception`")
        finally:
            stopped.set()

    monkeypatch.setattr(web.engine, "investigate", investigate)
    monkeypatch.setattr("veilux_ng.utils.helpers.requests.Session", lambda: sent.set())
    _start(client, "abort-me")
    assert started.wait(5)
    assert client.delete("/api/investigate/abort-me").status_code == 204
    release.set()
    assert stopped.wait(5)
    assert not sent.is_set()


def test_concurrent_scans_do_not_share_logs(client, monkeypatch):
    both_running = threading.Barrier(2, timeout=5)

    def investigate(identifier, feature=None):
        both_running.wait()
        with ScanPool(max_workers=1) as pool:
            pool.submit(logging.getLogger("veilux.engine").info, "from %s", identifier).result()
        both_running.wait()
        raise RuntimeError("finished")

    monkeypatch.setattr(web.engine, "investigate", investigate)
    _start(client, "scan-a")
    _start(client, "scan-b")
    for scan_id in ("scan-a", "scan-b"):
        logs = [e["msg"] for e in _events(client, scan_id) if e["type"] == "log"]
        assert logs == [f"[veilux.engine] from {scan_id}"]


def test_page_shows_current_version(client):
    from veilux_ng import __version__
    assert f"v{__version__}" in client.get("/").get_data(as_text=True)


def test_scan_request_must_be_json(client):
    # A form post from another website arrives as text/plain; browsers preflight real JSON.
    resp = client.post("/api/investigate", data='{"identifier": "x", "scan_id": "x"}', content_type="text/plain")
    assert resp.status_code == 415


def test_closing_the_page_stops_the_scan(client, monkeypatch):
    stopped = threading.Event()

    def investigate(identifier, feature=None):
        logging.getLogger("veilux.engine").info("started")
        try:
            while True:
                check_aborted()
                stopped.wait(0.01)
        finally:
            stopped.set()

    monkeypatch.setattr(web.engine, "investigate", investigate)
    _start(client, "closed-page")
    stream = client.get("/api/logs/closed-page")
    next(stream.response)
    stream.close()
    assert stopped.wait(5)
    assert "closed-page" not in web._scans
