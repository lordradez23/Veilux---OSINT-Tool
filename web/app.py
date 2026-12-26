"""
VEILUX-NG Web Interface
Flask backend — wraps VeiluxEngine directly.
"""

import sys
import os
import json
import queue
import threading
import logging
import dataclasses

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from flask import Flask, render_template, request, jsonify, Response, stream_with_context
from veilux_ng import __version__
from veilux_ng.core.engine import VeiluxEngine
from veilux_ng.core.scan import ScanAborted, current_scan

app = Flask(__name__)
engine = VeiluxEngine()

# Running scans: scan_id -> (output queue, abort flag)
_scans: dict[str, tuple[queue.Queue, threading.Event]] = {}
_scans_lock = threading.Lock()


# ---------------------------------------------------------------------------
# Log handler — pushes veilux log records into the scan queue
# ---------------------------------------------------------------------------

class _QueueHandler(logging.Handler):
    def __init__(self, q: queue.Queue, abort: threading.Event):
        super().__init__()
        self.q = q
        # Every running scan has a handler on the same logger: keep only our own records.
        self.addFilter(lambda _record: current_scan.get() is abort)

    def emit(self, record):
        try:
            self.q.put_nowait({"type": "log", "msg": self.format(record)})
        except queue.Full:
            pass


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    return render_template("index.html", version=__version__)


@app.route("/api/investigate", methods=["POST"])
def investigate():
    body       = request.get_json()   # JSON content type only: other sites cannot send it here
    identifier = (body.get("identifier") or "").strip()
    feature    = (body.get("feature") or "auto").strip() or "auto"
    scan_id    = (body.get("scan_id") or "").strip()

    if not identifier:
        return jsonify({"error": "No identifier provided."}), 400
    if not scan_id:
        return jsonify({"error": "No scan_id provided."}), 400

    # Create the queue NOW — before the thread starts — so the SSE
    # generator always finds it, eliminating the race condition.
    q: queue.Queue = queue.Queue(maxsize=256)
    abort = threading.Event()
    with _scans_lock:
        _scans[scan_id] = (q, abort)

    def _run():
        current_scan.set(abort)
        root_logger = logging.getLogger("veilux")
        handler = _QueueHandler(q, abort)
        handler.setFormatter(logging.Formatter("[%(name)s] %(message)s"))
        root_logger.addHandler(handler)
        try:
            report = engine.investigate(
                identifier,
                feature=None if feature == "auto" else feature,
            )
            if not abort.is_set():
                q.put({"type": "done", "result": report.to_dict()})
        except ScanAborted:
            pass
        except Exception as exc:
            q.put({"type": "error", "msg": str(exc)})
        finally:
            root_logger.removeHandler(handler)

    threading.Thread(target=_run, daemon=True).start()

    # Return immediately — result is delivered via SSE only.
    return jsonify({"status": "started", "scan_id": scan_id}), 202


@app.route("/api/investigate/<scan_id>", methods=["DELETE"])
def abort_scan(scan_id):
    with _scans_lock:
        q, abort = _scans.pop(scan_id, (None, None))
    if q:
        abort.set()
        try:
            q.put_nowait({"type": "error", "msg": "Scan aborted."})
        except queue.Full:
            pass
    return "", 204


@app.route("/api/logs/<scan_id>")
def log_stream(scan_id):
    """SSE — streams log lines and the final result for a running scan."""

    def generate():
        # Wait up to 5 s for the queue to be registered (handles any
        # edge-case where SSE connects before the POST completes).
        q = None
        for _ in range(50):
            with _scans_lock:
                q, abort = _scans.get(scan_id, (None, None))
            if q is not None:
                break
            import time; time.sleep(0.1)

        if q is None:
            yield f"data: {json.dumps({'type': 'error', 'msg': 'Scan not found.'})}\n\n"
            return

        try:
            while True:
                try:
                    item = q.get(timeout=60)
                except queue.Empty:
                    yield "data: {\"type\":\"heartbeat\"}\n\n"
                    continue

                yield f"data: {json.dumps(item)}\n\n"

                if item.get("type") in ("done", "error"):
                    break
        finally:
            abort.set()   # the page was closed: stop scanning for nobody
            with _scans_lock:
                _scans.pop(scan_id, None)

    return Response(
        stream_with_context(generate()),
        mimetype="text/event-stream",
        headers={
            "Cache-Control":    "no-cache",
            "X-Accel-Buffering": "no",
            "Connection":       "keep-alive",
        },
    )


@app.route("/api/compliance")
def compliance():
    results = engine.compliance_report()
    return jsonify([dataclasses.asdict(r) for r in results])


if __name__ == "__main__":
    # use_reloader=False removes the stat-watcher second process that was
    # doubling startup time and adding per-request overhead.
    app.run(debug=False, port=5000, threaded=True, use_reloader=False)
