"""
VEILUX-NG Scan Context
Identifies which scan the current code belongs to, so one scan can be aborted
and have its logs separated from others running at the same time.
"""

import threading
from concurrent.futures import ThreadPoolExecutor
from contextvars import ContextVar, copy_context
from typing import Optional

# Abort flag of the scan being run; None outside the web UI.
current_scan: ContextVar[Optional[threading.Event]] = ContextVar("current_scan", default=None)


class ScanAborted(BaseException):
    """BaseException so the modules' `except Exception` fallbacks cannot swallow it."""


def check_aborted() -> None:
    scan = current_scan.get()
    if scan is not None and scan.is_set():
        raise ScanAborted()


class ScanPool(ThreadPoolExecutor):
    """Thread pool whose workers keep the submitting scan's context."""

    def submit(self, fn, /, *args, **kwargs):
        return super().submit(copy_context().run, fn, *args, **kwargs)
