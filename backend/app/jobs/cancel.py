"""Cooperative cancellation flag shared by the worker, the pipeline and run_hardened."""

import threading

SHUTDOWN = "shutdown"  # reason: the server is stopping, the user did not cancel


class ScanCancelled(Exception):
    """Raised inside run_scan (and by hooks) when the CancelToken is set."""


class CancelToken:
    """Thread-safe, set-once flag. Set by the API thread, read by the scan thread."""

    def __init__(self) -> None:
        self._event = threading.Event()
        self._lock = threading.Lock()
        self._reason: str | None = None

    def set(self, reason: str | None = None) -> None:
        with self._lock:
            if not self._event.is_set():
                self._reason = reason  # the first caller wins
            self._event.set()

    @property
    def reason(self) -> str | None:
        return self._reason

    def is_set(self) -> bool:
        return self._event.is_set()

    def wait(self, timeout: float | None = None) -> bool:
        return self._event.wait(timeout)
