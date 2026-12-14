"""Bounded concurrency, rate limiting, and cooperative cancellation controls."""

from __future__ import annotations

import contextlib
import signal
import threading
import time
from concurrent.futures import Future, ThreadPoolExecutor
from typing import Callable, Iterator, TypeVar

from reconflow.core.exceptions import StopConditionError, ValidationError

T = TypeVar("T")


class CancellationToken:
    """Cooperative cancellation signal for graceful task shutdown."""

    def __init__(self) -> None:
        self._event = threading.Event()
        self._reason: str | None = None
        self._lock = threading.Lock()

    def cancel(self, reason: str = "Execution cancelled by user") -> None:
        """Signal cancellation with an explanatory reason."""
        with self._lock:
            if self._reason is None:
                self._reason = reason
            self._event.set()

    @property
    def is_cancelled(self) -> bool:
        """Return True if cancellation has been requested."""
        return self._event.is_set()

    @property
    def reason(self) -> str | None:
        """Return the cancellation reason if cancelled."""
        with self._lock:
            return self._reason

    def raise_if_cancelled(self) -> None:
        """Raise StopConditionError if cancellation is active."""
        if self.is_cancelled:
            raise StopConditionError(self.reason or "Execution cancelled")


class RateLimiter:
    """Thread-safe minimum-interval rate limiter."""

    def __init__(self, max_requests_per_second: float) -> None:
        if max_requests_per_second <= 0:
            raise ValidationError("max_requests_per_second must be greater than 0.")
        self._min_interval = 1.0 / max_requests_per_second
        self._lock = threading.Lock()
        self._next_allowed = 0.0

    def acquire(self, cancellation: CancellationToken | None = None) -> None:
        """Block until the next request slot is permitted under the rate limit."""
        while True:
            if cancellation is not None:
                cancellation.raise_if_cancelled()
            with self._lock:
                now = time.monotonic()
                if now >= self._next_allowed:
                    self._next_allowed = now + self._min_interval
                    return
                wait_time = self._next_allowed - now
            time.sleep(min(wait_time, 0.1))


class TaskManager:
    """Manages bounded thread-pool execution with cancellation support."""

    def __init__(self, max_workers: int = 5) -> None:
        if max_workers <= 0 or max_workers > 64:
            raise ValidationError("max_workers must be between 1 and 64.")
        self._max_workers = max_workers
        self.cancellation = CancellationToken()

    def run_bounded(self, fn: Callable[..., T], items: list[object]) -> list[Future[T]]:
        """Submit items to a bounded ThreadPoolExecutor and return their futures."""
        futures: list[Future[T]] = []
        with ThreadPoolExecutor(max_workers=self._max_workers, thread_name_prefix="reconflow") as pool:
            for item in items:
                self.cancellation.raise_if_cancelled()
                futures.append(pool.submit(fn, item))
        return futures


@contextlib.contextmanager
def install_signal_handlers(cancellation: CancellationToken) -> Iterator[None]:
    """Temporarily hook SIGINT/SIGTERM to trigger cooperative CancellationToken shutdown."""
    if threading.current_thread() is not threading.main_thread():
        yield
        return

    prev_sigint = signal.getsignal(signal.SIGINT)
    prev_sigterm = signal.getsignal(signal.SIGTERM)

    def _handler(signum: int, _frame: object) -> None:
        sig_name = signal.Signals(signum).name
        cancellation.cancel(f"Interrupted by signal {sig_name}")
        if signum == signal.SIGINT:
            raise KeyboardInterrupt(f"ReconFlow interrupted by {sig_name}")

    signal.signal(signal.SIGINT, _handler)
    signal.signal(signal.SIGTERM, _handler)
    try:
        yield
    finally:
        signal.signal(signal.SIGINT, prev_sigint)
        signal.signal(signal.SIGTERM, prev_sigterm)

