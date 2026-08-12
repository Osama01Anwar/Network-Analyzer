"""
Timing primitives for measurement and rate limiting.

Everything here uses :func:`time.monotonic` or :func:`time.perf_counter`
rather than :func:`time.time`. Wall-clock time can jump backwards when
NTP corrects the system clock, which would produce negative durations and
break the interval logic that drives the monitor and listeners.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from types import TracebackType


class Timer:
    """
    Measures elapsed time, usable as a context manager or explicitly.

    Examples:
        >>> with Timer() as timer:
        ...     pass
        >>> timer.elapsed >= 0
        True
    """

    def __init__(self, name: str = "timer") -> None:
        self.name = name
        self._started: float | None = None
        self._stopped: float | None = None

    def start(self) -> Timer:
        """Start, or restart, the timer."""
        self._started = time.perf_counter()
        self._stopped = None

        return self

    def stop(self) -> float:
        """
        Stop the timer and return the elapsed seconds.

        Raises:
            RuntimeError: If the timer was never started.
        """
        if self._started is None:
            raise RuntimeError("Timer.stop() called before start()")

        self._stopped = time.perf_counter()

        return self._stopped - self._started

    @property
    def elapsed(self) -> float:
        """
        Seconds elapsed: since start if running, or the total if stopped.

        Returns ``0.0`` if the timer was never started.
        """
        if self._started is None:
            return 0.0

        end = self._stopped if self._stopped is not None else time.perf_counter()

        return end - self._started

    @property
    def elapsed_ms(self) -> float:
        """Elapsed time in milliseconds, rounded to three decimals."""
        return round(self.elapsed * 1000, 3)

    @property
    def running(self) -> bool:
        """Whether the timer is started and not yet stopped."""
        return self._started is not None and self._stopped is None

    def __enter__(self) -> Timer:
        return self.start()

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.stop()

    def __repr__(self) -> str:
        return f"Timer(name={self.name!r}, elapsed={self.elapsed:.3f}s)"


@contextmanager
def measure(callback: Callable[[float], None]) -> Iterator[Timer]:
    """
    Time a block and hand the duration to ``callback``.

    The callback runs even if the block raises, so a failed operation is
    still measured.
    """
    timer = Timer().start()

    try:
        yield timer
    finally:
        callback(timer.stop())


@dataclass(slots=True)
class Interval:
    """
    Tracks whether a fixed interval has elapsed.

    Used by the listeners to decide when to poll, without each of them
    needing its own thread or sleep loop.
    """

    seconds: float
    _last: float = field(default_factory=time.monotonic)

    def due(self) -> bool:
        """Whether the interval has elapsed since the last :meth:`reset`."""
        return (time.monotonic() - self._last) >= self.seconds

    def consume(self) -> bool:
        """
        Return whether the interval elapsed, resetting it if so.

        The check and reset are a single step, so two callers cannot both
        observe the same elapsed interval as due.
        """
        now = time.monotonic()

        if (now - self._last) >= self.seconds:
            self._last = now
            return True

        return False

    def reset(self) -> None:
        """Restart the interval from now."""
        self._last = time.monotonic()

    @property
    def remaining(self) -> float:
        """Seconds until the interval next comes due; never negative."""
        return max(0.0, self.seconds - (time.monotonic() - self._last))


class RateLimiter:
    """
    Allows at most ``limit`` events per ``period`` seconds.

    Used for alert cooldowns, so that a flapping adapter cannot emit
    hundreds of identical notifications. Thread-safe.
    """

    def __init__(self, limit: int = 1, period: float = 60.0) -> None:
        if limit < 1:
            raise ValueError("limit must be at least 1")

        self.limit = limit
        self.period = period

        self._events: list[float] = []
        self._lock = threading.Lock()

    def allow(self) -> bool:
        """
        Whether an event is permitted now, recording it if so.

        Returns:
            ``True`` if within the limit, ``False`` if rate limited.
        """
        now = time.monotonic()

        with self._lock:
            cutoff = now - self.period
            self._events = [stamp for stamp in self._events if stamp > cutoff]

            if len(self._events) >= self.limit:
                return False

            self._events.append(now)

            return True

    def reset(self) -> None:
        """Forget all recorded events."""
        with self._lock:
            self._events.clear()

    @property
    def remaining(self) -> int:
        """How many further events are permitted in the current window."""
        now = time.monotonic()

        with self._lock:
            cutoff = now - self.period
            active = [stamp for stamp in self._events if stamp > cutoff]

            return max(0, self.limit - len(active))


class Stopwatch:
    """
    An accumulating timer that can be paused and resumed.

    Useful for measuring total time spent in an activity that is
    interrupted, such as a scan that pauses between batches.
    """

    def __init__(self) -> None:
        self._total = 0.0
        self._started: float | None = None

    def start(self) -> None:
        """Begin or resume accumulating."""
        if self._started is None:
            self._started = time.perf_counter()

    def pause(self) -> None:
        """Stop accumulating, keeping the total so far."""
        if self._started is not None:
            self._total += time.perf_counter() - self._started
            self._started = None

    def reset(self) -> None:
        """Clear the accumulated total and stop."""
        self._total = 0.0
        self._started = None

    @property
    def total(self) -> float:
        """Total accumulated seconds, including any running segment."""
        running = 0.0 if self._started is None else time.perf_counter() - self._started

        return self._total + running

    def __repr__(self) -> str:
        return f"Stopwatch(total={self.total:.3f}s)"
