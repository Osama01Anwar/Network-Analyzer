"""
Base class for background watchers.

A watcher polls one aspect of the system on an interval, detects when it
changes, and publishes an event. Everything in :mod:`monitoring` derives
from :class:`BaseWatcher`, so the threading, error handling and change
detection are written once.

Design notes
------------
**Polling, not eventing.** Windows can push adapter and Wi-Fi
notifications through WMI event sinks, but those need a COM apartment per
thread and leak subscriptions if the process dies uncleanly. Polling a
cheap accessor every few seconds is less elegant and far more robust,
which is the right trade for a diagnostic tool.

**A failing poll must not kill the thread.** Transient failures are
routine here -- a netsh call during a driver reset, a DNS lookup while
the link is renegotiating. The loop logs and continues, and only reports
a problem after repeated consecutive failures.
"""

from __future__ import annotations

import threading
import time
from abc import ABC, abstractmethod
from collections.abc import Callable
from datetime import datetime
from typing import Any, Generic, TypeVar

from core.event_bus import EventBus, event_bus
from core.logger import Logger
from models.event import Event

logger = Logger.get(__name__)

T = TypeVar("T")

#: Consecutive failed polls before a watcher reports itself unhealthy.
FAILURE_THRESHOLD = 3


class BaseWatcher(ABC, Generic[T]):
    """
    Polls a value on an interval and publishes changes.

    Subclasses implement :meth:`read` and set :attr:`event_name`.
    Override :meth:`changed` when equality is not the right comparison,
    and :meth:`describe` to control the event message.

    Args:
        interval: Seconds between polls.
        bus: Event bus to publish on. Defaults to the shared instance.
        name: Thread name. Defaults to the class name.
    """

    #: Event published when the watched value changes.
    event_name: str = "watcher.changed"

    #: Human-readable label used in log messages.
    label: str = "value"

    def __init__(
        self,
        interval: float = 5.0,
        bus: EventBus | None = None,
        name: str | None = None,
    ) -> None:
        if interval <= 0:
            raise ValueError("interval must be greater than zero")

        self.interval = interval

        self._bus = event_bus if bus is None else bus
        self._name = name or type(self).__name__

        self._current: T | None = None
        self._previous: T | None = None
        self._changes = 0
        self._polls = 0
        self._failures = 0
        self._consecutive_failures = 0
        self._last_poll: datetime | None = None
        self._last_change: datetime | None = None
        self._last_error: str = ""

        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._lock = threading.RLock()
        self._callbacks: list[Callable[[T | None, T | None], None]] = []

    # -- subclass contract -------------------------------------------------

    @abstractmethod
    def read(self) -> T:
        """
        Read the current value.

        Called on every poll. May raise; the loop handles it.
        """

    def changed(self, previous: T | None, current: T | None) -> bool:
        """
        Whether the value changed meaningfully.

        Defaults to inequality. Override where a value fluctuates
        constantly -- signal strength, for instance, would otherwise fire
        on every poll.
        """
        return previous != current

    def describe(self, previous: T | None, current: T | None) -> str:
        """Human-readable description of a change, used in the event."""
        return f"{self.label} changed from {previous!r} to {current!r}"

    def on_change(self, previous: T | None, current: T | None) -> None:
        """
        Hook called when a change is detected, before publishing.

        Subclasses override this to raise alerts. Exceptions here are
        caught and logged, so a failing hook cannot stop the watcher.
        """

    # -- state -------------------------------------------------------------

    @property
    def value(self) -> T | None:
        """The most recently read value."""
        with self._lock:
            return self._current

    @property
    def previous(self) -> T | None:
        """The value before the most recent change."""
        with self._lock:
            return self._previous

    @property
    def running(self) -> bool:
        """Whether the watcher's thread is alive."""
        return self._thread is not None and self._thread.is_alive()

    @property
    def healthy(self) -> bool:
        """Whether recent polls have been succeeding."""
        return self._consecutive_failures < FAILURE_THRESHOLD

    @property
    def last_error(self) -> str:
        """The most recent failure message, for display."""
        return self._last_error

    def subscribe(self, callback: Callable[[T | None, T | None], None]) -> None:
        """Register a callback invoked as ``callback(previous, current)``."""
        with self._lock:
            if callback not in self._callbacks:
                self._callbacks.append(callback)

    def unsubscribe(self, callback: Callable[[T | None, T | None], None]) -> None:
        """Remove a previously registered callback."""
        with self._lock:
            if callback in self._callbacks:
                self._callbacks.remove(callback)

    # -- lifecycle ---------------------------------------------------------

    def start(self) -> None:
        """
        Begin polling on a background thread.

        Idempotent: calling this on a running watcher does nothing.
        """
        if self.running:
            return

        self._stop.clear()

        self._thread = threading.Thread(target=self._loop, daemon=True, name=self._name)
        self._thread.start()

        logger.info("Started %s (every %.1fs)", self._name, self.interval)

    def stop(self, timeout: float = 5.0) -> None:
        """
        Stop polling and wait for the thread to exit.

        Args:
            timeout: Seconds to wait for a clean exit.
        """
        if not self.running:
            return

        self._stop.set()

        if self._thread is not None:
            self._thread.join(timeout=timeout)

            if self._thread.is_alive():
                logger.warning("%s did not stop within %.1fs", self._name, timeout)

        logger.info("Stopped %s", self._name)

    def poll(self) -> T | None:
        """
        Perform a single poll, detecting and publishing any change.

        Safe to call directly, which is how the test suite exercises a
        watcher without starting a thread.

        Returns:
            The value read, or the last known value if the read failed.
        """
        try:
            current = self.read()
        except Exception as exc:
            self._record_failure(exc)

            return self.value

        with self._lock:
            self._polls += 1
            self._consecutive_failures = 0
            self._last_error = ""
            self._last_poll = datetime.now()

            previous = self._current
            first = previous is None and self._polls == 1

            self._current = current

            # The first read establishes a baseline rather than being a
            # change; otherwise every watcher would fire on startup.
            is_change = not first and self.changed(previous, current)

            if is_change:
                self._previous = previous
                self._changes += 1
                self._last_change = datetime.now()

        if is_change:
            self._emit(previous, current)

        return current

    def _record_failure(self, exc: Exception) -> None:
        """Record a failed poll and log once when it becomes persistent."""
        with self._lock:
            self._polls += 1
            self._failures += 1
            self._consecutive_failures += 1
            self._last_error = str(exc)
            count = self._consecutive_failures

        if count == FAILURE_THRESHOLD:
            logger.warning(
                "%s has failed %s consecutive polls: %s",
                self._name,
                count,
                exc,
            )
        else:
            logger.debug("%s poll failed: %s", self._name, exc)

    def _emit(self, previous: T | None, current: T | None) -> None:
        """Run the change hook, notify subscribers and publish the event."""
        message = self.describe(previous, current)

        logger.info("%s: %s", self._name, message)

        try:
            self.on_change(previous, current)
        except Exception as exc:
            logger.error("%s change handler failed: %s", self._name, exc)

        with self._lock:
            callbacks = list(self._callbacks)

        for callback in callbacks:
            try:
                callback(previous, current)
            except Exception as exc:
                logger.debug("%s subscriber failed: %s", self._name, exc)

        event = Event(
            name=self.event_name,
            message=message,
            source=self._name,
            data={"previous": _plain(previous), "current": _plain(current)},
        )

        self._bus.publish(self.event_name, event)

    def _loop(self) -> None:
        """The polling loop. Never raises; a failed poll is absorbed."""
        while not self._stop.is_set():
            started = time.monotonic()

            self.poll()

            # Subtract the poll's own duration so a slow read does not
            # stretch the interval; a 3-second netsh call on a 5-second
            # watcher should still leave a 5-second cadence.
            elapsed = time.monotonic() - started

            self._stop.wait(max(0.0, self.interval - elapsed))

    # -- reporting ---------------------------------------------------------

    def statistics(self) -> dict[str, Any]:
        """Counts and timings describing this watcher's activity."""
        with self._lock:
            return {
                "name": self._name,
                "running": self.running,
                "healthy": self.healthy,
                "interval": self.interval,
                "polls": self._polls,
                "changes": self._changes,
                "failures": self._failures,
                "consecutive_failures": self._consecutive_failures,
                "last_poll": self._last_poll.isoformat() if self._last_poll else None,
                "last_change": self._last_change.isoformat() if self._last_change else None,
                "last_error": self._last_error,
                "value": _plain(self._current),
            }

    def __enter__(self) -> BaseWatcher[T]:
        self.start()

        return self

    def __exit__(self, *exc_info: object) -> None:
        self.stop()

    def __repr__(self) -> str:
        return (
            f"{type(self).__name__}(running={self.running}, "
            f"interval={self.interval}, changes={self._changes})"
        )


def _plain(value: Any) -> Any:
    """
    Reduce a value to something JSON-serialisable for an event payload.

    Events are logged and exported, so a dataclass or set reaching a
    JSON encoder unconverted would fail the export rather than the watch.
    """
    if value is None or isinstance(value, (str, int, float, bool)):
        return value

    if isinstance(value, (list, tuple, set)):
        return [_plain(item) for item in value]

    if isinstance(value, dict):
        return {str(key): _plain(item) for key, item in value.items()}

    if hasattr(value, "as_dict"):
        try:
            return value.as_dict()
        except Exception:
            return str(value)

    return str(value)


class WatcherGroup:
    """
    Starts and stops a set of watchers together.

    The application runs six or more watchers at once; managing them
    individually invites one being left running after shutdown.
    """

    def __init__(self, *watchers: BaseWatcher[Any]) -> None:
        self._watchers: list[BaseWatcher[Any]] = list(watchers)

    def add(self, watcher: BaseWatcher[Any]) -> None:
        """Add a watcher to the group."""
        self._watchers.append(watcher)

    def start(self) -> None:
        """Start every watcher."""
        for watcher in self._watchers:
            watcher.start()

    def stop(self, timeout: float = 5.0) -> None:
        """
        Stop every watcher.

        Each is stopped even if an earlier one fails, so a single
        misbehaving watcher cannot leave the rest running.
        """
        for watcher in self._watchers:
            try:
                watcher.stop(timeout=timeout)
            except Exception as exc:
                logger.error("Could not stop %s: %s", watcher, exc)

    def poll(self) -> None:
        """Poll every watcher once, without starting any threads."""
        for watcher in self._watchers:
            watcher.poll()

    @property
    def running(self) -> bool:
        """Whether any watcher is running."""
        return any(watcher.running for watcher in self._watchers)

    def statistics(self) -> list[dict[str, Any]]:
        """Statistics for every watcher in the group."""
        return [watcher.statistics() for watcher in self._watchers]

    def unhealthy(self) -> list[BaseWatcher[Any]]:
        """Watchers whose recent polls have been failing."""
        return [watcher for watcher in self._watchers if not watcher.healthy]

    def __len__(self) -> int:
        return len(self._watchers)

    def __iter__(self) -> Any:
        return iter(self._watchers)

    def __enter__(self) -> WatcherGroup:
        self.start()

        return self

    def __exit__(self, *exc_info: object) -> None:
        self.stop()
