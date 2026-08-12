"""
Event capture and persistence.

Subscribes to the event bus and keeps a bounded in-memory ring of
everything that happened, which is what the dashboard's event pane
renders and what the report's timeline is built from.

Optionally persists to ``logs/events.log`` through
:meth:`~core.logger.Logger.event`, so a session's history survives the
process exiting -- which matters, because the interesting events are
often the ones that occurred just before a crash or a disconnect.
"""

from __future__ import annotations

import threading
from collections import deque
from datetime import datetime
from typing import Any, Deque, Final

from core.alert_manager import ALERT_RAISED, ALERT_RESOLVED, Alert
from core.event_bus import EventBus, event_bus
from core.logger import Logger
from models.event import Event
from utils.constants import SEVERITY_INFO, SEVERITY_WARNING

logger = Logger.get(__name__)

#: Every event this logger subscribes to by default.
WATCHED_EVENTS: Final = (
    "adapter.changed",
    "connection.changed",
    "internet.changed",
    "wifi.signal.changed",
    "wifi.profile.changed",
    "gateway.changed",
    "dns.health.changed",
    "bandwidth.sampled",
    ALERT_RAISED,
    ALERT_RESOLVED,
)

#: Bandwidth samples fire constantly and would crowd out everything else
#: in a bounded ring, so they are not recorded by default.
NOISY_EVENTS: Final = ("bandwidth.sampled",)


class EventLogger:
    """
    Records events from the bus into a bounded history.

    Thread-safe: watchers publish from their own threads.

    Args:
        capacity: Maximum events to retain.
        bus: Event bus to subscribe to.
        persist: Also write each event to ``logs/events.log``.
        include_noisy: Record high-frequency events such as bandwidth
            samples.
    """

    def __init__(
        self,
        capacity: int = 500,
        bus: EventBus | None = None,
        persist: bool = True,
        include_noisy: bool = False,
    ) -> None:
        self._bus = event_bus if bus is None else bus
        self._events: Deque[Event] = deque(maxlen=capacity)
        self._lock = threading.Lock()
        self._persist = persist
        self._include_noisy = include_noisy
        self._subscribed: list[str] = []
        self._counts: dict[str, int] = {}

    # -- lifecycle ---------------------------------------------------------

    def start(self, events: tuple[str, ...] = WATCHED_EVENTS) -> None:
        """
        Subscribe to the given event names.

        Idempotent: subscribing twice does not double-record.
        """
        self.stop()

        for name in events:
            if name in NOISY_EVENTS and not self._include_noisy:
                continue

            self._bus.subscribe(name, self._handle)
            self._subscribed.append(name)

        logger.info("Event logger watching %s event types", len(self._subscribed))

    def stop(self) -> None:
        """Unsubscribe from every event."""
        for name in self._subscribed:
            self._bus.unsubscribe(name, self._handle)

        self._subscribed.clear()

    # -- recording ---------------------------------------------------------

    def _handle(self, payload: Any) -> None:
        """
        Record one published payload.

        Watchers publish :class:`~models.event.Event` while the alert
        manager publishes :class:`~core.alert_manager.Alert`, so both are
        normalised to an ``Event`` here rather than forcing every
        producer to agree on one type.
        """
        try:
            event = self._normalize(payload)
        except Exception as exc:
            logger.debug("Could not record event payload %r: %s", payload, exc)

            return

        with self._lock:
            self._events.append(event)
            self._counts[event.name] = self._counts.get(event.name, 0) + 1

        if self._persist:
            Logger.event(
                event.name,
                event.message,
                level="WARNING" if event.severity != SEVERITY_INFO else "INFO",
                source=event.source,
            )

    @staticmethod
    def _normalize(payload: Any) -> Event:
        """Convert any published payload into an :class:`Event`."""
        if isinstance(payload, Event):
            return payload

        if isinstance(payload, Alert):
            return payload.to_event()

        return Event(
            name=getattr(payload, "name", "event"),
            message=str(payload),
            source=type(payload).__name__,
            severity=SEVERITY_INFO,
        )

    def record(
        self,
        name: str,
        message: str,
        source: str = "application",
        severity: str = SEVERITY_INFO,
        **data: Any,
    ) -> Event:
        """
        Record an event directly, without going through the bus.

        Used for application lifecycle events -- startup, shutdown, a
        manual scan -- that no watcher produces.
        """
        event = Event(
            name=name,
            message=message,
            source=source,
            severity=severity,
            data=data,
        )

        self._handle(event)

        return event

    # -- queries -----------------------------------------------------------

    def events(self, limit: int | None = None) -> list[Event]:
        """Recorded events, newest first."""
        with self._lock:
            recorded = list(self._events)

        recorded.reverse()

        return recorded[:limit] if limit else recorded

    def by_name(self, name: str, limit: int | None = None) -> list[Event]:
        """Recorded events with a given name, newest first."""
        matching = [event for event in self.events() if event.name == name]

        return matching[:limit] if limit else matching

    def by_severity(self, severity: str, limit: int | None = None) -> list[Event]:
        """Recorded events at a given severity, newest first."""
        matching = [event for event in self.events() if event.severity == severity]

        return matching[:limit] if limit else matching

    def problems(self, limit: int | None = None) -> list[Event]:
        """Events that are not merely informational."""
        matching = [event for event in self.events() if event.severity != SEVERITY_INFO]

        return matching[:limit] if limit else matching

    def since(self, moment: datetime) -> list[Event]:
        """Events recorded at or after a moment, newest first."""
        return [event for event in self.events() if event.timestamp >= moment]

    def timeline(self, limit: int = 50) -> list[dict[str, Any]]:
        """Recent events as plain dicts, for reports and exports."""
        return [event.as_dict() for event in self.events(limit)]

    def counts(self) -> dict[str, int]:
        """How many of each event type has been recorded, busiest first."""
        with self._lock:
            counts = dict(self._counts)

        return dict(sorted(counts.items(), key=lambda item: item[1], reverse=True))

    def clear(self) -> None:
        """Discard the recorded history and counts."""
        with self._lock:
            self._events.clear()
            self._counts.clear()

    def statistics(self) -> dict[str, Any]:
        """Counts describing what has been recorded."""
        with self._lock:
            recorded = list(self._events)

        return {
            "recorded": len(recorded),
            "capacity": self._events.maxlen,
            "subscribed": list(self._subscribed),
            "warnings": sum(1 for e in recorded if e.severity == SEVERITY_WARNING),
            "problems": sum(1 for e in recorded if e.severity != SEVERITY_INFO),
            "by_type": self.counts(),
        }

    def __len__(self) -> int:
        with self._lock:
            return len(self._events)

    def __iter__(self) -> Any:
        return iter(self.events())

    def __enter__(self) -> EventLogger:
        self.start()

        return self

    def __exit__(self, *exc_info: object) -> None:
        self.stop()


#: Shared instance, so the dashboard and reports see the same history.
event_logger = EventLogger()
