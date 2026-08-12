from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable
from threading import Lock
from typing import Any

EventCallback = Callable[[Any], None]


class EventBus:
    """
    Thread-safe publish/subscribe event bus.
    """

    def __init__(self) -> None:
        self._events: dict[str, list[EventCallback]] = defaultdict(list)
        self._lock = Lock()

    def subscribe(self, event_name: str, callback: EventCallback) -> None:
        with self._lock:
            if callback not in self._events[event_name]:
                self._events[event_name].append(callback)

    def unsubscribe(self, event_name: str, callback: EventCallback) -> None:
        with self._lock:
            if callback in self._events[event_name]:
                self._events[event_name].remove(callback)

    def publish(self, event_name: str, data: Any = None) -> None:
        callbacks = list(self._events.get(event_name, []))

        for callback in callbacks:
            try:
                callback(data)
            except Exception:
                continue

    def clear(self) -> None:
        with self._lock:
            self._events.clear()


event_bus = EventBus()
