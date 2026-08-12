from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from threading import Lock
from typing import Any


@dataclass(slots=True)
class CacheEntry:
    value: Any
    expires_at: datetime


class Cache:
    """
    Thread-safe in-memory cache with TTL support.
    """

    def __init__(self) -> None:
        self._data: dict[str, CacheEntry] = {}
        self._lock = Lock()

    def set(self, key: str, value: Any, ttl: int = 30) -> None:
        with self._lock:
            self._data[key] = CacheEntry(
                value=value,
                expires_at=datetime.now() + timedelta(seconds=ttl),
            )

    def get(self, key: str, default: Any = None) -> Any:
        with self._lock:
            entry = self._data.get(key)

            if entry is None:
                return default

            if datetime.now() >= entry.expires_at:
                self._data.pop(key, None)
                return default

            return entry.value

    def exists(self, key: str) -> bool:
        return self.get(key) is not None

    def remove(self, key: str) -> None:
        with self._lock:
            self._data.pop(key, None)

    def clear(self) -> None:
        with self._lock:
            self._data.clear()

    def cleanup(self) -> None:
        now = datetime.now()

        with self._lock:
            expired = [key for key, entry in self._data.items() if entry.expires_at <= now]

            for key in expired:
                self._data.pop(key, None)

    def __len__(self) -> int:
        self.cleanup()
        return len(self._data)
