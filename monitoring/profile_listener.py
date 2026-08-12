"""
Saved Wi-Fi profile change detection.

Watches the set of stored wireless profiles. A profile appearing means a
new network was joined; one disappearing means it was forgotten, either
deliberately or by another application.

Unlike the rest of the wireless code, this keeps working when Location
Services is disabled: ``netsh wlan show profiles`` does not need the
permission.
"""

from __future__ import annotations

from typing import Any

from core.event_bus import EventBus
from core.logger import Logger
from monitoring.watcher import BaseWatcher

logger = Logger.get(__name__)

PROFILE_CHANGED = "wifi.profile.changed"


class ProfileListener(BaseWatcher[frozenset[str]]):
    """
    Watches saved wireless profiles.

    Args:
        interval: Seconds between checks. Profiles change rarely, so
            this defaults to a long interval; polling it every second
            would spawn a ``netsh`` process for no benefit.
    """

    event_name = PROFILE_CHANGED
    label = "saved Wi-Fi profiles"

    def __init__(
        self,
        interval: float = 30.0,
        wifi: Any = None,
        bus: EventBus | None = None,
    ) -> None:
        super().__init__(interval=interval, bus=bus)

        if wifi is None:
            from core.wifi_manager import WiFiManager

            wifi = WiFiManager()

        self._wifi = wifi

    def read(self) -> frozenset[str]:
        """Return the names of every saved profile."""
        return frozenset(self._wifi.profile_names())

    def describe(
        self,
        previous: frozenset[str] | None,
        current: frozenset[str] | None,
    ) -> str:
        """Describe which profiles were added or removed."""
        before = previous or frozenset()
        after = current or frozenset()

        parts = []

        if added := sorted(after - before):
            parts.append(f"added: {', '.join(added)}")

        if removed := sorted(before - after):
            parts.append(f"removed: {', '.join(removed)}")

        return "; ".join(parts) or "saved profiles changed"

    def added(self) -> list[str]:
        """Profiles added at the most recent change."""
        return sorted((self.value or frozenset()) - (self.previous or frozenset()))

    def removed(self) -> list[str]:
        """Profiles removed at the most recent change."""
        return sorted((self.previous or frozenset()) - (self.value or frozenset()))

    def profiles(self) -> list[str]:
        """Every currently saved profile, sorted."""
        return sorted(self.value or ())

    def summary(self) -> dict[str, Any]:
        """A compact summary of saved profiles."""
        return {
            "profiles": self.profiles(),
            "count": len(self.value or ()),
            "recently_added": self.added(),
            "recently_removed": self.removed(),
            **self.statistics(),
        }
