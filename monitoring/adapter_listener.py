"""
Adapter connect and disconnect detection.

Watches which adapters are up. A cable being unplugged, a Wi-Fi radio
dropping, or a VPN tunnel coming up all surface here.
"""

from __future__ import annotations

from typing import Any

from core.adapter_manager import AdapterManager
from core.alert_manager import AlertManager, alert_manager
from core.event_bus import EventBus
from core.logger import Logger
from monitoring.watcher import BaseWatcher

logger = Logger.get(__name__)

ADAPTER_CHANGED = "adapter.changed"


class AdapterListener(BaseWatcher[frozenset[str]]):
    """
    Watches the set of connected adapters.

    The watched value is the *set of names* rather than the full adapter
    records, so unrelated churn -- a byte counter ticking, a lease
    renewing -- does not register as a change.
    """

    event_name = ADAPTER_CHANGED
    label = "connected adapters"

    def __init__(
        self,
        interval: float = 5.0,
        adapters: AdapterManager | None = None,
        alerts: AlertManager | None = None,
        bus: EventBus | None = None,
    ) -> None:
        super().__init__(interval=interval, bus=bus)

        self._adapters = AdapterManager() if adapters is None else adapters
        self._alerts = alert_manager if alerts is None else alerts

    def read(self) -> frozenset[str]:
        """Return the names of every currently connected adapter."""
        return frozenset(
            adapter.name for adapter in self._adapters.adapters() if adapter.is_connected()
        )

    def describe(
        self,
        previous: frozenset[str] | None,
        current: frozenset[str] | None,
    ) -> str:
        """Describe which adapters appeared or disappeared."""
        before = previous or frozenset()
        after = current or frozenset()

        parts = []

        if connected := sorted(after - before):
            parts.append(f"connected: {', '.join(connected)}")

        if disconnected := sorted(before - after):
            parts.append(f"disconnected: {', '.join(disconnected)}")

        return "; ".join(parts) or "adapter set changed"

    def on_change(
        self,
        previous: frozenset[str] | None,
        current: frozenset[str] | None,
    ) -> None:
        """Raise a disconnection alert, and clear it on reconnection."""
        before = previous or frozenset()
        after = current or frozenset()

        for name in sorted(before - after):
            self._alerts.adapter_disconnected(name)

        for name in sorted(after - before):
            self._alerts.adapter_connected(name)

    def connected(self) -> list[str]:
        """The adapters currently connected."""
        return sorted(self.value or ())

    def summary(self) -> dict[str, Any]:
        """A compact summary of adapter state."""
        return {
            "connected": self.connected(),
            "count": len(self.value or ()),
            **self.statistics(),
        }
