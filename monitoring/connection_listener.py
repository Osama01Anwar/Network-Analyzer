"""
IP, gateway and DNS change detection.

These three change together on a DHCP renewal or a network switch, so
they are watched as one snapshot. Watching them separately would emit
three unrelated-looking events for a single underlying occurrence.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from core.alert_manager import AlertManager, alert_manager
from core.event_bus import EventBus
from core.logger import Logger
from monitoring.watcher import BaseWatcher
from services import windows_api
from utils.helpers import local_ipv4

logger = Logger.get(__name__)

CONNECTION_CHANGED = "connection.changed"


@dataclass(frozen=True, slots=True)
class ConnectionSnapshot:
    """
    The addressing state watched for changes.

    Frozen and hashable so equality comparison is the change test, and
    ``dns`` is a tuple rather than a list because server *order* is
    meaningful -- a reordering changes which resolver is primary.
    """

    ipv4: str = ""
    gateway: str = ""
    dns: tuple[str, ...] = field(default_factory=tuple)

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable representation."""
        return {"ipv4": self.ipv4, "gateway": self.gateway, "dns": list(self.dns)}


class ConnectionListener(BaseWatcher[ConnectionSnapshot]):
    """Watches the local IP, default gateway and DNS servers."""

    event_name = CONNECTION_CHANGED
    label = "connection configuration"

    def __init__(
        self,
        interval: float = 5.0,
        alerts: AlertManager | None = None,
        bus: EventBus | None = None,
    ) -> None:
        super().__init__(interval=interval, bus=bus)

        self._alerts = alert_manager if alerts is None else alerts

    def read(self) -> ConnectionSnapshot:
        """Read the current addressing configuration."""
        found = windows_api.default_gateway()

        return ConnectionSnapshot(
            ipv4=local_ipv4(),
            gateway=found[0] if found else "",
            dns=tuple(windows_api.dns_servers()),
        )

    def describe(
        self,
        previous: ConnectionSnapshot | None,
        current: ConnectionSnapshot | None,
    ) -> str:
        """Describe exactly which of the three fields changed."""
        if previous is None or current is None:
            return "connection configuration changed"

        parts = []

        if previous.ipv4 != current.ipv4:
            parts.append(f"IP {previous.ipv4 or 'none'} -> {current.ipv4 or 'none'}")

        if previous.gateway != current.gateway:
            parts.append(f"gateway {previous.gateway or 'none'} -> {current.gateway or 'none'}")

        if previous.dns != current.dns:
            parts.append(
                f"DNS {', '.join(previous.dns) or 'none'} -> {', '.join(current.dns) or 'none'}"
            )

        return "; ".join(parts) or "connection configuration changed"

    def on_change(
        self,
        previous: ConnectionSnapshot | None,
        current: ConnectionSnapshot | None,
    ) -> None:
        """Raise an informational alert for each field that changed."""
        if previous is None or current is None:
            return

        if previous.ipv4 != current.ipv4:
            self._alerts.configuration_changed("ip", previous.ipv4, current.ipv4)

        if previous.gateway != current.gateway:
            self._alerts.configuration_changed("gateway", previous.gateway, current.gateway)

        if previous.dns != current.dns:
            self._alerts.configuration_changed(
                "dns",
                ", ".join(previous.dns),
                ", ".join(current.dns),
            )

    def summary(self) -> dict[str, Any]:
        """A compact summary of the watched configuration."""
        snapshot = self.value

        return {
            "configuration": snapshot.as_dict() if snapshot else None,
            **self.statistics(),
        }
