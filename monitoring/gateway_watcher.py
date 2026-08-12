"""
Default gateway reachability monitoring.

Watches whether the gateway answers. This is the single most useful
diagnostic split in the whole application: if the gateway responds but
the internet does not, the fault is upstream at the ISP; if the gateway
itself is silent while the adapter claims to be connected, the fault is
on the local link.

Also watches the gateway's MAC address. A gateway whose hardware address
changes without the IP changing is the signature of ARP spoofing.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from core.alert_manager import AlertManager, alert_manager
from core.event_bus import EventBus
from core.logger import Logger
from monitoring.watcher import BaseWatcher
from utils.constants import SEVERITY_CRITICAL, SEVERITY_WARNING

logger = Logger.get(__name__)

GATEWAY_CHANGED = "gateway.changed"


@dataclass(frozen=True, slots=True)
class GatewayState:
    """The gateway attributes being watched."""

    address: str = ""
    reachable: bool = False
    mac: str = ""

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable representation."""
        return {"address": self.address, "reachable": self.reachable, "mac": self.mac}


class GatewayWatcher(BaseWatcher[GatewayState]):
    """Watches default gateway reachability and identity."""

    event_name = GATEWAY_CHANGED
    label = "default gateway"

    def __init__(
        self,
        interval: float = 15.0,
        manager: Any = None,
        alerts: AlertManager | None = None,
        bus: EventBus | None = None,
    ) -> None:
        super().__init__(interval=interval, bus=bus)

        if manager is None:
            from core.gateway_manager import GatewayManager

            manager = GatewayManager()

        self._gateways = manager
        self._alerts = alert_manager if alerts is None else alerts
        self._latency: float | None = None

    def read(self) -> GatewayState:
        """Probe the gateway's address, reachability and MAC."""
        gateway = self._gateways.test()

        if gateway is None:
            self._latency = None

            return GatewayState()

        self._latency = gateway.latency_ms

        return GatewayState(
            address=gateway.address,
            reachable=bool(gateway.reachable),
            mac=gateway.mac_address,
        )

    def describe(
        self,
        previous: GatewayState | None,
        current: GatewayState | None,
    ) -> str:
        """Describe what changed about the gateway."""
        if current is None or not current.address:
            return "no default gateway"

        if previous is not None and previous.address != current.address:
            return f"gateway changed from {previous.address or 'none'} to {current.address}"

        if previous is not None and previous.mac and previous.mac != current.mac:
            return f"gateway {current.address} MAC changed from {previous.mac} to {current.mac}"

        if current.reachable:
            latency = f" ({self._latency:.0f} ms)" if self._latency is not None else ""

            return f"gateway {current.address} is reachable{latency}"

        return f"gateway {current.address} is not responding"

    def on_change(
        self,
        previous: GatewayState | None,
        current: GatewayState | None,
    ) -> None:
        """Raise alerts for unreachability and for MAC changes."""
        if current is None:
            return

        if current.address and not current.reachable:
            self._alerts.raise_alert(
                key="gateway",
                title="Gateway unreachable",
                message=f"The default gateway {current.address} is not responding; "
                "the fault is on the local network rather than upstream",
                severity=SEVERITY_CRITICAL,
                category="network",
                gateway=current.address,
            )
        else:
            self._alerts.resolve("gateway")

        # A gateway keeping its IP while changing MAC is not something
        # that happens in normal operation.
        if (
            previous is not None
            and previous.mac
            and current.mac
            and previous.address == current.address
            and previous.mac != current.mac
        ):
            self._alerts.raise_alert(
                key="gateway.mac",
                title="Gateway MAC address changed",
                message=f"The gateway {current.address} changed hardware address from "
                f"{previous.mac} to {current.mac}. This can indicate ARP spoofing, "
                "or simply that the router was replaced.",
                severity=SEVERITY_WARNING,
                category="security",
                previous_mac=previous.mac,
                current_mac=current.mac,
            )

    @property
    def reachable(self) -> bool:
        """Whether the gateway answered at the last poll."""
        state = self.value

        return bool(state and state.reachable)

    def summary(self) -> dict[str, Any]:
        """A compact summary of gateway state."""
        state = self.value

        return {
            "gateway": state.as_dict() if state else None,
            "latency_ms": self._latency,
            **self.statistics(),
        }
