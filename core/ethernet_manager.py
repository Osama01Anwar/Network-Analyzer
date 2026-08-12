"""
Wired adapter management.

A narrow view over :class:`~core.adapter_manager.AdapterManager` for
callers that care only about physical Ethernet links.
"""

from __future__ import annotations

from typing import Any

from core.adapter_manager import AdapterManager
from models.adapter import Adapter


class EthernetManager:
    """Wired network adapters."""

    def __init__(self, adapters: AdapterManager | None = None) -> None:
        self._adapters = AdapterManager() if adapters is None else adapters

    def all(self) -> list[Adapter]:
        """
        Every wired adapter.

        Excludes virtual switches and VPN tunnels, which Windows also
        models as Ethernet but which are not physical links.
        """
        return [
            adapter
            for adapter in self._adapters.adapters()
            if not (adapter.is_wireless or adapter.is_loopback)
            and not (adapter.is_virtual or adapter.is_vpn)
        ]

    def connected(self) -> list[Adapter]:
        """Wired adapters with an active link."""
        return [adapter for adapter in self.all() if adapter.is_connected()]

    def primary(self) -> Adapter | None:
        """
        The wired adapter carrying traffic.

        Prefers a connected adapter with a gateway, since a NIC can be
        up with a link-local address and carry nothing.
        """
        connected = self.connected()

        with_gateway = [adapter for adapter in connected if adapter.gateway]

        if with_gateway:
            return with_gateway[0]

        return connected[0] if connected else None

    def has_link(self) -> bool:
        """Whether any wired adapter has an active link."""
        return bool(self.connected())

    def cable_unplugged(self) -> list[str]:
        """
        Wired adapters that are enabled but have no link.

        This is precisely the "cable unplugged" condition, and is worth
        distinguishing from a disabled adapter when diagnosing.
        """
        return [
            adapter.name for adapter in self.all() if adapter.enabled and not adapter.is_connected()
        ]

    def link_speeds(self) -> dict[str, int | None]:
        """Negotiated link speed in Mbps for each wired adapter."""
        return {adapter.name: adapter.speed_mbps for adapter in self.all()}

    def summary(self) -> dict[str, Any]:
        """A compact summary of wired networking."""
        primary = self.primary()

        return {
            "adapters": len(self.all()),
            "connected": len(self.connected()),
            "has_link": self.has_link(),
            "cable_unplugged": self.cable_unplugged(),
            "primary": primary.name if primary else None,
            "link_speeds": self.link_speeds(),
        }
