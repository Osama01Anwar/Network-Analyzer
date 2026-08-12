"""
Default gateway inspection and reachability testing.

A focused facade over the IP Helper API and
:class:`~core.diagnostics.Diagnostics`.
"""

from __future__ import annotations

from typing import Any

from core.logger import Logger
from models.gateway import Gateway
from services import windows_api
from utils.helpers import run_command

logger = Logger.get(__name__)


class GatewayManager:
    """The machine's default gateways and whether they respond."""

    def __init__(self) -> None:
        self._diagnostics: Any = None

    @property
    def diagnostics(self) -> Any:
        """Lazily-built diagnostics helper, to avoid a circular import."""
        if self._diagnostics is None:
            from core.diagnostics import Diagnostics

            self._diagnostics = Diagnostics()

        return self._diagnostics

    def default(self) -> Gateway | None:
        """The active IPv4 default gateway, or ``None`` when offline."""
        found = windows_api.default_gateway()

        if found is None:
            return None

        address, interface = found
        adapter = windows_api.get_adapter(interface)

        return Gateway(
            address=address,
            interface=interface,
            family="IPv4",
            metric=adapter.ipv4_metric if adapter else None,
        )

    def default_v6(self) -> Gateway | None:
        """The active IPv6 default gateway, or ``None``."""
        found = windows_api.default_gateway_v6()

        if found is None:
            return None

        address, interface = found
        adapter = windows_api.get_adapter(interface)

        return Gateway(
            address=address,
            interface=interface,
            family="IPv6",
            metric=adapter.ipv6_metric if adapter else None,
        )

    def all_gateways(self) -> list[Gateway]:
        """Every gateway across every adapter, not just the default."""
        gateways: list[Gateway] = []

        try:
            adapters = windows_api.get_adapters()
        except OSError as exc:
            logger.debug("Could not enumerate gateways: %s", exc)

            return []

        best_v4 = windows_api.default_gateway()
        best_v6 = windows_api.default_gateway_v6()

        for adapter in adapters:
            for address in adapter.gateways_v4:
                gateways.append(
                    Gateway(
                        address=address,
                        interface=adapter.name,
                        family="IPv4",
                        metric=adapter.ipv4_metric,
                        is_default=(address, adapter.name) == best_v4,
                    )
                )

            for address in adapter.gateways_v6:
                gateways.append(
                    Gateway(
                        address=address,
                        interface=adapter.name,
                        family="IPv6",
                        metric=adapter.ipv6_metric,
                        is_default=(address, adapter.name) == best_v6,
                    )
                )

        return gateways

    def address(self) -> str | None:
        """The default gateway's IP address."""
        gateway = self.default()

        return gateway.address if gateway else None

    def mac_address(self) -> str:
        """
        The gateway's MAC, read from the ARP cache.

        A gateway MAC that changes unexpectedly can indicate ARP
        spoofing, so this is worth surfacing rather than hiding.
        """
        address = self.address()

        if not address:
            return ""

        from core.scanner import Scanner

        return Scanner.arp_cache().get(address, "")

    def test(self) -> Gateway | None:
        """
        Ping the default gateway and record the result.

        Returns:
            The gateway with :attr:`reachable` and :attr:`latency_ms`
            populated, or ``None`` if there is no gateway.
        """
        gateway = self.default()

        if gateway is None:
            return None

        result = self.diagnostics.ping(gateway.address, count=2)

        gateway.reachable = bool(result and result.reachable)
        gateway.latency_ms = result.average if result else None
        gateway.mac_address = self.mac_address()

        if gateway.mac_address:
            from plugins.manufacturer_lookup import lookup_vendor

            gateway.vendor = lookup_vendor(gateway.mac_address)

        return gateway

    def reachable(self) -> bool:
        """
        Whether the default gateway responds.

        A gateway that does not answer while an adapter reports itself
        connected localises the fault to the local link rather than the
        ISP, which is the single most useful early diagnostic.
        """
        gateway = self.test()

        return bool(gateway and gateway.reachable)

    def routing_table(self) -> str:
        """The raw IPv4 routing table."""
        _, stdout, _ = run_command(["route", "print", "-4"], timeout=15)

        return stdout

    def summary(self) -> dict[str, Any]:
        """A compact summary of gateway state."""
        gateway = self.test()

        return {
            "gateway": gateway.as_dict() if gateway else None,
            "ipv6_gateway": self.default_v6().as_dict() if self.default_v6() else None,
            "all": [item.as_dict() for item in self.all_gateways()],
        }
