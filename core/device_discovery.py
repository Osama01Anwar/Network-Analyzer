"""
LAN device discovery.

A convenience wrapper over :class:`~core.scanner.Scanner` that picks the
target network automatically and chooses the best discovery method the
machine's privileges allow. The scanning logic lives in ``scanner``;
nothing is reimplemented here.
"""

from __future__ import annotations

from typing import Any

from core.logger import Logger
from core.scanner import Scanner
from models.device import NetworkDevice
from utils.exceptions import InvalidNetworkError

logger = Logger.get(__name__)

__all__ = ["DeviceDiscovery", "NetworkDevice"]


class DeviceDiscovery:
    """Finds devices on the local network without needing a target."""

    def __init__(self, scanner: Scanner | None = None) -> None:
        self._scanner = Scanner() if scanner is None else scanner

    @staticmethod
    def local_network() -> str | None:
        """The CIDR network of the active adapter."""
        from core.ip_manager import IPManager

        return IPManager().local_network()

    @staticmethod
    def best_methods() -> tuple[str, ...]:
        """
        The discovery methods available given current privileges.

        ARP is the most complete but needs Administrator and Npcap, so
        it is only offered when both are present. ICMP always is.
        """
        from utils.permissions import can_arp_scan

        return ("arp", "icmp") if can_arp_scan() else ("icmp",)

    def discover(
        self,
        network: str | None = None,
        deep: bool = False,
    ) -> list[NetworkDevice]:
        """
        Discover devices on the local network.

        Args:
            network: Target subnet in CIDR notation. Defaults to the
                active adapter's own network.
            deep: Also run a TCP sweep, which finds hosts that drop ICMP
                but still serve something. Slower.

        Returns:
            Devices found, sorted by IP address.

        Raises:
            InvalidNetworkError: If no network was given and none could
                be determined from the active adapter.
        """
        target = network or self.local_network()

        if not target:
            raise InvalidNetworkError(
                "No target network given and the active adapter has no IPv4 network. "
                "Pass one explicitly, e.g. 192.168.0.0/24."
            )

        methods = self.best_methods()

        if deep:
            methods = (*methods, "tcp")

        logger.info("Discovering devices on %s using %s", target, ", ".join(methods))

        return self._scanner.discover(target, methods=methods)

    def devices(self) -> list[NetworkDevice]:
        """Devices found by the most recent discovery."""
        return self._scanner.devices()

    def gateway(self) -> NetworkDevice | None:
        """The device identified as the default gateway."""
        return next((device for device in self.devices() if device.is_gateway), None)

    def by_vendor(self) -> dict[str, list[NetworkDevice]]:
        """Discovered devices grouped by manufacturer."""
        grouped: dict[str, list[NetworkDevice]] = {}

        for device in self.devices():
            grouped.setdefault(device.vendor or "Unknown", []).append(device)

        return dict(sorted(grouped.items()))

    def by_os(self) -> dict[str, int]:
        """Counts of discovered devices by inferred OS family."""
        counts: dict[str, int] = {}

        for device in self.devices():
            counts[device.os] = counts.get(device.os, 0) + 1

        return dict(sorted(counts.items(), key=lambda item: item[1], reverse=True))

    def scan_ports(self, device: NetworkDevice, ports: list[int] | None = None) -> list[int]:
        """Scan TCP ports on one discovered device."""
        found = self._scanner.scan_ports(device.ip, ports)
        device.open_ports = found

        return found

    def summary(self) -> dict[str, Any]:
        """A compact summary of what was discovered."""
        devices = self.devices()
        gateway = self.gateway()

        return {
            "network": self.local_network(),
            "methods": list(self.best_methods()),
            "devices": len(devices),
            "with_hostname": sum(1 for device in devices if device.hostname),
            "with_vendor": sum(1 for device in devices if device.vendor),
            "gateway": gateway.ip if gateway else None,
            "by_os": self.by_os(),
            "vendors": {name: len(items) for name, items in self.by_vendor().items()},
        }
