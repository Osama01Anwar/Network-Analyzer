"""
ARP table inspection.

Reads the system ARP cache, which needs no elevation, and enriches it
with vendor names. Also detects duplicate MAC entries, the signature of
ARP spoofing.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from core.logger import Logger
from core.scanner import Scanner
from plugins.manufacturer_lookup import lookup_vendor
from services import windows_api

logger = Logger.get(__name__)


@dataclass(slots=True)
class ARPEntry:
    """One IP-to-MAC mapping from the system ARP cache."""

    ip: str
    mac: str
    vendor: str = ""
    is_gateway: bool = False

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable representation."""
        return {
            "ip": self.ip,
            "mac": self.mac,
            "vendor": self.vendor,
            "is_gateway": self.is_gateway,
        }

    def __str__(self) -> str:
        label = f" ({self.vendor})" if self.vendor else ""

        return f"{self.ip:<15} {self.mac}{label}"


class ARPManager:
    """The system ARP cache, enriched and checked for anomalies."""

    def __init__(self, scanner: Scanner | None = None) -> None:
        self._scanner = Scanner() if scanner is None else scanner

    def entries(self, resolve_vendors: bool = True) -> list[ARPEntry]:
        """
        Return every ARP cache entry.

        Args:
            resolve_vendors: Resolve manufacturer names from each OUI.
        """
        cache = self._scanner.arp_cache()

        if not cache:
            return []

        found = windows_api.default_gateway()
        gateway = found[0] if found else None

        entries = [
            ARPEntry(
                ip=address,
                mac=mac,
                vendor=lookup_vendor(mac) if resolve_vendors else "",
                is_gateway=address == gateway,
            )
            for address, mac in cache.items()
        ]

        return sorted(entries, key=lambda entry: _ip_key(entry.ip))

    def lookup(self, address: str) -> ARPEntry | None:
        """The ARP entry for an IP address, if the cache holds one."""
        return next((entry for entry in self.entries() if entry.ip == address), None)

    def mac_for(self, address: str) -> str:
        """The MAC for an IP address, or an empty string."""
        entry = self.lookup(address)

        return entry.mac if entry else ""

    def gateway_entry(self) -> ARPEntry | None:
        """The ARP entry for the default gateway."""
        return next((entry for entry in self.entries() if entry.is_gateway), None)

    def duplicates(self) -> dict[str, list[str]]:
        """
        MAC addresses claimed by more than one IP.

        A single MAC answering for several addresses is the signature of
        ARP spoofing, though a router doing proxy ARP produces the same
        pattern legitimately, so this reports rather than concludes.

        Returns:
            MAC to the list of IPs claiming it, for duplicates only.
        """
        by_mac: dict[str, list[str]] = {}

        for entry in self.entries(resolve_vendors=False):
            by_mac.setdefault(entry.mac, []).append(entry.ip)

        return {mac: ips for mac, ips in by_mac.items() if len(ips) > 1}

    def suspicious(self) -> list[str]:
        """
        Human-readable warnings about the ARP table.

        Empty when nothing looks unusual.
        """
        warnings: list[str] = []

        for mac, ips in self.duplicates().items():
            warnings.append(
                f"MAC {mac} is claimed by {len(ips)} addresses ({', '.join(ips)}); "
                "this can indicate ARP spoofing or a proxy-ARP router"
            )

        return warnings

    def refresh(self, network: str | None = None) -> list[ARPEntry]:
        """
        Populate the cache by sweeping, then read it back.

        The kernel only holds entries for hosts it has recently talked
        to, so an unswept cache is often nearly empty. Sweeping first is
        what makes the table representative of the network.

        Args:
            network: Subnet to sweep. Defaults to the active adapter's.
        """
        from core.ip_manager import IPManager

        target = network or IPManager().local_network()

        if target:
            self._scanner.icmp_scan(target)

        return self.entries()

    def summary(self) -> dict[str, Any]:
        """A compact summary of the ARP table."""
        entries = self.entries()

        return {
            "entries": len(entries),
            "with_vendor": sum(1 for entry in entries if entry.vendor),
            "duplicates": self.duplicates(),
            "warnings": self.suspicious(),
            "table": [entry.as_dict() for entry in entries],
        }


def _ip_key(address: str) -> tuple[int, ...]:
    """Sort key that orders IPv4 addresses numerically."""
    try:
        return tuple(int(part) for part in address.split("."))
    except ValueError:
        return (0,)
