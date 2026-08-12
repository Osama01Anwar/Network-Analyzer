"""
Discovered LAN device model.

This is the canonical definition of :class:`NetworkDevice`. It keeps the
field names and defaults that :mod:`core.scanner` already uses, so the
scanner can import it instead of declaring its own copy, and adds the
fields the richer discovery modes populate.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from utils.constants import PORT_SERVICES
from utils.converters import normalize_mac


@dataclass(slots=True)
class NetworkDevice:
    """A host discovered on the local network."""

    ip: str
    mac: str = ""
    hostname: str = ""
    vendor: str = ""
    alive: bool = True

    open_ports: list[int] = field(default_factory=list)

    response_time: float | None = None
    """Round-trip time in milliseconds, or ``None`` if not measured."""

    os: str = "Unknown"
    """Best-effort OS guess, typically inferred from the TTL."""

    ttl: int | None = None
    is_gateway: bool = False
    is_local: bool = False
    """Whether this device is the machine running the analyzer."""

    discovery_method: str = ""
    """How it was found: ``"arp"``, ``"icmp"``, ``"tcp"`` or ``"udp"``."""

    first_seen: datetime = field(default_factory=datetime.now)
    last_seen: datetime = field(default_factory=datetime.now)

    def __post_init__(self) -> None:
        """Normalise the MAC so comparisons and lookups are consistent."""
        if self.mac:
            self.mac = normalize_mac(self.mac)

    @property
    def display_name(self) -> str:
        """The most informative label available for this device."""
        return self.hostname or self.vendor or self.ip

    @property
    def vendor_prefix(self) -> str:
        """The MAC's OUI, used for vendor lookup."""
        return self.mac.replace(":", "")[:6]

    @property
    def services(self) -> dict[int, str]:
        """Open ports mapped to their well-known service names."""
        return {port: PORT_SERVICES.get(port, "Unknown") for port in sorted(self.open_ports)}

    @property
    def has_open_ports(self) -> bool:
        """Whether any open port was found on this device."""
        return bool(self.open_ports)

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable representation."""
        return {
            "ip": self.ip,
            "mac": self.mac,
            "hostname": self.hostname,
            "vendor": self.vendor,
            "alive": self.alive,
            "open_ports": sorted(self.open_ports),
            "services": self.services,
            "response_time_ms": self.response_time,
            "os": self.os,
            "ttl": self.ttl,
            "is_gateway": self.is_gateway,
            "is_local": self.is_local,
            "discovery_method": self.discovery_method,
            "last_seen": self.last_seen.isoformat(),
        }

    def __str__(self) -> str:
        latency = f"{self.response_time:.1f} ms" if self.response_time else "n/a"

        return f"{self.ip:<15} {self.display_name} ({latency})"


#: Alias, since "device" reads better than "network device" in some call
#: sites and the plugins refer to it that way.
Device = NetworkDevice
