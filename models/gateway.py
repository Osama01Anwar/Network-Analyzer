"""Default gateway model."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from utils.converters import normalize_mac


@dataclass(slots=True)
class Gateway:
    """
    A default gateway and the interface used to reach it.

    Field names match :class:`services.netifaces_service.Gateway`, which
    is the lightweight struct the service layer returns; this model adds
    the reachability data the gateway manager measures on top of it.
    """

    address: str
    interface: str
    family: str = "IPv4"
    metric: int | None = None

    mac_address: str = ""
    """Gateway MAC, resolved from the ARP table when available."""

    vendor: str = ""
    reachable: bool | None = None
    """``None`` until reachability has actually been tested."""

    latency_ms: float | None = None
    is_default: bool = True

    def __post_init__(self) -> None:
        """Normalise the MAC so comparisons and lookups are consistent."""
        if self.mac_address:
            self.mac_address = normalize_mac(self.mac_address)

    @property
    def is_ipv6(self) -> bool:
        """Whether this is an IPv6 gateway."""
        return self.family == "IPv6"

    @property
    def status(self) -> str:
        """Reachability as a display string."""
        if self.reachable is None:
            return "Untested"

        return "Reachable" if self.reachable else "Unreachable"

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable representation."""
        return {
            "address": self.address,
            "interface": self.interface,
            "family": self.family,
            "metric": self.metric,
            "mac_address": self.mac_address,
            "vendor": self.vendor,
            "reachable": self.reachable,
            "status": self.status,
            "latency_ms": self.latency_ms,
            "is_default": self.is_default,
        }

    def __str__(self) -> str:
        return f"{self.address} via {self.interface} ({self.status})"
