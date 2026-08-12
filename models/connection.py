"""
Current network connection model.

The field names here match exactly what
:meth:`core.connection_manager.ConnectionManager.connection` assigns.
They previously diverged -- the manager set ``platform``, ``adapter``,
``ipv4`` and a dozen others the model never declared -- and because this
model uses ``slots=True``, the first such assignment raised
``AttributeError`` and took the whole method down with it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


@dataclass(slots=True)
class Connection:
    """A snapshot of the machine's active network connection."""

    # -- reachability ------------------------------------------------------
    connected: bool = False
    """Whether the internet is reachable, not merely whether a link exists."""

    latency_ms: float | None = None

    # -- local identity ----------------------------------------------------
    hostname: str = ""
    fqdn: str = ""
    platform: str = ""

    # -- active adapter ----------------------------------------------------
    adapter: str = ""
    mac_address: str = ""
    ipv4: list[str] = field(default_factory=list)
    ipv6: list[str] = field(default_factory=list)
    subnet_masks: list[str] = field(default_factory=list)
    gateway: str | None = None
    dns_servers: list[str] = field(default_factory=list)

    interface_speed: int | None = None
    """Negotiated link speed in Mbps, or ``None`` if unknown."""

    dhcp_enabled: bool = False
    mtu: int | None = None

    is_wireless: bool = False
    is_virtual: bool = False
    is_vpn: bool = False

    # -- public identity ---------------------------------------------------
    public_ip: str = ""
    isp: str = ""
    organization: str = ""
    city: str = ""
    region: str = ""
    country: str = ""
    postal: str = ""
    timezone: str = ""
    latitude: float | None = None
    longitude: float | None = None

    # -- wireless ----------------------------------------------------------
    wifi_connected: bool = False
    ssid: str = ""
    bssid: str = ""

    signal: int | None = None
    """Signal quality percentage, 0-100."""

    rssi: int | None = None
    """Signal strength in dBm, negative."""

    frequency: int | None = None
    channel: int | None = None
    radio_type: str = ""
    security: str = ""
    tx_rate_mbps: float | None = None
    rx_rate_mbps: float | None = None

    # -- throughput --------------------------------------------------------
    upload_mbps: float | None = None
    download_mbps: float | None = None

    observed_at: datetime = field(default_factory=datetime.now)

    # -- derived -----------------------------------------------------------

    @property
    def local_ipv4(self) -> str:
        """The primary IPv4 address, or an empty string if there is none."""
        return self.ipv4[0] if self.ipv4 else ""

    @property
    def local_ipv6(self) -> str:
        """The primary IPv6 address, or an empty string if there is none."""
        return self.ipv6[0] if self.ipv6 else ""

    @property
    def adapter_name(self) -> str:
        """Alias for :attr:`adapter`, kept for older call sites."""
        return self.adapter

    @property
    def interface_type(self) -> str:
        """The adapter category as a display string."""
        if self.is_vpn:
            return "VPN"

        if self.is_wireless:
            return "Wireless"

        if self.is_virtual:
            return "Virtual"

        return "Ethernet"

    @property
    def location(self) -> str:
        """City, region and country, omitting whichever are unknown."""
        return ", ".join(part for part in (self.city, self.region, self.country) if part)

    @property
    def has_ipv6(self) -> bool:
        """
        Whether a routable IPv6 address is configured.

        Link-local ``fe80::`` addresses are excluded: every interface has
        one whether or not IPv6 actually works.
        """
        return any(not address.lower().startswith("fe80") for address in self.ipv6)

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable representation."""
        return {
            "connected": self.connected,
            "latency_ms": self.latency_ms,
            "observed_at": self.observed_at.isoformat(),
            "host": {
                "hostname": self.hostname,
                "fqdn": self.fqdn,
                "platform": self.platform,
            },
            "adapter": {
                "name": self.adapter,
                "type": self.interface_type,
                "mac": self.mac_address,
                "ipv4": self.ipv4,
                "ipv6": self.ipv6,
                "gateway": self.gateway,
                "dns_servers": self.dns_servers,
                "speed_mbps": self.interface_speed,
                "mtu": self.mtu,
                "dhcp": self.dhcp_enabled,
            },
            "internet": {
                "public_ip": self.public_ip,
                "isp": self.isp,
                "organization": self.organization,
                "location": self.location,
                "timezone": self.timezone,
                "latitude": self.latitude,
                "longitude": self.longitude,
            },
            "wifi": {
                "connected": self.wifi_connected,
                "ssid": self.ssid,
                "bssid": self.bssid,
                "signal_percent": self.signal,
                "rssi_dbm": self.rssi,
                "channel": self.channel,
                "frequency_mhz": self.frequency,
                "radio_type": self.radio_type,
                "security": self.security,
                "tx_rate_mbps": self.tx_rate_mbps,
                "rx_rate_mbps": self.rx_rate_mbps,
            },
        }

    def __bool__(self) -> bool:
        return self.connected

    def __str__(self) -> str:
        status = "online" if self.connected else "offline"
        via = self.ssid or self.adapter or "unknown"

        return f"{status} via {via} ({self.local_ipv4 or 'no IPv4'})"
