from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional


@dataclass(slots=True)
class Adapter:
    """
    Represents a network adapter.
    """

    name: str
    description: str = ""
    adapter_type: str = ""
    manufacturer: str = ""

    status: str = "Unknown"

    enabled: bool = False

    mac_address: str = ""

    ipv4: list[str] = field(default_factory=list)
    ipv6: list[str] = field(default_factory=list)

    subnet_masks: list[str] = field(default_factory=list)

    gateway: Optional[str] = None

    dns_servers: list[str] = field(default_factory=list)

    dhcp_enabled: bool = False

    mtu: Optional[int] = None

    speed_mbps: Optional[int] = None

    driver_name: str = ""

    driver_version: str = ""

    interface_index: Optional[int] = None

    is_wireless: bool = False

    is_virtual: bool = False

    is_loopback: bool = False

    is_vpn: bool = False

    bytes_sent: int = 0

    bytes_received: int = 0

    packets_sent: int = 0

    packets_received: int = 0

    errors_in: int = 0

    errors_out: int = 0

    drops_in: int = 0

    drops_out: int = 0

    def is_connected(self) -> bool:
        return self.status.lower() == "up"

    def has_ipv4(self) -> bool:
        return bool(self.ipv4)

    def has_ipv6(self) -> bool:
        return bool(self.ipv6)
