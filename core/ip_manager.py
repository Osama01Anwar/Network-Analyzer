"""
IP address inspection.

A focused facade over :class:`~core.adapter_manager.AdapterManager` and
the IP Helper API. It holds no state and duplicates no logic; it exists
so callers wanting only addressing need not reach through the full
adapter model.
"""

from __future__ import annotations

import ipaddress
from typing import Any

from core.adapter_manager import AdapterManager
from services import windows_api
from utils.helpers import local_ipv4
from utils.validators import is_link_local_ip, is_private_ip


class IPManager:
    """IPv4 and IPv6 addressing for the local machine."""

    def __init__(self, adapters: AdapterManager | None = None) -> None:
        self._adapters = AdapterManager() if adapters is None else adapters

    def primary_ipv4(self) -> str:
        """The address used to reach the internet."""
        return local_ipv4()

    def all_ipv4(self) -> dict[str, list[str]]:
        """IPv4 addresses for every adapter, keyed by adapter name."""
        return {adapter.name: list(adapter.ipv4) for adapter in self._adapters.adapters()}

    def all_ipv6(self) -> dict[str, list[str]]:
        """IPv6 addresses for every adapter, keyed by adapter name."""
        return {adapter.name: list(adapter.ipv6) for adapter in self._adapters.adapters()}

    def netmask(self, interface: str) -> str | None:
        """The subnet mask of an interface's primary IPv4 address."""
        info = windows_api.get_adapter(interface)

        if info is None or not info.ipv4:
            return None

        return info.netmask_for(info.ipv4[0])

    def network(self, interface: str) -> str | None:
        """
        The CIDR network an interface belongs to.

        A LAN scan takes this as its target, so it is derived from the
        live address and prefix rather than assumed to be a /24.
        """
        info = windows_api.get_adapter(interface)

        if info is None or not info.ipv4:
            return None

        address = info.ipv4[0]
        prefix = info.prefix_lengths.get(address)

        if prefix is None:
            return None

        return str(ipaddress.ip_network(f"{address}/{prefix}", strict=False))

    def local_network(self) -> str | None:
        """The CIDR network of the active adapter."""
        adapter = self._adapters.active_adapter()

        return self.network(adapter.name) if adapter else None

    def is_dhcp(self, interface: str) -> bool:
        """Whether an interface obtained its address via DHCP."""
        info = windows_api.get_adapter(interface)

        return bool(info and info.dhcp_server)

    def apipa_adapters(self) -> list[str]:
        """
        Adapters holding a link-local (APIPA) address.

        A ``169.254.x.x`` address means DHCP failed. This is a specific
        and commonly-missed cause of "connected but no internet".
        """
        return [
            adapter.name
            for adapter in self._adapters.adapters()
            if any(is_link_local_ip(address) for address in adapter.ipv4)
        ]

    def summary(self) -> dict[str, Any]:
        """A compact summary of local addressing."""
        adapter = self._adapters.active_adapter()
        name = adapter.name if adapter else None

        return {
            "primary_ipv4": self.primary_ipv4(),
            "adapter": name,
            "netmask": self.netmask(name) if name else None,
            "network": self.local_network(),
            "dhcp": self.is_dhcp(name) if name else None,
            "private": is_private_ip(self.primary_ipv4()),
            "apipa_adapters": self.apipa_adapters(),
            "ipv4": self.all_ipv4(),
            "ipv6": self.all_ipv6(),
        }
