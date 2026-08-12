"""
Drop-in replacement for the ``netifaces`` wrapper this project used to
depend on.

``netifaces`` publishes no wheels for Python 3.12+ and needs a C toolchain
to build, so it is not a viable dependency here. Every value it supplied is
available from :mod:`services.windows_api` (the Windows IP Helper API) with
psutil as a backstop, so this module keeps the original
:class:`NetifacesService` / :class:`Gateway` API and swaps out the engine
underneath. Callers in :mod:`core.adapter_manager` and
:mod:`core.connection_manager` need no changes.

One deliberate behavioural improvement
--------------------------------------
Real ``netifaces`` reports Windows interfaces by GUID
(``"{2C1A...}"``), while the calling code compares that value against
psutil's *friendly* name (``"Wi-Fi"``) and feeds it to
``AdapterManager.adapter()``. Those comparisons could never match. This
implementation returns the friendly name, so
``AdapterManager.get_default_adapter()`` and ``_populate_gateway()`` now
resolve correctly.

Every method is thread-safe: the IP Helper API needs no COM
initialisation, which matters because ``ConnectionManager`` resolves the
default gateway from inside a ``ThreadPoolExecutor``.
"""

from __future__ import annotations

import socket
from dataclasses import dataclass
from typing import Any, Final

import psutil

from services import windows_api

#: Address-family keys, matching the values ``netifaces`` used on Windows
#: so that any code written against the old dict shape keeps working.
AF_INET: Final = 2
AF_INET6: Final = 23
AF_LINK: Final = -1000


@dataclass(slots=True)
class Gateway:
    """A default gateway and the interface it is reached through."""

    address: str
    """Gateway IP address, e.g. ``"192.168.0.1"``."""

    interface: str
    """Friendly interface name, e.g. ``"Wi-Fi"`` — matches psutil's key."""

    family: str = "IPv4"
    """Either ``"IPv4"`` or ``"IPv6"``."""

    metric: int | None = None
    """Interface routing metric; lower wins. ``None`` if unknown."""


class NetifacesService:
    """
    Interface and gateway lookups backed by the Windows IP Helper API.

    Results are read live on every call so the data never goes stale.
    Callers that need caching should wrap this with
    :class:`services.cache.Cache`.
    """

    @staticmethod
    def interfaces() -> list[str]:
        """
        Return every real interface name known to the system, sorted.

        Deliberately does not pass ``include_all``: that flag also returns
        NDIS filter modules bound to each adapter (``"Wi-Fi-QoS Packet
        Scheduler-0000"`` and friends), which are not interfaces a user
        can act on and would swamp the real ones roughly nine to one.

        Falls back to psutil if the IP Helper API is unavailable, so this
        never returns an empty list on a machine that has adapters.
        """
        try:
            names = [adapter.name for adapter in windows_api.get_adapters() if adapter.name]
        except OSError:
            names = []

        if not names:
            names = list(psutil.net_if_addrs().keys())

        return sorted(set(names))

    @staticmethod
    def gateways() -> dict[Any, Any]:
        """
        Return all gateways in the dict shape ``netifaces.gateways()`` used.

        The layout is preserved for compatibility::

            {
                "default": {AF_INET: (address, interface)},
                AF_INET:   [(address, interface, is_default), ...],
                AF_INET6:  [(address, interface, is_default), ...],
            }
        """
        result: dict[Any, Any] = {"default": {}}

        try:
            adapters = windows_api.get_adapters()
        except OSError:
            return result

        best_v4 = windows_api.default_gateway()
        best_v6 = windows_api.default_gateway_v6()

        v4: list[tuple[str, str, bool]] = []
        v6: list[tuple[str, str, bool]] = []

        for adapter in adapters:
            for address in adapter.gateways_v4:
                v4.append((address, adapter.name, (address, adapter.name) == best_v4))

            for address in adapter.gateways_v6:
                v6.append((address, adapter.name, (address, adapter.name) == best_v6))

        if v4:
            result[AF_INET] = v4

        if v6:
            result[AF_INET6] = v6

        if best_v4:
            result["default"][AF_INET] = best_v4

        if best_v6:
            result["default"][AF_INET6] = best_v6

        return result

    @staticmethod
    def default_gateway() -> Gateway | None:
        """
        Return the active IPv4 default gateway, or ``None`` if offline.

        Where several adapters advertise a gateway, the one with the
        lowest interface metric wins — the same rule Windows itself uses.
        """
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

    @staticmethod
    def default_gateway_v6() -> Gateway | None:
        """Return the active IPv6 default gateway, or ``None``."""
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

    @staticmethod
    def addresses(interface: str) -> dict[int, list[dict[str, str]]]:
        """
        Return every address on ``interface``, keyed by address family.

        Mirrors ``netifaces.ifaddresses()``: each entry is a dict with
        ``addr`` and, for IPv4, ``netmask``. Returns an empty dict for an
        unknown interface rather than raising, matching how the callers
        use it.
        """
        adapter = windows_api.get_adapter(interface)

        if adapter is None:
            return {}

        result: dict[int, list[dict[str, str]]] = {}

        if adapter.ipv4:
            result[AF_INET] = [
                {"addr": address, "netmask": adapter.netmask_for(address) or ""}
                for address in adapter.ipv4
            ]

        if adapter.ipv6:
            result[AF_INET6] = [
                {"addr": address, "netmask": str(adapter.prefix_lengths.get(address, ""))}
                for address in adapter.ipv6
            ]

        if adapter.mac_address:
            result[AF_LINK] = [{"addr": adapter.mac_address}]

        return result

    @classmethod
    def ipv4(cls, interface: str) -> list[dict[str, str]]:
        """Return the IPv4 addresses on ``interface``."""
        return cls.addresses(interface).get(AF_INET, [])

    @classmethod
    def ipv6(cls, interface: str) -> list[dict[str, str]]:
        """Return the IPv6 addresses on ``interface``."""
        return cls.addresses(interface).get(AF_INET6, [])

    @staticmethod
    def mac(interface: str) -> str:
        """
        Return the MAC address of ``interface`` as ``AA:BB:CC:DD:EE:FF``.

        Returns an empty string for interfaces with no hardware address,
        such as the loopback pseudo-interface.
        """
        adapter = windows_api.get_adapter(interface)

        if adapter is not None and adapter.mac_address:
            return adapter.mac_address

        # Backstop: psutil exposes the link-layer address too.
        for item in psutil.net_if_addrs().get(interface, []):
            if item.family == getattr(psutil, "AF_LINK", socket.AF_UNSPEC):
                return (item.address or "").replace("-", ":").upper()

        return ""

    @staticmethod
    def dns_servers(interface: str | None = None) -> list[str]:
        """
        Return DNS servers for ``interface``, or for all up adapters.

        This has no ``netifaces`` equivalent — netifaces could not report
        DNS at all — but the IP Helper API provides it for free, and
        several callers need it.
        """
        if interface is None:
            return windows_api.dns_servers()

        adapter = windows_api.get_adapter(interface)

        return list(adapter.dns_servers) if adapter else []
