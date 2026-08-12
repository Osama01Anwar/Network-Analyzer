"""
Discovery and classification of every network adapter on the machine.
"""

from __future__ import annotations

from typing import Any

from rich.table import Table

from models.adapter import Adapter
from services import windows_api
from services.netifaces_service import NetifacesService
from services.psutil_service import InterfaceStats, PsutilService
from services.wmi_service import AdapterWMI, WMIService

#: Raw ``Win32_NetworkAdapter.AdapterType`` strings mapped onto this
#: application's category names, so that display and filtering agree.
ADAPTER_TYPE_ALIASES: dict[str, str] = {
    "ethernet 802.3": "Ethernet",
    "token ring 802.5": "Token Ring",
    "wireless": "Wireless",
    "fddi": "FDDI",
    "atm": "ATM",
    "infrared": "Infrared",
    "tunnel": "Tunnel",
}

#: Highest link speed treated as a genuine reading, in megabits per
#: second. Nothing on a consumer machine exceeds 400 Gbps.
MAX_PLAUSIBLE_SPEED_MBPS: int = 400_000

#: Saturated integers Windows drivers use to mean "link speed unknown",
#: in bits per second. These must be rejected by exact value, not by
#: magnitude: 0xFFFFFFFF works out to a plausible-looking 4294 Mbps and
#: would otherwise be reported as a real 4.3 Gbps link.
LINK_SPEED_SENTINELS: frozenset[int] = frozenset(
    {
        0xFFFFFFFF,  # 32-bit "unknown"
        0x7FFFFFFFFFFFFFFF,  # signed 64-bit max
        0xFFFFFFFFFFFFFFFF,  # unsigned 64-bit max
    }
)


def link_speed_mbps(bits_per_second: int) -> int | None:
    """
    Convert a link speed in bits per second to megabits per second.

    Returns:
        The speed in Mbps, or ``None`` when the driver reported zero or
        one of the "unknown" sentinel values.
    """
    if bits_per_second <= 0 or bits_per_second in LINK_SPEED_SENTINELS:
        return None

    mbps = int(bits_per_second // 1_000_000)

    if mbps <= 0 or mbps > MAX_PLAUSIBLE_SPEED_MBPS:
        return None

    return mbps


def normalize_mac(address: str) -> str:
    """
    Render a MAC address as upper-case, colon-separated octets.

    psutil returns ``AA-BB-CC-DD-EE-FF`` while WMI and the IP Helper API
    return ``AA:BB:CC:DD:EE:FF``. Normalising here keeps display, export
    and vendor lookups from having to care which source won.
    """
    return address.replace("-", ":").upper().strip()


class AdapterManager:
    """
    Collects detailed information about all network adapters.
    """

    def __init__(self) -> None:
        self._psutil = PsutilService()
        self._wmi = WMIService()
        self._netifaces = NetifacesService()

        self._wmi_by_name: dict[str, AdapterWMI] = {}
        self._iphlp_by_name: dict[str, windows_api.AdapterInfo] = {}
        self.refresh()

    def refresh(self) -> None:
        """
        Refresh all cached service data.
        """
        self._psutil.refresh()

        self._wmi_by_name = {adapter.name: adapter for adapter in self._wmi.adapters()}

        # The IP Helper API reports an authoritative IANA ifType per
        # adapter. That is the only reliable way to classify adapters
        # whose names give nothing away -- Wi-Fi Direct virtual radios,
        # for instance, are named "Local Area Connection* 9" yet are
        # genuinely wireless.
        try:
            self._iphlp_by_name = {
                adapter.name: adapter for adapter in windows_api.get_adapters(include_all=True)
            }
        except OSError:
            self._iphlp_by_name = {}

    def adapters(self) -> list[Adapter]:
        """
        Return all discovered adapters.
        """
        self.refresh()

        adapters: list[Adapter] = []

        for interface in self._psutil.interfaces():
            adapters.append(self._build_adapter(interface))

        return adapters

    def names(self) -> list[str]:
        """
        Return all interface names.
        """
        return self._psutil.interfaces()

    def exists(self, interface: str) -> bool:
        """
        Check if an interface exists.
        """
        return self._psutil.interface_exists(interface)

    def adapter(self, interface: str) -> Adapter | None:
        """
        Return one adapter by interface name.
        """
        if not self.exists(interface):
            return None

        return self._build_adapter(interface)

    def connected(self) -> list[Adapter]:
        """
        Return only connected adapters.
        """
        return [adapter for adapter in self.adapters() if adapter.is_connected()]

    def wireless(self) -> list[Adapter]:
        """
        Return Wi-Fi adapters.
        """
        return [adapter for adapter in self.adapters() if adapter.is_wireless]

    def ethernet(self) -> list[Adapter]:
        """
        Return Ethernet adapters.
        """
        return [
            adapter
            for adapter in self.adapters()
            if (not adapter.is_wireless and not adapter.is_virtual and not adapter.is_loopback)
        ]

    def vpn(self) -> list[Adapter]:
        return [adapter for adapter in self.adapters() if adapter.is_vpn]

    def loopback(self) -> list[Adapter]:
        return [adapter for adapter in self.adapters() if adapter.is_loopback]

    def virtual(self) -> list[Adapter]:
        return [adapter for adapter in self.adapters() if adapter.is_virtual]

    def _build_adapter(
        self,
        interface: str,
    ) -> Adapter:
        """
        Construct an Adapter model.
        """

        adapter = Adapter(name=interface)

        self._populate_addresses(
            adapter,
            interface,
        )

        self._populate_stats(
            adapter,
            interface,
        )

        self._populate_io(
            adapter,
            interface,
        )

        self._populate_gateway(
            adapter,
            interface,
        )

        self._populate_wmi(
            adapter,
            interface,
        )

        self._populate_iphlp(
            adapter,
            interface,
        )

        self._detect_type(adapter)

        return adapter

    def _populate_iphlp(
        self,
        adapter: Adapter,
        interface: str,
    ) -> None:
        """
        Backfill fields the IP Helper API knows but WMI did not report.

        WMI's ``Win32_NetworkAdapter`` misses several real interfaces --
        the Hyper-V virtual switch, the loopback pseudo-interface and
        Wi-Fi Direct radios all come back with an empty description. The
        IP Helper API describes every one of them, and an accurate
        description feeds directly into :meth:`_detect_type`.

        Existing values always win; this only fills gaps.
        """
        info = self._iphlp_by_name.get(interface)

        if info is None:
            return

        if not adapter.description:
            adapter.description = info.description

        if not adapter.mac_address:
            adapter.mac_address = normalize_mac(info.mac_address)

        if adapter.mtu is None and info.mtu:
            adapter.mtu = info.mtu

        if adapter.interface_index is None:
            adapter.interface_index = info.interface_index

        if not adapter.dns_servers:
            adapter.dns_servers = list(info.dns_servers)

        if adapter.gateway is None and info.default_gateway:
            adapter.gateway = info.default_gateway

        if not adapter.speed_mbps:
            speed = link_speed_mbps(info.receive_speed_bps)

            if speed is not None:
                adapter.speed_mbps = speed

    def _populate_addresses(
        self,
        adapter: Adapter,
        interface: str,
    ) -> None:
        addresses = self._psutil.addresses(interface)

        for address in addresses:

            if address.family == "IPv4":
                adapter.ipv4.append(address.address)

                if address.netmask:
                    adapter.subnet_masks.append(address.netmask)

            elif address.family == "IPv6":
                adapter.ipv6.append(address.address)

            elif address.family == "MAC":
                adapter.mac_address = normalize_mac(address.address)

    def _populate_stats(
        self,
        adapter: Adapter,
        interface: str,
    ) -> None:
        stats: InterfaceStats | None = self._psutil.stats(interface)

        if stats is None:
            return

        adapter.enabled = stats.is_up
        adapter.status = "Up" if stats.is_up else "Down"
        adapter.mtu = stats.mtu
        # psutil reports this in Mbps already, but still surfaces the
        # driver's saturated "unknown" value on some NICs.
        adapter.speed_mbps = link_speed_mbps(stats.speed_mbps * 1_000_000)

    def _populate_io(
        self,
        adapter: Adapter,
        interface: str,
    ) -> None:
        """
        Populate interface I/O counters.
        """
        counters = self._psutil.interface_io(interface)

        if counters is None:
            return

        adapter.bytes_sent = counters["bytes_sent"]
        adapter.bytes_received = counters["bytes_recv"]

        adapter.packets_sent = counters["packets_sent"]
        adapter.packets_received = counters["packets_recv"]

        adapter.errors_in = counters["errin"]
        adapter.errors_out = counters["errout"]

        adapter.drops_in = counters["dropin"]
        adapter.drops_out = counters["dropout"]

    def _populate_gateway(
        self,
        adapter: Adapter,
        interface: str,
    ) -> None:
        """
        Populate default gateway information.
        """
        gateway = self._netifaces.default_gateway()

        if gateway is None:
            return

        if gateway.interface == interface:
            adapter.gateway = gateway.address

    def _populate_wmi(
        self,
        adapter: Adapter,
        interface: str,
    ) -> None:
        """
        Merge Windows WMI data into the adapter model.
        """
        wmi_adapter = self._find_wmi_adapter(interface)

        if wmi_adapter is None:
            return

        adapter.description = wmi_adapter.description
        adapter.manufacturer = wmi_adapter.manufacturer
        adapter.adapter_type = wmi_adapter.adapter_type

        adapter.interface_index = wmi_adapter.interface_index

        adapter.driver_name = wmi_adapter.service_name

        if wmi_adapter.speed:
            speed = link_speed_mbps(wmi_adapter.speed)

            if speed is not None:
                adapter.speed_mbps = speed

        if wmi_adapter.mac_address:
            adapter.mac_address = normalize_mac(wmi_adapter.mac_address)

        adapter.enabled = wmi_adapter.enabled

        if adapter.enabled:
            adapter.status = "Up"
        else:
            adapter.status = "Down"

    def _find_wmi_adapter(
        self,
        interface: str,
    ) -> AdapterWMI | None:
        """
        Find the matching WMI adapter.
        """
        if interface in self._wmi_by_name:
            return self._wmi_by_name[interface]

        interface_lower = interface.casefold()

        for adapter in self._wmi_by_name.values():

            if (
                adapter.net_connection_id
                and adapter.net_connection_id.casefold() == interface_lower
            ):
                return adapter

            if adapter.description.casefold() == interface_lower:
                return adapter

            if adapter.name.casefold() == interface_lower:
                return adapter

        return None

    def _detect_type(
        self,
        adapter: Adapter,
    ) -> None:
        """
        Detect adapter category.

        The IANA ``ifType`` reported by the IP Helper API is authoritative
        and is trusted whenever it is available; name and description
        keywords are only a fallback for adapters Windows does not
        classify. VPN and virtual detection stay keyword-driven, because
        Windows models most VPN adapters as plain Ethernet and offers no
        ifType that distinguishes them.
        """
        text = " ".join(
            [
                adapter.name,
                adapter.description,
                adapter.adapter_type,
                adapter.driver_name,
            ]
        ).casefold()

        info = self._iphlp_by_name.get(adapter.name)

        if info is not None:
            adapter.is_wireless = info.is_wireless
            adapter.is_loopback = info.is_loopback
        else:
            adapter.is_wireless = any(
                keyword in text
                for keyword in (
                    "wireless",
                    "wifi",
                    "wi-fi",
                    "wlan",
                    "802.11",
                )
            )

            adapter.is_loopback = "loopback" in text or adapter.name.casefold() == "loopback"

        adapter.is_virtual = any(
            keyword in text
            for keyword in (
                "virtual",
                "vmware",
                "hyper-v",
                "virtualbox",
                "docker",
                "npcap",
                "bluetooth",
            )
        )

        adapter.is_vpn = (info is not None and info.is_tunnel) or any(
            keyword in text
            for keyword in (
                "vpn",
                "tap",
                "tun",
                "wireguard",
                "openvpn",
                "nordlynx",
                "tailscale",
                "zerotier",
            )
        )

        if adapter.is_loopback:
            adapter.adapter_type = "Loopback"
        elif adapter.is_vpn:
            adapter.adapter_type = "VPN"
        elif adapter.is_wireless:
            adapter.adapter_type = "Wireless"
        elif adapter.is_virtual:
            adapter.adapter_type = "Virtual"
        else:
            # WMI reports raw MIB strings such as "Ethernet 802.3". Map
            # them onto this application's own category vocabulary so
            # filtering and display stay consistent across adapters.
            adapter.adapter_type = ADAPTER_TYPE_ALIASES.get(
                adapter.adapter_type.casefold(),
                adapter.adapter_type or "Ethernet",
            )

    def get_default_adapter(self) -> Adapter | None:
        """
        Return the adapter currently associated with the default gateway.
        """
        gateway = self._netifaces.default_gateway()

        if gateway is None:
            return None

        return self.adapter(gateway.interface)

    def get_by_name(
        self,
        name: str,
    ) -> Adapter | None:
        """
        Return an adapter by its interface name.
        """
        return self.adapter(name)

    def get_by_mac(
        self,
        mac_address: str,
    ) -> Adapter | None:
        """
        Return an adapter by MAC address.
        """
        mac = mac_address.casefold()

        for adapter in self.adapters():
            if adapter.mac_address.casefold() == mac:
                return adapter

        return None

    def get_by_ipv4(
        self,
        address: str,
    ) -> Adapter | None:
        """
        Return an adapter containing the given IPv4 address.
        """
        for adapter in self.adapters():
            if address in adapter.ipv4:
                return adapter

        return None

    def get_by_ipv6(
        self,
        address: str,
    ) -> Adapter | None:
        """
        Return an adapter containing the given IPv6 address.
        """
        for adapter in self.adapters():
            if address in adapter.ipv6:
                return adapter

        return None

    def active_adapter(self) -> Adapter | None:
        """
        Return the preferred active adapter.

        Preference:
            1. Default gateway interface
            2. First connected adapter
        """
        adapter = self.get_default_adapter()

        if adapter is not None:
            return adapter

        connected = self.connected()

        if connected:
            return connected[0]

        return None

    def statistics(self) -> dict[str, Any]:
        """
        Return adapter statistics.
        """
        adapters = self.adapters()

        return {
            "total": len(adapters),
            "connected": len([adapter for adapter in adapters if adapter.is_connected()]),
            "wireless": len([adapter for adapter in adapters if adapter.is_wireless]),
            "ethernet": len(
                [
                    adapter
                    for adapter in adapters
                    if (
                        not adapter.is_wireless
                        and not adapter.is_virtual
                        and not adapter.is_loopback
                    )
                ]
            ),
            "vpn": len([adapter for adapter in adapters if adapter.is_vpn]),
            "virtual": len([adapter for adapter in adapters if adapter.is_virtual]),
            "loopback": len([adapter for adapter in adapters if adapter.is_loopback]),
        }

    def as_dict(self) -> list[dict[str, Any]]:
        """
        Serialize all adapters.
        """
        data: list[dict[str, Any]] = []

        for adapter in self.adapters():
            data.append(
                {
                    "name": adapter.name,
                    "description": adapter.description,
                    "type": adapter.adapter_type,
                    "manufacturer": adapter.manufacturer,
                    "status": adapter.status,
                    "enabled": adapter.enabled,
                    "mac": adapter.mac_address,
                    "ipv4": adapter.ipv4,
                    "ipv6": adapter.ipv6,
                    "gateway": adapter.gateway,
                    "dns": adapter.dns_servers,
                    "mtu": adapter.mtu,
                    "speed": adapter.speed_mbps,
                    "driver": adapter.driver_name,
                    "driver_version": adapter.driver_version,
                    "interface_index": adapter.interface_index,
                    "wireless": adapter.is_wireless,
                    "virtual": adapter.is_virtual,
                    "vpn": adapter.is_vpn,
                    "loopback": adapter.is_loopback,
                    "bytes_sent": adapter.bytes_sent,
                    "bytes_received": adapter.bytes_received,
                    "packets_sent": adapter.packets_sent,
                    "packets_received": adapter.packets_received,
                    "errors_in": adapter.errors_in,
                    "errors_out": adapter.errors_out,
                    "drops_in": adapter.drops_in,
                    "drops_out": adapter.drops_out,
                }
            )

        return data

    def refresh_adapter(
        self,
        interface: str,
    ) -> Adapter | None:
        """
        Refresh and rebuild a single adapter.
        """
        self.refresh()

        return self.adapter(interface)

    def refresh_all(self) -> list[Adapter]:
        """
        Refresh all adapters.
        """
        self.refresh()

        return self.adapters()

    from rich.table import Table

    def primary_wireless(self) -> Adapter | None:
        """
        Return the first connected wireless adapter.
        """
        for adapter in self.connected():
            if adapter.is_wireless:
                return adapter

        return None

    def primary_ethernet(self) -> Adapter | None:
        """
        Return the first connected Ethernet adapter.
        """
        for adapter in self.connected():
            if not adapter.is_wireless and not adapter.is_virtual and not adapter.is_loopback:
                return adapter

        return None

    def filter(
        self,
        *,
        connected: bool | None = None,
        wireless: bool | None = None,
        virtual: bool | None = None,
        vpn: bool | None = None,
        loopback: bool | None = None,
    ) -> list[Adapter]:
        """
        Filter adapters by one or more properties.
        """
        adapters = self.adapters()

        if connected is not None:
            adapters = [a for a in adapters if a.is_connected() == connected]

        if wireless is not None:
            adapters = [a for a in adapters if a.is_wireless == wireless]

        if virtual is not None:
            adapters = [a for a in adapters if a.is_virtual == virtual]

        if vpn is not None:
            adapters = [a for a in adapters if a.is_vpn == vpn]

        if loopback is not None:
            adapters = [a for a in adapters if a.is_loopback == loopback]

        return adapters

    def table(self) -> Table:
        """
        Build a Rich table representing all adapters.
        """
        table = Table(title="Network Adapters")

        table.add_column("Interface")
        table.add_column("Type")
        table.add_column("Status")
        table.add_column("IPv4")
        table.add_column("MAC")
        table.add_column("Speed")

        for adapter in self.adapters():
            table.add_row(
                adapter.name,
                adapter.adapter_type,
                adapter.status,
                ", ".join(adapter.ipv4),
                adapter.mac_address,
                (f"{adapter.speed_mbps} Mbps" if adapter.speed_mbps else "-"),
            )

        return table

    def summary(self) -> dict[str, Any]:
        """
        Return a compact summary of the current adapter state.
        """
        active = self.active_adapter()

        return {
            "statistics": self.statistics(),
            "default_adapter": (active.name if active else None),
            "default_gateway": (active.gateway if active else None),
            "wireless": (self.primary_wireless().name if self.primary_wireless() else None),
            "ethernet": (self.primary_ethernet().name if self.primary_ethernet() else None),
        }

    def __iter__(self):
        return iter(self.adapters())

    def __len__(self) -> int:
        return len(self.adapters())

    def __contains__(self, interface: str) -> bool:
        return self.exists(interface)

    def __getitem__(
        self,
        interface: str,
    ) -> Adapter:
        adapter = self.adapter(interface)

        if adapter is None:
            raise KeyError(interface)

        return adapter

    def __repr__(self) -> str:
        return f"{self.__class__.__name__}" f"(adapters={len(self)})"
