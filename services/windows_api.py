"""
Direct bindings to the Windows IP Helper API (``iphlpapi.dll``).

This module wraps ``GetAdaptersAddresses``, which returns — in a single
call — the adapter data that would otherwise require WMI, ``netsh`` and
``route print`` combined: friendly name, description, MAC, IPv4/IPv6
addresses, default gateways, DNS servers, DHCP server, MTU, link speed
and operational status.

Why ctypes rather than WMI
--------------------------
WMI is a COM client. Any thread that touches it must first call
``CoInitialize``, and :class:`core.connection_manager.ConnectionManager`
resolves the default gateway from inside a ``ThreadPoolExecutor``. The IP
Helper API has no such requirement, is roughly an order of magnitude
faster, and spawns no subprocess.

All public functions are pure reads and safe to call from any thread.
"""

from __future__ import annotations

import ctypes
import socket
from ctypes import POINTER, Structure, byref, wintypes
from dataclasses import dataclass, field
from typing import Any, Final

# --------------------------------------------------------------------------
# Constants
# --------------------------------------------------------------------------

AF_UNSPEC: Final = 0
AF_INET: Final = 2
AF_INET6: Final = 23  # AF_INET6 is 23 on Windows, not 10 as on Linux

ERROR_SUCCESS: Final = 0
ERROR_BUFFER_OVERFLOW: Final = 111
ERROR_NO_DATA: Final = 232

GAA_FLAG_INCLUDE_PREFIX: Final = 0x0010
GAA_FLAG_INCLUDE_GATEWAYS: Final = 0x0080
GAA_FLAG_INCLUDE_ALL_INTERFACES: Final = 0x0100

MAX_ADAPTER_ADDRESS_LENGTH: Final = 8

#: ``IfOperStatus`` values, per the IP-MIB definition in RFC 2863.
OPER_STATUS: Final[dict[int, str]] = {
    1: "Up",
    2: "Down",
    3: "Testing",
    4: "Unknown",
    5: "Dormant",
    6: "NotPresent",
    7: "LowerLayerDown",
}

#: ``IfType`` values that matter here, from the IANA ifType registry.
IF_TYPE: Final[dict[int, str]] = {
    1: "Other",
    6: "Ethernet",
    23: "PPP",
    24: "Loopback",
    71: "Wireless",
    131: "Tunnel",
    144: "IEEE1394",
}

IF_TYPE_ETHERNET: Final = 6
IF_TYPE_LOOPBACK: Final = 24
IF_TYPE_WIRELESS: Final = 71
IF_TYPE_TUNNEL: Final = 131


# --------------------------------------------------------------------------
# ctypes structure definitions
# --------------------------------------------------------------------------


class _SOCKADDR(Structure):
    _fields_ = [
        ("sa_family", wintypes.USHORT),
        ("sa_data", ctypes.c_byte * 26),
    ]


class _SOCKET_ADDRESS(Structure):
    _fields_ = [
        ("lpSockaddr", POINTER(_SOCKADDR)),
        ("iSockaddrLength", wintypes.INT),
    ]


class _IP_ADAPTER_UNICAST_ADDRESS(Structure):
    pass


_IP_ADAPTER_UNICAST_ADDRESS._fields_ = [
    ("Length", wintypes.ULONG),
    ("Flags", wintypes.DWORD),
    ("Next", POINTER(_IP_ADAPTER_UNICAST_ADDRESS)),
    ("Address", _SOCKET_ADDRESS),
    ("PrefixOrigin", wintypes.INT),
    ("SuffixOrigin", wintypes.INT),
    ("DadState", wintypes.INT),
    ("ValidLifetime", wintypes.ULONG),
    ("PreferredLifetime", wintypes.ULONG),
    ("LeaseLifetime", wintypes.ULONG),
    ("OnLinkPrefixLength", ctypes.c_ubyte),
]


class _IP_ADAPTER_ANYCAST_ADDRESS(Structure):
    pass


_IP_ADAPTER_ANYCAST_ADDRESS._fields_ = [
    ("Length", wintypes.ULONG),
    ("Flags", wintypes.DWORD),
    ("Next", POINTER(_IP_ADAPTER_ANYCAST_ADDRESS)),
    ("Address", _SOCKET_ADDRESS),
]


class _IP_ADAPTER_DNS_SERVER_ADDRESS(Structure):
    pass


_IP_ADAPTER_DNS_SERVER_ADDRESS._fields_ = [
    ("Length", wintypes.ULONG),
    ("Reserved", wintypes.DWORD),
    ("Next", POINTER(_IP_ADAPTER_DNS_SERVER_ADDRESS)),
    ("Address", _SOCKET_ADDRESS),
]


class _IP_ADAPTER_GATEWAY_ADDRESS(Structure):
    pass


_IP_ADAPTER_GATEWAY_ADDRESS._fields_ = [
    ("Length", wintypes.ULONG),
    ("Reserved", wintypes.DWORD),
    ("Next", POINTER(_IP_ADAPTER_GATEWAY_ADDRESS)),
    ("Address", _SOCKET_ADDRESS),
]


class _IP_ADAPTER_PREFIX(Structure):
    pass


_IP_ADAPTER_PREFIX._fields_ = [
    ("Length", wintypes.ULONG),
    ("Flags", wintypes.DWORD),
    ("Next", POINTER(_IP_ADAPTER_PREFIX)),
    ("Address", _SOCKET_ADDRESS),
    ("PrefixLength", wintypes.ULONG),
]


class _NET_LUID(Structure):
    _fields_ = [("Value", ctypes.c_ulonglong)]


class _GUID(Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class _IP_ADAPTER_ADDRESSES(Structure):
    pass


_IP_ADAPTER_ADDRESSES._fields_ = [
    ("Length", wintypes.ULONG),
    ("IfIndex", wintypes.DWORD),
    ("Next", POINTER(_IP_ADAPTER_ADDRESSES)),
    ("AdapterName", ctypes.c_char_p),
    ("FirstUnicastAddress", POINTER(_IP_ADAPTER_UNICAST_ADDRESS)),
    ("FirstAnycastAddress", POINTER(_IP_ADAPTER_ANYCAST_ADDRESS)),
    ("FirstMulticastAddress", ctypes.c_void_p),
    ("FirstDnsServerAddress", POINTER(_IP_ADAPTER_DNS_SERVER_ADDRESS)),
    ("DnsSuffix", ctypes.c_wchar_p),
    ("Description", ctypes.c_wchar_p),
    ("FriendlyName", ctypes.c_wchar_p),
    ("PhysicalAddress", ctypes.c_ubyte * MAX_ADAPTER_ADDRESS_LENGTH),
    ("PhysicalAddressLength", wintypes.DWORD),
    ("Flags", wintypes.DWORD),
    ("Mtu", wintypes.DWORD),
    ("IfType", wintypes.DWORD),
    ("OperStatus", wintypes.INT),
    ("Ipv6IfIndex", wintypes.DWORD),
    ("ZoneIndices", wintypes.DWORD * 16),
    ("FirstPrefix", POINTER(_IP_ADAPTER_PREFIX)),
    ("TransmitLinkSpeed", ctypes.c_ulonglong),
    ("ReceiveLinkSpeed", ctypes.c_ulonglong),
    ("FirstWinsServerAddress", ctypes.c_void_p),
    ("FirstGatewayAddress", POINTER(_IP_ADAPTER_GATEWAY_ADDRESS)),
    ("Ipv4Metric", wintypes.ULONG),
    ("Ipv6Metric", wintypes.ULONG),
    ("Luid", _NET_LUID),
    ("Dhcpv4Server", _SOCKET_ADDRESS),
    ("CompartmentId", wintypes.DWORD),
    ("NetworkGuid", _GUID),
    ("ConnectionType", wintypes.INT),
    ("TunnelType", wintypes.INT),
    ("Dhcpv6Server", _SOCKET_ADDRESS),
    ("Dhcpv6ClientDuid", ctypes.c_ubyte * 130),
    ("Dhcpv6ClientDuidLength", wintypes.ULONG),
    ("Dhcpv6Iaid", wintypes.ULONG),
    ("FirstDnsSuffix", ctypes.c_void_p),
]

_iphlpapi = ctypes.WinDLL("iphlpapi.dll")
_GetAdaptersAddresses = _iphlpapi.GetAdaptersAddresses
_GetAdaptersAddresses.argtypes = [
    wintypes.ULONG,
    wintypes.ULONG,
    ctypes.c_void_p,
    POINTER(_IP_ADAPTER_ADDRESSES),
    POINTER(wintypes.ULONG),
]
_GetAdaptersAddresses.restype = wintypes.ULONG


# --------------------------------------------------------------------------
# Public data model
# --------------------------------------------------------------------------


@dataclass(slots=True)
class AdapterInfo:
    """A single network adapter as reported by the IP Helper API."""

    name: str
    """Friendly name, e.g. ``"Wi-Fi"`` — matches psutil's interface key."""

    description: str

    guid: str
    """Adapter GUID in brace form, e.g. ``"{2C1A...}"``."""

    interface_index: int
    ipv6_interface_index: int
    mac_address: str
    if_type: int
    if_type_name: str
    oper_status: str
    mtu: int
    transmit_speed_bps: int
    receive_speed_bps: int
    dns_suffix: str
    ipv4_metric: int
    ipv6_metric: int
    dhcp_server: str

    ipv4: list[str] = field(default_factory=list)
    ipv6: list[str] = field(default_factory=list)
    prefix_lengths: dict[str, int] = field(default_factory=dict)
    gateways_v4: list[str] = field(default_factory=list)
    gateways_v6: list[str] = field(default_factory=list)
    dns_servers: list[str] = field(default_factory=list)

    @property
    def is_up(self) -> bool:
        """Whether the adapter is operationally up."""
        return self.oper_status == "Up"

    @property
    def is_loopback(self) -> bool:
        """Whether this is the loopback pseudo-adapter."""
        return self.if_type == IF_TYPE_LOOPBACK

    @property
    def is_wireless(self) -> bool:
        """Whether this is an 802.11 wireless adapter."""
        return self.if_type == IF_TYPE_WIRELESS

    @property
    def is_tunnel(self) -> bool:
        """Whether this is a tunnel adapter, commonly a VPN."""
        return self.if_type == IF_TYPE_TUNNEL

    @property
    def default_gateway(self) -> str | None:
        """The adapter's first IPv4 gateway, if it has one."""
        return self.gateways_v4[0] if self.gateways_v4 else None

    def netmask_for(self, address: str) -> str | None:
        """
        Return the dotted-quad subnet mask for an IPv4 ``address``.

        Returns ``None`` for IPv6 or for an address this adapter does not
        own, since a prefix length has no dotted-quad form in those cases.
        """
        prefix = self.prefix_lengths.get(address)

        if prefix is None or address not in self.ipv4:
            return None

        bits = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF

        return ".".join(str((bits >> shift) & 0xFF) for shift in (24, 16, 8, 0))


# --------------------------------------------------------------------------
# Conversion helpers
# --------------------------------------------------------------------------


def _sockaddr_to_string(sockaddr: Any) -> str:
    """Convert a ``SOCKADDR`` pointer to a printable address string."""
    if not sockaddr:
        return ""

    family = sockaddr.contents.sa_family
    raw = bytes(sockaddr.contents.sa_data)

    try:
        if family == AF_INET:
            # sa_data holds 2 bytes of port, then the 4-byte address.
            return socket.inet_ntop(socket.AF_INET, raw[2:6])

        if family == AF_INET6:
            # sa_data holds 2 bytes port, 4 bytes flowinfo, then 16 bytes.
            return socket.inet_ntop(socket.AF_INET6, raw[6:22])
    except (ValueError, OSError):
        return ""

    return ""


def _iterate(first: Any) -> Any:
    """Walk a Windows singly-linked list of ``Next``-chained structures."""
    current = first

    while current:
        yield current.contents
        current = current.contents.Next


def _format_mac(raw: Any, length: int) -> str:
    """Render a ``PhysicalAddress`` byte array as ``AA:BB:CC:DD:EE:FF``."""
    if not length:
        return ""

    usable = min(length, MAX_ADAPTER_ADDRESS_LENGTH)

    return ":".join(f"{raw[index]:02X}" for index in range(usable))


def _build(entry: _IP_ADAPTER_ADDRESSES) -> AdapterInfo:
    """Materialise one ``IP_ADAPTER_ADDRESSES`` entry into an `AdapterInfo`."""
    info = AdapterInfo(
        name=entry.FriendlyName or "",
        description=entry.Description or "",
        guid=(entry.AdapterName or b"").decode("ascii", errors="replace"),
        interface_index=int(entry.IfIndex),
        ipv6_interface_index=int(entry.Ipv6IfIndex),
        mac_address=_format_mac(
            entry.PhysicalAddress,
            int(entry.PhysicalAddressLength),
        ),
        if_type=int(entry.IfType),
        if_type_name=IF_TYPE.get(int(entry.IfType), f"Type{entry.IfType}"),
        oper_status=OPER_STATUS.get(int(entry.OperStatus), "Unknown"),
        mtu=int(entry.Mtu),
        transmit_speed_bps=int(entry.TransmitLinkSpeed),
        receive_speed_bps=int(entry.ReceiveLinkSpeed),
        dns_suffix=entry.DnsSuffix or "",
        ipv4_metric=int(entry.Ipv4Metric),
        ipv6_metric=int(entry.Ipv6Metric),
        dhcp_server=_sockaddr_to_string(entry.Dhcpv4Server.lpSockaddr),
    )

    for unicast in _iterate(entry.FirstUnicastAddress):
        address = _sockaddr_to_string(unicast.Address.lpSockaddr)

        if not address:
            continue

        if ":" in address:
            info.ipv6.append(address)
        else:
            info.ipv4.append(address)

        info.prefix_lengths[address] = int(unicast.OnLinkPrefixLength)

    for gateway in _iterate(entry.FirstGatewayAddress):
        address = _sockaddr_to_string(gateway.Address.lpSockaddr)

        if not address:
            continue

        if ":" in address:
            info.gateways_v6.append(address)
        else:
            info.gateways_v4.append(address)

    for dns in _iterate(entry.FirstDnsServerAddress):
        address = _sockaddr_to_string(dns.Address.lpSockaddr)

        if address and address not in info.dns_servers:
            info.dns_servers.append(address)

    return info


# --------------------------------------------------------------------------
# Public API
# --------------------------------------------------------------------------


def get_adapters(include_all: bool = False) -> list[AdapterInfo]:
    """
    Return every network adapter known to Windows.

    Args:
        include_all: Include adapters that are administratively down.
            Defaults to ``False``, matching what users expect to see.

    Returns:
        A list of :class:`AdapterInfo`, empty if Windows reports no data.

    Raises:
        OSError: If ``GetAdaptersAddresses`` fails for any reason other
            than "no data", carrying the Windows error code.
    """
    flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_INCLUDE_PREFIX

    if include_all:
        flags |= GAA_FLAG_INCLUDE_ALL_INTERFACES

    size = wintypes.ULONG(0)

    # The first call sizes the buffer; the API reports how much it needs.
    result = _GetAdaptersAddresses(AF_UNSPEC, flags, None, None, byref(size))

    if result == ERROR_NO_DATA:
        return []

    if result != ERROR_BUFFER_OVERFLOW:
        raise OSError(result, f"GetAdaptersAddresses sizing failed (code {result})")

    buffer = ctypes.create_string_buffer(size.value)
    table = ctypes.cast(buffer, POINTER(_IP_ADAPTER_ADDRESSES))

    result = _GetAdaptersAddresses(AF_UNSPEC, flags, None, table, byref(size))

    if result == ERROR_NO_DATA:
        return []

    if result != ERROR_SUCCESS:
        raise OSError(result, f"GetAdaptersAddresses failed (code {result})")

    return [_build(entry) for entry in _iterate(table)]


def get_adapter(name: str) -> AdapterInfo | None:
    """
    Return the adapter whose friendly name matches ``name``, if present.

    Real adapters are searched first. Only if none matches do we retry
    with ``include_all``, which additionally exposes NDIS filter modules
    and administratively hidden interfaces.
    """
    for include_all in (False, True):
        for adapter in get_adapters(include_all=include_all):
            if adapter.name == name:
                return adapter

    return None


def default_gateway() -> tuple[str, str] | None:
    """
    Return the active IPv4 default gateway as ``(address, interface_name)``.

    Selection mirrors the Windows routing table: among up adapters that
    advertise an IPv4 gateway, the one with the lowest interface metric
    wins. Loopback and gateway-less adapters are ignored.
    """
    candidates = [
        adapter
        for adapter in get_adapters()
        if adapter.is_up and adapter.gateways_v4 and not adapter.is_loopback
    ]

    if not candidates:
        return None

    best = min(candidates, key=lambda adapter: adapter.ipv4_metric)

    return best.gateways_v4[0], best.name


def default_gateway_v6() -> tuple[str, str] | None:
    """Return the active IPv6 default gateway as ``(address, interface)``."""
    candidates = [
        adapter
        for adapter in get_adapters()
        if adapter.is_up and adapter.gateways_v6 and not adapter.is_loopback
    ]

    if not candidates:
        return None

    best = min(candidates, key=lambda adapter: adapter.ipv6_metric)

    return best.gateways_v6[0], best.name


def dns_servers() -> list[str]:
    """Return every distinct DNS server across all up adapters, in order."""
    servers: list[str] = []

    for adapter in get_adapters():
        if not adapter.is_up:
            continue

        for server in adapter.dns_servers:
            if server not in servers:
                servers.append(server)

    return servers


def is_available() -> bool:
    """Whether the IP Helper API is usable on this machine."""
    try:
        get_adapters()
        return True
    except OSError:
        return False
