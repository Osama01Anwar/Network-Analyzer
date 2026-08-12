"""
Input validation for values crossing a system boundary.

Every predicate returns a bool and never raises, so it is safe to use in
a filter or conditional. The ``require_*`` helpers raise a typed
exception instead, for the cases where an invalid value must stop the
operation rather than be skipped.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Final

from utils.exceptions import InvalidNetworkError, NetworkAnalyzerError

MAC_REGEX: Final = re.compile(r"^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$")

#: Hostname labels per RFC 1123: alphanumerics and hyphens, not
#: hyphen-initial or hyphen-final, at most 63 characters each.
HOSTNAME_LABEL_REGEX: Final = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)$")

SSID_MAX_BYTES: Final = 32
PORT_MIN: Final = 1
PORT_MAX: Final = 65535


def validate_mac(mac: str) -> bool:
    """Whether ``mac`` is a well-formed MAC address."""
    return bool(MAC_REGEX.fullmatch(mac.strip()))


def validate_ipv4(address: str) -> bool:
    """Whether ``address`` is a valid IPv4 address."""
    try:
        ipaddress.IPv4Address(address.strip())
        return True
    except (ipaddress.AddressValueError, ValueError):
        return False


def validate_ipv6(address: str) -> bool:
    """Whether ``address`` is a valid IPv6 address."""
    try:
        ipaddress.IPv6Address(address.strip())
        return True
    except (ipaddress.AddressValueError, ValueError):
        return False


def validate_ip(address: str) -> bool:
    """Whether ``address`` is a valid IPv4 or IPv6 address."""
    return validate_ipv4(address) or validate_ipv6(address)


def validate_port(port: int) -> bool:
    """Whether ``port`` is within the valid TCP/UDP range."""
    return isinstance(port, int) and PORT_MIN <= port <= PORT_MAX


def validate_port_range(start: int, end: int) -> bool:
    """Whether ``start`` and ``end`` form a valid, ordered port range."""
    return validate_port(start) and validate_port(end) and start <= end


def validate_network(network: str) -> bool:
    """
    Whether ``network`` is valid CIDR notation, e.g. ``192.168.0.0/24``.

    Host bits set (``192.168.0.51/24``) are rejected, because a scan
    target must name a network, not an address inside one.
    """
    try:
        ipaddress.ip_network(network.strip(), strict=True)
        return True
    except (ValueError, TypeError):
        return False


def validate_hostname(hostname: str) -> bool:
    """Whether ``hostname`` is a syntactically valid DNS name."""
    candidate = hostname.strip().rstrip(".")

    if not candidate or len(candidate) > 253:
        return False

    return all(HOSTNAME_LABEL_REGEX.fullmatch(label) for label in candidate.split("."))


def validate_host(host: str) -> bool:
    """Whether ``host`` is usable as a target: an IP address or hostname."""
    return validate_ip(host) or validate_hostname(host)


def validate_ssid(ssid: str) -> bool:
    """
    Whether ``ssid`` is a valid network name.

    The 802.11 limit is 32 *bytes*, not characters, so a name using
    multi-byte UTF-8 can be too long while looking short.
    """
    return 0 < len(ssid.encode("utf-8")) <= SSID_MAX_BYTES


def validate_mtu(mtu: int) -> bool:
    """Whether ``mtu`` is within the range IPv4 permits."""
    return isinstance(mtu, int) and 576 <= mtu <= 9216


def validate_percentage(value: float) -> bool:
    """Whether ``value`` lies between 0 and 100 inclusive."""
    return 0.0 <= float(value) <= 100.0


def validate_rssi(rssi: int) -> bool:
    """Whether ``rssi`` is a plausible Wi-Fi signal strength in dBm."""
    return -120 <= rssi <= 0


def is_private_ip(address: str) -> bool:
    """Whether ``address`` is in RFC 1918 / RFC 4193 private space."""
    try:
        return ipaddress.ip_address(address.strip()).is_private
    except ValueError:
        return False


def is_loopback_ip(address: str) -> bool:
    """Whether ``address`` is a loopback address."""
    try:
        return ipaddress.ip_address(address.strip()).is_loopback
    except ValueError:
        return False


def is_link_local_ip(address: str) -> bool:
    """
    Whether ``address`` is link-local (``169.254.0.0/16``, ``fe80::/10``).

    A link-local IPv4 address means DHCP failed, so this is a useful
    diagnostic signal rather than just a classification.
    """
    try:
        return ipaddress.ip_address(address.strip()).is_link_local
    except ValueError:
        return False


def is_multicast_ip(address: str) -> bool:
    """Whether ``address`` is a multicast address."""
    try:
        return ipaddress.ip_address(address.strip()).is_multicast
    except ValueError:
        return False


def is_same_subnet(first: str, second: str, netmask: str) -> bool:
    """Whether two IPv4 addresses share a subnet under ``netmask``."""
    try:
        network = ipaddress.IPv4Interface(f"{first}/{netmask}").network

        return ipaddress.IPv4Address(second) in network
    except (ValueError, ipaddress.AddressValueError):
        return False


# -- raising variants ------------------------------------------------------


def require_network(network: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    """
    Parse ``network`` as CIDR, raising if it is not valid.

    Raises:
        InvalidNetworkError: If ``network`` is not valid CIDR notation.
    """
    try:
        return ipaddress.ip_network(network.strip(), strict=True)
    except (ValueError, TypeError) as exc:
        raise InvalidNetworkError(
            f"{network!r} is not a valid network in CIDR notation "
            "(expected something like 192.168.0.0/24)"
        ) from exc


def require_host(host: str) -> str:
    """
    Return ``host`` if it is a usable target, raising otherwise.

    Raises:
        NetworkAnalyzerError: If ``host`` is neither an IP nor a hostname.
    """
    candidate = host.strip()

    if not validate_host(candidate):
        raise NetworkAnalyzerError(f"{host!r} is not a valid IP address or hostname")

    return candidate


def require_port(port: int) -> int:
    """
    Return ``port`` if valid, raising otherwise.

    Raises:
        NetworkAnalyzerError: If ``port`` is outside 1-65535.
    """
    if not validate_port(port):
        raise NetworkAnalyzerError(f"{port!r} is not a valid port (expected {PORT_MIN}-{PORT_MAX})")

    return port
