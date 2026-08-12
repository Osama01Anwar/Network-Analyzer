"""
Unit and format conversions used across display, export and reporting.

Byte quantities use binary units (KiB-style steps of 1024) because that
is how operating systems report storage and transfer totals. Bit rates
use decimal units (steps of 1000) because that is how link speeds and
ISP throughput are specified. Mixing the two is a common source of
off-by-7% reporting errors, so the two families are kept separate here.
"""

from __future__ import annotations

import ipaddress
from datetime import datetime, timedelta
from typing import Final

BYTE_UNITS: Final = ("B", "KB", "MB", "GB", "TB", "PB")
BIT_UNITS: Final = ("bps", "Kbps", "Mbps", "Gbps", "Tbps")

BYTE_STEP: Final = 1024.0
BIT_STEP: Final = 1000.0


def bytes_to_human(size: float, precision: int = 2) -> str:
    """
    Format a byte count using binary units.

    Args:
        size: Number of bytes. Negative values keep their sign.
        precision: Decimal places to show.

    Examples:
        >>> bytes_to_human(1536)
        '1.50 KB'
    """
    sign = "-" if size < 0 else ""
    value = abs(float(size))

    for unit in BYTE_UNITS:
        if value < BYTE_STEP:
            return f"{sign}{value:.{precision}f} {unit}"

        value /= BYTE_STEP

    return f"{sign}{value:.{precision}f} EB"


def bits_to_human(bits: float, precision: int = 2) -> str:
    """
    Format a bit rate using decimal units.

    Args:
        bits: Rate in bits per second.
        precision: Decimal places to show.

    Examples:
        >>> bits_to_human(1_500_000)
        '1.50 Mbps'
    """
    sign = "-" if bits < 0 else ""
    value = abs(float(bits))

    for unit in BIT_UNITS:
        if value < BIT_STEP:
            return f"{sign}{value:.{precision}f} {unit}"

        value /= BIT_STEP

    return f"{sign}{value:.{precision}f} Pbps"


def bytes_per_second_to_human(rate: float, precision: int = 2) -> str:
    """Format a byte-per-second rate as a bit rate, e.g. ``'8.00 Mbps'``."""
    return bits_to_human(rate * 8, precision)


def bytes_to_mbps(rate: float) -> float:
    """Convert a byte-per-second rate to megabits per second."""
    return round(rate * 8 / 1_000_000, 2)


def mbps_to_bytes(mbps: float) -> float:
    """Convert megabits per second to bytes per second."""
    return mbps * 1_000_000 / 8


def seconds_to_human(seconds: float) -> str:
    """
    Format a duration as ``2d 3h 4m 5s``, omitting leading zero units.

    Examples:
        >>> seconds_to_human(3661)
        '1h 1m 1s'
    """
    if seconds < 0:
        return "0s"

    total = int(seconds)

    days, remainder = divmod(total, 86400)
    hours, remainder = divmod(remainder, 3600)
    minutes, secs = divmod(remainder, 60)

    parts = []

    if days:
        parts.append(f"{days}d")

    if hours or parts:
        parts.append(f"{hours}h")

    if minutes or parts:
        parts.append(f"{minutes}m")

    parts.append(f"{secs}s")

    return " ".join(parts)


def ms_to_human(milliseconds: float) -> str:
    """Format a latency in the most readable unit for its magnitude."""
    if milliseconds < 1:
        return f"{milliseconds * 1000:.0f} µs"

    if milliseconds < 1000:
        return f"{milliseconds:.1f} ms"

    return f"{milliseconds / 1000:.2f} s"


def signal_to_percent(rssi: int) -> int:
    """
    Convert an RSSI in dBm to an approximate quality percentage.

    Uses the piecewise mapping Windows itself applies: -50 dBm and above
    is 100%, -100 dBm and below is 0%, linear in between. This is what
    ``netsh`` reports, so the two agree.
    """
    if rssi >= -50:
        return 100

    if rssi <= -100:
        return 0

    return int(2 * (rssi + 100))


def percent_to_signal(percent: int) -> int:
    """Convert a Windows signal percentage back to an approximate RSSI."""
    bounded = max(0, min(100, percent))

    return int(bounded / 2 - 100)


def frequency_to_channel(frequency_mhz: int) -> int | None:
    """
    Convert a Wi-Fi centre frequency in MHz to its channel number.

    Covers the 2.4 GHz, 5 GHz and 6 GHz bands.

    Returns:
        The channel number, or ``None`` if the frequency is outside every
        known band.
    """
    if frequency_mhz == 2484:
        return 14  # Japan-only channel, which breaks the 2.4 GHz formula

    if 2412 <= frequency_mhz <= 2472:
        return (frequency_mhz - 2412) // 5 + 1

    if 5160 <= frequency_mhz <= 5885:
        return (frequency_mhz - 5000) // 5

    if 5955 <= frequency_mhz <= 7115:
        return (frequency_mhz - 5955) // 5 + 1

    return None


def frequency_to_band(frequency_mhz: int) -> str:
    """Return ``'2.4 GHz'``, ``'5 GHz'``, ``'6 GHz'`` or ``'Unknown'``."""
    if 2400 <= frequency_mhz < 2500:
        return "2.4 GHz"

    if 4900 <= frequency_mhz < 5925:
        return "5 GHz"

    if 5925 <= frequency_mhz <= 7125:
        return "6 GHz"

    return "Unknown"


def normalize_mac(address: str) -> str:
    """Render a MAC address as upper-case, colon-separated octets."""
    return address.replace("-", ":").strip().upper()


def mac_to_oui(address: str) -> str:
    """
    Extract the 6-hex-digit OUI prefix used for vendor lookups.

    Examples:
        >>> mac_to_oui("6C-0B-5E-16-31-57")
        '6C0B5E'
    """
    cleaned = normalize_mac(address).replace(":", "")

    return cleaned[:6]


def prefix_to_netmask(prefix: int) -> str:
    """
    Convert an IPv4 prefix length to a dotted-quad netmask.

    Raises:
        ValueError: If ``prefix`` is outside 0-32.
    """
    if not 0 <= prefix <= 32:
        raise ValueError(f"IPv4 prefix must be 0-32, got {prefix}")

    bits = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF

    return ".".join(str((bits >> shift) & 0xFF) for shift in (24, 16, 8, 0))


def netmask_to_prefix(netmask: str) -> int:
    """
    Convert a dotted-quad netmask to a prefix length.

    Raises:
        ValueError: If ``netmask`` is not a valid contiguous mask.
    """
    return ipaddress.IPv4Network(f"0.0.0.0/{netmask}").prefixlen


def to_cidr(address: str, netmask: str) -> str:
    """
    Build the CIDR notation for the network containing ``address``.

    Examples:
        >>> to_cidr("192.168.0.51", "255.255.255.0")
        '192.168.0.0/24'
    """
    interface = ipaddress.IPv4Interface(f"{address}/{netmask}")

    return str(interface.network)


def timestamp(moment: datetime | None = None) -> str:
    """Format a moment as ``YYYY-MM-DD HH:MM:SS``, defaulting to now."""
    return (moment or datetime.now()).strftime("%Y-%m-%d %H:%M:%S")


def filename_timestamp(moment: datetime | None = None) -> str:
    """Format a moment as ``YYYYMMDD_HHMMSS``, safe for filenames."""
    return (moment or datetime.now()).strftime("%Y%m%d_%H%M%S")


def parse_uptime(delta: timedelta) -> str:
    """Format a :class:`~datetime.timedelta` as a human-readable uptime."""
    return seconds_to_human(delta.total_seconds())
