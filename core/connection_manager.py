"""
Builds a complete picture of the machine's current network connection.
"""

from __future__ import annotations

import platform
import re
import socket
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from rich.table import Table

from core.adapter_manager import AdapterManager
from models.connection import Connection
from services.netifaces_service import NetifacesService
from services.psutil_service import PsutilService
from services.pywifi_service import PyWiFiService
from services.requests_service import RequestsService
from utils.helpers import run_command


class ConnectionManager:
    """
    Builds a complete picture of the current network connection.
    """

    def __init__(self) -> None:
        self._adapter_manager = AdapterManager()
        self._psutil = PsutilService()
        self._netifaces = NetifacesService()
        self._requests = RequestsService()
        self._wifi = PyWiFiService()

    def refresh(self) -> None:
        """
        Refresh cached service information.
        """
        self._adapter_manager.refresh()
        self._psutil.refresh()

    def connection(self) -> Connection:
        """
        Return the current network connection.
        """
        self.refresh()

        connection = Connection()

        with ThreadPoolExecutor(max_workers=4) as executor:
            internet_future = executor.submit(self._requests.is_internet_available)

            public_ip_future = executor.submit(self._requests.public_ip)

            adapter_future = executor.submit(self._adapter_manager.active_adapter)

            gateway_future = executor.submit(self._netifaces.default_gateway)

            adapter = adapter_future.result()
            gateway = gateway_future.result()
            public_ip = public_ip_future.result()

            connection.connected = internet_future.result()

        connection.hostname = socket.gethostname()
        connection.fqdn = socket.getfqdn()
        connection.platform = platform.platform()

        if adapter is not None:
            connection.adapter = adapter.name
            connection.mac_address = adapter.mac_address

            connection.ipv4 = list(adapter.ipv4)
            connection.ipv6 = list(adapter.ipv6)

            connection.gateway = adapter.gateway
            connection.dns_servers = list(adapter.dns_servers)

            connection.interface_speed = adapter.speed_mbps

            connection.is_wireless = adapter.is_wireless
            connection.is_virtual = adapter.is_virtual
            connection.is_vpn = adapter.is_vpn

        if gateway is not None:
            connection.gateway = gateway.address

        if public_ip is not None:
            connection.public_ip = public_ip.ip
            connection.isp = public_ip.isp
            connection.organization = public_ip.organization

            connection.city = public_ip.city
            connection.region = public_ip.region
            connection.country = public_ip.country

            connection.postal = public_ip.postal
            connection.timezone = public_ip.timezone

            connection.latitude = public_ip.latitude
            connection.longitude = public_ip.longitude

        self._populate_wifi(connection)

        return connection

    def _populate_wifi(
        self,
        connection: Connection,
    ) -> None:
        """
        Populate wireless information.
        """
        try:
            if not self._wifi.is_connected():
                return

            connection.wifi_connected = True
            connection.ssid = self._wifi.connected_ssid()

        except Exception:
            pass

    def is_connected(self) -> bool:
        """
        Return True if Internet connectivity is available.
        """
        return self.connection().connected

    def active_adapter_name(self) -> str | None:
        """
        Return the active adapter name.
        """
        adapter = self._adapter_manager.active_adapter()

        if adapter is None:
            return None

        return adapter.name

    def public_ip(self) -> str | None:
        """
        Return the public IP address.
        """
        info = self._requests.public_ip()

        if info is None:
            return None

        return info.ip

    def gateway(self) -> str | None:
        """
        Return the default gateway.
        """
        gateway = self._netifaces.default_gateway()

        if gateway is None:
            return None

        return gateway.address

    def dns_servers(self) -> list[str]:
        """
        Return DNS servers for the active adapter.
        """
        adapter = self._adapter_manager.active_adapter()

        if adapter is None:
            return []

        return list(adapter.dns_servers)

    def latency(
        self,
        host: str = "8.8.8.8",
        count: int = 1,
    ) -> float | None:
        """
        Measure round-trip latency to ``host`` using the system ping.

        Prefers the round-trip time ping itself reports, falling back to
        wall-clock timing. Wall clock includes process startup, which on
        Windows adds tens of milliseconds and would roughly double the
        reported figure on a fast local link.

        Args:
            host: Target hostname or IP address.
            count: Number of echo requests to send.

        Returns:
            Latency in milliseconds, or ``None`` if the host did not reply.
        """
        count = max(1, count)

        command = ["ping", "-n", str(count), "-w", "1000", host]

        start = time.perf_counter()

        returncode, stdout, _ = run_command(
            command,
            timeout=max(5.0, count * 2.0),
        )

        elapsed = (time.perf_counter() - start) * 1000

        if returncode != 0:
            return None

        # Windows prints "Average = 12ms"; other locales print a
        # translated label, so match on the number next to "ms" instead.
        reported = re.findall(r"=\s*(\d+)\s*ms", stdout)

        if reported:
            return round(sum(int(value) for value in reported[-1:]) / 1, 2)

        return round(elapsed / count, 2)

    def internet_summary(self) -> dict[str, Any]:
        """
        Return a compact Internet connectivity summary.
        """
        info = self.connection()

        return {
            "connected": info.connected,
            "public_ip": info.public_ip,
            "gateway": info.gateway,
            "dns": info.dns_servers,
            "isp": info.isp,
            "country": info.country,
            "city": info.city,
            "latency_ms": self.latency(),
        }

    def network_summary(self) -> dict[str, Any]:
        """
        Return a compact network summary.
        """
        adapter = self._adapter_manager.active_adapter()

        return {
            "hostname": socket.gethostname(),
            "adapter": adapter.name if adapter else None,
            "mac": adapter.mac_address if adapter else None,
            "ipv4": adapter.ipv4 if adapter else [],
            "ipv6": adapter.ipv6 if adapter else [],
            "gateway": adapter.gateway if adapter else None,
            "speed_mbps": (adapter.speed_mbps if adapter else None),
        }

    def diagnostics(self) -> dict[str, Any]:
        """
        Execute basic connection diagnostics.
        """
        return {
            "internet": self.is_connected(),
            "latency": self.latency(),
            "gateway": self.gateway(),
            "public_ip": self.public_ip(),
            "dns_servers": self.dns_servers(),
            "active_adapter": self.active_adapter_name(),
        }

    def as_dict(self) -> dict[str, Any]:
        """
        Serialize the current connection.
        """
        connection = self.connection()

        return {
            "connected": connection.connected,
            "hostname": connection.hostname,
            "fqdn": connection.fqdn,
            "platform": connection.platform,
            "adapter": connection.adapter,
            "mac_address": connection.mac_address,
            "ipv4": connection.ipv4,
            "ipv6": connection.ipv6,
            "gateway": connection.gateway,
            "dns_servers": connection.dns_servers,
            "public_ip": connection.public_ip,
            "isp": connection.isp,
            "organization": connection.organization,
            "city": connection.city,
            "region": connection.region,
            "country": connection.country,
            "postal": connection.postal,
            "timezone": connection.timezone,
            "latitude": connection.latitude,
            "longitude": connection.longitude,
            "interface_speed": connection.interface_speed,
            "wifi_connected": connection.wifi_connected,
            "ssid": connection.ssid,
            "is_wireless": connection.is_wireless,
            "is_virtual": connection.is_virtual,
            "is_vpn": connection.is_vpn,
        }

    def refresh_connection(self) -> Connection:
        """
        Refresh and return the current connection.
        """
        self.refresh()
        return self.connection()

    from rich.table import Table

    def connection_quality(self) -> str:
        """
        Return a simple connection quality estimate based on latency.
        """
        if not self.is_connected():
            return "Offline"

        latency = self.latency()

        if latency is None:
            return "Unknown"

        if latency <= 20:
            return "Excellent"

        if latency <= 50:
            return "Good"

        if latency <= 100:
            return "Fair"

        if latency <= 200:
            return "Poor"

        return "Very Poor"

    def location(self) -> dict[str, str]:
        """
        Return public geolocation information.
        """
        info = self.connection()

        return {
            "city": info.city,
            "region": info.region,
            "country": info.country,
            "timezone": info.timezone,
        }

    def adapter(self):
        """
        Return the active adapter.
        """
        return self._adapter_manager.active_adapter()

    def ssid(self) -> str | None:
        """
        Return the connected Wi-Fi SSID.
        """
        connection = self.connection()

        if connection.wifi_connected:
            return connection.ssid

        return None

    def is_wifi(self) -> bool:
        """
        Return True if the active connection is Wi-Fi.
        """
        adapter = self.adapter()

        return bool(adapter and adapter.is_wireless)

    def is_ethernet(self) -> bool:
        """
        Return True if the active connection is Ethernet.
        """
        adapter = self.adapter()

        if adapter is None:
            return False

        return not adapter.is_wireless and not adapter.is_virtual and not adapter.is_loopback

    def has_ipv6(self) -> bool:
        """
        Return True if the active adapter has IPv6 addresses.
        """
        adapter = self.adapter()

        if adapter is None:
            return False

        return len(adapter.ipv6) > 0

    def table(self) -> Table:
        """
        Build a Rich table describing the current connection.
        """
        info = self.connection()

        table = Table(title="Current Connection")

        table.add_column("Property", style="cyan")
        table.add_column("Value", style="green")

        rows = (
            ("Connected", str(info.connected)),
            ("Adapter", info.adapter),
            ("Hostname", info.hostname),
            ("MAC Address", info.mac_address),
            ("IPv4", ", ".join(info.ipv4)),
            ("IPv6", ", ".join(info.ipv6)),
            ("Gateway", info.gateway),
            ("Public IP", info.public_ip),
            ("ISP", info.isp),
            ("Organization", info.organization),
            ("SSID", info.ssid),
            ("Wireless", str(info.is_wireless)),
            ("VPN", str(info.is_vpn)),
            ("Speed", f"{info.interface_speed} Mbps" if info.interface_speed else "-"),
            ("Latency", f"{self.latency() or '-'} ms"),
            ("Quality", self.connection_quality()),
        )

        for key, value in rows:
            table.add_row(key, str(value))

        return table

    def summary(self) -> dict[str, Any]:
        """
        Return a compact summary.
        """
        return {
            "connected": self.is_connected(),
            "quality": self.connection_quality(),
            "adapter": self.active_adapter_name(),
            "wifi": self.is_wifi(),
            "ethernet": self.is_ethernet(),
            "ssid": self.ssid(),
            "gateway": self.gateway(),
            "public_ip": self.public_ip(),
            "latency_ms": self.latency(),
        }

    def __repr__(self) -> str:
        status = "online" if self.is_connected() else "offline"

        return f"{self.__class__.__name__}" f"(status='{status}')"

    def health_score(self) -> int:
        """
        Return a simple connection health score (0-100).
        """
        score = 0

        if self.is_connected():
            score += 40

        adapter = self.adapter()
        if adapter is not None:
            score += 20

            if adapter.gateway:
                score += 10

            if adapter.ipv4:
                score += 10

            if adapter.speed_mbps and adapter.speed_mbps >= 100:
                score += 10
            elif adapter.speed_mbps:
                score += 5

        latency = self.latency()
        if latency is not None:
            if latency <= 20:
                score += 10
            elif latency <= 50:
                score += 8
            elif latency <= 100:
                score += 5
            elif latency <= 200:
                score += 2

        return min(score, 100)

    def can_resolve(
        self,
        hostname: str,
    ) -> bool:
        """
        Return True if a hostname can be resolved.
        """
        try:
            socket.gethostbyname(hostname)
            return True
        except OSError:
            return False

    def resolve(
        self,
        hostname: str,
    ) -> list[str]:
        """
        Resolve a hostname to IPv4 addresses.
        """
        try:
            _, _, addresses = socket.gethostbyname_ex(hostname)
            return sorted(set(addresses))
        except OSError:
            return []

    def reverse_lookup(
        self,
        address: str,
    ) -> str | None:
        """
        Perform a reverse DNS lookup.
        """
        try:
            hostname, _, _ = socket.gethostbyaddr(address)
            return hostname
        except OSError:
            return None

    def reachable(
        self,
        host: str = "8.8.8.8",
        port: int = 53,
        timeout: float = 2.0,
    ) -> bool:
        """
        Return True if a TCP connection can be established.
        """
        try:
            with socket.create_connection(
                (host, port),
                timeout=timeout,
            ):
                return True
        except OSError:
            return False

    def export(self) -> dict[str, Any]:
        """
        Export the current connection information.
        """
        return {
            "summary": self.summary(),
            "diagnostics": self.diagnostics(),
            "connection": self.as_dict(),
            "health_score": self.health_score(),
        }

    def __bool__(self) -> bool:
        return self.is_connected()

    def __iter__(self):
        return iter(self.as_dict().items())

    def __len__(self) -> int:
        return len(self.as_dict())

    def __getitem__(
        self,
        key: str,
    ) -> Any:
        return self.as_dict()[key]

    def __contains__(
        self,
        key: str,
    ) -> bool:
        return key in self.as_dict()
