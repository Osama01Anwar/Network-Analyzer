"""
Wireless network scanning.

A re-export of the scanning half of
:class:`~core.wifi_manager.WiFiManager`, kept as a separate name because
the spec lists it. The scanning logic lives in ``wifi_manager``; nothing
is reimplemented here.
"""

from __future__ import annotations

from typing import Any

from core.wifi_manager import WiFiManager
from models.wifi_network import WiFiNetwork

__all__ = ["SSIDScanner", "WiFiNetwork"]


class SSIDScanner:
    """Scanning-focused view of the wireless manager."""

    def __init__(self, wifi: WiFiManager | None = None) -> None:
        self._wifi = WiFiManager() if wifi is None else wifi

    def scan(self) -> list[WiFiNetwork]:
        """Scan for visible networks, one entry per access point."""
        return self._wifi.scan()

    def ssids(self) -> list[str]:
        """Unique visible SSIDs, strongest first."""
        seen: dict[str, None] = {}

        for network in self._wifi.networks():
            if network.ssid:
                seen.setdefault(network.ssid, None)

        return list(seen)

    def bssids(self) -> list[str]:
        """Every visible access point BSSID."""
        return [network.bssid for network in self._wifi.networks() if network.bssid]

    def find(self, ssid: str) -> WiFiNetwork | None:
        """The strongest access point broadcasting ``ssid``."""
        return self._wifi.find(ssid)

    def access_points(self, ssid: str) -> list[WiFiNetwork]:
        """
        Every access point broadcasting one SSID.

        A mesh or multi-AP network appears as several radios sharing a
        name; seeing them separately is what reveals whether the client
        has associated with the nearest one.
        """
        target = ssid.casefold()

        return [network for network in self._wifi.networks() if network.ssid.casefold() == target]

    def hidden(self) -> list[WiFiNetwork]:
        """Access points broadcasting no SSID."""
        return self._wifi.hidden_networks()

    def open_networks(self) -> list[WiFiNetwork]:
        """Unencrypted networks."""
        return self._wifi.open_networks()

    def by_channel(self) -> dict[int, list[WiFiNetwork]]:
        """Visible networks grouped by channel."""
        return self._wifi.channels()

    def congestion(self, minimum: int = 3) -> dict[int, int]:
        """Channels carrying at least ``minimum`` networks."""
        return self._wifi.congested_channels(minimum)

    def available(self) -> bool:
        """Whether scanning is possible right now."""
        return self._wifi.available()

    def status_message(self) -> str:
        """Why scanning is unavailable, or an empty string."""
        return self._wifi.status_message()

    def summary(self) -> dict[str, Any]:
        """A compact summary of what is visible."""
        return {
            "available": self.available(),
            "status_message": self.status_message(),
            "unique_ssids": len(self.ssids()),
            "access_points": len(self._wifi.networks()),
            "hidden": len(self.hidden()),
            "open": len(self.open_networks()),
            "congestion": self.congestion(),
        }
