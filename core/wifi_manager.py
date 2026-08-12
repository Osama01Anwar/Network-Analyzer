"""
High-level wireless management.

Backed primarily by :class:`services.netsh_service.NetshService`, which
reports the associated BSSID, signal, channel, band, radio type and
negotiated rates, and can manage saved profiles.
:class:`services.pywifi_service.PyWiFiService` is a scan-only fallback
for when netsh returns nothing.

Location permission
-------------------
Windows 11 requires Location Services for WLAN queries. When it is off,
every live method degrades to an empty result and
:meth:`WiFiManager.status_message` explains what to turn on. Saved-profile
management keeps working regardless, because ``netsh wlan show profiles``
does not need the permission.
"""

from __future__ import annotations

import threading
import time
from typing import Any

from rich.table import Table

from core.logger import Logger
from models.wifi_network import WiFiNetwork
from services.netsh_service import NetshService, WiFiInterface, WiFiProfile
from services.pywifi_service import PyWiFiService
from utils.converters import frequency_to_band, frequency_to_channel
from utils.exceptions import PermissionDeniedError, ProfileError, ScanError

logger = Logger.get(__name__)

__all__ = ["WiFiManager", "WiFiNetwork", "WiFiProfile"]


class WiFiManager:
    """
    Wireless interface, scanning and profile management.

    Args:
        netsh: Injected netsh backend. Defaults to a new instance.
        pywifi: Injected pywifi fallback. Constructed lazily on first use,
            because instantiating it initialises COM and is slow.
    """

    def __init__(
        self,
        netsh: NetshService | None = None,
        pywifi: PyWiFiService | None = None,
    ) -> None:
        self._netsh = NetshService() if netsh is None else netsh
        self._pywifi = pywifi

        self._networks: list[WiFiNetwork] = []
        self._last_error: str = ""

        # Every live read shells out to netsh. summary() alone touches
        # the interface a dozen times, so without this the dashboard
        # would spawn a dozen processes per second. One second of
        # staleness is imperceptible and costs one process instead.
        self._interface_cache: WiFiInterface | None = None
        self._interface_cached_at: float = 0.0
        self._interface_ttl: float = 1.0
        self._lock = threading.Lock()

    # -- backends ---------------------------------------------------------

    @property
    def fallback(self) -> PyWiFiService | None:
        """The pywifi backend, constructed on first access."""
        if self._pywifi is None:
            try:
                self._pywifi = PyWiFiService()
            except Exception as exc:
                logger.debug("pywifi backend unavailable: %s", exc)
                return None

        return self._pywifi

    def refresh(self) -> None:
        """Discard cached scan and interface state so the next read re-queries."""
        self._networks = []

        with self._lock:
            self._interface_cached_at = 0.0

    # -- availability -----------------------------------------------------

    def available(self) -> bool:
        """Whether a wireless interface exists and can be queried."""
        return self.interface() is not None

    def location_permitted(self) -> bool:
        """
        Whether Location Services currently permits WLAN queries.

        Derived from the cached interface read rather than issuing its
        own ``netsh`` call, so checking this on every dashboard frame is
        free.
        """
        if self.interface() is not None:
            return True

        return "location" not in self._last_error.casefold()

    def status_message(self) -> str:
        """
        A human-readable explanation of why Wi-Fi data is unavailable.

        Returns an empty string when everything is working, so callers can
        treat it as falsy.
        """
        if not self.location_permitted():
            from services.netsh_service import LOCATION_HELP

            return LOCATION_HELP

        if not self.available():
            return "No wireless interface was found on this machine."

        return ""

    @property
    def last_error(self) -> str:
        """The most recent failure message, for display in the UI."""
        return self._last_error

    # -- current link -----------------------------------------------------

    def interface(self, refresh: bool = False) -> WiFiInterface | None:
        """
        Return the wireless interface's current state.

        Cached for one second, since each miss spawns a ``netsh``
        process and the accessors below call this repeatedly.

        Args:
            refresh: Bypass the cache and re-query immediately.

        Returns:
            The interface state, or ``None`` when the query is blocked.
            The reason is recorded in :attr:`last_error` rather than
            raised, so callers can degrade instead of handling it.
        """
        with self._lock:
            fresh = time.monotonic() - self._interface_cached_at < self._interface_ttl

            if fresh and not refresh:
                return self._interface_cache

        result: WiFiInterface | None = None

        try:
            self._last_error = ""
            result = self._netsh.interface()
        except (PermissionDeniedError, ScanError) as exc:
            self._last_error = str(exc)
            logger.debug("Wi-Fi interface query failed: %s", exc)

        with self._lock:
            self._interface_cache = result
            self._interface_cached_at = time.monotonic()

        return result

    def connected(self) -> bool:
        """Whether the adapter is associated with a network."""
        interface = self.interface()

        if interface is not None:
            return interface.connected

        fallback = self.fallback

        return bool(fallback and fallback.is_connected())

    def ssid(self) -> str | None:
        """The SSID of the current connection, or ``None``."""
        interface = self.interface()

        if interface is not None and interface.ssid:
            return interface.ssid

        fallback = self.fallback

        if fallback is not None:
            return fallback.connected_ssid() or None

        return None

    def bssid(self) -> str | None:
        """The BSSID of the associated access point, or ``None``."""
        interface = self.interface()

        return interface.bssid or None if interface else None

    def signal_quality(self) -> int | None:
        """Signal quality as a percentage from 0 to 100."""
        interface = self.interface()

        return interface.signal if interface else None

    def signal_strength(self) -> int | None:
        """
        Approximate signal strength in dBm.

        Windows reports quality as a percentage rather than raw RSSI, so
        this is derived and should be presented as an estimate.
        """
        interface = self.interface()

        return interface.rssi if interface else None

    def current_channel(self) -> int | None:
        """Channel of the current connection."""
        interface = self.interface()

        return interface.channel if interface else None

    def frequency(self) -> int | None:
        """Centre frequency of the current connection, in MHz."""
        interface = self.interface()

        if interface is None or not interface.frequency_mhz:
            return None

        return interface.frequency_mhz

    def band(self) -> str | None:
        """Band of the current connection, e.g. ``'5 GHz'``."""
        interface = self.interface()

        if interface is None:
            return None

        return interface.band or frequency_to_band(interface.frequency_mhz)

    def authentication(self) -> str | None:
        """Authentication method of the current connection."""
        interface = self.interface()

        return interface.authentication or None if interface else None

    def encryption(self) -> str | None:
        """Cipher used by the current connection."""
        interface = self.interface()

        return interface.cipher or None if interface else None

    def radio_type(self) -> str | None:
        """PHY of the current connection, e.g. ``'802.11ax'``."""
        interface = self.interface()

        return interface.radio_type or None if interface else None

    def rates(self) -> tuple[float | None, float | None]:
        """Negotiated ``(receive, transmit)`` rates in Mbps."""
        interface = self.interface()

        if interface is None:
            return None, None

        return interface.rx_rate, interface.tx_rate

    def connected_network(self) -> WiFiNetwork | None:
        """
        The current connection expressed as a :class:`WiFiNetwork`.

        Built from the interface query rather than by searching scan
        results, so it stays correct when several access points share the
        SSID.
        """
        interface = self.interface()

        if interface is None or not interface.connected:
            return None

        return WiFiNetwork(
            ssid=interface.ssid,
            bssid=interface.bssid,
            signal=interface.rssi or 0,
            frequency=interface.frequency_mhz,
            auth=interface.authentication,
            encryption=interface.cipher,
            channel=interface.channel,
            radio_type=interface.radio_type,
            signal_percent=interface.signal,
            connected=True,
            saved=bool(interface.profile),
        )

    # -- scanning ---------------------------------------------------------

    def scan(self) -> list[WiFiNetwork]:
        """
        Scan for visible networks, one entry per access point.

        Falls back to pywifi if netsh returns nothing. Saved profiles are
        cross-referenced so each result knows whether it is remembered.

        Returns:
            Networks sorted strongest first. Empty if scanning is blocked.
        """
        networks: list[WiFiNetwork] = []

        try:
            self._last_error = ""
            networks = self._netsh.scan()
        except (PermissionDeniedError, ScanError) as exc:
            self._last_error = str(exc)
            logger.debug("netsh scan failed: %s", exc)

        if not networks:
            networks = self._scan_fallback()

        self._mark_saved(networks)
        self._mark_connected(networks)

        networks.sort(key=lambda network: network.quality, reverse=True)

        self._networks = networks

        return networks

    def _scan_fallback(self) -> list[WiFiNetwork]:
        """
        Scan using pywifi. Returns an empty list if it is unusable.

        Skipped entirely when Location Services is denied: pywifi drives
        the same Windows WLAN API as netsh, so it cannot succeed where
        netsh just failed, and its scan blocks for several seconds
        before returning nothing.
        """
        if not self.location_permitted():
            return []

        fallback = self.fallback

        if fallback is None:
            return []

        try:
            return fallback.scan()
        except Exception as exc:
            logger.debug("pywifi scan failed: %s", exc)

            return []

    def _mark_saved(self, networks: list[WiFiNetwork]) -> None:
        """Flag networks that have a stored profile."""
        try:
            saved = {name.casefold() for name in self._netsh.profile_names()}
        except (PermissionDeniedError, ScanError):
            return

        for network in networks:
            network.saved = network.ssid.casefold() in saved

    def _mark_connected(self, networks: list[WiFiNetwork]) -> None:
        """Flag the network matching the current association."""
        interface = self.interface()

        if interface is None or not interface.connected:
            return

        target = (interface.bssid or "").casefold()

        for network in networks:
            if target and network.bssid.casefold() == target:
                network.connected = True

    def networks(self) -> list[WiFiNetwork]:
        """Cached scan results, scanning once if none are cached."""
        return self._networks or self.scan()

    # -- filtering --------------------------------------------------------

    def find(self, ssid: str) -> WiFiNetwork | None:
        """Return the strongest network matching ``ssid``."""
        matches = [
            network for network in self.networks() if network.ssid.casefold() == ssid.casefold()
        ]

        return max(matches, key=lambda network: network.quality) if matches else None

    def exists(self, ssid: str) -> bool:
        """Whether a network with this SSID is visible."""
        return self.find(ssid) is not None

    def hidden_networks(self) -> list[WiFiNetwork]:
        """Networks broadcasting no SSID."""
        return [network for network in self.networks() if network.hidden]

    def visible_networks(self) -> list[WiFiNetwork]:
        """Networks broadcasting an SSID."""
        return [network for network in self.networks() if not network.hidden]

    def secure_networks(self) -> list[WiFiNetwork]:
        """Networks using encryption."""
        return [network for network in self.networks() if network.is_secure]

    def open_networks(self) -> list[WiFiNetwork]:
        """Networks with no encryption."""
        return [network for network in self.networks() if not network.is_secure]

    def saved_networks(self) -> list[WiFiNetwork]:
        """Visible networks that have a stored profile."""
        return [network for network in self.networks() if network.saved]

    def filter_band(self, band: str) -> list[WiFiNetwork]:
        """
        Return networks in a band.

        Args:
            band: ``"2.4"``, ``"5"`` or ``"6"``, with or without a
                ``" GHz"`` suffix.
        """
        target = band.strip().casefold().removesuffix("ghz").strip()

        wanted = {"2.4": "2.4 GHz", "5": "5 GHz", "6": "6 GHz"}.get(target)

        if wanted is None:
            return []

        return [network for network in self.networks() if network.band == wanted]

    def channels(self) -> dict[int, list[WiFiNetwork]]:
        """Visible networks grouped by channel, for congestion analysis."""
        grouped: dict[int, list[WiFiNetwork]] = {}

        for network in self.networks():
            if network.channel is None:
                continue

            grouped.setdefault(network.channel, []).append(network)

        return dict(sorted(grouped.items()))

    def congested_channels(self, minimum: int = 3) -> dict[int, int]:
        """
        Channels carrying at least ``minimum`` networks.

        Co-channel interference is the usual cause of poor throughput on
        a strong signal, so this is what makes a weak-link diagnosis
        actionable rather than just descriptive.
        """
        return {
            channel: len(networks)
            for channel, networks in self.channels().items()
            if len(networks) >= minimum
        }

    def strongest_network(self) -> WiFiNetwork | None:
        """The strongest visible network."""
        networks = self.networks()

        return max(networks, key=lambda network: network.quality) if networks else None

    def weakest_network(self) -> WiFiNetwork | None:
        """The weakest visible network."""
        networks = self.networks()

        return min(networks, key=lambda network: network.quality) if networks else None

    # -- profiles ---------------------------------------------------------

    def profiles(self, include_keys: bool = False) -> list[WiFiProfile]:
        """
        Return every saved wireless profile.

        Args:
            include_keys: Also retrieve stored passphrases. Requires
                Administrator, and is off by default so routine listings
                never pull secrets into memory.
        """
        try:
            return self._netsh.profiles(include_keys=include_keys)
        except (PermissionDeniedError, ScanError) as exc:
            self._last_error = str(exc)

            return []

    def profile_names(self) -> list[str]:
        """Names of every saved profile."""
        try:
            return self._netsh.profile_names()
        except (PermissionDeniedError, ScanError) as exc:
            self._last_error = str(exc)

            return []

    def has_profile(self, ssid: str) -> bool:
        """Whether a profile is stored for this SSID."""
        return any(name.casefold() == ssid.casefold() for name in self.profile_names())

    def delete_profile(self, name: str) -> bool:
        """
        Delete a saved profile.

        Raises:
            ProfileError: If the profile could not be deleted.
        """
        return self._netsh.delete_profile(name)

    def connect(self, name: str, ssid: str | None = None) -> bool:
        """
        Connect using a saved profile.

        Association completes asynchronously, so a ``True`` result means
        Windows accepted the request, not that the link is up. Poll
        :meth:`connected` to confirm.

        Raises:
            ProfileError: If the request was rejected.
        """
        return self._netsh.connect(name, ssid)

    def disconnect(self) -> bool:
        """
        Disconnect the wireless interface.

        Raises:
            ProfileError: If the request was rejected.
        """
        return self._netsh.disconnect()

    def reconnect(self) -> bool:
        """
        Disconnect and reconnect to the current network.

        Raises:
            ProfileError: If there is no active profile to reconnect to.
        """
        interface = self.interface()

        if interface is None or not interface.profile:
            raise ProfileError("No active Wi-Fi profile to reconnect to")

        profile = interface.profile

        self.disconnect()

        return self.connect(profile)

    # -- reporting --------------------------------------------------------

    def signal_rating(self) -> str:
        """Qualitative label for the current signal."""
        quality = self.signal_quality()

        if quality is None:
            return "Unknown"

        for limit, label in ((80, "Excellent"), (60, "Good"), (40, "Fair"), (20, "Weak")):
            if quality >= limit:
                return label

        return "Very Weak"

    def statistics(self) -> dict[str, Any]:
        """Aggregate statistics across the visible networks."""
        networks = self.networks()
        bands = [network.band for network in networks]

        return {
            "visible": len(networks),
            "secure": sum(1 for network in networks if network.is_secure),
            "open": sum(1 for network in networks if not network.is_secure),
            "hidden": sum(1 for network in networks if network.hidden),
            "saved": sum(1 for network in networks if network.saved),
            "unique_ssids": len({network.ssid for network in networks if network.ssid}),
            "band_2_4ghz": bands.count("2.4 GHz"),
            "band_5ghz": bands.count("5 GHz"),
            "band_6ghz": bands.count("6 GHz"),
            "congested_channels": self.congested_channels(),
        }

    def summary(self) -> dict[str, Any]:
        """A compact summary of the current wireless state."""
        interface = self.interface()

        return {
            "available": interface is not None,
            "location_permitted": self.location_permitted(),
            "status_message": self.status_message(),
            "connected": self.connected(),
            "ssid": self.ssid(),
            "bssid": self.bssid(),
            "signal_percent": self.signal_quality(),
            "rssi_dbm": self.signal_strength(),
            "rating": self.signal_rating(),
            "channel": self.current_channel(),
            "frequency_mhz": self.frequency(),
            "band": self.band(),
            "radio_type": self.radio_type(),
            "authentication": self.authentication(),
            "encryption": self.encryption(),
            "saved_profiles": len(self.profile_names()),
        }

    def as_dict(self) -> list[dict[str, Any]]:
        """Every visible network as JSON-serialisable dicts."""
        return [network.as_dict() for network in self.networks()]

    def export(self) -> dict[str, Any]:
        """The full wireless picture, for reports and exports."""
        return {
            "summary": self.summary(),
            "statistics": self.statistics(),
            "networks": self.as_dict(),
            "profiles": [profile.as_dict() for profile in self.profiles()],
        }

    def table(self) -> Table:
        """Build a Rich table of the visible networks."""
        table = Table(title="Wireless Networks")

        table.add_column("SSID", overflow="ellipsis", max_width=28)
        table.add_column("BSSID")
        table.add_column("Band")
        table.add_column("Ch", justify="right")
        table.add_column("Signal", justify="right")
        table.add_column("Security")
        table.add_column("", width=3)

        networks = self.networks()

        if not networks:
            table.add_row(self.status_message() or "No networks found", "", "", "", "", "", "")

            return table

        for network in networks:
            marker = "*" if network.connected else ("+" if network.saved else "")

            table.add_row(
                network.ssid or "[dim]<hidden>[/dim]",
                network.bssid,
                network.band,
                str(network.channel or "-"),
                f"{network.quality}%",
                network.auth or ("Open" if not network.is_secure else "-"),
                marker,
            )

        return table

    def profile_table(self) -> Table:
        """Build a Rich table of the saved profiles."""
        table = Table(title="Saved Wi-Fi Profiles")

        table.add_column("Profile", overflow="ellipsis", max_width=32)
        table.add_column("Authentication")
        table.add_column("Encryption")
        table.add_column("Auto-connect")

        for profile in self.profiles():
            table.add_row(
                profile.name,
                profile.authentication or "-",
                profile.encryption or "-",
                "Yes" if profile.auto_connect else "No",
            )

        return table

    # -- helpers ----------------------------------------------------------

    @staticmethod
    def channel(frequency: int) -> int | None:
        """Convert a centre frequency in MHz to its channel number."""
        return frequency_to_channel(frequency)

    def __len__(self) -> int:
        return len(self.networks())

    def __iter__(self) -> Any:
        return iter(self.networks())

    def __contains__(self, ssid: str) -> bool:
        return self.exists(ssid)

    def __bool__(self) -> bool:
        return self.available()

    def __repr__(self) -> str:
        return f"WiFiManager(connected={self.connected()}, ssid={self.ssid()!r})"
