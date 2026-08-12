"""
Wireless data via the Windows ``netsh wlan`` command family.

This is the primary Wi-Fi backend. It is preferred over pywifi because it
reports the connected link's BSSID, RSSI, channel, band, radio type and
negotiated rates, enumerates saved profiles, and can connect, disconnect
and delete them -- none of which pywifi does reliably.

Location permission
-------------------
Since Windows 11 22H2, ``netsh wlan show interfaces`` and ``show
networks`` require Location Services to be enabled, and fail with
``Access is denied`` (Win32 error 5) otherwise -- even for an elevated
Administrator. ``show profiles`` is unaffected. This module detects that
specific condition and reports it as
:class:`~utils.exceptions.PermissionDeniedError` with instructions,
rather than letting it look like a missing adapter.

Output parsing
--------------
``netsh`` output is localised. Rather than matching English labels, the
parser splits each line on its first colon and maps the key through a
synonym table, falling back to the *shape* of the value: a percentage is
the signal, a value containing "GHz" is the band, a bare integer after a
BSSID is the channel. Structural markers (``SSID 1 :``, ``BSSID 1 :``)
are acronyms and stay untranslated in every Windows locale.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Final

from core.logger import Logger
from models.wifi_network import WiFiNetwork
from utils.converters import percent_to_signal
from utils.exceptions import PermissionDeniedError, ProfileError, ScanError
from utils.helpers import run_command

logger = Logger.get(__name__)

#: Substrings that identify the Location-permission failure. Checked
#: case-insensitively against combined stdout/stderr.
_LOCATION_MARKERS: Final = (
    "location permission",
    "location services",
    "ms-settings:privacy-location",
)

_ACCESS_DENIED: Final = "access is denied"

LOCATION_HELP: Final = (
    "Windows requires Location Services for Wi-Fi scanning and link details. "
    "Enable it under Settings > Privacy & security > Location, ensure "
    "'Let desktop apps access your location' is on, then retry."
)

#: Canonical field name for each label netsh may emit. Keys are
#: lower-cased with runs of whitespace collapsed.
_KEYS: Final[dict[str, str]] = {
    "name": "name",
    "description": "description",
    "guid": "guid",
    "physical address": "mac",
    "interface type": "interface_type",
    "state": "state",
    "ssid": "ssid",
    "bssid": "bssid",
    "network type": "network_type",
    "radio type": "radio_type",
    "authentication": "authentication",
    "cipher": "cipher",
    "encryption": "encryption",
    "connection mode": "connection_mode",
    "band": "band",
    "channel": "channel",
    "receive rate (mbps)": "rx_rate",
    "transmit rate (mbps)": "tx_rate",
    "signal": "signal",
    "profile": "profile",
    "hosted network status": "hosted_network",
    "all user profile": "profile_name",
    "key content": "key_content",
    "security key": "security_key",
}

_SSID_HEADER: Final = re.compile(r"^SSID\s+(\d+)\s*:\s*(.*)$", re.IGNORECASE)
_BSSID_HEADER: Final = re.compile(r"^BSSID\s+(\d+)\s*:\s*(.*)$", re.IGNORECASE)
_PERCENT: Final = re.compile(r"^(\d{1,3})\s*%$")
_FREQ_FROM_BAND: Final = re.compile(r"([\d.]+)\s*GHz", re.IGNORECASE)


@dataclass(slots=True)
class WiFiInterface:
    """The wireless adapter's current state, from ``show interfaces``."""

    name: str = ""
    description: str = ""
    guid: str = ""
    mac: str = ""
    state: str = ""
    ssid: str = ""
    bssid: str = ""
    network_type: str = ""
    radio_type: str = ""
    authentication: str = ""
    cipher: str = ""
    connection_mode: str = ""
    band: str = ""
    channel: int | None = None
    rx_rate: float | None = None
    tx_rate: float | None = None
    signal: int | None = None
    """Signal quality percentage reported by Windows, 0-100."""

    profile: str = ""

    @property
    def connected(self) -> bool:
        """Whether the adapter reports an associated link."""
        return self.state.strip().casefold() == "connected"

    @property
    def rssi(self) -> int | None:
        """
        Approximate RSSI in dBm.

        netsh reports quality as a percentage, not dBm, so this is the
        inverse of the mapping Windows uses. It is an estimate, and is
        marked as such wherever it is displayed.
        """
        return percent_to_signal(self.signal) if self.signal is not None else None

    @property
    def frequency_mhz(self) -> int:
        """Approximate centre frequency derived from band and channel."""
        return _channel_to_frequency(self.channel, self.band)

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable representation."""
        return {
            "name": self.name,
            "description": self.description,
            "mac": self.mac,
            "state": self.state,
            "connected": self.connected,
            "ssid": self.ssid,
            "bssid": self.bssid,
            "radio_type": self.radio_type,
            "authentication": self.authentication,
            "cipher": self.cipher,
            "band": self.band,
            "channel": self.channel,
            "signal_percent": self.signal,
            "rssi_dbm": self.rssi,
            "rx_rate_mbps": self.rx_rate,
            "tx_rate_mbps": self.tx_rate,
            "profile": self.profile,
        }


@dataclass(slots=True)
class WiFiProfile:
    """A saved wireless profile."""

    name: str
    authentication: str = ""
    encryption: str = ""
    connection_mode: str = ""
    auto_connect: bool = False
    has_key: bool = False
    key: str = ""
    """Only populated when explicitly requested with ``key=clear``."""

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable representation, never the key."""
        return {
            "name": self.name,
            "authentication": self.authentication,
            "encryption": self.encryption,
            "connection_mode": self.connection_mode,
            "auto_connect": self.auto_connect,
            "has_key": self.has_key,
        }


def _channel_to_frequency(channel: int | None, band: str = "") -> int:
    """
    Convert a Wi-Fi channel number to its centre frequency in MHz.

    ``band`` disambiguates the channels that exist in more than one band
    (1-14 appear in both 2.4 GHz and 6 GHz numbering).
    """
    if not channel:
        return 0

    marker = band.casefold()

    if "6" in marker and "ghz" in marker:
        return 5955 + (channel - 1) * 5

    if channel == 14:
        return 2484

    if 1 <= channel <= 13:
        return 2412 + (channel - 1) * 5

    if 32 <= channel <= 177:
        return 5000 + channel * 5

    return 0


def _normalise_key(raw: str) -> str:
    """Lower-case a label and collapse internal whitespace."""
    return re.sub(r"\s+", " ", raw.strip().casefold())


def _split_line(line: str) -> tuple[str, str] | None:
    """
    Split a ``label : value`` line into a canonical key and its value.

    Returns ``None`` for lines that are not key/value pairs.
    """
    if ":" not in line:
        return None

    label, _, value = line.partition(":")

    key = _KEYS.get(_normalise_key(label))

    if key is None:
        return None

    return key, value.strip()


def _to_int(value: str) -> int | None:
    """Parse a leading integer from ``value``, or ``None``."""
    match = re.search(r"-?\d+", value)

    return int(match.group()) if match else None


def _to_float(value: str) -> float | None:
    """Parse a leading float from ``value``, or ``None``."""
    match = re.search(r"-?\d+(?:\.\d+)?", value)

    return float(match.group()) if match else None


def _to_percent(value: str) -> int | None:
    """Parse a ``NN%`` value, or ``None`` if it is not a percentage."""
    match = _PERCENT.match(value.strip())

    return int(match.group(1)) if match else None


class NetshService:
    """
    Thin wrapper over ``netsh wlan``.

    Every method that shells out routes through :func:`utils.helpers.run_command`,
    which suppresses the console window and enforces a timeout, so a hung
    ``netsh`` cannot stall the dashboard.
    """

    def __init__(self, timeout: float = 15.0) -> None:
        self.timeout = timeout

    # -- plumbing ---------------------------------------------------------

    def _run(self, *args: str) -> str:
        """
        Run a ``netsh wlan`` subcommand and return its stdout.

        Raises:
            PermissionDeniedError: If Location Services blocked the query.
            ScanError: If netsh failed for any other reason.
        """
        returncode, stdout, stderr = run_command(
            ["netsh", "wlan", *args],
            timeout=self.timeout,
        )

        combined = f"{stdout}\n{stderr}".casefold()

        if any(marker in combined for marker in _LOCATION_MARKERS):
            raise PermissionDeniedError(LOCATION_HELP)

        if returncode != 0:
            # netsh often exits 0 while printing an error, so the text is
            # checked before the return code is trusted.
            if _ACCESS_DENIED in combined:
                raise PermissionDeniedError(LOCATION_HELP)

            raise ScanError(
                f"'netsh wlan {' '.join(args)}' failed: {stderr.strip() or stdout.strip()}"
            )

        if _ACCESS_DENIED in combined:
            raise PermissionDeniedError(LOCATION_HELP)

        return stdout

    def is_available(self) -> bool:
        """Whether a wireless interface exists and can be queried."""
        try:
            return self.interface() is not None
        except (PermissionDeniedError, ScanError):
            return False

    def location_permitted(self) -> bool:
        """
        Whether Location Services currently permits WLAN queries.

        Used by the UI to show one actionable message instead of a
        cascade of empty Wi-Fi panels.
        """
        try:
            self._run("show", "interfaces")
            return True
        except PermissionDeniedError:
            return False
        except ScanError:
            return True  # a different failure; location is not the issue

    # -- interfaces -------------------------------------------------------

    def interfaces(self) -> list[WiFiInterface]:
        """
        Return every wireless interface and its current link state.

        Raises:
            PermissionDeniedError: If Location Services is disabled.
        """
        output = self._run("show", "interfaces")

        found: list[WiFiInterface] = []
        current: WiFiInterface | None = None

        for line in output.splitlines():
            parsed = _split_line(line)

            if parsed is None:
                continue

            key, value = parsed

            # "Name" begins each interface block.
            if key == "name":
                current = WiFiInterface(name=value)
                found.append(current)
                continue

            if current is None:
                continue

            self._assign_interface_field(current, key, value)

        return found

    @staticmethod
    def _assign_interface_field(
        interface: WiFiInterface,
        key: str,
        value: str,
    ) -> None:
        """Set one parsed field on a :class:`WiFiInterface`."""
        if key == "channel":
            interface.channel = _to_int(value)
        elif key == "signal":
            interface.signal = _to_percent(value) or _to_int(value)
        elif key == "rx_rate":
            interface.rx_rate = _to_float(value)
        elif key == "tx_rate":
            interface.tx_rate = _to_float(value)
        elif key in {
            "description",
            "guid",
            "mac",
            "state",
            "ssid",
            "bssid",
            "network_type",
            "radio_type",
            "authentication",
            "cipher",
            "connection_mode",
            "band",
            "profile",
        }:
            setattr(interface, key, value)

    def interface(self) -> WiFiInterface | None:
        """Return the first wireless interface, or ``None`` if there is none."""
        found = self.interfaces()

        return found[0] if found else None

    # -- scanning ---------------------------------------------------------

    def scan(self) -> list[WiFiNetwork]:
        """
        Return every visible network, one entry per BSSID.

        An SSID broadcast by several access points yields one
        :class:`~models.wifi_network.WiFiNetwork` per radio, so the
        channel and signal shown belong to a specific AP rather than
        being averaged into a meaningless figure.

        Raises:
            PermissionDeniedError: If Location Services is disabled.
        """
        output = self._run("show", "networks", "mode=bssid")

        # Fields are collected into plain dicts first and the models are
        # built at the end. Windows emits "Band" before "Channel", and
        # the frequency needs both -- channel 37 is 5185 MHz in the 5 GHz
        # band but 6135 MHz in the 6 GHz band. Deferring construction
        # makes the parser independent of field order.
        collected: list[dict[str, Any]] = []

        ssid = ""
        shared: dict[str, str] = {}
        current: dict[str, Any] | None = None

        for raw in output.splitlines():
            line = raw.strip()

            if not line:
                continue

            ssid_match = _SSID_HEADER.match(line)

            if ssid_match:
                ssid = ssid_match.group(2).strip()
                shared = {}
                current = None
                continue

            bssid_match = _BSSID_HEADER.match(line)

            if bssid_match:
                current = {
                    "ssid": ssid,
                    "bssid": bssid_match.group(2).strip(),
                    "auth": shared.get("authentication", ""),
                    "encryption": shared.get("encryption", ""),
                }
                collected.append(current)
                continue

            parsed = _split_line(line)

            if parsed is None:
                continue

            key, value = parsed

            if current is None:
                # Still in the per-SSID header, before the first BSSID.
                if key in {"authentication", "encryption", "cipher", "network_type"}:
                    shared["encryption" if key == "cipher" else key] = value
                continue

            if key == "signal":
                current["signal_percent"] = _to_percent(value)
            elif key == "channel":
                current["channel"] = _to_int(value)
            elif key == "radio_type":
                current["radio_type"] = value
            elif key == "band":
                current["band"] = value
            elif key == "authentication":
                current["auth"] = value
            elif key in {"encryption", "cipher"}:
                current["encryption"] = value

        return [self._build_network(entry) for entry in collected]

    @staticmethod
    def _build_network(entry: dict[str, Any]) -> WiFiNetwork:
        """Materialise one collected BSSID entry into a `WiFiNetwork`."""
        channel = entry.get("channel")
        band = entry.get("band", "")
        percent = entry.get("signal_percent")

        return WiFiNetwork(
            ssid=entry.get("ssid", ""),
            bssid=entry.get("bssid", ""),
            signal=percent_to_signal(percent) if percent is not None else 0,
            frequency=_channel_to_frequency(channel, band),
            auth=entry.get("auth", ""),
            encryption=entry.get("encryption", ""),
            channel=channel,
            radio_type=entry.get("radio_type", ""),
            signal_percent=percent,
            hidden=not entry.get("ssid"),
        )

    # -- profiles ---------------------------------------------------------

    def profile_names(self) -> list[str]:
        """
        Return the names of every saved wireless profile.

        Does not require Location Services, so this keeps working when
        scanning does not.
        """
        output = self._run("show", "profiles")

        names: list[str] = []

        for line in output.splitlines():
            parsed = _split_line(line)

            if parsed and parsed[0] == "profile_name":
                names.append(parsed[1])

        return names

    def profile(self, name: str, include_key: bool = False) -> WiFiProfile | None:
        """
        Return the details of one saved profile.

        Args:
            name: Profile name, normally the SSID.
            include_key: Also retrieve the stored passphrase. Requires
                Administrator. Off by default so a routine profile
                listing never pulls secrets into memory or logs.
        """
        args = ["show", "profile", f"name={name}"]

        if include_key:
            args.append("key=clear")

        try:
            output = self._run(*args)
        except ScanError as exc:
            logger.debug("Profile %r could not be read: %s", name, exc)
            return None

        profile = WiFiProfile(name=name)

        for line in output.splitlines():
            parsed = _split_line(line)

            if parsed is None:
                continue

            key, value = parsed

            if key == "authentication":
                profile.authentication = value
            elif key in {"encryption", "cipher"}:
                profile.encryption = value
            elif key == "connection_mode":
                profile.connection_mode = value
                profile.auto_connect = "automatic" in value.casefold()
            elif key == "key_content":
                profile.key = value
                profile.has_key = True
            elif key == "security_key" and "present" in value.casefold():
                profile.has_key = True

        return profile

    def profiles(self, include_keys: bool = False) -> list[WiFiProfile]:
        """Return details for every saved profile."""
        return [
            profile
            for name in self.profile_names()
            if (profile := self.profile(name, include_key=include_keys)) is not None
        ]

    def delete_profile(self, name: str) -> bool:
        """
        Delete a saved profile.

        Raises:
            ProfileError: If netsh refused to delete it.
        """
        try:
            self._run("delete", "profile", f"name={name}")
        except ScanError as exc:
            raise ProfileError(f"Could not delete profile {name!r}: {exc}") from exc

        logger.info("Deleted Wi-Fi profile %r", name)

        return True

    # -- connection control -----------------------------------------------

    def connect(self, name: str, ssid: str | None = None) -> bool:
        """
        Connect using a saved profile.

        Args:
            name: Profile name.
            ssid: Network name, when it differs from the profile name.

        Raises:
            ProfileError: If the connection attempt was rejected. Note
                that success here means netsh accepted the request; the
                association itself completes asynchronously.
        """
        args = ["connect", f"name={name}"]

        if ssid:
            args.append(f"ssid={ssid}")

        try:
            self._run(*args)
        except (ScanError, PermissionDeniedError) as exc:
            raise ProfileError(f"Could not connect to {name!r}: {exc}") from exc

        logger.info("Requested connection to Wi-Fi profile %r", name)

        return True

    def disconnect(self) -> bool:
        """
        Disconnect the wireless interface.

        Raises:
            ProfileError: If netsh refused the request.
        """
        try:
            self._run("disconnect")
        except (ScanError, PermissionDeniedError) as exc:
            raise ProfileError(f"Could not disconnect: {exc}") from exc

        logger.info("Disconnected Wi-Fi")

        return True
