"""
Wireless network model.

This is the canonical definition of :class:`WiFiNetwork`. It previously
lived in :mod:`services.pywifi_service`, which put a data model inside a
service wrapper and tied it to one backend. It now lives here so both the
``netsh`` and pywifi backends can produce the same type;
``services.pywifi_service`` re-exports it for compatibility.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from utils.converters import (
    frequency_to_band,
    frequency_to_channel,
    normalize_mac,
    signal_to_percent,
)


@dataclass(slots=True)
class WiFiNetwork:
    """
    A wireless network observed during a scan, or the current connection.

    The first six fields keep the order and names the pywifi backend used
    when constructing this positionally, so that backend still works
    unchanged. Everything after them is optional and populated by the
    richer ``netsh`` backend.
    """

    ssid: str
    bssid: str = ""
    signal: int = 0
    """Signal strength in dBm, negative. See :attr:`quality` for percent."""

    frequency: int = 0
    """Centre frequency in MHz, e.g. ``5180``."""

    auth: str = ""
    encryption: str = ""

    channel: int | None = None
    radio_type: str = ""
    """PHY type reported by Windows, e.g. ``"802.11ax"``."""

    signal_percent: int | None = None
    """Windows' own quality percentage, when the backend supplies it."""

    connected: bool = False
    hidden: bool = False
    saved: bool = False
    """Whether a stored profile exists for this SSID."""

    band_width_mhz: int | None = None
    beacon_interval: int | None = None
    first_seen: datetime = field(default_factory=datetime.now)
    last_seen: datetime = field(default_factory=datetime.now)

    def __post_init__(self) -> None:
        """Normalise the BSSID and derive channel and quality if absent."""
        if self.bssid:
            self.bssid = normalize_mac(self.bssid)

        if self.channel is None and self.frequency:
            self.channel = frequency_to_channel(self.frequency)

        if self.signal_percent is None and self.signal:
            self.signal_percent = signal_to_percent(self.signal)

    @property
    def quality(self) -> int:
        """Signal quality as a percentage from 0 to 100."""
        if self.signal_percent is not None:
            return self.signal_percent

        return signal_to_percent(self.signal) if self.signal else 0

    @property
    def band(self) -> str:
        """Frequency band: ``'2.4 GHz'``, ``'5 GHz'``, ``'6 GHz'``."""
        return frequency_to_band(self.frequency)

    @property
    def is_secure(self) -> bool:
        """
        Whether the network uses any encryption.

        Treats an explicit "none"/"open" as insecure, and an unknown or
        blank value as insecure too -- failing safe matters more than
        being generous when labelling a network to a user.
        """
        marker = f"{self.auth} {self.encryption}".strip().casefold()

        if not marker:
            return False

        return not any(token in marker for token in ("open", "none"))

    @property
    def rating(self) -> str:
        """A qualitative label for the signal strength."""
        quality = self.quality

        if quality >= 80:
            return "Excellent"

        if quality >= 60:
            return "Good"

        if quality >= 40:
            return "Fair"

        if quality >= 20:
            return "Weak"

        return "Very Weak"

    @property
    def vendor_prefix(self) -> str:
        """The BSSID's OUI, for access-point vendor lookup."""
        return self.bssid.replace(":", "")[:6]

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable representation."""
        return {
            "ssid": self.ssid or "<hidden>",
            "bssid": self.bssid,
            "signal_dbm": self.signal,
            "quality_percent": self.quality,
            "rating": self.rating,
            "frequency_mhz": self.frequency,
            "channel": self.channel,
            "band": self.band,
            "radio_type": self.radio_type,
            "authentication": self.auth,
            "encryption": self.encryption,
            "secure": self.is_secure,
            "connected": self.connected,
            "hidden": self.hidden,
            "saved": self.saved,
            "last_seen": self.last_seen.isoformat(),
        }

    def __str__(self) -> str:
        name = self.ssid or "<hidden>"
        lock = "secured" if self.is_secure else "open"

        return f"{name} ({self.quality}%, {self.band}, {lock})"
