"""Wireless signal sample model, used for signal history and trends."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from utils.constants import RSSI_EXCELLENT, RSSI_FAIR, RSSI_GOOD, RSSI_WEAK
from utils.converters import frequency_to_band, signal_to_percent


@dataclass(slots=True)
class SignalSample:
    """
    One measurement of wireless signal strength at a point in time.

    :class:`monitoring.signal_listener.SignalListener` records these so
    the dashboard can plot a trend and the alert manager can detect a
    link degrading before it drops entirely.
    """

    timestamp: datetime = field(default_factory=datetime.now)

    ssid: str = ""
    bssid: str = ""

    rssi: int = 0
    """Received signal strength in dBm, negative."""

    quality: int = 0
    """Signal quality percentage from 0 to 100."""

    channel: int | None = None
    frequency: int = 0
    radio_type: str = ""

    tx_rate_mbps: float | None = None
    rx_rate_mbps: float | None = None

    def __post_init__(self) -> None:
        """Derive quality from RSSI when the backend did not supply it."""
        if not self.quality and self.rssi:
            self.quality = signal_to_percent(self.rssi)

    @property
    def band(self) -> str:
        """Frequency band, e.g. ``'5 GHz'``."""
        return frequency_to_band(self.frequency)

    @property
    def connected(self) -> bool:
        """Whether this sample was taken while associated with a network."""
        return bool(self.ssid)

    @property
    def rating(self) -> str:
        """
        A qualitative label derived from the RSSI thresholds.

        A disconnected sample carries ``rssi=0``, which is numerically
        stronger than every threshold and would otherwise be reported as
        an excellent signal.
        """
        if not self.connected:
            return "Disconnected"

        if self.rssi >= RSSI_EXCELLENT:
            return "Excellent"

        if self.rssi >= RSSI_GOOD:
            return "Good"

        if self.rssi >= RSSI_FAIR:
            return "Fair"

        if self.rssi >= RSSI_WEAK:
            return "Weak"

        return "Very Weak"

    @property
    def is_weak(self) -> bool:
        """
        Whether an associated link is at or below the "fair" threshold.

        A disconnected sample is not "weak" -- there is no signal to
        judge -- so this is ``False`` rather than trivially true.
        """
        return self.connected and self.rssi <= RSSI_FAIR

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable representation."""
        return {
            "timestamp": self.timestamp.isoformat(),
            "ssid": self.ssid,
            "bssid": self.bssid,
            "rssi_dbm": self.rssi,
            "quality_percent": self.quality,
            "rating": self.rating,
            "channel": self.channel,
            "frequency_mhz": self.frequency,
            "band": self.band,
            "radio_type": self.radio_type,
            "tx_rate_mbps": self.tx_rate_mbps,
            "rx_rate_mbps": self.rx_rate_mbps,
        }

    def __str__(self) -> str:
        return f"{self.ssid or '<none>'}: {self.rssi} dBm ({self.quality}%, {self.rating})"


#: Shorter alias used by the monitoring layer.
Signal = SignalSample
