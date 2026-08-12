"""
Wireless signal monitoring.

Samples signal strength on an interval, keeps a bounded history for trend
analysis, and alerts when the link degrades.
"""

from __future__ import annotations

import statistics
from collections import deque
from typing import Any, Deque

from core.alert_manager import AlertManager, alert_manager
from core.event_bus import EventBus
from core.logger import Logger
from models.signal import SignalSample
from monitoring.watcher import BaseWatcher

logger = Logger.get(__name__)

SIGNAL_CHANGED = "wifi.signal.changed"

#: Percentage points a reading must move before it counts as a change.
#: Wi-Fi signal fluctuates by a few points constantly; without a band
#: this watcher would fire on nearly every poll and the event log would
#: be useless.
SIGNIFICANT_DELTA = 5


class SignalMonitor(BaseWatcher[SignalSample]):
    """
    Watches wireless signal strength.

    Args:
        interval: Seconds between samples.
        history_size: Samples to retain for trend analysis.
    """

    event_name = SIGNAL_CHANGED
    label = "Wi-Fi signal"

    def __init__(
        self,
        interval: float = 5.0,
        history_size: int = 720,
        wifi: Any = None,
        alerts: AlertManager | None = None,
        bus: EventBus | None = None,
    ) -> None:
        super().__init__(interval=interval, bus=bus)

        if wifi is None:
            from core.wifi_manager import WiFiManager

            wifi = WiFiManager()

        self._wifi = wifi
        self._alerts = alert_manager if alerts is None else alerts
        self._history: Deque[SignalSample] = deque(maxlen=history_size)

    def read(self) -> SignalSample:
        """
        Sample the current wireless link.

        Returns an empty sample when disconnected or when Location
        Services blocks the query, so the history keeps a continuous
        timeline rather than a gap of unknown length.
        """
        interface = self._wifi.interface()

        if interface is None or not interface.connected:
            sample = SignalSample()
        else:
            sample = SignalSample(
                ssid=interface.ssid,
                bssid=interface.bssid,
                rssi=interface.rssi or 0,
                quality=interface.signal or 0,
                channel=interface.channel,
                frequency=interface.frequency_mhz,
                radio_type=interface.radio_type,
                tx_rate_mbps=interface.tx_rate,
                rx_rate_mbps=interface.rx_rate,
            )

        self._history.append(sample)

        return sample

    def changed(self, previous: SignalSample | None, current: SignalSample | None) -> bool:
        """
        Whether the link changed in a way worth reporting.

        Reports a different network or access point immediately, but
        requires a meaningful move in strength before reporting drift.
        """
        if previous is None or current is None:
            return previous is not current

        if previous.ssid != current.ssid or previous.bssid != current.bssid:
            return True

        return abs(previous.quality - current.quality) >= SIGNIFICANT_DELTA

    def describe(
        self,
        previous: SignalSample | None,
        current: SignalSample | None,
    ) -> str:
        """Describe a roam or a change in strength."""
        if current is None:
            return "Wi-Fi signal lost"

        if not current.ssid:
            return "Wi-Fi disconnected"

        if previous is not None and previous.bssid != current.bssid and previous.ssid:
            return (
                f"roamed from {previous.bssid or 'unknown'} to {current.bssid} "
                f"on {current.ssid} ({current.quality}%)"
            )

        if previous is not None and previous.quality:
            direction = "improved" if current.quality > previous.quality else "weakened"

            return (
                f"signal {direction} from {previous.quality}% to "
                f"{current.quality}% on {current.ssid}"
            )

        return f"connected to {current.ssid} at {current.quality}%"

    def on_change(
        self,
        previous: SignalSample | None,
        current: SignalSample | None,
    ) -> None:
        """Evaluate the new reading against the signal thresholds."""
        if current is None or not current.ssid:
            return

        self._alerts.check_wifi_signal(percent=current.quality, rssi=current.rssi)

    # -- history and trends ------------------------------------------------

    @property
    def history(self) -> list[SignalSample]:
        """The retained signal samples, oldest first."""
        return list(self._history)

    def connected_samples(self) -> list[SignalSample]:
        """Samples taken while actually associated with a network."""
        return [sample for sample in self._history if sample.ssid]

    def average_quality(self) -> float | None:
        """Mean signal quality across the connected samples."""
        samples = self.connected_samples()

        if not samples:
            return None

        return round(statistics.fmean(sample.quality for sample in samples), 1)

    def minimum_quality(self) -> int | None:
        """The weakest recorded signal."""
        samples = self.connected_samples()

        return min((sample.quality for sample in samples), default=None)

    def maximum_quality(self) -> int | None:
        """The strongest recorded signal."""
        samples = self.connected_samples()

        return max((sample.quality for sample in samples), default=None)

    def stability(self) -> float | None:
        """
        Standard deviation of signal quality.

        A high value on an otherwise strong link indicates interference
        or a marginal position between access points, which is a
        different fault from a uniformly weak signal.
        """
        samples = self.connected_samples()

        if len(samples) < 2:
            return None

        return round(statistics.pstdev([sample.quality for sample in samples]), 2)

    def trend(self, window: int = 10) -> str:
        """
        Whether the signal is improving, weakening or steady.

        Compares the mean of the two halves of the recent window, which
        is less jumpy than comparing single endpoints.
        """
        samples = self.connected_samples()[-window:]

        if len(samples) < 4:
            return "Unknown"

        half = len(samples) // 2
        older = statistics.fmean(sample.quality for sample in samples[:half])
        newer = statistics.fmean(sample.quality for sample in samples[half:])

        delta = newer - older

        if delta >= SIGNIFICANT_DELTA:
            return "Improving"

        if delta <= -SIGNIFICANT_DELTA:
            return "Weakening"

        return "Stable"

    def roams(self) -> int:
        """How many times the client moved between access points."""
        samples = self.connected_samples()

        return sum(
            1
            for previous, current in zip(samples, samples[1:], strict=False)
            if previous.bssid != current.bssid
        )

    def clear(self) -> None:
        """Discard the retained history."""
        self._history.clear()

    def summary(self) -> dict[str, Any]:
        """A compact summary of signal state and trend."""
        current = self.value

        return {
            "connected": bool(current and current.ssid),
            "ssid": current.ssid if current else "",
            "quality": current.quality if current else None,
            "rssi": current.rssi if current else None,
            "rating": current.rating if current else "Unknown",
            "average_quality": self.average_quality(),
            "minimum_quality": self.minimum_quality(),
            "maximum_quality": self.maximum_quality(),
            "stability": self.stability(),
            "trend": self.trend(),
            "roams": self.roams(),
            "samples": len(self._history),
            **self.statistics(),
        }
