"""
Bandwidth monitoring.

Samples throughput per second and keeps a bounded history, so the
dashboard can plot a rate rather than a cumulative counter, and the
alert manager can detect a saturated link.
"""

from __future__ import annotations

import statistics
import time
from collections import deque
from dataclasses import dataclass
from typing import Any, Deque

import psutil

from core.alert_manager import AlertManager, alert_manager
from core.event_bus import EventBus
from core.logger import Logger
from monitoring.watcher import BaseWatcher
from utils.converters import bits_to_human

logger = Logger.get(__name__)

BANDWIDTH_SAMPLED = "bandwidth.sampled"

#: Fractional change in throughput that counts as a change worth
#: publishing. Throughput is never still, so without a band this would
#: fire on every single sample.
SIGNIFICANT_RATIO = 0.25


@dataclass(frozen=True, slots=True)
class BandwidthSample:
    """Throughput over one sampling interval, in bits per second."""

    upload_bps: float = 0.0
    download_bps: float = 0.0
    bytes_sent: int = 0
    bytes_received: int = 0

    @property
    def total_bps(self) -> float:
        """Combined throughput in both directions."""
        return self.upload_bps + self.download_bps

    @property
    def upload_mbps(self) -> float:
        """Upload rate in megabits per second."""
        return round(self.upload_bps / 1_000_000, 3)

    @property
    def download_mbps(self) -> float:
        """Download rate in megabits per second."""
        return round(self.download_bps / 1_000_000, 3)

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable representation."""
        return {
            "upload_bps": round(self.upload_bps, 2),
            "download_bps": round(self.download_bps, 2),
            "upload_human": bits_to_human(self.upload_bps),
            "download_human": bits_to_human(self.download_bps),
            "bytes_sent": self.bytes_sent,
            "bytes_received": self.bytes_received,
        }

    def __str__(self) -> str:
        return f"down {bits_to_human(self.download_bps)}, up {bits_to_human(self.upload_bps)}"


class BandwidthMonitor(BaseWatcher[BandwidthSample]):
    """
    Watches network throughput.

    Args:
        interval: Seconds between samples.
        history_size: Samples to retain.
        interface: Limit measurement to one adapter. ``None`` measures
            every interface combined.
    """

    event_name = BANDWIDTH_SAMPLED
    label = "bandwidth"

    def __init__(
        self,
        interval: float = 1.0,
        history_size: int = 3600,
        interface: str | None = None,
        alerts: AlertManager | None = None,
        bus: EventBus | None = None,
    ) -> None:
        super().__init__(interval=interval, bus=bus)

        self.interface = interface

        self._alerts = alert_manager if alerts is None else alerts
        self._history: Deque[BandwidthSample] = deque(maxlen=history_size)

        sent, received = self._counters()

        self._previous_sent = sent
        self._previous_received = received
        self._previous_time = time.perf_counter()

    def _counters(self) -> tuple[int, int]:
        """Return cumulative ``(sent, received)`` byte counters."""
        if self.interface is None:
            counters = psutil.net_io_counters()

            return counters.bytes_sent, counters.bytes_recv

        per_nic = psutil.net_io_counters(pernic=True)
        counters = per_nic.get(self.interface)

        if counters is None:
            return self._previous_sent, self._previous_received

        return counters.bytes_sent, counters.bytes_recv

    def read(self) -> BandwidthSample:
        """
        Sample throughput since the previous read.

        Counters are cumulative and reset when an adapter is disabled or
        the driver reloads. A negative delta means exactly that, and is
        reported as zero rather than as a nonsensical negative rate.
        """
        now = time.perf_counter()
        sent, received = self._counters()

        elapsed = max(now - self._previous_time, 0.001)

        sent_delta = max(0, sent - self._previous_sent)
        received_delta = max(0, received - self._previous_received)

        sample = BandwidthSample(
            upload_bps=sent_delta * 8 / elapsed,
            download_bps=received_delta * 8 / elapsed,
            bytes_sent=sent,
            bytes_received=received,
        )

        self._previous_sent = sent
        self._previous_received = received
        self._previous_time = now

        self._history.append(sample)

        return sample

    def changed(
        self,
        previous: BandwidthSample | None,
        current: BandwidthSample | None,
    ) -> bool:
        """Whether throughput moved enough to be worth publishing."""
        if previous is None or current is None:
            return False

        before = previous.total_bps
        after = current.total_bps

        if before == 0:
            return after > 0

        return abs(after - before) / before >= SIGNIFICANT_RATIO

    def describe(
        self,
        previous: BandwidthSample | None,
        current: BandwidthSample | None,
    ) -> str:
        """Describe the current throughput."""
        return str(current) if current else "no throughput data"

    def on_change(
        self,
        previous: BandwidthSample | None,
        current: BandwidthSample | None,
    ) -> None:
        """Evaluate link saturation against the configured threshold."""
        if current is None:
            return

        self._alerts.check_utilization(
            current.upload_bps,
            current.download_bps,
            self._link_speed(),
        )

    def _link_speed(self) -> float | None:
        """
        The active adapter's link speed in Mbps, for utilisation.

        Returns ``None`` when unknown, which suppresses the utilisation
        alert rather than inventing a capacity to divide by.
        """
        from core.adapter_manager import AdapterManager

        try:
            manager = AdapterManager()

            adapter = (
                manager.adapter(self.interface) if self.interface else manager.active_adapter()
            )
        except Exception as exc:
            logger.debug("Could not determine link speed: %s", exc)

            return None

        return float(adapter.speed_mbps) if adapter and adapter.speed_mbps else None

    # -- history and statistics -------------------------------------------

    @property
    def history(self) -> list[BandwidthSample]:
        """The retained samples, oldest first."""
        return list(self._history)

    def average_download(self) -> float | None:
        """Mean download rate in bits per second."""
        if not self._history:
            return None

        return round(statistics.fmean(s.download_bps for s in self._history), 2)

    def average_upload(self) -> float | None:
        """Mean upload rate in bits per second."""
        if not self._history:
            return None

        return round(statistics.fmean(s.upload_bps for s in self._history), 2)

    def peak_download(self) -> float:
        """Highest recorded download rate in bits per second."""
        return max((s.download_bps for s in self._history), default=0.0)

    def peak_upload(self) -> float:
        """Highest recorded upload rate in bits per second."""
        return max((s.upload_bps for s in self._history), default=0.0)

    def total_transferred(self) -> tuple[int, int]:
        """
        Bytes ``(sent, received)`` across the retained window.

        Computed from the first and last cumulative counters rather than
        by summing rates, which avoids compounding the rounding error in
        every interval.
        """
        if len(self._history) < 2:
            return 0, 0

        first = self._history[0]
        last = self._history[-1]

        return (
            max(0, last.bytes_sent - first.bytes_sent),
            max(0, last.bytes_received - first.bytes_received),
        )

    def utilization(self) -> float | None:
        """Current throughput as a percentage of the link's capacity."""
        current = self.value
        speed = self._link_speed()

        if current is None or not speed:
            return None

        used = max(current.upload_mbps, current.download_mbps)

        return round(min(used / speed * 100, 100.0), 2)

    def clear(self) -> None:
        """Discard the retained history."""
        self._history.clear()

    def summary(self) -> dict[str, Any]:
        """A compact summary of throughput."""
        current = self.value
        sent, received = self.total_transferred()

        return {
            "current": current.as_dict() if current else None,
            "average_download_bps": self.average_download(),
            "average_upload_bps": self.average_upload(),
            "peak_download_bps": self.peak_download(),
            "peak_upload_bps": self.peak_upload(),
            "bytes_sent": sent,
            "bytes_received": received,
            "utilization_percent": self.utilization(),
            "link_speed_mbps": self._link_speed(),
            "samples": len(self._history),
            **self.statistics(),
        }
