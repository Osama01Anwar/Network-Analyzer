"""
Real-time monitoring models.

Canonical definitions of :class:`MonitorSample` and
:class:`MonitorThresholds`. Field names and defaults match what
:mod:`core.monitor` already uses, so that module imports these rather
than declaring its own copies.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from utils.converters import bits_to_human, bytes_to_human


@dataclass(slots=True)
class MonitorSample:
    """
    One point-in-time reading of system and network utilisation.

    Rates are in bits per second so they can be compared directly against
    link speeds and the thresholds in ``config/thresholds.json``. The
    cumulative byte and packet counters are process-lifetime totals from
    the OS, not deltas.
    """

    timestamp: datetime

    cpu_percent: float
    memory_percent: float
    disk_percent: float

    bytes_sent: int
    bytes_received: int

    upload_bps: float
    download_bps: float

    packets_sent: int
    packets_received: int

    active_connections: int

    @property
    def upload_mbps(self) -> float:
        """Upload rate in megabits per second."""
        return round(self.upload_bps / 1_000_000, 3)

    @property
    def download_mbps(self) -> float:
        """Download rate in megabits per second."""
        return round(self.download_bps / 1_000_000, 3)

    @property
    def total_bytes(self) -> int:
        """Total bytes transferred since the counters were last reset."""
        return self.bytes_sent + self.bytes_received

    def utilization(self, link_speed_mbps: float | None) -> float | None:
        """
        Percentage of the link's capacity currently in use.

        Args:
            link_speed_mbps: The adapter's negotiated speed. ``None`` or
                zero yields ``None``, because utilisation is meaningless
                without a known capacity.
        """
        if not link_speed_mbps:
            return None

        used = max(self.upload_mbps, self.download_mbps)

        return round(min(used / link_speed_mbps * 100, 100.0), 2)

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable representation."""
        return {
            "timestamp": self.timestamp.isoformat(),
            "cpu_percent": self.cpu_percent,
            "memory_percent": self.memory_percent,
            "disk_percent": self.disk_percent,
            "bytes_sent": self.bytes_sent,
            "bytes_received": self.bytes_received,
            "upload_bps": round(self.upload_bps, 2),
            "download_bps": round(self.download_bps, 2),
            "upload_human": bits_to_human(self.upload_bps),
            "download_human": bits_to_human(self.download_bps),
            "total_human": bytes_to_human(self.total_bytes),
            "packets_sent": self.packets_sent,
            "packets_received": self.packets_received,
            "active_connections": self.active_connections,
        }

    def __str__(self) -> str:
        return (
            f"CPU {self.cpu_percent:.1f}% | "
            f"RAM {self.memory_percent:.1f}% | "
            f"down {bits_to_human(self.download_bps)} | "
            f"up {bits_to_human(self.upload_bps)}"
        )


@dataclass(slots=True)
class MonitorThresholds:
    """
    Limits at which the monitor publishes a threshold-breach event.

    Defaults are deliberately conservative so an unconfigured install
    does not emit constant alerts. ``config/thresholds.json`` is the
    tunable source of truth.
    """

    cpu_percent: float = 90.0
    memory_percent: float = 90.0
    disk_percent: float = 95.0

    upload_bps: float = 100_000_000
    download_bps: float = 100_000_000

    active_connections: int = 2000

    def breaches(self, sample: MonitorSample) -> dict[str, float]:
        """
        Return the metrics in ``sample`` that exceed their threshold.

        Returns:
            A mapping of metric name to the offending value. Empty when
            everything is within limits.
        """
        checks = {
            "cpu_percent": (sample.cpu_percent, self.cpu_percent),
            "memory_percent": (sample.memory_percent, self.memory_percent),
            "disk_percent": (sample.disk_percent, self.disk_percent),
            "upload_bps": (sample.upload_bps, self.upload_bps),
            "download_bps": (sample.download_bps, self.download_bps),
            "active_connections": (sample.active_connections, self.active_connections),
        }

        return {name: value for name, (value, limit) in checks.items() if value >= limit}


@dataclass(slots=True)
class MonitorSummary:
    """Aggregate statistics over a window of samples."""

    samples: int = 0
    duration_seconds: float = 0.0

    average_cpu: float | None = None
    average_memory: float | None = None
    average_disk: float | None = None

    peak_cpu: float | None = None
    peak_memory: float | None = None

    average_upload_bps: float | None = None
    average_download_bps: float | None = None

    peak_upload_bps: float | None = None
    peak_download_bps: float | None = None

    total_bytes_sent: int = 0
    total_bytes_received: int = 0

    health_score: float = 0.0
    started_at: datetime | None = None
    ended_at: datetime | None = None
    alerts: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable representation."""
        return {
            "samples": self.samples,
            "duration_seconds": round(self.duration_seconds, 2),
            "cpu": {"average": self.average_cpu, "peak": self.peak_cpu},
            "memory": {"average": self.average_memory, "peak": self.peak_memory},
            "disk": {"average": self.average_disk},
            "upload": {
                "average_bps": self.average_upload_bps,
                "peak_bps": self.peak_upload_bps,
                "total_bytes": self.total_bytes_sent,
            },
            "download": {
                "average_bps": self.average_download_bps,
                "peak_bps": self.peak_download_bps,
                "total_bytes": self.total_bytes_received,
            },
            "health_score": self.health_score,
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "ended_at": self.ended_at.isoformat() if self.ended_at else None,
            "alerts": self.alerts,
        }
