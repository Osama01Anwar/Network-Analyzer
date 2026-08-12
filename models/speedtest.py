"""
Speed-test result model.

This is the canonical definition of :class:`SpeedTestResult`. It keeps
the exact field names and order that :mod:`core.speedtest_manager`
already constructs, so that module imports this instead of declaring its
own copy. The optional fields at the end carry the jitter and packet-loss
figures the spec requires, which ``speedtest-cli`` does not measure
directly.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


@dataclass(slots=True)
class SpeedTestResult:
    """The outcome of a single internet speed test."""

    timestamp: datetime

    download_mbps: float
    upload_mbps: float

    ping_ms: float

    server_name: str = ""
    server_country: str = ""
    sponsor: str = ""

    isp: str = ""
    external_ip: str = ""

    bytes_received: int = 0
    bytes_sent: int = 0

    elapsed_seconds: float = 0.0

    server_id: str = ""
    server_distance_km: float | None = None

    jitter_ms: float | None = None
    """
    Latency variation, derived from repeated pings around the test.

    ``speedtest-cli`` does not report jitter, so this is ``None`` unless
    the manager measured it separately.
    """

    packet_loss_percent: float | None = None
    """``None`` when packet loss could not be measured."""

    @property
    def download_rating(self) -> str:
        """A qualitative label for the download speed."""
        return _rate(self.download_mbps, (1000, 500, 100, 25, 10))

    @property
    def upload_rating(self) -> str:
        """A qualitative label for the upload speed."""
        return _rate(self.upload_mbps, (500, 100, 40, 10, 5))

    @property
    def ping_rating(self) -> str:
        """A qualitative label for the latency."""
        for limit, label in ((20, "Excellent"), (50, "Very Good"), (100, "Good"), (150, "Fair")):
            if self.ping_ms < limit:
                return label

        return "Poor"

    @property
    def total_bytes(self) -> int:
        """Total bytes transferred during the test."""
        return self.bytes_received + self.bytes_sent

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable representation."""
        return {
            "timestamp": self.timestamp.isoformat(),
            "download_mbps": self.download_mbps,
            "upload_mbps": self.upload_mbps,
            "ping_ms": self.ping_ms,
            "jitter_ms": self.jitter_ms,
            "packet_loss_percent": self.packet_loss_percent,
            "download_rating": self.download_rating,
            "upload_rating": self.upload_rating,
            "ping_rating": self.ping_rating,
            "server": {
                "id": self.server_id,
                "name": self.server_name,
                "country": self.server_country,
                "sponsor": self.sponsor,
                "distance_km": self.server_distance_km,
            },
            "isp": self.isp,
            "external_ip": self.external_ip,
            "bytes_received": self.bytes_received,
            "bytes_sent": self.bytes_sent,
            "elapsed_seconds": self.elapsed_seconds,
        }

    def __str__(self) -> str:
        return (
            f"{self.download_mbps:.2f} Mbps down / "
            f"{self.upload_mbps:.2f} Mbps up / "
            f"{self.ping_ms:.1f} ms"
        )


def _rate(value: float, tiers: tuple[int, int, int, int, int]) -> str:
    """Map a throughput onto a five-tier quality label."""
    labels = ("Excellent", "Very Good", "Good", "Fair", "Poor")

    for limit, label in zip(tiers, labels, strict=True):
        if value >= limit:
            return label

    return "Very Poor"


@dataclass(slots=True)
class SpeedTestServer:
    """A candidate speed-test server."""

    id: str
    name: str
    country: str
    sponsor: str
    host: str = ""
    distance_km: float | None = None
    latency_ms: float | None = None

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable representation."""
        return {
            "id": self.id,
            "name": self.name,
            "country": self.country,
            "sponsor": self.sponsor,
            "host": self.host,
            "distance_km": self.distance_km,
            "latency_ms": self.latency_ms,
        }

    def __str__(self) -> str:
        distance = f"{self.distance_km:.0f} km" if self.distance_km else "unknown"

        return f"{self.sponsor} - {self.name}, {self.country} ({distance})"


@dataclass(slots=True)
class SpeedTestHistory:
    """A rolling series of results, with simple trend analysis."""

    results: list[SpeedTestResult] = field(default_factory=list)
    max_size: int = 100

    def add(self, result: SpeedTestResult) -> None:
        """Append a result, discarding the oldest once at capacity."""
        self.results.append(result)

        if len(self.results) > self.max_size:
            del self.results[: len(self.results) - self.max_size]

    @property
    def latest(self) -> SpeedTestResult | None:
        """The most recent result, or ``None`` if there are none."""
        return self.results[-1] if self.results else None

    def average_download(self) -> float | None:
        """Mean download speed across the history."""
        return _mean(result.download_mbps for result in self.results)

    def average_upload(self) -> float | None:
        """Mean upload speed across the history."""
        return _mean(result.upload_mbps for result in self.results)

    def average_ping(self) -> float | None:
        """Mean latency across the history."""
        return _mean(result.ping_ms for result in self.results)

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable representation."""
        return {
            "count": len(self.results),
            "average_download_mbps": self.average_download(),
            "average_upload_mbps": self.average_upload(),
            "average_ping_ms": self.average_ping(),
            "results": [result.as_dict() for result in self.results],
        }

    def __len__(self) -> int:
        return len(self.results)


def _mean(values: Any) -> float | None:
    """Average an iterable, returning ``None`` when it is empty."""
    collected = list(values)

    if not collected:
        return None

    return round(sum(collected) / len(collected), 2)
