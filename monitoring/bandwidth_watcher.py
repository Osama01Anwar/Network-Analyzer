"""Re-export shim. The implementation lives in :mod:`monitoring.bandwidth_monitor`."""

from __future__ import annotations

from monitoring.bandwidth_monitor import (
    BANDWIDTH_SAMPLED,
    BandwidthMonitor,
    BandwidthSample,
)

#: Watcher-style alias for the monitor.
BandwidthWatcher = BandwidthMonitor

__all__ = [
    "BandwidthMonitor",
    "BandwidthWatcher",
    "BandwidthSample",
    "BANDWIDTH_SAMPLED",
]
