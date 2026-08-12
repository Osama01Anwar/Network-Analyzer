"""
Re-export shim.

The implementation lives in :mod:`monitoring.bandwidth_monitor`, with the
other watchers, since it is a background poller rather than an on-demand
manager.
"""

from __future__ import annotations

from monitoring.bandwidth_monitor import (
    BANDWIDTH_SAMPLED,
    BandwidthMonitor,
    BandwidthSample,
)

__all__ = ["BandwidthMonitor", "BandwidthSample", "BANDWIDTH_SAMPLED"]
