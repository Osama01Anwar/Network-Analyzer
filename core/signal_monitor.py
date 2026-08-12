"""
Re-export shim.

The implementation lives in :mod:`monitoring.signal_monitor`, with the
other watchers.
"""

from __future__ import annotations

from monitoring.signal_monitor import SIGNAL_CHANGED, SignalMonitor

__all__ = ["SignalMonitor", "SIGNAL_CHANGED"]
