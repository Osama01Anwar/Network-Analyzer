"""Re-export shim. The implementation lives in :mod:`monitoring.signal_monitor`."""

from __future__ import annotations

from monitoring.signal_monitor import SIGNAL_CHANGED, SignalMonitor

#: Watcher-style alias for the monitor.
SignalWatcher = SignalMonitor

__all__ = ["SignalMonitor", "SignalWatcher", "SIGNAL_CHANGED"]
