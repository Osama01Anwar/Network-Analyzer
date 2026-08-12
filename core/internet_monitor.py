"""
Re-export shim.

The implementation lives in :mod:`monitoring.internet_listener`, with the
other watchers.
"""

from __future__ import annotations

from monitoring.internet_listener import INTERNET_CHANGED, InternetListener

#: Monitor-style alias for the listener.
InternetMonitor = InternetListener

__all__ = ["InternetListener", "InternetMonitor", "INTERNET_CHANGED"]
