"""Re-export shim. The implementation lives in :mod:`monitoring.internet_listener`."""

from __future__ import annotations

from monitoring.internet_listener import INTERNET_CHANGED, InternetListener

#: Watcher-style alias for the listener.
InternetWatcher = InternetListener

__all__ = ["InternetListener", "InternetWatcher", "INTERNET_CHANGED"]
