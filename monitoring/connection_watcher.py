"""Re-export shim. The implementation lives in :mod:`monitoring.connection_listener`."""

from __future__ import annotations

from monitoring.connection_listener import (
    CONNECTION_CHANGED,
    ConnectionListener,
    ConnectionSnapshot,
)

#: Watcher-style alias for the listener.
ConnectionWatcher = ConnectionListener

__all__ = [
    "ConnectionListener",
    "ConnectionWatcher",
    "ConnectionSnapshot",
    "CONNECTION_CHANGED",
]
