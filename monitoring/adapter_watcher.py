"""Re-export shim. The implementation lives in :mod:`monitoring.adapter_listener`."""

from __future__ import annotations

from monitoring.adapter_listener import ADAPTER_CHANGED, AdapterListener

#: Watcher-style alias for the listener.
AdapterWatcher = AdapterListener

__all__ = ["AdapterListener", "AdapterWatcher", "ADAPTER_CHANGED"]
