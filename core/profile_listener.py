"""
Re-export shim.

The implementation lives in :mod:`monitoring.profile_listener`, with the
other watchers.
"""

from __future__ import annotations

from monitoring.profile_listener import PROFILE_CHANGED, ProfileListener

__all__ = ["ProfileListener", "PROFILE_CHANGED"]
