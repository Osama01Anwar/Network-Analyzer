"""
Re-export shim.

The dashboard is a presentation concern and lives in :mod:`ui.dashboard`
with the rest of the Rich components it is built from.
"""

from __future__ import annotations

from ui.dashboard import Dashboard, run_dashboard

__all__ = ["Dashboard", "run_dashboard"]
