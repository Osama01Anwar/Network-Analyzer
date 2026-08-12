"""Re-export shim. The implementation lives in :mod:`reports.html_report`."""

from __future__ import annotations

from reports.html_report import HTMLExporter

__all__ = ["HTMLExporter"]
