"""Re-export shim. The implementation lives in :mod:`reports.json_report`."""

from __future__ import annotations

from reports.json_report import JSONExporter

__all__ = ["JSONExporter"]
