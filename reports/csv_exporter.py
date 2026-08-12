"""Re-export shim. The implementation lives in :mod:`reports.csv_report`."""

from __future__ import annotations

from reports.csv_report import CSVExporter

__all__ = ["CSVExporter"]
