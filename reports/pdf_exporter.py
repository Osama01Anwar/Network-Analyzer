"""Re-export shim. The implementation lives in :mod:`reports.pdf_report`."""

from __future__ import annotations

from reports.pdf_report import PDFExporter

__all__ = ["PDFExporter"]
