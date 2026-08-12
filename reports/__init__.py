"""
Report exporters.

Importing this package registers every exporter, which is what allows
:func:`reports.exporter.get_exporter` to resolve a format name without
each caller importing the concrete classes.

``*_report.py`` modules hold the implementations. The ``*_exporter.py``
names are re-export shims kept for the project's historical layout;
nothing is implemented twice.
"""

from __future__ import annotations

from reports.csv_report import CSVExporter
from reports.excel_report import ExcelExporter
from reports.exporter import (
    BaseExporter,
    available_formats,
    get_exporter,
    register,
)
from reports.html_report import HTMLExporter
from reports.json_report import JSONExporter
from reports.pdf_report import PDFExporter
from reports.txt_exporter import TextExporter

__all__ = [
    "BaseExporter",
    "CSVExporter",
    "ExcelExporter",
    "HTMLExporter",
    "JSONExporter",
    "PDFExporter",
    "TextExporter",
    "available_formats",
    "get_exporter",
    "register",
]
