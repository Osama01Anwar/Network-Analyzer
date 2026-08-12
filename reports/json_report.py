"""JSON export."""

from __future__ import annotations

import json
from typing import Any, ClassVar

from models.report import Report
from reports.exporter import BaseExporter, register


@register
class JSONExporter(BaseExporter):
    """Renders a report as indented JSON."""

    format_name: ClassVar[str] = "json"
    extension: ClassVar[str] = "json"

    def __init__(self, directory: Any = None, indent: int = 2) -> None:
        super().__init__(directory)
        self.indent = indent

    def render(self, report: Report) -> str:
        """
        Render the report as JSON.

        ``default=str`` covers datetimes and any other value a section
        carries that json cannot encode natively, so an unexpected type
        degrades to its string form instead of aborting the export.
        """
        return json.dumps(
            report.as_dict(),
            indent=self.indent,
            ensure_ascii=False,
            default=str,
        )
