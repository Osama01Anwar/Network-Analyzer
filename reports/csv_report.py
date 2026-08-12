"""CSV export."""

from __future__ import annotations

import csv
import io
from typing import ClassVar

from models.report import Report
from reports.exporter import BaseExporter, register


@register
class CSVExporter(BaseExporter):
    """
    Renders a report as CSV.

    CSV has no concept of sections, so each one is written as a titled
    block separated by a blank line. That keeps a multi-section report in
    a single file while staying readable in a spreadsheet, which is what
    users actually do with these exports.
    """

    format_name: ClassVar[str] = "csv"
    extension: ClassVar[str] = "csv"

    def render(self, report: Report) -> str:
        """Render every section as a titled CSV block."""
        buffer = io.StringIO()
        writer = csv.writer(buffer, lineterminator="\n")

        writer.writerow([report.title])
        writer.writerow(["Generated", report.generated_at.strftime("%Y-%m-%d %H:%M:%S")])
        writer.writerow(["Host", report.hostname])
        writer.writerow([])

        if report.summary:
            writer.writerow(["Summary"])

            for key, value in report.summary.items():
                writer.writerow([key, self.flatten(value)])

            writer.writerow([])

        for section in report.sections:
            writer.writerow([section.title])

            if section.description:
                writer.writerow([section.description])

            if section.data:
                for key, value in section.data.items():
                    writer.writerow([key, self.flatten(value)])

            if section.rows:
                columns = section.columns
                writer.writerow(columns)

                for row in section.rows:
                    writer.writerow([self.flatten(row.get(column)) for column in columns])

            writer.writerow([])

        return buffer.getvalue()
